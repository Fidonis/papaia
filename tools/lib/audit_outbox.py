"""The audit outboxes on the host and the quarantine of rows papaia-audit refused
(docs/audit.md, "Rows papaia-audit refuses").

A source writes its `papaia.audit/1` rows into an outbox, one JSON line each, and delivers
them to papaia-audit in source_seq order; a row leaves the outbox only once papaia-audit
acknowledged it. A row papaia-audit refuses as invalid (422 audit.invalid_submission or
audit.unsupported_format) would hold every later row for good, since the chain of the
source must stay gapless. The delivery moves such a row to the quarantine next to the
outbox, `<source>.quarantine.jsonl`, and sends a marker row in its place under the same
source_seq (papaia_hooks.quarantine_marker). The outbox itself is never rewritten.

Here, on the host:
  * state()     what an outbox holds: rows waiting, the time of the oldest, entries in
                quarantine (`doctor audit_outbox` warns on an outbox that does not shrink
                and on a quarantine that holds an entry);
  * archive()   `papaia-ctl audit quarantine --archive`: the entries whose row has left
                the outbox move to `audit/quarantine/<source>-<time>.jsonl` (0600), with
                one audit row, so the warning ends once the operator has seen them.

The quarantine is a single-file mount of the gateway; both sides take an flock on it, the
delivery while it appends an entry, papaia-ctl while it rewrites the file in place.
"""

from __future__ import annotations

import calendar
import fcntl
import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from . import common

OUTBOX_DIR = Path("audit") / "outbox"
ARCHIVE_DIR = Path("audit") / "quarantine"
QUARANTINE_FORMAT = "papaia.audit-quarantine/1"
# The sources whose outbox lies in OUTBOX_DIR.
SOURCES = ("litellm",)
WARN_MINUTES_ENV = "PAPAIA_AUDIT_OUTBOX_WARN_MINUTES"
WARN_MINUTES_DEFAULT = 60
WRITER = "papaia-ctl/audit-quarantine"
_MAX_BYTES = 64 * 1024 * 1024


class OutboxError(Exception):
    """An outbox or quarantine that cannot be read or written."""


@dataclass(frozen=True)
class OutboxState:
    """What the outbox of `source` holds: rows waiting for papaia-audit, the time of the
    oldest of them (None without one or when it names none), and quarantined entries."""

    source: str
    rows: int
    oldest: float | None
    quarantined: int


def outbox_path(config_dir: Path, source: str) -> Path:
    return Path(config_dir) / OUTBOX_DIR / f"{source}.jsonl"


def quarantine_path(config_dir: Path, source: str) -> Path:
    return Path(config_dir) / OUTBOX_DIR / f"{source}.quarantine.jsonl"


def _read(path: Path) -> bytes | None:
    """The bytes of a regular file, None when it does not exist. A link is refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise OutboxError(f"{path} cannot be read ({exc.strerror})") from None
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OutboxError(f"{path} is not a file")
        data = fh.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise OutboxError(f"{path} is larger than {_MAX_BYTES} bytes")
    return data


def _complete_lines(data: bytes) -> list[bytes]:
    """The lines ended by a newline; a last line without one is still being written."""
    return [line for line in data.split(b"\n")[:-1] if line.strip()]


def _parse_time(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return float(calendar.timegm(time.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")))
    except ValueError:
        return None


def _row_seq(line: bytes) -> int | None:
    try:
        row = json.loads(line)
    except ValueError:
        return None
    seq = row.get("source_seq") if isinstance(row, dict) else None
    return seq if isinstance(seq, int) and not isinstance(seq, bool) and seq > 0 else None


def entries(data: bytes) -> list[dict]:
    """The quarantine entries in `data`; a line that is no entry (cut short) is passed
    over, as the delivery does."""
    found = []
    for line in _complete_lines(data):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("format") == QUARANTINE_FORMAT:
            found.append(entry)
    return found


def quarantined(config_dir: Path, source: str) -> list[dict]:
    """The quarantine entries of `source`."""
    return entries(_read(quarantine_path(config_dir, source)) or b"")


def state(config_dir: Path, source: str) -> OutboxState | None:
    """The state of the outbox of `source`; None when it has none."""
    data = _read(outbox_path(config_dir, source))
    if data is None:
        return None
    lines = _complete_lines(data)
    oldest = None
    if lines:
        try:
            first = json.loads(lines[0])
        except ValueError:
            first = None
        oldest = _parse_time(first.get("time")) if isinstance(first, dict) else None
    quarantine = _read(quarantine_path(config_dir, source)) or b""
    return OutboxState(source, len(lines), oldest, len(entries(quarantine)))


def warn_minutes(environ: dict[str, str] | None = None) -> int:
    """The age in minutes of the oldest waiting row from which `doctor` warns."""
    raw = (os.environ if environ is None else environ).get(WARN_MINUTES_ENV, "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return WARN_MINUTES_DEFAULT


def findings(config_dir: Path, *, now: float | None = None,
             minutes: int | None = None) -> tuple[list[str], dict]:  # fmt: skip
    """What `doctor audit_outbox` reports: one text per outbox that has not shrunk for
    `minutes` and per quarantine that holds an entry, and the counts per source."""
    now = time.time() if now is None else now
    minutes = warn_minutes() if minutes is None else minutes
    problems: list[str] = []
    details: dict = {}
    for source in SOURCES:
        found = state(config_dir, source)
        if found is None:
            continue
        details[source] = {"rows": found.rows, "quarantined": found.quarantined}
        if found.oldest is not None and found.rows and now - found.oldest > minutes * 60:
            age = int((now - found.oldest) // 60)
            problems.append(
                f"{source}: {found.rows} rows wait for papaia-audit, the oldest for {age} "
                f"minutes (is papaia-audit up and does it take the rows of {source}?)"
            )
        if found.quarantined:
            problems.append(
                f"{source}: {found.quarantined} rows papaia-audit refused are in quarantine; "
                f"see 'papaia-ctl audit quarantine --source={source}'"
            )
    return problems, details


def archivable(config_dir: Path, source: str) -> int:
    """How many quarantine entries of `source` archive() would move now."""
    outbox = _read(outbox_path(config_dir, source)) or b""
    waiting = {seq for seq in map(_row_seq, _complete_lines(outbox)) if seq}
    return sum(1 for e in quarantined(config_dir, source) if e.get("source_seq") not in waiting)


def archive(config_dir: Path, source: str) -> tuple[Path | None, int, int]:
    """Move the quarantine entries of `source` whose row has left the outbox (their
    marker was acknowledged) to a file of their own under ARCHIVE_DIR; entries whose row
    is still waiting stay, since the delivery sends their marker from there. Returns the
    archive file (None with nothing to move), the entries moved and the entries kept."""
    path = quarantine_path(config_dir, source)
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None, 0, 0
    except OSError as exc:
        raise OutboxError(f"{path} cannot be opened ({exc.strerror})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OutboxError(f"{path} is not a file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        data = os.pread(fd, _MAX_BYTES + 1, 0)
        if len(data) > _MAX_BYTES:
            raise OutboxError(f"{path} is larger than {_MAX_BYTES} bytes")
        outbox = _read(outbox_path(config_dir, source)) or b""
        waiting = {seq for seq in map(_row_seq, _complete_lines(outbox)) if seq}
        moved, kept = [], []
        for line in _complete_lines(data):
            try:
                entry = json.loads(line)
            except ValueError:
                continue  # cut short: nothing the delivery reads
            seq = entry.get("source_seq") if isinstance(entry, dict) else None
            (kept if seq in waiting else moved).append(line)
        if not moved:
            return None, 0, len(kept)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        target = Path(config_dir) / ARCHIVE_DIR / f"{source}-{stamp}.jsonl"
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if target.exists():
            raise OutboxError(f"{target} exists already; try again in a second")
        common.atomic_write_private(target, b"".join(line + b"\n" for line in moved).decode())
        rest = b"".join(line + b"\n" for line in kept)
        os.ftruncate(fd, 0)
        if rest:
            os.pwrite(fd, rest, 0)
        os.fsync(fd)
        return target, len(moved), len(kept)
    finally:
        os.close(fd)  # releases the lock

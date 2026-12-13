"""The audit outboxes on the host and the quarantine of rows papaia-audit refused
(docs/audit.md, "Rows papaia-audit refuses").

A source writes its `papaia.audit/1` rows into an outbox, one JSON line each, and delivers
them to papaia-audit in source_seq order; a row leaves the outbox only once papaia-audit
acknowledged it. A row papaia-audit refuses as invalid (422 audit.invalid_submission)
would hold every later row for good, since the chain of the source must stay gapless. The
delivery moves such a row to the quarantine next to the outbox,
`<source>.quarantine.jsonl`, and sends a marker row in its place under the same
source_seq (papaia_hooks.quarantine_marker). The outbox itself is never rewritten.

Nothing is quarantined when the fault may be papaia-audit's rather than the row's
(hold_reason): 422 audit.unsupported_format (version skew) is no quarantine code at all,
and while an upgrade runs, from the QUARANTINE_LIMIT-th entry within an hour and with a
full quarantine the rows wait at the refused one.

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
import contextlib
import fcntl
import hashlib
import json
import os
import re
import stat
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from . import common, config_owner

OUTBOX_DIR = Path("audit") / "outbox"
ARCHIVE_DIR = Path("audit") / "quarantine"
QUARANTINE_FORMAT = "papaia.audit-quarantine/1"
# resume(): the entries before such a line no longer count for the circuit breaker.
RESUME_FORMAT = "papaia.audit-quarantine-resume/1"
# The sources whose outbox lies in OUTBOX_DIR: the model gateway's (delivered by the
# gateway, papaia_hooks) and papaia-ctl's own (delivered by lib/audit_delivery.py).
SOURCES = ("litellm", "papaia-ctl")
WARN_MINUTES_ENV = "PAPAIA_AUDIT_OUTBOX_WARN_MINUTES"
WARN_MINUTES_DEFAULT = 60
WARN_MINUTES_MAX = 7 * 24 * 60
WRITER = "papaia-ctl/audit-quarantine"
_MAX_BYTES = 64 * 1024 * 1024
# The refusal that quarantines (see above), and the circuit breaker: as the gateway's
# delivery (papaia_hooks.QUARANTINE_LIMIT, QUARANTINE_WINDOW; a test keeps them alike).
QUARANTINE_STATUS = 422
QUARANTINE_CODES = ("audit.invalid_submission",)
QUARANTINE_LIMIT = 3
QUARANTINE_WINDOW = 3600
QUARANTINE_SKEW = 300
# Rows a core before 1.12.0 wrote into papaia-ctl's outbox outside papaia.audit/1, by
# writer: the PKI wrote `result: "success"` (and on an import an object id that is a
# sentence), the edge proxy's provisioning the object id `certificate <n>`, the support
# bundle an operation without identity_kind, azp and catalog_id. Nothing delivered that
# outbox then, so an upgraded host still holds them. papaia-audit
# refuses them; they are quarantined unchanged like any refused row (a delivery never
# edits a row), but marked `legacy` and not counted by the circuit breaker, which is for
# a writer of this version that keeps writing refused rows. `doctor audit_outbox` lists
# them until `papaia-ctl audit quarantine --archive` (docs/audit.md).
# Each rule is the exact shape that writer had in 1.11.1, which no writer of this version
# produces (a test holds every current writer to that). The model gateway's class guard
# wrote refusals with a null actor into its own outbox (`litellm`); the gateway's delivery
# applies that rule itself and marks the entries alike.
_OLD_CERTIFICATE_ID = re.compile(r"certificate [0-9]+")


def _object_ref(row: dict) -> tuple[object, object]:
    ref = row.get("object_ref")
    return (ref.get("type"), ref.get("id")) if isinstance(ref, dict) else (None, None)


def _old_edge_certificate(row: dict) -> bool:
    kind, name = _object_ref(row)
    return kind == "certificate" and isinstance(name, str) and bool(
        _OLD_CERTIFICATE_ID.fullmatch(name)
    )


def _old_support_bundle(row: dict) -> bool:
    return (
        row.get("event") == "operation"
        and _object_ref(row)[0] == "support_bundle"
        and row.get("identity_kind") is None
        and row.get("azp") is None
        and row.get("catalog_id") is None
    )


def _old_not_before(row: dict) -> bool:
    """post-restore up to v1.11.1: the realm's "not before" with an event the schema does
    not know (`sessions_revoked`; now `post_restore_applied`)."""
    return (
        row.get("event") == "sessions_revoked"
        and row.get("operation") == "post_restore.not_before"
        and _object_ref(row)[0] == "realm"
    )


def _old_class_guard(row: dict) -> bool:
    """The model gateway's class guard up to v1.11.1: a refusal of a key without a usable
    alias with `sub`, `service_account` and `azp` null. The gateway's delivery applies the
    same rule itself (papaia_hooks.legacy_row; a test keeps the two alike)."""
    return (
        row.get("event") == "operation"
        and row.get("operation") == "model.request"
        and row.get("catalog_id") == "litellm.model_request"
        and row.get("identity_kind") == "service"
        and row.get("result") == "denied"
        and all(key in row and row[key] is None for key in ("sub", "service_account", "azp"))
    )


LEGACY_ROWS: dict[str, dict[str, Callable[[dict], bool]]] = {
    "papaia-ctl": {
        "papaia-ctl/pki": lambda row: row.get("result") == "success",
        "papaia-ctl/npm-provision": _old_edge_certificate,
        "papaia-ctl/support-bundle": _old_support_bundle,
        "papaia-ctl/post-restore": _old_not_before,
    },
    "litellm": {
        "litellm/class-guard": _old_class_guard,
    },
}
# What the delivery reserves for one entry: the line (at most 64 KiB) JSON-escaped and the
# marker.
ENTRY_RESERVE = 64 * 1024 * 6 + 4096
_CORRELATION_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
_KEY_SHAPED_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{20}|glpat-[A-Za-z0-9_-]{20}|"
    r"xox[abeprs]-[A-Za-z0-9-]{10}|AKIA[0-9A-Z]{16})"
)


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


def resumed(data: bytes, now: float) -> float | None:
    """The time of the last resume line (resume()) in the quarantine `data`, None
    without one; one dated more than QUARANTINE_SKEW ahead does not count."""
    last = None
    for line in _complete_lines(data):
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("format") == RESUME_FORMAT:
            stamp = _parse_time(item.get("time"))
            if stamp is not None and stamp <= now + QUARANTINE_SKEW:
                last = stamp if last is None else max(last, stamp)
    return last


def recent(found: list[dict], now: float, after: float | None = None) -> int:
    """How many of the entries `found` were made within the last QUARANTINE_WINDOW and
    after the resume at `after`; an entry dated more than QUARANTINE_SKEW ahead of now
    does not count (as the gateway), nor does an entry of a legacy row (LEGACY_ROWS)."""
    since, until = now - QUARANTINE_WINDOW, now + QUARANTINE_SKEW
    if after is not None:
        since = max(since, after + 1)
    return sum(1 for e in found if e.get("legacy") is not True
               and since <= (_parse_time(e.get("time")) or 0) <= until)  # fmt: skip


def breaker_open(data: bytes, now: float) -> bool:
    """Whether the circuit breaker holds refused rows of the quarantine `data` now."""
    return recent(entries(data), now, resumed(data, now)) >= QUARANTINE_LIMIT


def upgrade_underway(config_dir: Path) -> bool:
    """Whether an upgrade has not finished: the write lock of a staged upgrade (an
    unusable lock file counts as on) or the version-skew lock of a distributed one."""
    from . import cluster, upgrade_stages

    return upgrade_stages.read_lock(Path(config_dir)).active or \
        cluster.lock_path(Path(config_dir)).exists()


def hold_reason(config_dir: Path, source: str, *, now: float | None = None) -> str | None:
    """Why a row papaia-audit refused as invalid waits instead of being quarantined, or
    None: an upgrade underway, the circuit breaker, a full quarantine."""
    if upgrade_underway(config_dir):
        return "upgrade_underway"
    data = _read(quarantine_path(config_dir, source)) or b""
    if breaker_open(data, time.time() if now is None else now):
        return "quarantine_limit"
    if len(data) + ENTRY_RESERVE > _MAX_BYTES:
        return "quarantine_full"
    return None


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


def warn_minutes(config_dir: Path) -> int:
    """The age in minutes of the oldest waiting row from which `doctor` warns:
    PAPAIA_AUDIT_OUTBOX_WARN_MINUTES of the root `.env`, as every PAPAIA_* setting, from 1
    to WARN_MINUTES_MAX; empty or missing is the default. OutboxError for another value."""
    raw = common.parse_env_file(Path(config_dir) / ".env").get(WARN_MINUTES_ENV, "").strip()
    if not raw:
        return WARN_MINUTES_DEFAULT
    if not re.fullmatch(r"[0-9]{1,5}", raw) or not 1 <= int(raw) <= WARN_MINUTES_MAX:
        raise OutboxError(
            f"{WARN_MINUTES_ENV} in the root .env must be a whole number of minutes from 1 "
            f"to {WARN_MINUTES_MAX} (got {raw[:20]!r})"
        )
    return int(raw)


def findings(config_dir: Path, *, now: float | None = None,
             minutes: int | None = None) -> tuple[list[str], dict]:  # fmt: skip
    """What `doctor audit_outbox` reports: one text per outbox that has not shrunk for
    `minutes`, per quarantine that holds an entry, per circuit breaker that holds the rows
    and per full quarantine, and the counts per source (`quarantine_full` set where no
    entry fits any more: doctor fails then)."""
    now = time.time() if now is None else now
    problems: list[str] = []
    details: dict = {}
    if minutes is None:
        # A threshold that is no number of minutes is a finding of its own; the default
        # stands meanwhile, so it never hides a full quarantine (doctor fails on that).
        try:
            minutes = warn_minutes(config_dir)
        except OutboxError as exc:
            problems.append(str(exc))
            minutes = WARN_MINUTES_DEFAULT
    for source in SOURCES:
        found = state(config_dir, source)
        if found is None:
            continue
        details[source] = {"rows": found.rows, "quarantined": found.quarantined}
        data = _read(quarantine_path(config_dir, source)) or b""
        if len(data) + ENTRY_RESERVE > _MAX_BYTES:
            details[source]["quarantine_full"] = True
            problems.append(
                f"{source}: the quarantine is full ({len(data)} bytes); a row papaia-audit "
                f"refuses now holds every later one. Archive it with 'papaia-ctl audit "
                f"quarantine --source={source} --archive'"
            )
        elif breaker_open(data, now):
            problems.append(
                f"{source}: {QUARANTINE_LIMIT} or more rows were quarantined within the "
                f"hour; the delivery holds further refused rows until the hour has passed. "
                f"Find the cause, then 'papaia-ctl audit quarantine --source={source} "
                f"--resume' continues at once (docs/audit.md, 'Rows papaia-audit refuses')"
            )
        for stamp in unmatched_resumes(config_dir, source):
            problems.append(
                f"{source}: the quarantine holds a resume line ({stamp}) that no "
                f"audit_quarantine.resume row of papaia-ctl backs; it was not written by "
                f"'papaia-ctl audit quarantine --resume' (docs/audit.md, 'Rows papaia-audit "
                f"refuses')"
            )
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


def _write_archive_owned(config_dir: Path, owner: tuple[int, int], name: str,
                         data: bytes) -> Path:  # fmt: skip
    """A root run in another account's configuration directory: ARCHIVE_DIR and the file
    `name` in it as the other papaia-ctl writers there make them (lib/config_owner.py),
    nothing through a symbolic link, the folders 0700 and the file 0600, all handed to the
    owner of the configuration directory. Written to a temporary name and renamed."""
    fds: list[int] = []
    label = Path(config_dir)
    try:
        try:
            config, _ = config_owner.open_config_dir(Path(config_dir))
            fds.append(config)
            folder = config
            for part in ARCHIVE_DIR.parts:
                label = label / part
                folder = config_owner.open_folder(folder, part, owner, label, create=True)
                fds.append(folder)
                config_owner.check_folder(folder, (0, owner[0]), label, private=False)
            temporary = f".{name}.tmp"
            fd = config_owner.open_file(folder, temporary, os.O_WRONLY | os.O_CREAT, owner,
                                        label / temporary, exclusive=True)  # fmt: skip
        except config_owner.OwnerError as exc:
            raise OutboxError(str(exc)) from None
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(temporary, name, src_dir_fd=folder, dst_dir_fd=folder)
        os.fsync(folder)
        return label / name
    finally:
        for fd in reversed(fds):
            os.close(fd)


def _archive_name(source: str, taken: Callable[[str], bool]) -> str:
    """A file name in ARCHIVE_DIR for an archive made now; `taken` says whether a name is
    in use (a second archive within the same second)."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    name, number = f"{source}-{stamp}.jsonl", 1
    while taken(name):
        number += 1
        name = f"{source}-{stamp}-{number}.jsonl"
    return name


def archive(config_dir: Path, source: str, *, folder: int | None = None,
            owner: tuple[int, int] | None = None) -> tuple[Path | None, int, int]:  # fmt: skip
    """Move the quarantine entries of `source` whose row has left the outbox (their
    marker was acknowledged) to a file of their own under ARCHIVE_DIR; entries whose row
    is still waiting stay, since the delivery sends their marker from there. Returns the
    archive file (None with nothing to move), the entries moved and the entries kept.
    With `folder` and `owner` (owned_folder, a run as root) the quarantine is opened
    through them and the archive is made as _write_archive_owned says."""
    path = quarantine_path(config_dir, source)
    try:
        if folder is not None and owner is not None:
            try:
                fd = config_owner.open_file(folder, path.name, os.O_RDWR, owner, path)
            except config_owner.OwnerError as exc:
                raise OutboxError(str(exc)) from None
        else:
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
        moved, kept, resumes = [], [], []
        for line in _complete_lines(data):
            try:
                entry = json.loads(line)
            except ValueError:
                continue  # cut short: nothing the delivery reads
            if isinstance(entry, dict) and entry.get("format") == RESUME_FORMAT:
                resumes.append(line)  # stays: the breaker reads it
                continue
            seq = entry.get("source_seq") if isinstance(entry, dict) else None
            (kept if seq in waiting else moved).append(line)
        if not moved:
            return None, 0, len(kept)
        filed = b"".join(line + b"\n" for line in moved)
        archive_dir = Path(config_dir) / ARCHIVE_DIR
        if folder is not None and owner is not None:
            name = _archive_name(source, lambda n: os.path.lexists(archive_dir / n))
            target = _write_archive_owned(config_dir, owner, name, filed)
        else:
            archive_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            target = archive_dir / _archive_name(source, lambda n: (archive_dir / n).exists())
            common.atomic_write_private(target, filed.decode())
        rest = b"".join(line + b"\n" for line in kept + resumes)
        os.ftruncate(fd, 0)
        if rest:
            os.pwrite(fd, rest, 0)
        os.fsync(fd)
        return target, len(moved), len(kept)
    finally:
        os.close(fd)  # releases the lock


# ── writing the quarantine (the host's own delivery, lib/audit_delivery.py) ──────


def _now() -> str:
    now = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now % 1 * 1000):03d}Z"


def marker(source: str, writer: str, seq: int, line: bytes, code: str) -> dict:
    """The row sent in place of the refused line `line` (source_seq `seq`), the same row
    the gateway's delivery sends (papaia_hooks.quarantine_marker; a test keeps the two
    alike): an operation of the source itself naming the refusal `code` and the SHA-256
    and length of the line, never its content."""
    try:
        original = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        original = None
    correlation = original.get("correlation_id") if isinstance(original, dict) else None
    if not (isinstance(correlation, str) and _CORRELATION_RE.fullmatch(correlation)
            and not _KEY_SHAPED_RE.search(correlation)):  # fmt: skip
        correlation = str(uuid.uuid4())
    return {
        "format": "papaia.audit/1",
        "time": _now(),
        "source_seq": seq,
        "correlation_id": correlation,
        "writer": writer,
        "role": "server",
        "sub": source,
        "identity_kind": "service",
        "service_account": source,
        "azp": source,
        "aud": None,
        "catalog_id": f"{source}.audit_outbox",
        "operation": "audit_outbox.quarantine",
        "effect": "write",
        "object_ref": {"type": "audit_row", "id": str(seq)},
        "data_class": None,
        "result": "error",
        "error_code": code,
        "detail": {"statement_hash": "sha256:" + hashlib.sha256(line).hexdigest(),
                   "bytes": len(line)},  # fmt: skip
        "event": "operation",
    }


def legacy_row(source: str, line: bytes) -> bool:
    """Whether `line` is a row of `source` an earlier core wrote outside the schema
    (LEGACY_ROWS): its writer has an entry and the row has the shape that writer had."""
    known = LEGACY_ROWS.get(source)
    if not known:
        return False
    try:
        row = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    if not isinstance(row, dict):
        return False
    shape = known.get(row.get("writer")) if isinstance(row.get("writer"), str) else None
    return shape is not None and shape(row)


def quarantine(config_dir: Path, source: str, writer: str, seq: int, line: bytes,
               code: str) -> tuple[int, bytes]:  # fmt: skip
    """Append the entry of the refused row `seq` (the line, its SHA-256, its marker) to
    the quarantine of `source`, created 0600 when missing, and sync it. Returns the bytes
    appended and the marker line."""
    row = marker(source, writer, seq, line, code)
    entry = {
        "format": QUARANTINE_FORMAT, "time": row["time"], "source_seq": seq, "reason": code,
        "sha256": hashlib.sha256(line).hexdigest(), "line": line.decode("utf-8", "replace"),
        "marker": row,
    }
    if legacy_row(source, line):
        entry["legacy"] = True
    text = json.dumps(entry, sort_keys=True).encode("utf-8") + b"\n"
    path = quarantine_path(config_dir, source)
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600)  # fmt: skip
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OutboxError(f"{path} is not a file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        size = os.fstat(fd).st_size
        if size and os.pread(fd, 1, size - 1) != b"\n":
            text = b"\n" + text  # after a write cut short
        os.write(fd, text)
        os.fsync(fd)
    finally:
        os.close(fd)
    return text, json.dumps(row, sort_keys=True).encode("utf-8")


def unquarantine(config_dir: Path, source: str, text: bytes) -> None:
    """Take the entry just appended back: the bytes `text` removed by their content under
    the lock, never by an offset, since archive() may have rewritten the file in between
    (it keeps an entry whose row still waits, at another place)."""
    fd = os.open(quarantine_path(config_dir, source), os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        data = os.pread(fd, _MAX_BYTES + 1, 0)
        start = data.rfind(text)
        if start < 0:
            return
        rest = data[start + len(text):]
        if rest:
            os.pwrite(fd, rest, start)
        os.ftruncate(fd, start + len(rest))
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def owned_folder(config_dir: Path) -> Iterator[tuple[int | None, tuple[int, int] | None]]:
    """The outbox folder as papaia-ctl writes in it: for a run as root (a second host
    account in another account's configuration directory) its descriptor and the owner of
    the configuration directory (lib/config_owner.py: no symbolic link followed, a new
    file 0600 and handed to that owner, an existing one only when it is that owner's);
    otherwise (None, None) and the paths are used as by every other run."""
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        yield None, None
        return
    fds: list[int] = []
    try:
        try:
            config, owner = config_owner.open_config_dir(Path(config_dir))
            fds.append(config)
            folder, label = config, Path(config_dir)
            for part in OUTBOX_DIR.parts:
                label = label / part
                folder = config_owner.open_folder(folder, part, owner, label, create=True)
                fds.append(folder)
                config_owner.check_folder(folder, (0, owner[0]), label, private=False)
        except config_owner.OwnerError as exc:
            raise OutboxError(str(exc)) from None
        yield folder, owner
    finally:
        for fd in reversed(fds):
            os.close(fd)


def resume(config_dir: Path, source: str, *, correlation_id: str, audit_seq: int,
           folder: int | None = None, owner: tuple[int, int] | None = None) -> None:  # fmt: skip
    """`papaia-ctl audit quarantine --resume`: append a resume line to the quarantine of
    `source` under its lock, after the audit row that records it (its correlation id and
    source_seq in the line, which `doctor audit_outbox` matches). The entries before it
    no longer count for the circuit breaker, so the delivery quarantines the next refused
    rows at once instead of after the hour; the breaker counts again from here. With
    `folder` and `owner` (owned_folder, a run as root) the file is opened through them."""
    text = json.dumps({"format": RESUME_FORMAT, "time": _now(), "correlation_id":
                       correlation_id, "audit_seq": audit_seq}, sort_keys=True).encode()
    path = quarantine_path(config_dir, source)
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT
    if folder is not None and owner is not None:
        try:
            fd = config_owner.open_file(folder, path.name, flags, owner, path)
        except config_owner.OwnerError as exc:
            raise OutboxError(str(exc)) from None
    else:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OutboxError(f"{path} is not a file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        size = os.fstat(fd).st_size
        if size and os.pread(fd, 1, size - 1) != b"\n":
            text = b"\n" + text
        os.write(fd, text + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)


def unmatched_resumes(config_dir: Path, source: str) -> list[str]:
    """The resume lines in the quarantine of `source` that no `audit_quarantine.resume`
    row of papaia-ctl backs, as their times. A line names the row (correlation id and
    source_seq); while the row is in papaia-ctl's outbox it must be that row, after its
    delivery its source_seq must lie below the outbox and within papaia-ctl's counter
    (the row is then in papaia-audit, `papaia-ctl audit verify --source=papaia-ctl`). A
    line without the two fields, or naming a row that does not exist, was not written by
    `--resume`."""
    data = _read(quarantine_path(config_dir, source)) or b""
    lines = []
    for line in _complete_lines(data):
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("format") == RESUME_FORMAT:
            lines.append(item)
    if not lines:
        return []
    outbox = outbox_path(config_dir, "papaia-ctl")
    rows = {}
    for raw in _complete_lines(_read(outbox) or b""):
        try:
            row = json.loads(raw)
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("source_seq"), int):
            rows[row["source_seq"]] = row
    try:
        counter = int((_read(outbox.with_name("papaia-ctl.seq")) or b"0").strip() or 0)
    except ValueError:
        counter = 0
    first = min(rows, default=counter + 1)
    unmatched = []
    for item in lines:
        seq, correlation = item.get("audit_seq"), item.get("correlation_id")
        row = rows.get(seq) if isinstance(seq, int) else None
        if row is not None:
            ok = (row.get("operation") == "audit_quarantine.resume"
                  and row.get("correlation_id") == correlation
                  and (row.get("object_ref") or {}).get("id") == source)  # fmt: skip
        else:
            ok = (isinstance(seq, int) and not isinstance(seq, bool) and 0 < seq < first
                  and seq <= counter and isinstance(correlation, str))  # fmt: skip
        if not ok:
            unmatched.append(str(item.get("time")))
    return unmatched

"""The audit outbox of a remote node, read and shortened for the controller
(docs/audit.md, "Rows of other nodes").

The steps `start` runs on another node (the role sync on Keycloak's node, the proxy hosts
on the node of Nginx Proxy Manager) write their `papaia.audit/1` rows into the outbox of
that node, `audit/outbox/papaia-ctl.jsonl` of its configuration directory. Only the
controller reaches papaia-audit, so it fetches the rows over the node channel and
delivers them (lib/audit_nodes.py). The node's two verbs live here:

  * `audit-outbox-read`  the first complete rows of the outbox, as they are, in source_seq
                         order; nothing changes on the node;
  * `audit-outbox-drop`  removes the first rows once the controller has papaia-audit's
                         acknowledgement: the request names how many and the SHA-256 of
                         exactly those lines, so rows that were appended or replaced since
                         the read stay.

A node's Python has PyYAML only: nothing here imports papaia-kit.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path

# As lib/realm_sync.audit_path and seq_path (a test keeps them alike).
OUTBOX = Path("audit") / "outbox" / "papaia-ctl.jsonl"
COUNTER = Path("audit") / "outbox" / "papaia-ctl.seq"

# At most this many rows and bytes in one answer: the delivery sends 500 rows at most.
MAX_ROWS = 500
MAX_READ_BYTES = 4 * 1024 * 1024
ROW_MAX_BYTES = 64 * 1024
# What `audit-outbox-drop` rewrites in memory.
MAX_OUTBOX_BYTES = 64 * 1024 * 1024
LOCK_SECONDS = 10.0
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")


class OutboxError(Exception):
    """The outbox cannot be read or shortened. The verb fails (exit 3)."""


class RequestError(Exception):
    """A request the node does not carry out: the verb refuses it (exit 2)."""


def row_seq(line: bytes) -> int | None:
    """The source_seq of one outbox line, None when the line is no audit row."""
    if len(line) > ROW_MAX_BYTES:
        return None
    try:
        row = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    seq = row.get("source_seq") if isinstance(row, dict) else None
    return seq if isinstance(seq, int) and not isinstance(seq, bool) and seq >= 1 else None


def _open(path: Path, flags: int, mode: int = 0o600) -> int:
    try:
        return os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise OutboxError(f"{path} cannot be opened ({exc.strerror})") from None


def read_head(path: Path, limit: int) -> bytes | None:
    """The first `limit` bytes of a regular file, None when there is none."""
    try:
        fd = _open(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OutboxError(f"{path} is not a file")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        return fh.read(limit)


def read_rows(config_dir: Path) -> dict:
    """{"rows": [line, ...], "corrupt": bool, "more": bool}: the complete lines at the
    start of the outbox, up to MAX_ROWS and MAX_READ_BYTES. A line that is no audit row, or
    one whose source_seq does not rise, ends the list (`corrupt`), as it holds the
    delivery on a host; `more` says that complete lines are left behind."""
    data = read_head(Path(config_dir) / OUTBOX, MAX_READ_BYTES + ROW_MAX_BYTES + 2)
    rows: list[str] = []
    corrupt = more = False
    used, last = 0, 0
    for line in (data or b"").split(b"\n")[:-1]:  # the last piece is still being written
        if len(rows) == MAX_ROWS or (rows and used + len(line) + 1 > MAX_READ_BYTES):
            more = True
            break
        seq = row_seq(line)
        if seq is None or seq <= last:
            corrupt = True
            break
        rows.append(line.decode("utf-8"))
        used += len(line) + 1
        last = seq
    return {"rows": rows, "corrupt": corrupt, "more": more}


def _lock(fd: int, path: Path) -> None:
    """The writer's lock (lib/realm_sync.AuditLog holds it while a run appends rows)."""
    deadline = time.monotonic() + LOCK_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise OutboxError(f"another papaia-ctl run holds {path}") from None
            time.sleep(0.1)


def _replace(path: Path, content: bytes) -> None:
    """`content` in place of the outbox: temp file, fsync, rename, fsync of the folder."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        fd = _open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def drop_rows(config_dir: Path, count: int, digest: str) -> int:
    """Remove the first `count` lines of the outbox when their SHA-256 (the lines with
    their newlines) is `digest`. The counter of source_seq is raised to the last removed
    row first, so a row that is written later never reuses a number. Returns the complete
    lines left. Raises RequestError for a request that does not fit (including rows that
    are no longer what was read) and OutboxError for a file that cannot be changed."""
    if not 1 <= count <= MAX_ROWS or not _DIGEST_RE.fullmatch(digest):
        raise RequestError(f"audit-outbox-drop needs 1..{MAX_ROWS} rows and a SHA-256")
    root = Path(config_dir)
    outbox, counter = root / OUTBOX, root / COUNTER
    fd = _open(counter, os.O_RDWR | os.O_CREAT)
    try:
        _lock(fd, counter)
        data = read_head(outbox, MAX_OUTBOX_BYTES + 1)
        if data is None:
            raise RequestError("there is no outbox")
        if len(data) > MAX_OUTBOX_BYTES:
            raise OutboxError(f"{outbox} is larger than {MAX_OUTBOX_BYTES} bytes")
        lines = data.split(b"\n")[:-1]
        head = b"".join(line + b"\n" for line in lines[:count])
        if len(lines) < count or hashlib.sha256(head).hexdigest() != digest:
            raise RequestError("the outbox is not what was read; nothing was removed")
        last = row_seq(lines[count - 1])
        if last is None:
            raise RequestError("the last row named is no audit row; nothing was removed")
        raw = os.pread(fd, 32, 0).decode("ascii", "replace").strip()
        if raw and not raw.isdigit():
            raise OutboxError(f"{counter} is not a sequence counter")
        if int(raw or 0) < last:
            os.ftruncate(fd, 0)
            os.pwrite(fd, f"{last}\n".encode("ascii"), 0)
            os.fsync(fd)
        _replace(outbox, data[len(head) :])
        return len(lines) - count
    finally:
        os.close(fd)

"""`papaia-ctl halt`: the platform-wide emergency halt.

One host command stops every write, send and delete of the platform. It needs neither
Keycloak nor any other service: it writes the state file

    $PAPAIA_CONFIG_DIR/state/halt.json  =  {"active", "since", "reason", "by"}

and every service that acts mounts the folder `state/` read-only (docs/halt.md). Readers
check the file before each write, send, delete, model call, flow step and delivery (one
stat call, no network) and in addition every POLL_SECONDS, so the halt takes effect
within 10 s for writes, sends and deletes and within 60 s for everything else. The file
lives on the host, so it outlasts a restart of every container.

The folder is mounted, never the file itself: the file is replaced by a rename, and a
container that mounted the file would keep seeing the old one.

Setting the halt never waits for anything but the file: the audit row follows the write,
because the core's audit outbox may be locked by a running realm sync. Lifting it needs a
reason, and its audit row is secured before the file changes.

A reader treats a file it cannot read or that does not match the format as an active
halt (fails closed); a missing file is no halt.

The folder `state/signals/` holds copies of the halt file and of the upgrade's write lock
alone, for the workplace where it runs as the owner of the configuration directory and so
must not see the rest of `state/` (lib/core_journal.py). Whoever changes one of the two
files calls `publish_signals` afterwards.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from . import common
from . import realm_sync as rs

STATE_DIR = "state"
STATE_FILE = "halt.json"
# The write lock of an upgrade, beside the halt file (lib/upgrade_stages.py).
WRITE_LOCK_FILE = "write-lock.json"
SIGNALS_DIR = "signals"
# A copy is cut off here: past what any reader accepts, so a cut off file stays refused.
_MAX_SIGNAL_BYTES = 64 * 1024 + 1
LOCK_FILE = ".halt.lock"
WRITER = "papaia-ctl/halt"
# Readers re-check at least this often, also without an effect to guard.
POLL_SECONDS = 5.0
MAX_REASON = 500
MAX_FILE_BYTES = 4096
_FIELDS = ("active", "since", "reason", "by")
_BY_MAX = 255


class HaltError(Exception):
    """An input the command refuses; nothing was changed."""


@dataclass(frozen=True)
class HaltState:
    active: bool
    since: int | None = None
    reason: str = ""
    by: str = ""
    # Why the file could not be used; such a state counts as active.
    problem: str | None = None


def state_dir(config_dir: Path) -> Path:
    return config_dir / STATE_DIR


def state_path(config_dir: Path) -> Path:
    return state_dir(config_dir) / STATE_FILE


def signals_dir(config_dir: Path) -> Path:
    return state_dir(config_dir) / SIGNALS_DIR


def check_reason(raw: str | None, *, required: bool) -> str:
    """The reason as given, or a HaltError: printable text of at most MAX_REASON
    characters, never only whitespace when one is required."""
    reason = "" if raw is None else raw
    if not isinstance(reason, str):
        raise HaltError("the reason must be text")
    if len(reason) > MAX_REASON:
        raise HaltError(f"the reason is longer than {MAX_REASON} characters")
    if any(not ch.isprintable() for ch in reason):
        raise HaltError("the reason must not contain control characters or line breaks")
    if required and not reason.strip():
        raise HaltError("lifting the halt needs a reason (--reason)")
    return reason.strip()


def parse(data: bytes) -> HaltState:
    """The state in `data`; an unusable document is an active halt with `problem` set."""
    if len(data) > MAX_FILE_BYTES:
        return HaltState(True, problem="the halt file is larger than expected")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return HaltState(True, problem="the halt file is not JSON")
    if not isinstance(doc, dict) or set(doc) != set(_FIELDS):
        fields = ", ".join(_FIELDS)
        return HaltState(True, problem=f"the halt file does not have the fields {fields}")
    active, since, reason, by = (doc[k] for k in _FIELDS)
    if not isinstance(active, bool):
        return HaltState(True, problem="active is not true or false")
    if isinstance(since, bool) or not isinstance(since, int) or since < 0:
        return HaltState(True, problem="since is not a time in seconds")
    if not isinstance(reason, str) or len(reason) > MAX_REASON:
        return HaltState(True, problem="reason is not a text of at most 500 characters")
    if not isinstance(by, str) or not 0 < len(by) <= _BY_MAX:
        return HaltState(True, problem="by is not a name")
    return HaltState(active, since, reason, by)


def read(path: Path) -> HaltState:
    """The state at `path`. No file: no halt. A file that cannot be read: active."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if path.parent.is_dir():
            return HaltState(False)
        return HaltState(True, problem=f"the folder {path.parent} is missing")
    except OSError as exc:
        return HaltState(True, problem=f"the halt file cannot be read ({exc.strerror})")
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            return HaltState(True, problem="the halt file is not a regular file")
        return parse(fh.read(MAX_FILE_BYTES + 1))


class HaltWatch:
    """The reader side, as every service holds it: `check()` before each effect costs one
    stat call and parses the file only when it changed; `poll()` from a timer every
    POLL_SECONDS covers the paths that have no effect to guard (a banner, a waiting run)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._key: tuple | None = None
        self._state = HaltState(False)

    def check(self) -> HaltState:
        try:
            st = os.stat(self.path, follow_symlinks=False)
            key: tuple | None = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        except FileNotFoundError:
            key = ("missing", self.path.parent.is_dir())
        except OSError:
            key = None  # unreadable: read() reports it, never cached
        if key is None or key != self._key:
            self._state = read(self.path)
            self._key = key
        return self._state

    poll = check

    def halted(self) -> bool:
        return self.check().active


def _encode(state: HaltState) -> bytes:
    doc = {k: getattr(state, k) for k in _FIELDS}
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _write_atomic(folder: Path, name: str, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".halt.", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o644)
            os.fsync(fh.fileno())
        os.replace(tmp, folder / name)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    dir_fd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def ensure_dir(config_dir: Path) -> Path:
    """`state/`, readable for the services that mount it (0755); `render` makes it before
    `up`, because Compose must not create it. A root run hands the folder to the owner of
    the configuration directory, also one an earlier root run left behind, so that the runs
    of that account can make their own files in it."""
    folder = state_dir(config_dir)
    folder.mkdir(mode=0o755, parents=True, exist_ok=True)
    st = os.lstat(folder)
    if not stat.S_ISDIR(st.st_mode):
        raise HaltError(f"{folder} is not a folder")
    if stat.S_IMODE(st.st_mode) != 0o755:
        os.chmod(folder, 0o755)
    # The folder alone, not what is in it.
    common.restrict(folder, 0o755)
    return folder


def publish_signals(config_dir: Path, *, create: bool = False) -> None:
    """Make the copies in `signals/` what the halt file and the write lock are now: the same
    bytes, or gone where the file is gone. Without the folder there is nothing to do, unless
    `create`. One run at a time reads and writes, so the last one leaves the copies current.
    Raises OSError naming the folder."""
    folder = signals_dir(config_dir)
    try:
        if create:
            common.ensure_owned_dir(folder)
            if stat.S_IMODE(os.stat(folder).st_mode) != 0o755:
                os.chmod(folder, 0o755)
        elif not folder.is_dir():
            return
        # A link in place of the folder is not followed.
        os.close(os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        # The lock is a folder, not a file: a lock file a run as root left would shut out the
        # account that runs next. The configuration directory, not `signals/`: the lock is
        # one between runs of papaia-ctl, and `signals/` is mounted into a service.
        lock = os.open(config_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            for name in (STATE_FILE, WRITE_LOCK_FILE):
                try:
                    fd = os.open(state_dir(config_dir) / name, os.O_RDONLY | os.O_NOFOLLOW)
                except FileNotFoundError:
                    (folder / name).unlink(missing_ok=True)
                    continue
                with os.fdopen(fd, "rb") as fh:
                    data = fh.read(_MAX_SIGNAL_BYTES)
                _write_atomic(folder, name, data)
        finally:
            os.close(lock)
    except OSError as exc:
        raise OSError(
            f"the copies for the workplace in {folder} cannot be brought up to date "
            f"({exc.strerror}); it does not see the change"
        ) from exc


@contextlib.contextmanager
def _locked(folder: Path):
    """Serialises two halt commands; held for the file change only, never while waiting
    for the audit outbox."""
    fd = os.open(folder / LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _change(operation: str, event: str) -> rs.Change:
    return rs.Change("platform-halt", "platform", operation, operation, event=event)


def _audit(config_dir: Path, correlation: str) -> rs.AuditLog:
    return rs.AuditLog(rs.audit_path(config_dir), correlation, writer=WRITER)


def set_halt(config_dir: Path, reason_raw: str | None, *, now=time.time) -> tuple[bool, HaltState]:
    """Activate the halt. Returns (changed, state); an active halt stays as it is."""
    reason = check_reason(reason_raw, required=False)
    folder = ensure_dir(config_dir)
    by = rs._host_account()
    with _locked(folder):
        current = read(folder / STATE_FILE)
        changed = not (current.active and current.problem is None)
        if changed:
            state = HaltState(True, int(now()), reason, by)
            _write_atomic(folder, STATE_FILE, _encode(state))
    if not changed:
        publish_signals(config_dir)  # also repairs a copy that fell behind
        return False, current
    try:
        publish_signals(config_dir)
    finally:
        # The halt is in force for every other reader, also when a copy failed.
        with _audit(config_dir, rs.new_correlation_id()) as audit:
            audit.write(_change("set", "emergency_stop_set"), "allowed", host=True)
    return True, state


def clear_halt(
    config_dir: Path, reason_raw: str | None, *, now=time.time
) -> tuple[bool, HaltState]:
    """Lift the halt; needs a reason. A refused attempt is an audit row too."""
    folder = ensure_dir(config_dir)
    with _audit(config_dir, rs.new_correlation_id()) as audit:
        try:
            reason = check_reason(reason_raw, required=True)
        except HaltError:
            audit.write(
                _change("clear", "emergency_stop_lifted"), "denied", "reason_required", host=True
            )
            raise
        with _locked(folder):
            current = read(folder / STATE_FILE)
            changed = current.active
            if changed:
                state = HaltState(False, int(now()), reason, rs._host_account())
                _write_atomic(folder, STATE_FILE, _encode(state))
        try:
            publish_signals(config_dir)
        finally:
            if changed:
                audit.write(_change("clear", "emergency_stop_lifted"), "allowed", host=True)
    return (True, state) if changed else (False, current)


def _describe(state: HaltState) -> dict:
    out: dict = {"active": state.active}
    if state.problem:
        out["problem"] = state.problem
    else:
        out.update(since=state.since, reason=state.reason, by=state.by)
    return out


def _since_text(state: HaltState) -> str:
    if state.since is None:
        return ""
    return time.strftime(" since %Y-%m-%d %H:%M:%S UTC", time.gmtime(state.since))


def main(config_dir: Path, action: str, reason: str | None, *, as_json: bool = False) -> int:
    """0: done or nothing to change, 1: the file or the audit row could not be written,
    2: refused input, nothing changed."""
    try:
        if action == "status":
            state = read(state_path(config_dir))
            if as_json:
                print(json.dumps(_describe(state), sort_keys=True))
            elif state.problem:
                print(f"Platform halt: ACTIVE (the file is unusable: {state.problem})")
            elif state.active:
                print(f"Platform halt: ACTIVE{_since_text(state)}, set by {state.by}")
            else:
                print("Platform halt: not active")
            return 0
        if action == "set":
            changed, state = set_halt(config_dir, reason)
            if changed:
                print(
                    "Platform halt set: writes, sends and deletes stop within 10 s, model "
                    "calls and everything else within 60 s. Lift it with "
                    "'papaia-ctl halt clear --reason=TEXT'."
                )
            else:
                print(f"Platform halt already active{_since_text(state)}; nothing changed.")
            return 0
        if action == "clear":
            changed, state = clear_halt(config_dir, reason)
            if changed:
                print(
                    "Platform halt lifted. Write steps are not repeated without a new "
                    "confirmation of the person."
                )
            else:
                print("Platform halt is not active; nothing changed.")
            return 0
    except HaltError as exc:
        print(f"Halt refused: {exc}. Nothing was changed.", file=sys.stderr, flush=True)
        return 2
    except (rs.RealmSyncError, OSError) as exc:
        state = read(state_path(config_dir))
        where = "is active" if state.active else "is not active"
        print(f"Halt failed: {exc}. The platform halt {where}.", file=sys.stderr, flush=True)
        return 1
    print(f"Halt refused: unknown action {action!r}.", file=sys.stderr, flush=True)
    return 2

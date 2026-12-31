"""The supervisor of a sandbox executor (ADR 0061, docs/sandbox.md).

It is process 1 of a container without a network, without capabilities and without a secret.
It asks the gateway for one job at a time over its Unix socket, runs it in a fresh
interpreter that locks itself down first (runner.py), kills whatever is left, hands back the
new files of the work folder and empties every writable place. A cleanup that fails ends the
supervisor, and Docker starts a clean container.

Code of a run shares the user id of this process. So this process is not dumpable (no run
reads or traces it), takes no signal from inside the container (it is process 1) and trusts
nothing a run leaves behind.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import logging
import os
import secrets
import selectors
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

import lockdown  # noqa: E402
import protocol  # noqa: E402

_log = logging.getLogger("papaia_sandbox_executor")

HERE = Path(__file__).resolve().parent
RUNNER = HERE / "runner.py"
PR_SET_DUMPABLE = 4
MIB = 1024 * 1024
STDOUT_MAX = 24 * 1024
STDERR_MAX = 8 * 1024
MAX_FILES_OUT = 20
PROXY_PORT = 3128
MAX_CODE = 512 * 1024
# The request of a document operation (documents.py).
MAX_REQUEST = MIB
# What the memory of the container holds besides a full work folder: /tmp and /dev/shm
# (64 MB each), the supervisor and an interpreter.
MEMORY_BESIDES_DISK_MB = 256
# While a run ends, the supervisor itself holds the files the run was given and the files
# it collects, each up to SANDBOX_SESSION_MB.
SESSIONS_HELD = 2


class CleanupError(Exception):
    """A run could not be undone: this container must not take another one."""


@dataclass(frozen=True)
class Settings:
    control: str
    egress: str
    work: Path
    tmp: Path
    # Further places a run can write to; emptied like the two above.
    shared: tuple[Path, ...]
    timeout_max: int
    memory_mb: int
    disk_mb: int
    cpus: float
    max_file: int
    max_total: int

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        def text(key: str, default: str) -> str:
            return env.get(key, "").strip() or default

        def number(key: str, default: int) -> int:
            value = text(key, str(default))
            if not value.isdigit() or not int(value):
                raise ValueError(f"{key} must be a positive whole number")
            return int(value)

        cpus = float(text("SANDBOX_CPUS", "1"))
        if not 0 < cpus <= 64:
            raise ValueError("SANDBOX_CPUS must be above 0 and at most 64")
        memory = number("SANDBOX_MEMORY_MB", 1024)
        disk = number("SANDBOX_DISK_MB", 256)
        session = number("SANDBOX_SESSION_MB", 100)
        # The files of a run are memory: filling them must not end the container.
        if memory < disk + MEMORY_BESIDES_DISK_MB + SESSIONS_HELD * session:
            raise ValueError(
                "SANDBOX_MEMORY_MB must be at least SANDBOX_DISK_MB + "
                f"{SESSIONS_HELD} x SANDBOX_SESSION_MB + {MEMORY_BESIDES_DISK_MB}"
            )
        return cls(
            control=text("SANDBOX_CONTROL_SOCKET", "/run/papaia-sandbox/control.sock"),
            egress=text("SANDBOX_EGRESS_SOCKET", "/run/papaia-sandbox/egress.sock"),
            work=Path(text("SANDBOX_WORK_DIR", "/work")),
            tmp=Path("/tmp"),  # noqa: S108 - the tmpfs of the container
            shared=(Path("/dev/shm"), Path("/dev/mqueue")),  # noqa: S108
            timeout_max=number("SANDBOX_TIMEOUT_SECONDS", 60),
            memory_mb=memory,
            disk_mb=disk,
            cpus=cpus,
            max_file=number("SANDBOX_MAX_FILE_MB", 20) * MIB,
            max_total=session * MIB,
        )

    @property
    def writable(self) -> tuple[Path, ...]:
        return (self.work, self.tmp, *self.shared)


# ── cleanup ─────────────────────────────────────────────────────────────────


def _others() -> list[int]:
    return [int(name) for name in os.listdir("/proc") if name.isdigit() and int(name) != 1]


def kill_all() -> None:
    """Kill every process but this one and reap them. Only ever as process 1: anywhere
    else `kill(-1)` would take the processes of the calling user with it."""
    if os.getpid() != 1:
        raise CleanupError("not process 1")
    for _ in range(500):
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass
        while True:
            try:
                pid, _status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if not pid:
                break
        if not _others():
            return
        time.sleep(0.01)
    raise CleanupError("processes remain")


def clear(folder: str) -> None:
    """Remove all that a run made in `folder`, whatever rights it took away; links are
    removed, never followed. A run can nest folders deeper than the longest path, the
    interpreter's stack or the number of open files, so there is no path, no recursion and
    no open folder per level: every entry is reached by its name from an open folder, and a
    folder found inside another is first moved up into `folder`."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    # A run cannot guess the names the moved folders get.
    token, moved = secrets.token_hex(8), 0
    top = os.open(folder, flags)
    try:
        pending = os.listdir(top)
        while pending:
            name = pending.pop()
            if not stat.S_ISDIR(os.lstat(name, dir_fd=top).st_mode):
                os.unlink(name, dir_fd=top)
                continue
            os.chmod(name, 0o700, dir_fd=top)
            inner = os.open(name, flags, dir_fd=top)
            try:
                for entry in os.listdir(inner):
                    if not stat.S_ISDIR(os.lstat(entry, dir_fd=inner).st_mode):
                        os.unlink(entry, dir_fd=inner)
                        continue
                    # Before the move: a folder that changes its parent is written to.
                    os.chmod(entry, 0o700, dir_fd=inner)
                    moved += 1
                    above = f"{token}-{moved}"
                    os.rename(entry, above, src_dir_fd=inner, dst_dir_fd=top)
                    pending.append(above)
            finally:
                os.close(inner)
            os.rmdir(name, dir_fd=top)
    finally:
        os.close(top)


def empty(folders: tuple[Path, ...], work: Path) -> None:
    """Empty every writable place. The work folder gets its rights back: a run owns it and
    could have changed them."""
    try:
        if work.is_dir():
            os.chmod(work, 0o700)
        for folder in folders:
            if not folder.is_dir():
                continue
            clear(str(folder))
            if os.listdir(folder):
                raise CleanupError(f"{folder} is not empty")
            if folder != work:
                # Not owned by this process: the time can only be set to now.
                with contextlib.suppress(OSError):
                    os.utime(folder)
        if work.is_dir():
            # A run owns the work folder and can give it any times: none reach the next one.
            os.utime(work, (0, 0))
    except OSError as error:
        raise CleanupError(f"cleanup failed: {type(error).__name__}") from None


# ── one run ─────────────────────────────────────────────────────────────────


class Capped:
    """The first and the last bytes of a stream: the start of the output and, for a
    failed run, its traceback."""

    def __init__(self, limit: int) -> None:
        self._half = limit // 2
        self._head = bytearray()
        self._tail = bytearray()
        self.cut = False

    def add(self, data: bytes) -> None:
        room = self._half - len(self._head)
        if room > 0:
            self._head += data[:room]
            data = data[room:]
        self._tail += data
        if len(self._tail) > self._half:
            del self._tail[: len(self._tail) - self._half]
            self.cut = True

    def value(self) -> bytes:
        middle = b"\n[... cut ...]\n" if self.cut else b""
        return bytes(self._head) + middle + bytes(self._tail)


def oom_kills() -> int:
    """How often the kernel killed for lack of memory in this container (cgroup 2 or 1)."""
    for path in ("/sys/fs/cgroup/memory.events", "/sys/fs/cgroup/memory/memory.oom_control"):
        try:
            with open(path, encoding="ascii") as handle:
                for line in handle:
                    name, _, value = line.partition(" ")
                    if name == "oom_kill":
                        return int(value)
        except (OSError, ValueError):
            continue
    return 0


def environment(tmp: Path, network: bool) -> dict[str, str]:
    """The whole environment of a run: nothing of the container's is passed on."""
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(tmp),
        "TMPDIR": str(tmp),
        "LANG": "C.UTF-8",
        "MPLBACKEND": "Agg",
        "MPLCONFIGDIR": str(tmp / "mpl"),
        # One thread each: the libraries would start one per processor of the host.
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
        "NUMEXPR_NUM_THREADS": "1",
    }
    if network:
        proxy = f"http://127.0.0.1:{PROXY_PORT}"
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[name] = proxy
        env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1"
    return env


def execute(
    settings: Settings, mode: str, request: bytes, seconds: float, network: bool
) -> dict[str, Any]:
    """Run one request in the work folder; the processes it started may still be there."""
    config = {
        "mode": mode,
        "network": network,
        "cpu_seconds": int(seconds * max(1.0, settings.cpus)) + 5,
        # Address space, not memory: the container's limit is the bound, this one turns an
        # absurd allocation into an error of the code instead of a kill.
        "memory_bytes": max(2 * settings.memory_mb, 2048) * MIB,
        "file_bytes": settings.disk_mb * MIB,
        "writable": [str(p) for p in (settings.work, settings.tmp, settings.shared[0])],
    }
    killed_before = oom_kills()
    started = time.monotonic()
    process = subprocess.Popen(  # noqa: S603
        # Fixed by the image alone: what a job sets goes in on standard input.
        [sys.executable, "-I", "-X", "utf8", str(RUNNER)],
        cwd=settings.work,
        env=environment(settings.tmp, network),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    assert process.stdin and process.stdout and process.stderr  # noqa: S101
    try:
        # One line of settings, then the request.
        process.stdin.write(json.dumps(config).encode("utf-8") + b"\n" + request)
        process.stdin.close()
    except (BrokenPipeError, OSError):
        pass
    out, err = Capped(STDOUT_MAX), Capped(STDERR_MAX)
    timed_out = False
    with selectors.DefaultSelector() as selector:
        for stream, sink in ((process.stdout, out), (process.stderr, err)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, sink)

        def read(wait: float) -> bool:
            events = selector.select(wait)
            for key, _ in events:
                try:
                    data = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if data:
                    key.data.add(data)
                else:
                    selector.unregister(key.fileobj)
            return bool(events)

        deadline = started + seconds
        while process.poll() is None:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            if selector.get_map():
                read(min(left, 0.1))
            else:
                time.sleep(min(left, 0.02))
        # What the run had written when it ended; a process it left behind gets no more time.
        drain_until = time.monotonic() + 0.2
        while selector.get_map() and time.monotonic() < drain_until and read(0.02):
            pass
    process.stdout.close()
    process.stderr.close()
    code = process.poll()
    status = "finished"
    if timed_out:
        status, code = "timeout", None
    elif code is not None and code < 0:
        if -code == signal.SIGXCPU:
            status = "timeout"
        elif -code == signal.SIGKILL and oom_kills() > killed_before:
            status = "memory"
        else:
            status = "killed"
        code = None
    elif code:
        last = err.value().rstrip().rsplit(b"\n", 1)[-1]
        if b"MemoryError" in last:
            status = "memory"
    notes = []
    if status != "memory" and oom_kills() > killed_before:
        notes.append("a process of the run was stopped for lack of memory")
    return {
        "status": status,
        "exit_code": code,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "stdout": out,
        "stderr": err,
        "notes": notes,
    }


def place(work: Path, files: list[tuple[str, bytes]]) -> dict[str, str]:
    """Write the session's files into the work folder; name -> sha256."""
    digests = {}
    for name, data in files:
        if not protocol.valid_name(name) or name in digests:
            raise protocol.ProtocolError("file name refused")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        handle = os.open(work / name, flags, 0o600)
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        digests[name] = hashlib.sha256(data).hexdigest()
    return digests


def shown(name: str) -> str:
    return ascii(name[:60])


def collect(
    settings: Settings, before: Mapping[str, str]
) -> tuple[list[tuple[str, bytes]], list[str]]:
    """The new and changed regular files at the top of the work folder. Called once no
    process of the run is left. Links, pipes, sockets and folders are not followed."""
    files: list[tuple[str, bytes]] = []
    notes: list[str] = []
    total = 0
    os.chmod(settings.work, 0o700)
    names = sorted(os.listdir(settings.work))
    for name in names[:1000]:
        path = settings.work / name
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            what = "folder" if stat.S_ISDIR(info.st_mode) else "special file or link"
            notes.append(f"{what} {shown(name)} was not kept: only files of the working folder")
            continue
        if name.startswith("."):
            continue
        if not protocol.valid_name(name):
            notes.append(f"file {shown(name)} was not kept: its name is not allowed")
            continue
        if info.st_size > settings.max_file:
            notes.append(f"file {shown(name)} was not kept: it is too large")
            continue
        try:
            os.chmod(path, 0o600)
            handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(handle, "rb") as source:
                data = source.read(settings.max_file + 1)
        except OSError:
            notes.append(f"file {shown(name)} could not be read")
            continue
        if len(data) > settings.max_file:
            notes.append(f"file {shown(name)} was not kept: it is too large")
            continue
        if before.get(name) == hashlib.sha256(data).hexdigest():
            continue
        if len(files) >= MAX_FILES_OUT or total + len(data) > settings.max_total:
            notes.append(f"file {shown(name)} was not kept: too many or too large results")
            continue
        total += len(data)
        files.append((name, data))
    if len(names) > 1000:
        notes.append("further files were not kept")
    return files, notes[:20]


class Relay:
    """With the network allowed only: a proxy address on the loopback of this container that
    leads through the gateway's socket to papaia-egress. Bytes are passed on unread."""

    def __init__(self, egress: str) -> None:
        self._egress = egress
        self._slots = threading.BoundedSemaphore(16)
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", PROXY_PORT))
        listener.listen(16)
        threading.Thread(target=self._accept, args=(listener,), daemon=True).start()
        self._started = True

    def _accept(self, listener: socket.socket) -> None:
        while True:
            client, _ = listener.accept()
            if not self._slots.acquire(blocking=False):
                client.close()
                continue
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client: socket.socket) -> None:
        try:
            with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as out:
                out.connect(self._egress)
                pipe(client, out)
        except OSError:
            pass
        finally:
            self._slots.release()


def pipe(left: socket.socket, right: socket.socket, idle: float = 60.0) -> None:
    """Pass bytes both ways until both ends are done or nothing moves for `idle` seconds."""
    with selectors.DefaultSelector() as selector:
        selector.register(left, selectors.EVENT_READ, right)
        selector.register(right, selectors.EVENT_READ, left)
        while selector.get_map():
            events = selector.select(idle)
            if not events:
                return
            for key, _ in events:
                data = key.fileobj.recv(65536)
                if data:
                    key.data.sendall(data)
                else:
                    selector.unregister(key.fileobj)
                    try:
                        key.data.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass


# ── jobs ────────────────────────────────────────────────────────────────────


class Executor:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.relay = Relay(settings.egress)

    def handle(
        self, header: Mapping[str, Any], blobs: list[bytes]
    ) -> tuple[dict[str, Any], list[bytes]]:
        """One job: `blobs` is the request, the files named in `files` and, for a document,
        the template named in `extra`."""
        settings = self.settings
        names = header.get("files")
        mode = header.get("mode")
        seconds = header.get("seconds")
        extras = header.get("extra", [])
        if (
            header.get("type") != "job"
            or mode not in ("code", "document")
            or not isinstance(names, list)
            or not isinstance(extras, list)
            or len(extras) > (1 if mode == "document" else 0)
            or len(blobs) != 1 + len(names) + len(extras)
            or len(blobs[0]) > (MAX_CODE if mode == "code" else MAX_REQUEST)
            or type(seconds) not in (int, float)
            or not 0 < seconds <= settings.timeout_max
        ):
            raise protocol.ProtocolError("job refused")
        # The programs of the image never get a network.
        network = header.get("network") is True and mode == "code"
        empty(settings.writable, settings.work)
        try:
            before = place(settings.work, list(zip(names, blobs[1 : 1 + len(names)], strict=True)))
            if extras:
                inputs = settings.tmp / "input"
                inputs.mkdir(mode=0o700)
                place(inputs, list(zip(extras, blobs[1 + len(names) :], strict=True)))
            if network:
                self.relay.start()
            outcome = execute(settings, mode, blobs[0], float(seconds), network)
            kill_all()
            files, notes = collect(settings, before)
        except OSError as error:
            # A work folder too small for the session's files, for one.
            _log.warning("the job could not run: %s", type(error).__name__)
            kill_all()
            return (
                {"type": "result", "status": "unavailable", "notes": ["the run could not start"]},
                [],
            )
        finally:
            empty(settings.writable, settings.work)
        out, err = outcome.pop("stdout"), outcome.pop("stderr")
        reply = {
            "type": "result",
            **outcome,
            "stdout_truncated": out.cut,
            "stderr_truncated": err.cut,
            "files": [name for name, _ in files],
            "notes": outcome["notes"] + notes,
        }
        return reply, [out.value(), err.value(), *(data for _, data in files)]

    def serve(self) -> None:
        while True:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    sock.connect(self.settings.control)
                    protocol.send_message(
                        sock, {"type": "hello", "protocol": protocol.PROTOCOL}
                    )
                    _log.info("connected to the gateway")
                    while True:
                        header, blobs = protocol.receive_message(
                            sock,
                            self.settings.max_file,
                            self.settings.max_total + self.settings.max_file + MAX_REQUEST,
                        )
                        reply, attached = self.handle(header, blobs)
                        _log.info(
                            "run %s: %s in %s ms",
                            str(header.get("id"))[:40],
                            reply.get("status"),
                            reply.get("duration_ms"),
                        )
                        protocol.send_message(sock, reply, attached)
                        # Not held on to while the next job is received.
                        del header, blobs, reply, attached
            except (OSError, protocol.ProtocolError) as error:
                _log.debug("no gateway: %s", type(error).__name__)
                time.sleep(1.0)


def interfaces() -> list[str]:
    with open("/proc/net/dev", encoding="ascii") as handle:
        return [line.split(":", 1)[0].strip() for line in handle if ":" in line]


def capabilities() -> int:
    with open("/proc/self/status", encoding="ascii") as handle:
        return sum(
            int(line.split()[1], 16) for line in handle if line.startswith(("CapEff", "CapPrm"))
        )


def refuse_to_start() -> str | None:
    """Why this container must run no code. The limits of a run assume all of this."""
    if os.getpid() != 1:
        return "the executor must be process 1 of its container (no init process)"
    if os.getuid() == 0:
        return "the executor must not run as root"
    if capabilities():
        return "the executor must hold no capability (cap_drop: ALL)"
    if set(interfaces()) - {"lo"}:
        return "the executor must have no network (network_mode: none)"
    return None


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(message)s"
    )
    try:
        settings = Settings.from_env(os.environ)
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    reason = refuse_to_start()
    if reason:
        print(f"ERROR: {reason}", file=sys.stderr)
        return 2
    ctypes.CDLL(None).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    if not lockdown.landlock_abi():
        _log.warning(
            "this kernel offers no Landlock: files are kept from a run by the read-only "
            "container and the rights of its user alone"
        )
    # Process 1 takes a signal from inside its container only where it handles it, and the
    # interpreter handles SIGINT by default.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        empty(settings.writable, settings.work)
        # A run that cannot be locked down fails here, not at the first person's request.
        check = execute(settings, "code", b"print('ready')", 30.0, False)
        kill_all()
        empty(settings.writable, settings.work)
        if check["stdout"].value().strip() != b"ready":
            print(
                "ERROR: a run cannot be locked down on this host: "
                + check["stderr"].value().decode("utf-8", "replace")[-500:],
                file=sys.stderr,
            )
            return 1
        Executor(settings).serve()
    except CleanupError as error:
        _log.error("%s: this container ends", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

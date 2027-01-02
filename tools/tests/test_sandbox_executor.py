"""The supervisor and the lockdown of a sandbox executor (src/ai/sandbox/executor/), tried
in this process and its children; the built image in its container is tried in
test_sandbox_isolation.py.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import struct
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the executor is Linux only")

REPO = Path(__file__).resolve().parents[2]
SANDBOX = REPO / "src" / "ai" / "sandbox"
EXECUTOR = SANDBOX / "executor"

if sys.platform == "linux":
    sys.path[:0] = [str(SANDBOX), str(EXECUTOR)]
    import executor
    import lockdown
    import protocol


def settings(tmp_path: Path, **env: str):
    made = executor.Settings.from_env({"SANDBOX_WORK_DIR": str(tmp_path / "work"), **env})
    (tmp_path / "work").mkdir(exist_ok=True)
    return made


# ── the filter ──────────────────────────────────────────────────────────────

HEADERS = {
    "x86_64": ("/usr/include/x86_64-linux-gnu/asm/unistd_64.h", "/usr/include/asm/unistd_64.h"),
    "aarch64": ("/usr/include/asm-generic/unistd.h",),
}


def test_the_system_call_numbers_are_those_of_the_kernel_headers():
    machine = platform.machine()
    header = next((Path(p) for p in HEADERS.get(machine, ()) if Path(p).is_file()), None)
    if header is None:
        pytest.skip("no kernel headers on this host")
    defined = dict(
        re.findall(r"^#define __NR_(\w+)\s+(\d+)$", header.read_text(), flags=re.MULTILINE)
    )
    known = {name: int(defined[name]) for name in lockdown.SYSCALLS[machine] if name in defined}
    assert len(known) > 60
    assert known == {name: lockdown.SYSCALLS[machine][name] for name in known}


def test_both_architectures_name_the_same_calls():
    assert set(lockdown.SYSCALLS["x86_64"]) == set(lockdown.SYSCALLS["aarch64"])
    for names in (lockdown.DENIED, lockdown.DENIED_OFFLINE):
        assert set(names) <= set(lockdown.SYSCALLS["x86_64"])


def _simulate(program: bytes, arch: int, number: int, *args: int) -> int:
    """Run the classic BPF program on one system call, as the kernel would."""
    data = struct.pack("<IIQ6Q", number, arch, 0, *args, *([0] * (6 - len(args))))
    instructions = [struct.unpack_from("HBBI", program, at) for at in range(0, len(program), 8)]
    accumulator, at = 0, 0
    while True:
        code, jt, jf, k = instructions[at]
        at += 1
        if code == 0x20:
            accumulator = struct.unpack_from("<I", data, k)[0]
        elif code == 0x54:
            accumulator &= k
        elif code == 0x06:
            return k
        else:
            met = {0x15: accumulator == k, 0x35: accumulator >= k, 0x45: bool(accumulator & k)}
            at += jt if met[code] else jf


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
@pytest.mark.parametrize("network", [False, True])
def test_what_the_filter_answers(machine: str, network: bool):
    program = lockdown.build_filter(machine, network)
    numbers, arch = lockdown.SYSCALLS[machine], lockdown.AUDIT_ARCH[machine]

    def answer(name: str, *args: int) -> int:
        return _simulate(program, arch, numbers[name], *args)

    allow = lockdown.SECCOMP_RET_ALLOW
    kill = lockdown.SECCOMP_RET_KILL_PROCESS
    deny = lockdown.SECCOMP_RET_ERRNO | lockdown.EPERM
    family = lockdown.SECCOMP_RET_ERRNO | lockdown.EAFNOSUPPORT
    for name in lockdown.DENIED:
        assert answer(name) == deny, name
    for name in lockdown.DENIED_OFFLINE:
        assert answer(name) == (allow if network else deny), name
    # The Unix family is never open, whatever the network.
    assert answer("socket", 1, 1) == family
    assert answer("socket", 16, 3) == family
    for internet in (2, 10):
        assert answer("socket", internet, 1) == (allow if network else family)
    assert answer("socketpair", 1, 1) == allow
    assert answer("socketpair", 1, 1 | 0o2000000) == allow
    assert answer("socketpair", 1, 2) == deny
    assert answer("socketpair", 2, 1) == deny
    assert answer("clone", 0x11) == allow
    assert answer("clone", 0x10000000) == deny
    assert answer("clone3") == lockdown.SECCOMP_RET_ERRNO | lockdown.ENOSYS
    for own in ("prlimit64", "sched_setaffinity", "sched_setscheduler", "sched_setparam"):
        assert answer(own, 0) == allow and answer(own, 1) == deny, own
    assert answer("setpriority", 0, 0) == allow
    assert answer("setpriority", 0, 1) == deny
    assert answer("setpriority", 2, 0) == deny
    # Reading, writing and every call without a rule.
    assert _simulate(program, arch, 0 if machine == "x86_64" else 63) == allow
    # Another architecture's table and the x32 numbers end the process.
    assert _simulate(program, 0x40000003, 359) == kill
    if machine == "x86_64":
        assert _simulate(program, arch, 0x40000000 | 41) == kill


def _confined(code: str, network: bool = False) -> subprocess.CompletedProcess:
    """Run `code` in a child that installed the filter of a run."""
    program = textwrap.dedent(
        f"""
        import sys
        sys.path.insert(0, {str(EXECUTOR)!r})
        import lockdown
        lockdown.install_filter({network})
        """
    ) + textwrap.dedent(code)
    return subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, timeout=30
    )


def test_the_kernel_enforces_the_filter_on_the_run_and_its_children():
    done = _confined(
        """
        import socket, subprocess
        for family in (socket.AF_INET, socket.AF_UNIX):
            try:
                socket.socket(family)
                print("OPEN")
            except OSError as error:
                print(error.errno)
        a, b = socket.socketpair(); a.send(b"x"); print(b.recv(1))
        child = subprocess.run([sys.executable, "-c", "import socket; socket.socket()"],
                               capture_output=True, text=True)
        print("Errno 97" in child.stderr)
        """
    )
    if done.returncode and "prctl failed" in done.stderr:
        pytest.skip("this host does not let a process install a filter")
    assert done.stdout.split() == ["97", "97", "b'x'", "True"], done.stderr


# ── the supervisor ──────────────────────────────────────────────────────────


def test_killing_everything_is_refused_outside_a_container_of_its_own():
    # `kill(-1)` from anywhere but process 1 would take the caller's own processes.
    with pytest.raises(executor.CleanupError):
        executor.kill_all()


def test_emptying_removes_whatever_a_run_left(tmp_path: Path):
    work = tmp_path / "work"
    (work / "deep" / "er").mkdir(parents=True)
    (work / "deep" / "er" / "file").write_text("x")
    (work / "locked").mkdir()
    (work / "locked" / "file").write_text("x")
    os.chmod(work / "locked", 0)
    nested = work
    for _ in range(1500):
        nested = nested / "d"
        try:
            nested.mkdir()
        except OSError:
            break
    outside = tmp_path / "outside"
    outside.write_text("keep")
    (work / "link").symlink_to(outside)
    (work / "folder-link").symlink_to(tmp_path)
    os.mkfifo(work / "pipe")
    os.chmod(work, 0)
    executor.empty((work,), work)
    assert os.listdir(work) == [] and outside.read_text() == "keep"
    assert os.stat(work).st_mode & 0o777 == 0o700


def test_emptying_reaches_folders_past_the_longest_path(tmp_path: Path):
    # 1500 levels of 200 letters: longer than any path, deeper than the interpreter's stack
    # and more levels than a process may hold open folders.
    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("keep")
    flags = os.O_RDONLY | os.O_DIRECTORY
    at = os.open(work, flags)
    for level in range(1500):
        os.mkdir("d" * 200, dir_fd=at)
        inner = os.open("d" * 200, flags, dir_fd=at)
        if level % 500 == 100:
            os.symlink(outside, "link", dir_fd=at)
            os.close(os.open("file", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=at))
            os.fchmod(at, 0)
        os.close(at)
        at = inner
    os.close(at)
    executor.empty((work,), work)
    assert os.listdir(work) == [] and outside.read_text() == "keep"


def test_times_set_on_the_work_folder_do_not_reach_the_next_run(tmp_path: Path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "file").write_text("x")
    os.utime(work, (123456789, 987654321))
    executor.empty((work,), work)
    info = os.stat(work)
    assert (info.st_atime_ns, info.st_mtime_ns) == (0, 0)


def test_a_work_folder_that_could_fill_the_memory_is_refused(tmp_path: Path):
    with pytest.raises(ValueError, match="SANDBOX_MEMORY_MB"):
        settings(tmp_path, SANDBOX_MEMORY_MB="512", SANDBOX_DISK_MB="512")
    # The supervisor holds the files of a session twice: given to the run and collected.
    with pytest.raises(ValueError, match="SANDBOX_SESSION_MB"):
        settings(tmp_path, SANDBOX_MEMORY_MB="967", SANDBOX_DISK_MB="512")
    assert settings(tmp_path, SANDBOX_MEMORY_MB="968", SANDBOX_DISK_MB="512").disk_mb == 512
    with pytest.raises(ValueError, match="SANDBOX_SESSION_MB"):
        settings(tmp_path, SANDBOX_SESSION_MB="400")


def test_only_new_and_changed_plain_files_are_collected(tmp_path: Path):
    made = settings(tmp_path, SANDBOX_MAX_FILE_MB="1", SANDBOX_SESSION_MB="2")
    work = made.work
    before = executor.place(work, [("kept.csv", b"a"), ("changed.csv", b"b")])
    assert before["kept.csv"] == hashlib.sha256(b"a").hexdigest()
    (work / "changed.csv").write_bytes(b"c")
    (work / "new.txt").write_bytes(b"new")
    (work / "large").write_bytes(bytes((1 << 20) + 1))
    (work / "z1.bin").write_bytes(bytes(1 << 20))
    (work / "z2.bin").write_bytes(bytes(1 << 20))
    (work / "link").symlink_to("/etc/passwd")
    os.mkfifo(work / "pipe")
    (work / "folder").mkdir()
    files, notes = executor.collect(made, before)
    assert [name for name, _ in files] == ["changed.csv", "new.txt", "z1.bin"]
    text = " ".join(notes)
    for name in ("'large'", "'z2.bin'", "'link'", "'pipe'", "'folder'"):
        assert name in text, name


@pytest.mark.parametrize("name", ["", ".env", "a/b", "../a", "a\nb", "a" * 129, " a", "a "])
def test_a_job_with_a_bad_file_name_is_refused(tmp_path: Path, name: str):
    made = settings(tmp_path)
    with pytest.raises(protocol.ProtocolError):
        executor.place(made.work, [(name, b"x")])
    assert os.listdir(made.work) == []


@pytest.mark.parametrize(
    "header",
    [
        {"type": "other"},
        {"type": "job", "mode": "shell", "seconds": 1, "files": []},
        {"type": "job", "mode": "code", "seconds": 0, "files": []},
        {"type": "job", "mode": "code", "seconds": 61, "files": []},
        {"type": "job", "mode": "code", "seconds": 1, "files": ["a"]},
    ],
    ids=["type", "mode", "no-time", "too-long", "files"],
)
def test_a_job_outside_the_bounds_is_refused(tmp_path: Path, header: dict):
    worker = executor.Executor(settings(tmp_path))
    with pytest.raises(protocol.ProtocolError):
        worker.handle(header, [b"print(1)"])


def test_the_output_of_a_run_keeps_its_start_and_its_end():
    capped = executor.Capped(10)
    for part in (b"123", b"45678", b"90abcdef"):
        capped.add(part)
    assert capped.cut and capped.value() == b"12345\n[... cut ...]\nbcdef"
    short = executor.Capped(10)
    short.add(b"abc")
    assert not short.cut and short.value() == b"abc"


def test_the_environment_of_a_run_is_made_from_nothing(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SANDBOX_SECRET", "x")
    offline = executor.environment(tmp_path, False)
    assert "SANDBOX_SECRET" not in offline and "HTTPS_PROXY" not in offline
    assert executor.environment(tmp_path, True)["HTTPS_PROXY"] == "http://127.0.0.1:3128"


def test_the_executor_refuses_to_start_outside_its_container():
    assert executor.refuse_to_start()


def test_a_run_runs_in_its_folder_and_is_stopped_on_time(tmp_path: Path):
    """The path from a job to its output, without the cleanup that needs process 1."""
    made = settings(tmp_path)
    object.__setattr__(made, "shared", (tmp_path / "shm",))
    outcome = executor.execute(made, "code", b"import os; print(os.getcwd())", 20, False)
    if outcome["status"] == "finished" and b"prctl failed" in outcome["stderr"].value():
        pytest.skip("this host does not let a process install a filter")
    assert outcome["status"] == "finished" and outcome["exit_code"] == 0, outcome["stderr"].value()
    assert outcome["stdout"].value().decode().strip() == str(made.work.resolve())
    outcome = executor.execute(made, "code", b"while True: pass", 1, False)
    assert outcome["status"] == "timeout" and outcome["exit_code"] is None

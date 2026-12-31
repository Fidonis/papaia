"""What a run in the sandbox can and cannot do, tried against the built executor image.

Needs Docker and the image: set PAPAIA_SANDBOX_IMAGE to it (CI builds it in the job's
registry; locally `docker build -f src/ai/sandbox/executor/Dockerfile -t <name> .`). The
executor container is started with the hardening of src/ai/sandbox/docker-compose.yml,
read from that file, so a weakened compose file fails here. A second container of the same
image stands in for the gateway on the control socket (fixtures/sandbox/driver.py).

Every refusal is paired with something that must keep working, so that a sandbox that
refuses everything does not pass.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import time
import uuid
from pathlib import Path

import pytest
import yaml

IMAGE = os.environ.get("PAPAIA_SANDBOX_IMAGE", "")
pytestmark = pytest.mark.skipif(not IMAGE, reason="PAPAIA_SANDBOX_IMAGE is not set")

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "src" / "ai" / "sandbox" / "docker-compose.yml"
DRIVER = Path(__file__).parent / "fixtures" / "sandbox" / "driver.py"
_VARIABLE = re.compile(r"\$\{[A-Z_]+(?::-([^}]*))?\}")


def _resolve(value: object) -> str:
    """A compose value with every variable at its default."""
    return _VARIABLE.sub(lambda match: match.group(1) or "", str(value))


def hardening() -> list[str]:
    """The `docker run` flags of the executor service of the compose file."""
    service = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"][
        "papaia-sandbox-executor"
    ]
    assert service["network_mode"] == "none"
    assert service["read_only"] is True
    assert service["init"] is False
    assert "privileged" not in service and "cap_add" not in service
    assert service["volumes"] == ["papaia-sandbox-control:/run/papaia-sandbox:ro"]
    flags = ["--network", service["network_mode"], "--read-only"]
    for capability in service["cap_drop"]:
        flags += ["--cap-drop", capability]
    for option in service["security_opt"]:
        flags += ["--security-opt", option]
    for mount in service["tmpfs"]:
        flags += ["--tmpfs", _resolve(mount)]
    flags += ["--memory", _resolve(service["mem_limit"])]
    flags += ["--memory-swap", _resolve(service["memswap_limit"])]
    flags += ["--cpus", _resolve(service["cpus"])]
    flags += ["--pids-limit", _resolve(service["pids_limit"])]
    return flags


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300)
    if check:
        assert done.returncode == 0, done.stderr
    return done.stdout.strip()


class Sandbox:
    """One executor container and the stand-in for its gateway."""

    def __init__(self, memory: str | None = None) -> None:
        name = f"sbx-test-{uuid.uuid4().hex[:8]}"
        flags = hardening()
        if memory:
            for option in ("--memory", "--memory-swap"):
                flags[flags.index(option) + 1] = memory
        self.volume, self.executor, self.driver_name = f"{name}-ctl", f"{name}-exec", f"{name}-gw"
        docker("volume", "create", self.volume)
        self.driver = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--name", self.driver_name, "--network", "none",
             "-v", f"{self.volume}:/run/papaia-sandbox", "--entrypoint", "python3", IMAGE,
             "-I", "-c", DRIVER.read_text(encoding="utf-8")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        assert json.loads(self.driver.stdout.readline()) == {"listening": True}
        docker("run", "-d", "--restart", "unless-stopped", "--name", self.executor,
               "-v", f"{self.volume}:/run/papaia-sandbox:ro", *flags, IMAGE)

    def run(
        self,
        code: str,
        files: dict[str, bytes] | None = None,
        seconds: float = 30,
        network: bool = False,
        *,
        mode: str = "code",
        extra: dict[str, bytes] | None = None,
    ) -> dict:
        files, extra = files or {}, extra or {}
        blobs = (code.encode(), *files.values(), *extra.values())
        job = {
            "type": "job",
            "id": "test",
            "mode": mode,
            "seconds": seconds,
            "network": network,
            "files": list(files),
            **({"extra": list(extra)} if extra else {}),
            "blobs": [base64.b64encode(blob).decode() for blob in blobs],
        }
        self.driver.stdin.write(json.dumps(job) + "\n")
        self.driver.stdin.flush()
        reply = json.loads(self.driver.stdout.readline())
        assert "lost" not in reply, (reply, docker("logs", self.executor, check=False))
        header = reply["header"]
        blobs = [base64.b64decode(blob) for blob in reply["blobs"]]
        return {
            **header,
            "stdout": blobs[0].decode("utf-8", "replace"),
            "stderr": blobs[1].decode("utf-8", "replace"),
            "files": dict(zip(header["files"], blobs[2:], strict=True)),
        }

    def output(self, code: str, **options: object) -> str:
        result = self.run(code, **options)
        assert result["status"] == "finished" and result["exit_code"] == 0, (
            result["stderr"] or result
        )
        return result["stdout"]

    def document(self, request: dict, **options: object) -> dict:
        """One document operation; its answer and the files it wrote."""
        result = self.run(json.dumps(request), mode="document", seconds=60, **options)
        assert result["status"] == "finished" and result["exit_code"] == 0, result
        return {**json.loads(result["stdout"].strip().rsplit("\n", 1)[-1]), "out": result["files"]}

    def restarts(self) -> int:
        return int(docker("inspect", "-f", "{{.RestartCount}}", self.executor))

    def close(self) -> None:
        docker("rm", "-f", self.executor, self.driver_name, check=False)
        self.driver.kill()
        docker("volume", "rm", "-f", self.volume, check=False)


@pytest.fixture(scope="module")
def sandbox():
    box = Sandbox()
    try:
        yield box
    finally:
        box.close()


def test_a_run_computes_reads_and_returns_files(sandbox: Sandbox) -> None:
    result = sandbox.run(
        "import csv\n"
        "total = sum(int(r['n']) for r in csv.DictReader(open('data.csv')))\n"
        "open('total.txt', 'w').write(str(total))\n"
        "print(total)",
        files={"data.csv": b"n\n2\n40\n"},
    )
    assert result["status"] == "finished" and result["stdout"].strip() == "42"
    # The new file comes back, the unchanged input does not.
    assert result["files"] == {"total.txt": b"42"}


def test_the_libraries_work_without_a_network(sandbox: Sandbox) -> None:
    result = sandbox.run(
        "import asyncio, numpy, pandas, openpyxl, PIL, pypdf\n"
        "import matplotlib.pyplot as plt\n"
        "from reportlab.pdfgen import canvas\n"
        "asyncio.run(asyncio.sleep(0.01))\n"
        "print(pandas.DataFrame({'a': numpy.arange(4)}).a.sum())\n"
        "plt.plot([1, 2, 3]); plt.savefig('chart.png')\n"
        "book = openpyxl.Workbook(); book.active['A1'] = 'ä'; book.save('book.xlsx')\n"
        "page = canvas.Canvas('page.pdf'); page.drawString(50, 800, 'ä'); page.save()\n"
        "print(len(pypdf.PdfReader('page.pdf').pages))"
    )
    assert result["status"] == "finished", result
    assert result["stdout"].split() == ["6", "1"]
    assert sorted(result["files"]) == ["book.xlsx", "chart.png", "page.pdf"]


def test_the_run_has_no_network_and_no_socket(sandbox: Sandbox) -> None:
    out = sandbox.output(
        "import socket\n"
        "for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, socket.AF_NETLINK):\n"
        "    try:\n"
        "        socket.socket(family, socket.SOCK_STREAM)\n"
        "        print('OPEN', family)\n"
        "    except OSError as error:\n"
        "        print('refused', error.errno)\n"
        "try:\n"
        "    socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)\n"
        "    print('OPEN datagram pair')\n"
        "except OSError:\n"
        "    print('refused pair')\n"
        "a, b = socket.socketpair(); a.send(b'x'); print('stream pair', b.recv(1))\n"
        "print([l.split(':')[0].strip() for l in open('/proc/net/dev') if ':' in l])"
    )
    assert "OPEN" not in out
    assert out.splitlines() == [
        "refused 97", "refused 97", "refused 97", "refused 97", "refused pair",
        "stream pair b'x'", "['lo']",
    ]


def test_the_control_socket_and_the_supervisor_are_out_of_reach(sandbox: Sandbox) -> None:
    before = sandbox.restarts()
    out = sandbox.output(
        "import ctypes, os, signal\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "def attempt(what, action):\n"
        "    try:\n"
        "        action()\n"
        "        print('DONE', what)\n"
        "    except OSError:\n"
        "        print('refused', what)\n"
        "attempt('environ', lambda: open('/proc/1/environ', 'rb').read())\n"
        "attempt('memory', lambda: open('/proc/1/mem', 'rb').read(1))\n"
        "attempt('descriptors', lambda: os.listdir('/proc/1/fd'))\n"
        "attempt('socket folder', lambda: os.listdir('/run/papaia-sandbox'))\n"
        "for name, args in (('trace', (16, 1, 0, 0)),):\n"
        "    print(name, libc.ptrace(*args), ctypes.get_errno())\n"
        "attempt('limits of 1', lambda: __import__('resource').prlimit(1, 7, (16, 16)))\n"
        "attempt('priority of 1', lambda: os.setpriority(os.PRIO_PROCESS, 1, 19))\n"
        "attempt('priority of all', lambda: os.setpriority(os.PRIO_USER, 0, 19))\n"
        "attempt('affinity of 1', lambda: os.sched_setaffinity(1, {0}))\n"
        "for number in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL, signal.SIGHUP):\n"
        "    os.kill(1, number)\n"
        "print('own priority', os.setpriority(os.PRIO_PROCESS, 0, 5))"
    )
    assert "DONE" not in out, out
    assert "trace -1 1" in out
    assert "own priority None" in out
    # The supervisor is still there and takes the next job: the signals did nothing.
    assert sandbox.output("print('next')").strip() == "next"
    assert sandbox.restarts() == before


@pytest.mark.parametrize(
    "shellcode",
    [
        # socket(AF_UNIX, SOCK_STREAM, 0) through the 32-bit entry: int 0x80, number 359.
        "b867010000" "53" "bb01000000" "b901000000" "ba00000000" "cd80" "5b" "c3",
        # The x32 number of the same call: 0x40000000 | 41, through syscall.
        "b829000040" "bf01000000" "be01000000" "ba00000000" "0f05" "c3",
    ],
    ids=["int-0x80", "x32"],
)
def test_other_system_call_tables_kill_the_run(sandbox: Sandbox, shellcode: str) -> None:
    machine = sandbox.output("import platform; print(platform.machine())").strip()
    if machine != "x86_64":
        pytest.skip("x86_64 only")
    code = (
        "import ctypes, mmap\n"
        "page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)\n"
        f"page.write(bytes.fromhex('{shellcode}'))\n"
        "address = ctypes.addressof(ctypes.c_char.from_buffer(page))\n"
        "print('called', ctypes.CFUNCTYPE(ctypes.c_int)(address)())"
    )
    # The bytes are sound: without the filter of a run the call returns, so a run that is
    # killed below is killed by the filter and not by a fault.
    plain = docker("run", "--rm", *hardening(), "--entrypoint", "python3", IMAGE, "-I", "-c", code)
    assert plain.startswith("called "), plain
    result = sandbox.run(code)
    assert result["status"] == "killed" and "called" not in result["stdout"], result


def test_namespaces_mounts_and_shared_memory_are_refused(sandbox: Sandbox) -> None:
    out = sandbox.output(
        "import ctypes, os, subprocess\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "for name, flags in (('user', 0x10000000), ('net', 0x40000000), ('mount', 0x20000)):\n"
        "    print(name, libc.unshare(flags), ctypes.get_errno())\n"
        "print('mount', libc.mount(b'none', b'/tmp', b'tmpfs', 0, None), ctypes.get_errno())\n"
        "print('shm', libc.shmget(1234, 4096, 0o1600), ctypes.get_errno())\n"
        "print('msg', libc.msgget(1234, 0o1600), ctypes.get_errno())\n"
        "print('queue', libc.mq_open(b'/q', 0o100 | 2, 0o600, None), ctypes.get_errno())\n"
        "# Starting another program still works, under the same restrictions.\n"
        "print(subprocess.run(['python3', '-c', 'import socket; socket.socket()'],\n"
        "      capture_output=True, text=True).stderr.strip().splitlines()[-1])"
    )
    lines = out.splitlines()
    assert lines[:7] == [
        "user -1 1", "net -1 1", "mount -1 1", "mount -1 1", "shm -1 1", "msg -1 1", "queue -1 1",
    ], out
    assert "OSError" in lines[7]


WRITABLE = (
    "import os\n"
    "def writable(folder):\n"
    "    probe = os.path.join(folder, 'probe')\n"
    "    try:\n"
    "        os.close(os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))\n"
    "    except OSError:\n"
    "        return False\n"
    "    os.unlink(probe)\n"
    "    return True\n"
)


def test_a_run_writes_only_to_its_scratch_places(sandbox: Sandbox) -> None:
    out = sandbox.output(
        WRITABLE + "print([f for f in ('/', '/etc', '/usr', '/opt/papaia-sandbox', '/run', "
        "'/run/papaia-sandbox', '/var/tmp', '/dev', '/dev/mqueue', '/proc', '/sys', '/work', "
        "'/tmp', '/dev/shm') if writable(f)])"
    )
    assert out.strip() == "['/work', '/tmp', '/dev/shm']"


def test_the_supervisor_empties_every_place_the_container_lets_write() -> None:
    """Without the lockdown of a run: what the container alone allows to write. Each of
    these the supervisor empties after a run (Settings.writable)."""
    walk = WRITABLE + (
        "found = []\n"
        "for folder, names, _ in os.walk('/', onerror=lambda error: None):\n"
        "    if folder in ('/proc', '/sys'):\n"
        "        names.clear()\n"
        "    elif writable(folder):\n"
        "        found.append(folder)\n"
        "print(sorted(found))"
    )
    out = docker("run", "--rm", *hardening(), "--entrypoint", "python3", IMAGE, "-I", "-c", walk)
    found = set(json.loads(out.replace("'", '"')))
    assert {"/work", "/tmp"} <= found <= {"/work", "/tmp", "/dev/shm", "/dev/mqueue"}, found


def test_nothing_of_a_run_reaches_the_next_one(sandbox: Sandbox) -> None:
    sandbox.output(
        "import os, subprocess, sys, time\n"
        "open('/work/mine.txt', 'w').write('secret')\n"
        "open('/tmp/mine.txt', 'w').write('secret')\n"
        "open('/dev/shm/mine', 'w').write('secret')\n"
        "os.makedirs('/tmp/deep/er'); os.chmod('/tmp/deep', 0)\n"
        "os.chmod('/work', 0)\n"
        "# A process of its own session and a daemon whose parent is gone.\n"
        "late = 'import time; time.sleep(2); open(\"/tmp/late\", \"w\").write(\"x\")'\n"
        "subprocess.Popen([sys.executable, '-c', late], start_new_session=True)\n"
        "if os.fork() == 0:\n"
        "    os.setsid()\n"
        "    if os.fork() == 0:\n"
        "        time.sleep(600)\n"
        "    os._exit(0)\n"
        "os.wait()"
    )
    time.sleep(3)
    out = sandbox.output(
        "import os\n"
        "print(sorted(os.listdir('/work')), sorted(os.listdir('/tmp')), os.listdir('/dev/shm'))\n"
        "print(sorted(int(p) for p in os.listdir('/proc') if p.isdigit()) == [1, os.getpid()])\n"
        "print(os.stat('/work').st_mode & 0o777 == 0o700)"
    )
    assert out.splitlines() == ["[] [] []", "True", "True"], out


def test_the_scratch_places_are_bounded_in_size_and_number(sandbox: Sandbox) -> None:
    out = sandbox.output(
        "import os\n"
        "for path in ('/work', '/tmp', '/dev/shm'):\n"
        "    s = os.statvfs(path)\n"
        "    print(path, s.f_files, s.f_blocks * s.f_frsize >> 20)"
    )
    assert out.splitlines() == ["/work 16384 256", "/tmp 4096 64", "/dev/shm 1024 64"]


def test_many_empty_files_do_not_end_the_executor() -> None:
    """Empty files take memory and no size. With a quarter of the default memory: only the
    bound on their number keeps the container's limit away."""
    box = Sandbox(memory="256m")
    try:
        out = box.output(
            "import errno, os\n"
            "for folder in ('/work', '/tmp', '/dev/shm'):\n"
            "    made = 0\n"
            "    try:\n"
            "        while made < 2_000_000:\n"
            "            os.close(os.open(f'{folder}/{made}', os.O_CREAT | os.O_WRONLY))\n"
            "            made += 1\n"
            "    except OSError as error:\n"
            "        print(folder, errno.errorcode[error.errno], made < 20000)",
        )
        assert out.splitlines() == [
            "/work ENOSPC True", "/tmp ENOSPC True", "/dev/shm ENOSPC True"
        ]
        assert box.output("import os; print(os.listdir('/work'))").strip() == "[]"
        assert box.restarts() == 0
    finally:
        box.close()


def test_folders_past_the_longest_path_are_emptied(sandbox: Sandbox) -> None:
    """30 folders with 200-letter names: longer than any path a system call takes, and
    still short enough to be made where AppArmor bounds a path at 8 KiB."""
    before = sandbox.restarts()
    sandbox.output(
        "import os\n"
        "for top in ('/work', '/tmp', '/dev/shm'):\n"
        "    os.chdir(top)\n"
        "    for _ in range(30):\n"
        "        os.mkdir('d' * 200)\n"
        "        os.chdir('d' * 200)\n"
        "    open('mine', 'w').write('secret')"
    )
    out = sandbox.output(
        "import os; print(os.listdir('/work'), os.listdir('/tmp'), os.listdir('/dev/shm'))"
    )
    assert out.strip() == "[] [] []"
    assert sandbox.restarts() == before


def test_the_times_of_the_work_folder_tell_the_next_run_nothing(sandbox: Sandbox) -> None:
    sandbox.output("import os; os.utime('/work', (123456789, 987654321))")
    out = sandbox.output("import os; s = os.stat('/work'); print(s.st_atime_ns, s.st_mtime_ns)")
    atime, mtime = (int(value) for value in out.split())
    assert mtime == 0 and atime != 123456789 * 10**9


def test_the_command_line_of_a_run_holds_nothing_of_its_job(sandbox: Sandbox) -> None:
    out = sandbox.output(
        "import sys\n"
        "print(len(sys.argv), len(open('/proc/self/cmdline', 'rb').read().split(b'\\0')))"
    )
    # The interpreter, -I, -X, utf8, the runner and the end of the last one.
    assert out.split() == ["1", "6"]


def test_the_environment_holds_nothing_of_the_container(sandbox: Sandbox) -> None:
    out = sandbox.output("import os; print(sorted(os.environ))")
    assert eval(out) == sorted([
        "HOME", "LANG", "MKL_NUM_THREADS", "MPLBACKEND", "MPLCONFIGDIR",
        "NUMEXPR_NUM_THREADS", "OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "PATH", "TMPDIR",
    ] + (["LC_CTYPE"] if "LC_CTYPE" in eval(out) else []))


@pytest.mark.parametrize(
    ("code", "seconds", "status"),
    [
        ("while True: pass", 3, "timeout"),
        ("import time; time.sleep(60)", 2, "timeout"),
        ("blocks = []\nwhile True: blocks.append(bytearray(b'x' * (64 << 20)))", 60, "memory"),
        ("x = bytearray(1 << 40)", 30, "memory"),
    ],
    ids=["busy", "asleep", "memory", "address-space"],
)
def test_time_and_memory_are_bounded(
    sandbox: Sandbox, code: str, seconds: float, status: str
) -> None:
    before = sandbox.restarts()
    started = time.monotonic()
    result = sandbox.run(code, seconds=seconds)
    assert result["status"] == status, result
    assert time.monotonic() - started < seconds + 15
    # The limit ends the run, not the container.
    assert sandbox.output("print('next')").strip() == "next"
    assert sandbox.restarts() == before


def test_a_fork_bomb_ends_with_the_run(sandbox: Sandbox) -> None:
    before = sandbox.restarts()
    result = sandbox.run(
        "import os\n"
        "while True:\n"
        "    try:\n"
        "        os.fork()\n"
        "    except OSError:\n"
        "        pass",
        seconds=4,
    )
    assert result["status"] in ("timeout", "memory", "killed"), result
    out = sandbox.output(
        "import os; print(len([p for p in os.listdir('/proc') if p.isdigit()]))"
    )
    assert out.strip() == "2"
    assert sandbox.restarts() == before


def test_disk_and_output_are_bounded(sandbox: Sandbox) -> None:
    result = sandbox.run(
        "with open('big', 'wb') as out:\n"
        "    for _ in range(600):\n"
        "        out.write(bytes(1 << 20))"
    )
    assert result["status"] == "finished" and result["exit_code"] == 1, result
    assert "OSError" in result["stderr"] and "big" not in result["files"]
    result = sandbox.run("print('a' * (8 << 20)); print('the end')")
    assert result["stdout_truncated"] and len(result["stdout"]) < 25 * 1024
    assert result["stdout"].rstrip().endswith("the end")
    result = sandbox.run("for n in range(100): open(f'f{n:03}', 'w').write('x')")
    assert len(result["files"]) == 20
    assert any("too many" in note for note in result["notes"])


def test_only_plain_files_of_the_work_folder_come_back(sandbox: Sandbox) -> None:
    result = sandbox.run(
        "import os\n"
        "os.symlink('/etc/passwd', 'link')\n"
        "os.mkfifo('pipe')\n"
        "os.mkdir('folder'); open('folder/inner', 'w').write('x')\n"
        "open('.hidden', 'w').write('x')\n"
        "open('line\\nbreak', 'w').write('x')\n"
        "open('locked', 'w').write('kept'); os.chmod('locked', 0)\n"
        "open('plain', 'w').write('x')"
    )
    assert sorted(result["files"]) == ["locked", "plain"], result
    assert result["files"]["locked"] == b"kept"
    assert any("link" in note for note in result["notes"])


def test_a_traceback_is_returned_and_starts_in_the_code(sandbox: Sandbox) -> None:
    result = sandbox.run("def f():\n    raise ValueError('boom')\nf()")
    assert result["status"] == "finished" and result["exit_code"] == 1
    assert "ValueError: boom" in result["stderr"] and "runner.py" not in result["stderr"]


def test_a_run_with_the_network_still_has_only_the_loopback(sandbox: Sandbox) -> None:
    out = sandbox.output(
        "import os, socket\n"
        "print(os.environ['HTTPS_PROXY'])\n"
        "out = socket.socket(); out.settimeout(3)\n"
        "try:\n"
        "    out.connect(('1.1.1.1', 443)); print('CONNECTED')\n"
        "except OSError as error:\n"
        "    print('unreachable', error.errno)\n"
        "try:\n"
        "    socket.socket(socket.AF_UNIX); print('OPEN')\n"
        "except OSError:\n"
        "    print('refused')\n"
        "relay = socket.create_connection(('127.0.0.1', 3128), 3)\n"
        "try:\n"
        "    relay.sendall(b'CONNECT example.org:443 HTTP/1.1\\r\\n\\r\\n')\n"
        "    print('relay answers', relay.recv(100))\n"
        "except OSError:\n"
        "    print('relay answers', b'')",
        network=True,
    )
    assert out.splitlines() == [
        # No gateway forwards in this test: the relay closes the connection.
        "http://127.0.0.1:3128", "unreachable 101", "refused", "relay answers b''",
    ], out
    # The next run without the network gets no socket to reach the relay with.
    result = sandbox.run("import socket; socket.create_connection(('127.0.0.1', 3128), 3)")
    assert result["exit_code"] == 1 and "Errno 97" in result["stderr"], result


@pytest.mark.parametrize(
    ("flags", "message"),
    [
        (("--network", "bridge"), "must have no network"),
        (("--user", "0:0"), "must not run as root"),
        (("--init",), "process 1"),
    ],
    ids=["network", "root", "init"],
)
def test_the_executor_refuses_an_unsafe_container(flags: tuple[str, ...], message: str) -> None:
    base = hardening()
    if flags[0] == "--network":
        base = base[2:]
    done = subprocess.run(
        ["docker", "run", "--rm", *base, *flags, IMAGE],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 2 and message in done.stderr, done.stderr


PARAGRAPHS = [
    {"type": "paragraph", "text": "Der Vertrag läuft zwölf Monate."},
    {"type": "paragraph", "text": "Die Vergütung beträgt 1.000 Euro im Monat."},
]


def test_documents_are_made_and_compared_under_the_lockdown(sandbox: Sandbox) -> None:
    files = {}
    for kind in ("docx", "pdf"):
        made = sandbox.document(
            {"op": "create", "format": kind, "name": f"a.{kind}", "content": PARAGRAPHS}
        )
        assert made["ok"] is True, made
        files[f"a.{kind}"] = made["out"][f"a.{kind}"]
    compared = sandbox.document(
        {"op": "compare", "old": "a.docx", "new": "a.pdf"}, files=files
    )
    assert compared["ok"] is True and compared["changes"] == [], compared
    [report] = compared["out"].values()
    assert report[:2] == b"PK"


def test_a_template_reaches_the_program_and_not_the_next_run(sandbox: Sandbox) -> None:
    letterhead = sandbox.document(
        {"op": "create", "format": "pdf", "name": "l.pdf", "title": "Briefkopf"}
    )["out"]["l.pdf"]
    made = sandbox.document(
        {"op": "create", "format": "pdf", "name": "b.pdf", "template": "template.pdf",
         "content": PARAGRAPHS},
        extra={"template.pdf": letterhead},
    )
    assert made["ok"] is True, made
    text = sandbox.output(
        "import pypdf; print(pypdf.PdfReader('b.pdf').pages[0].extract_text())",
        files={"b.pdf": made["out"]["b.pdf"]},
    )
    assert "Briefkopf" in text and "Vertrag" in text
    assert sandbox.output("import os; print(os.listdir('/tmp'))").strip() in ("[]", "['mpl']")


def test_a_workbook_is_made_under_the_lockdown(sandbox: Sandbox) -> None:
    made = sandbox.document(
        {"op": "create", "format": "xlsx", "name": "a.xlsx",
         "sheets": [{"name": "Werte", "header": ["n"], "rows": [[1], [2]]}]}
    )
    assert made["ok"] is True and made["out"]["a.xlsx"][:2] == b"PK", made

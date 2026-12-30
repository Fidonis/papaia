"""The runtime environment of papaia-ctl (lib/ctl_runtime.py, lib/sh/runtime.sh).

A host with exactly the documented prerequisites -- Python 3.12 with venv, no PyYAML, no
kit, a wheel directory instead of the package index -- runs `setup` to the end, and every
lib.cli command afterwards runs from tools/.runtime/current whatever comes first on PATH.
The hashes are checked before pip runs; a stale, unsafe or half-built environment is never
used. Each checkout here is a copy of this working tree without its tests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
from runtime_helpers import TOOLS, checkout_copy, pip_offline

from lib import ctl_runtime, doctor
from lib.doctor import Context, Probes

SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
# The flags of the golden single-node fixture `default` (test_golden_single_node.py).
SETUP_FLAGS = ["setup", "-y", "--app-host=https://papaia.example.org"]
# The ports of this ticket's test stack (an index that never answers).
SILENT_INDEX_PORT = 53440


def _bare_python(folder: Path) -> Path:
    """A Python 3.12+ without any package: no PyYAML, no kit."""
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(folder)], check=True)
    return folder / "bin"


def _openssl_dir(folder: Path) -> Path:
    """The OpenSSL the test runner uses, alone in a directory: the system LibreSSL of macOS
    cannot make the platform's P-256 keys (on Linux this is the system OpenSSL anyway)."""
    folder.mkdir()
    found = shutil.which("openssl")
    assert found, "openssl is needed for setup"
    (folder / "openssl").symlink_to(found)
    return folder


class Host:
    """One checkout and the PATH shapes of the accounts that run it."""

    def __init__(self, root: Path, house: Path):
        self.root = root
        self.repo = checkout_copy(root / "workspace" / "papaia")
        self.tools = self.repo / "tools"
        self.config = root / "workspace" / "papaia-config"
        self.bare = _bare_python(root / "bare")
        self.openssl = _openssl_dir(root / "openssl")
        self.house = house

    @property
    def runtime(self) -> Path:
        return self.tools / ".runtime"

    def current(self) -> str:
        return os.readlink(self.runtime / "current")

    def env(self, *, path: str | None = None, **extra: str) -> dict[str, str]:
        env = {
            "HOME": str(self.root),
            "PATH": path or f"{self.bare}:{self.openssl}:{SYSTEM_PATH}",
            **pip_offline(self.house),
        }
        env.update(extra)
        return {k: v for k, v in env.items() if v is not None}

    def ctl(self, *args: str, path: str | None = None, **extra: str):
        return subprocess.run(
            ["/bin/bash", str(self.tools / "papaia-ctl"), *args],
            cwd=self.root, env=self.env(path=path, **extra), capture_output=True, text=True,
            timeout=600, check=False,
        )


@pytest.fixture(scope="module")
def host(tmp_path_factory, ctl_wheelhouse) -> Host:
    """A host after `papaia-ctl setup`: the environment built from the wheel directory."""
    host = Host(tmp_path_factory.mktemp("host"), ctl_wheelhouse)
    done = host.ctl(*SETUP_FLAGS)
    assert done.returncode == 0, done.stdout + done.stderr
    host.setup_output = done.stdout + done.stderr
    return host


# --- PLT-32-A1: the documented prerequisites suffice -----------------------------------


def test_setup_runs_to_the_end_with_only_the_documented_prerequisites(host):
    assert "setup complete" in host.setup_output
    assert "Building the runtime environment of papaia-ctl" in host.setup_output
    digest = ctl_runtime.lock_digest(str(host.tools))
    assert host.current() == digest
    marker = json.loads((host.runtime / digest / ctl_runtime.MARKER).read_text())
    assert marker["format"] == "papaia.ctl-runtime/1"
    assert marker["lock_sha256"] == digest
    assert marker["base"] == str(host.bare / "python3")
    assert marker["python"].startswith("3.")
    # The bare interpreter still has neither package: the environment carries them.
    probe = subprocess.run([str(host.bare / "python3"), "-c", "import yaml"],
                           capture_output=True, check=False)
    assert probe.returncode != 0


@pytest.mark.parametrize("command", [["pairing", "list"], ["backup", "mirror"]])
def test_lib_cli_runs_from_the_environment_with_a_wrong_python_first_on_path(host, command):
    done = host.ctl(*command, f"--config-dir={host.config}")
    assert done.returncode == 0, done.stderr
    assert "papaia_kit" not in done.stderr


def test_a_second_account_needs_nothing_on_its_path(host):
    # The shape of sudo's secure_path: the system directories only.
    done = host.ctl("pairing", "list", f"--config-dir={host.config}", path=SYSTEM_PATH,
                    PAPAIA_CTL_DEBUG="1")
    assert done.returncode == 0, done.stderr
    expected = f"[debug] lib.cli pairing-list runs on {host.tools}/.runtime/current/bin/python"
    assert expected in done.stderr


def test_a_command_other_than_setup_never_builds(host, tmp_path):
    shutil.rmtree(host.runtime)
    try:
        done = host.ctl("pairing", "list", f"--config-dir={host.config}")
        assert done.returncode == 2
        assert "runtime environment of papaia-ctl is missing" in done.stderr
        assert "run 'papaia-ctl setup'" in done.stderr
        assert len(done.stderr.strip().splitlines()) == 1
        assert not host.runtime.exists()
    finally:
        assert host.ctl(*SETUP_FLAGS).returncode == 0


# --- before setup: the documented fresh installation and the loss of the host ---------


@pytest.fixture(scope="module")
def fresh(tmp_path_factory, ctl_wheelhouse) -> Host:
    """A clean checkout: no tools/.runtime, no setup."""
    return Host(tmp_path_factory.mktemp("fresh"), ctl_wheelhouse)


def test_the_documented_installation_runs_hostnames_and_doctor_before_setup(fresh):
    shutil.rmtree(fresh.runtime, ignore_errors=True)
    # README "Fresh installation", commands 2 and 3, before `setup` (command 4).
    done = fresh.ctl("hostnames")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "Building the runtime environment of papaia-ctl" in done.stderr
    assert fresh.current() == ctl_runtime.lock_digest(str(fresh.tools))
    done = fresh.ctl("doctor", "--json")
    assert "runtime environment of papaia-ctl is" not in done.stderr
    assert "Building" not in done.stderr, "hostnames built it already"
    checks = {c["name"]: c for c in json.loads(done.stdout)["checks"]}
    assert checks["ctl_runtime"]["status"] == doctor.PASS, checks["ctl_runtime"]
    done = fresh.ctl(*SETUP_FLAGS)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "setup complete" in done.stdout + done.stderr


def test_doctor_alone_on_a_clean_checkout_builds_and_reports_the_environment(fresh):
    shutil.rmtree(fresh.runtime, ignore_errors=True)
    done = fresh.ctl("doctor", "ctl_runtime")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "Building the runtime environment of papaia-ctl" in done.stderr
    assert "ctl_runtime" in done.stdout


def test_restore_after_the_loss_of_the_host_needs_no_setup_for_the_environment(fresh,
                                                                                tmp_path):
    # README "After the loss of the host", step 3, on a checkout without tools/.runtime.
    shutil.rmtree(fresh.runtime, ignore_errors=True)
    target = tmp_path / "target"
    target.mkdir()
    done = fresh.ctl("restore", f"--from={target}", "--restore-point=latest", "-y",
                     f"--config-dir={tmp_path / 'papaia-config'}")
    assert "runtime environment of papaia-ctl is" not in done.stderr
    assert "Building the runtime environment of papaia-ctl" in done.stderr
    assert fresh.current() == ctl_runtime.lock_digest(str(fresh.tools))
    # restore itself ran: the empty directory holds no restore point.
    assert done.returncode != 0
    assert "Could not resolve a restore point" in done.stderr


# --- the caller's working directory decides nothing ---------------------------------------


def _plant(folder: Path, module: str, witness: Path) -> None:
    """A module that records it ran, in `folder` (the caller's working directory)."""
    code = (f"import pathlib\npathlib.Path({str(witness)!r}).write_text('ran')\n"
            "raise SystemExit(3)\n")
    path = folder / (module.replace(".", "/") + ".py")
    path.parent.mkdir(parents=True, exist_ok=True)
    for parent in path.relative_to(folder).parents:
        if str(parent) != ".":
            (folder / parent / "__init__.py").write_text("")
    path.write_text(code)


def test_a_build_ignores_venv_and_ensurepip_in_the_working_directory(host, tmp_path):
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    witness = tmp_path / "planted-ran"
    for module in ("venv", "ensurepip", "pip"):
        _plant(cwd, module, witness)
    runtime = tmp_path / "rt"
    done = subprocess.run(
        [str(host.bare / "python3"), "-I", str(host.tools / "lib" / "ctl_runtime.py"),
         "build", f"--tools={host.tools}", f"--runtime={runtime}"],
        cwd=cwd, env=host.env(), capture_output=True, text=True, timeout=600, check=False,
    )
    assert not witness.exists(), "a module from the working directory ran"
    assert done.returncode == 0, done.stderr
    assert os.readlink(runtime / "current") == ctl_runtime.lock_digest(str(host.tools))


def test_lib_cli_ignores_a_lib_package_in_the_working_directory(host, tmp_path):
    witness = tmp_path / "planted-ran"
    _plant(host.root, "lib.cli", witness)
    try:
        done = host.ctl("pairing", "list", f"--config-dir={host.config}")
        assert not witness.exists(), "lib/cli.py of the working directory ran"
        assert done.returncode == 0, done.stderr
        done = _harness(host, f'ctl_runtime_require; _py_cli_at "{host.repo}" '
                              "pairing-list >/dev/null\n")
        assert not witness.exists(), "lib/cli.py of the working directory ran (_py_cli_at)"
        assert done.returncode == 0, done.stderr
    finally:
        shutil.rmtree(host.root / "lib")


def test_the_shell_steps_ignore_a_json_and_yaml_module_in_the_working_directory(host,
                                                                                  tmp_path):
    # `node check` reads the controller and the node-shell preflight probes PyYAML with the
    # interpreter that runs as root; the caller's working directory is host.root.
    witness = tmp_path / "planted-ran"
    _plant(host.root, "json", witness)
    _plant(host.root, "yaml", witness)
    try:
        done = _harness(host, 'source "$REPO_ROOT/tools/lib/sh/node.sh"\n'
                              "DEFAULT_CONFIG_DIR=\"$CONFIG_DIR\"\n"
                              "ctl_runtime_require\n"
                              "_node_require_distributed() { :; }\n"
                              "_node_pin_host_key() { echo pinned \"$1\"; }\n"
                              "py_cli() { [ \"$1\" = topology-show ] && "
                              "echo '{\"controller\": \"ctrl\"}' || echo \"cli $*\"; }\n"
                              "_node_check worker\n")
        assert not witness.exists(), "json.py of the working directory ran (node check)"
        assert done.returncode == 0, done.stderr
        assert "pinned worker" in done.stdout
        done = _harness(host, "ctl_runtime_preflight node-shell\n")
        assert not witness.exists(), "yaml.py of the working directory ran (node-shell)"
    finally:
        (host.root / "json.py").unlink()
        (host.root / "yaml.py").unlink()


# Every inline or module run of an interpreter in papaia-ctl and its shell library keeps the
# caller's working directory off sys.path: -I (isolated) or -P before -c / -m.
_INTERPRETER_RUN = re.compile(r'"\$\{?(\w*PYTHON\w*|python|link/bin/python)\}?"((?:\s+-\w+)*)'
                              r"\s+-[cm]\b")


def test_no_shell_step_runs_python_inline_without_isolation():
    tools = Path(__file__).resolve().parent.parent
    scripts = [tools / "papaia-ctl", *sorted((tools / "lib" / "sh").glob("*.sh"))]
    loose = []
    for script in scripts:
        for number, line in enumerate(script.read_text().splitlines(), start=1):
            for match in _INTERPRETER_RUN.finditer(line):
                flags = match.group(2).split()
                if "-I" not in flags and "-P" not in flags:
                    loose.append(f"{script.relative_to(tools)}:{number}: {line.strip()}")
    assert not loose, "\n".join(loose)


# --- the base interpreter -------------------------------------------------------------------


def test_the_environment_records_its_base_interpreter_and_standard_library(host):
    env = host.runtime / host.current()
    paths = ctl_runtime.base_paths(str(env))
    assert os.path.realpath(env / "bin" / "python") in paths
    assert any(os.path.isfile(os.path.join(p, "os.py")) for p in paths)
    # A shared build also records the library its interpreter loads (the same base runs
    # this test: host.bare is a venv of sys.executable).
    shared = ctl_runtime.base_shared_library()
    if shared:
        assert shared in paths


@pytest.mark.parametrize(("config", "expected"), [
    ({"PYTHONFRAMEWORK": "Python", "PYTHONFRAMEWORKPREFIX": "@ROOT@/Library/Frameworks",
      "PYTHONFRAMEWORKDIR": "Python.framework", "VERSION": "3.13", "Py_ENABLE_SHARED": 0},
     "Library/Frameworks/Python.framework/Versions/3.13/Python"),
    ({"PYTHONFRAMEWORK": "", "Py_ENABLE_SHARED": 1, "LIBDIR": "@ROOT@/lib",
      "INSTSONAME": "libpython3.13.so.1.0", "LDLIBRARY": "libpython3.13.so"},
     "lib/libpython3.13.so.1.0"),
    ({"PYTHONFRAMEWORK": "", "Py_ENABLE_SHARED": 0, "LIBDIR": "@ROOT@/lib",
      "LDLIBRARY": "libpython3.13.a"}, None),
])
def test_the_shared_library_of_the_base_is_found_for_framework_and_shared_builds(
        monkeypatch, tmp_path, config, expected):
    for rel in ("Library/Frameworks/Python.framework/Versions/3.13/Python",
                "lib/libpython3.13.so.1.0", "lib/libpython3.13.a"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("")
    values = {k: (v.replace("@ROOT@", str(tmp_path)) if isinstance(v, str) else v)
              for k, v in config.items()}
    monkeypatch.setattr(ctl_runtime.sysconfig, "get_config_var", values.get)
    found = ctl_runtime.base_shared_library()
    assert found == (os.path.realpath(tmp_path / expected) if expected else None)


def test_a_group_writable_shared_library_of_the_base_is_refused(tmp_path):
    env = tmp_path / "env"
    env.mkdir()
    library = tmp_path / "libpython3.13.so.1.0"
    library.write_text("")
    library.chmod(0o664)
    (env / ctl_runtime.BASE_PATHS).write_text(f"{library}\n")
    problem = ctl_runtime.unsafe_base(str(env), {os.getuid()})
    assert problem == f"{library} is group- or world-writable"


def test_a_group_writable_standard_library_of_the_base_is_refused(host, tmp_path):
    env = host.runtime / host.current()
    record = env / ctl_runtime.BASE_PATHS
    text = record.read_text()
    stdlib = tmp_path / "stdlib"
    stdlib.mkdir()
    (stdlib / "os.py").write_text("")
    (stdlib / "os.py").chmod(0o664)
    try:
        record.write_text(text + f"{stdlib}\n")
        done = host.ctl("pairing", "list", f"--config-dir={host.config}")
        assert done.returncode == 2
        assert f"{stdlib}/os.py is group- or world-writable" in done.stderr
        result = _doctor(host.repo, host.config)
        assert result.status == doctor.FAIL
        assert "group- or world-writable" in result.summary
    finally:
        record.write_text(text)
    assert host.ctl("pairing", "list", f"--config-dir={host.config}").returncode == 0


# --- hashes ------------------------------------------------------------------------------


def _wheel(host: Host) -> Path:
    path, _ = ctl_runtime.kit_lock_wheel(str(host.tools))
    return host.tools / path


def _assert_nothing_installed(host: Host, before: set[str], current: str) -> None:
    assert host.current() == current
    assert {p.name for p in host.runtime.iterdir()} == before


def test_a_kit_wheel_that_differs_from_kit_lock_stops_setup_before_anything_is_installed(host):
    wheel = _wheel(host)
    original = wheel.read_bytes()
    # Another lock too, so a reusable environment cannot hide the check.
    lock = host.tools / "runtime.lock"
    lock_text = lock.read_text()
    current, before = host.current(), {p.name for p in host.runtime.iterdir()}
    try:
        wheel.write_bytes(original + b"\0")
        lock.write_text(lock_text + "# another lock\n")
        done = host.ctl(*SETUP_FLAGS)
        assert done.returncode == 2
        assert "does not match its sha256 in kit.lock" in done.stderr
        assert "Building" not in done.stderr
        _assert_nothing_installed(host, before, current)
    finally:
        wheel.write_bytes(original)
        lock.write_text(lock_text)


def test_a_lock_line_without_a_hash_stops_setup_before_anything_is_installed(host):
    lock = host.tools / "runtime.lock"
    text = lock.read_text()
    current, before = host.current(), {p.name for p in host.runtime.iterdir()}
    lines = text.splitlines(keepends=True)
    start = next(i for i, line in enumerate(lines) if line.startswith("pyyaml=="))
    end = start + 1
    while end < len(lines) and lines[end].startswith("    --hash="):
        end += 1
    try:
        lock.write_text("".join([*lines[:start], "pyyaml==6.0.3\n", *lines[end:]]))
        done = host.ctl(*SETUP_FLAGS)
        assert done.returncode == 2
        assert "pyyaml==6.0.3 has no hash" in done.stderr
        _assert_nothing_installed(host, before, current)
    finally:
        lock.write_text(text)


def test_lock_options_are_refused():
    with pytest.raises(ctl_runtime.RuntimeEnvError, match="only requirements with hashes"):
        ctl_runtime.parse_lock("--index-url https://example.org/simple\n")
    with pytest.raises(ctl_runtime.RuntimeEnvError, match="unexpected option"):
        ctl_runtime.parse_lock("pyyaml==6.0.3 --trusted-host example.org\n")
    with pytest.raises(ctl_runtime.RuntimeEnvError, match="neither a pinned package"):
        ctl_runtime.parse_lock("pyyaml>=6 --hash=sha256:" + "0" * 64 + "\n")


# --- stale, unsafe and interrupted ---------------------------------------------------------


def test_a_changed_runtime_lock_stops_every_other_command(host):
    lock = host.tools / "runtime.lock"
    text = lock.read_text()
    try:
        lock.write_text(text + "# another lock\n")
        done = host.ctl("pairing", "list", f"--config-dir={host.config}")
        assert done.returncode == 2
        assert "is stale: it was built for another runtime.lock" in done.stderr
        assert "run 'papaia-ctl setup'" in done.stderr
    finally:
        lock.write_text(text)


@pytest.mark.parametrize("target", ["env", "runtime"])
def test_a_group_writable_environment_is_refused(host, target):
    path = host.runtime / host.current() if target == "env" else host.runtime
    mode = stat.S_IMODE(path.stat().st_mode)
    try:
        path.chmod(mode | stat.S_IWGRP)
        done = host.ctl("pairing", "list", f"--config-dir={host.config}")
        assert done.returncode == 2
        assert "group- or world-writable" in done.stderr
        assert "refused" in done.stderr
    finally:
        path.chmod(mode)
    assert host.ctl("pairing", "list", f"--config-dir={host.config}").returncode == 0


def _running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_an_interrupted_build_leaves_the_previous_environment_usable(host):
    lock = host.tools / "runtime.lock"
    text = lock.read_text()
    current = host.current()
    silent = socket.socket()
    silent.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    silent.bind(("127.0.0.1", SILENT_INDEX_PORT))
    silent.listen(8)
    try:
        lock.write_text(text + "# another lock\n")
        env = host.env(PIP_FIND_LINKS=None, PIP_NO_INDEX=None,
                       PIP_INDEX_URL=f"http://127.0.0.1:{SILENT_INDEX_PORT}/simple")
        proc = subprocess.Popen(
            ["/bin/bash", str(host.tools / "papaia-ctl"), *SETUP_FLAGS], cwd=host.root,
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        # pip connects to the index that never answers: the build is under way, and
        # the connection is the signal (no fixed sleep that load can outrun).
        silent.settimeout(300)
        try:
            waiting, _ = silent.accept()
        except TimeoutError:
            pytest.fail("pip never asked the index")
        builds = list(host.runtime.glob(".build-*"))
        assert builds, "pip ran outside a build directory"
        builder = int(builds[0].name.rsplit("-", 1)[-1])
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=30)
        waiting.close()
        # The builder is gone (not only signalled) before the next setup sweeps.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and _running(builder):
            time.sleep(0.1)
        assert not _running(builder)
    finally:
        silent.close()
        lock.write_text(text)
    assert host.current() == current
    done = host.ctl("pairing", "list", f"--config-dir={host.config}")
    assert done.returncode == 0, done.stderr
    # The next setup reuses the environment and removes what the killed build left.
    assert host.ctl(*SETUP_FLAGS).returncode == 0
    assert not list(host.runtime.glob(".build-*"))


# --- upgrade and rollback ----------------------------------------------------------------

_HARNESS = """
set -euo pipefail
REPO_ROOT="@REPO@"
source "$REPO_ROOT/tools/lib/sh/log.sh"; source "$REPO_ROOT/tools/lib/sh/python.sh"
source "$REPO_ROOT/tools/lib/sh/runtime.sh"; source "$REPO_ROOT/tools/lib/sh/upgrade.sh"
CONFIG_DIR="@CONFIG@"
"""


def _harness(host: Host, body: str, **extra: str):
    script = _HARNESS.replace("@REPO@", str(host.repo)).replace("@CONFIG@", str(host.config))
    return subprocess.run(["/bin/bash", "-c", script + body], cwd=host.root,
                          env=host.env(**extra), capture_output=True, text=True, timeout=600,
                          check=False)


def test_upgrade_runs_the_target_environment_and_rollback_returns_to_the_previous(host):
    lock = host.tools / "runtime.lock"
    text = lock.read_text()
    previous = host.current()
    target = host.root / "target"
    (target / "tools").mkdir(parents=True)
    for rel in ("kit.lock", "vendor"):
        source = host.tools / rel
        if source.is_dir():
            shutil.copytree(source, target / "tools" / rel)
        else:
            shutil.copyfile(source, target / "tools" / rel)
    (target / "tools" / "runtime.lock").write_text(text + "# the target release\n")
    next_digest = ctl_runtime.lock_digest(str(target / "tools"))
    try:
        # Stage 0: the target's environment, built before the plan; `current` stays.
        done = _harness(host, f'ctl_runtime_require; _py_cli_at "{target}" new-correlation-id'
                              ' >/dev/null; echo "AT=$CTL_RUNTIME_AT_PYTHON"\n')
        assert done.returncode == 0, done.stderr
        assert f"AT={host.runtime}/{next_digest}/bin/python" in done.stdout
        assert host.current() == previous
        # Phase 2 runs from the target checkout: its upgrade switches to that environment.
        lock.write_text(text + "# the target release\n")
        done = _harness(host, "ctl_runtime_preflight upgrade; echo \"BIN=$PYTHON_BIN\"\n")
        assert done.returncode == 0, done.stderr
        assert "Building" not in done.stderr, "built in stage 0 already"
        assert host.current() == next_digest
        # rollback checks out the previous release: its environment is current again.
        lock.write_text(text)
        done = _harness(host, "ctl_runtime_preflight rollback\n")
        assert done.returncode == 0, done.stderr
        assert "Building" not in done.stderr
        assert host.current() == previous
        # upgrade --finalize: no restore point needs the other environment.
        assert ctl_runtime.prune(str(host.runtime), set()) == [next_digest]
        assert not (host.runtime / next_digest).exists()
    finally:
        lock.write_text(text)


# --- doctor ------------------------------------------------------------------------------


def _doctor(repo: Path, config: Path) -> doctor.CheckResult:
    ctx = Context(config, repo, run=lambda cmd, timeout: None, probes=Probes(),
                  now=doctor.datetime.now(doctor.timezone.utc))
    return doctor.check_ctl_runtime(ctx)


def test_doctor_reports_the_environment(host, tmp_path):
    result = _doctor(host.repo, host.config)
    assert result.status == doctor.PASS, result.summary
    assert host.current()[:12] in result.summary
    lock = host.tools / "runtime.lock"
    text = lock.read_text()
    try:
        lock.write_text(text + "# another lock\n")
        result = _doctor(host.repo, host.config)
        assert result.status == doctor.FAIL
        assert "papaia-ctl setup" in result.summary
    finally:
        lock.write_text(text)
    missing = tmp_path / "repo"
    (missing / "tools").mkdir(parents=True)
    shutil.copyfile(host.tools / "runtime.lock", missing / "tools" / "runtime.lock")
    result = _doctor(missing, host.config)
    assert result.status == doctor.FAIL
    assert "missing" in result.summary


# --- upgrade --finalize: prune -------------------------------------------------------------


def _release_repo(root: Path, lock: bytes, *, tag: bool) -> Path:
    repo = root / "papaia"
    (repo / "tools").mkdir(parents=True)
    (repo / "tools" / "runtime.lock").write_bytes(lock)
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.org"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "release"], check=True)
    if tag:
        subprocess.run([*git, "tag", "v1.9.0"], check=True)
    return repo


def _prune(tmp_path: Path, *, tag: bool,
           capsys) -> tuple[Path, list[str], str, tuple[str, str, str]]:
    from lib import cli

    old_lock = b"pyyaml==6.0.3 --hash=sha256:" + b"0" * 64 + b"\n"
    repo = _release_repo(tmp_path, old_lock, tag=tag)
    runtime = repo / "tools" / ".runtime"
    old, new, other = hashlib.sha256(old_lock).hexdigest(), "b" * 64, "c" * 64
    for name in (old, new, other):
        (runtime / name).mkdir(parents=True)
    (runtime / "current").symlink_to(new)
    # What the management panel's container built lies beside it, under the same rule.
    for name in (old, new, other):
        (repo / "tools" / ".runtime-container" / name).mkdir(parents=True)
    (repo / "tools" / ".runtime-container" / "current").symlink_to(new)
    config, backups = tmp_path / "papaia-config", tmp_path / "backups"
    config.mkdir()
    backups.mkdir()
    (config / ".env").write_text(f"PAPAIA_BACKUP_DIR={backups}\n")
    (backups / "backup.yaml").write_text(
        "version: 1\nbackups:\n  - id: r0\n    papaia_version: 1.9.0\n")
    capsys.readouterr()
    rc = cli.cmd_ctl_runtime_prune(argparse.Namespace(repo_root=str(repo),
                                                      config_dir=str(config)))
    assert rc == 0
    left = sorted(p.name for p in runtime.iterdir() if p.name != "current")
    beside = repo / "tools" / ".runtime-container"
    assert left == sorted(p.name for p in beside.iterdir() if p.name != "current")
    return runtime, left, capsys.readouterr().err, (old, new, other)


def test_prune_keeps_the_environment_a_restore_point_needs(tmp_path, capsys):
    _, left, _, (old, new, other) = _prune(tmp_path, tag=True, capsys=capsys)
    assert left == sorted([old, new])


def test_prune_removes_nothing_when_a_release_tag_is_missing(tmp_path, capsys):
    _, left, err, (old, new, other) = _prune(tmp_path, tag=False, capsys=capsys)
    assert left == sorted([old, new, other])
    assert "v1.9.0" in err
    assert "git fetch --tags" in err


# --- the management panel's container: an environment built on the host's interpreter --------

HOST_PYTHON = "/nonexistent/host/python3.12"


def _host_environment(repo: Path, *, base: str = HOST_PYTHON,
                      folder: str = ".runtime", digest: str = "a" * 64) -> Path:
    """A checkout whose tools/.runtime/current was built on an interpreter at `base`, as the
    host built it: bin/python points there and the base record names it."""
    env = repo / "tools" / folder / digest
    (env / "bin").mkdir(parents=True)
    (env / "bin" / "python").symlink_to(base)
    (env / ctl_runtime.BASE_PATHS).write_text(f"{base}\n")
    (env.parent / "current").symlink_to(digest)
    return env


def _fake_checkout(root: Path) -> Path:
    repo = root / "papaia"
    (repo / "tools" / "lib").mkdir(parents=True)
    for rel in ("lib/ctl_runtime.py", "runtime.lock"):
        shutil.copyfile(TOOLS / rel, repo / "tools" / rel)
    return repo


def _require(repo: Path, *, container: bool, python: str):
    """`ctl_runtime_require` of lib/sh/runtime.sh on `repo`, inside a container or not."""
    sh = TOOLS / "lib" / "sh"
    inside = "return 0" if container else "return 1"
    script = f"""
set -euo pipefail
REPO_ROOT="{repo}"
error() {{ printf '%s\\n' "$*" >&2; }}
source "{sh}/python.sh"
source "{sh}/runtime.sh"
_ctl_runtime_in_container() {{ {inside}; }}
ctl_runtime_require
echo "BIN=$PYTHON_BIN"
"""
    env = {"PATH": SYSTEM_PATH, "HOME": str(repo), "PAPAIA_PYTHON": python}
    return subprocess.run(["/bin/bash", "-c", script], env=env, capture_output=True,
                          text=True, timeout=120, check=False)


def test_a_container_runs_its_own_interpreter_for_an_environment_of_the_host(tmp_path):
    repo = _fake_checkout(tmp_path)
    env = _host_environment(repo)

    done = _require(repo, container=True, python=sys.executable)

    assert done.returncode == 0, done.stderr
    assert f"BIN={sys.executable}" in done.stdout
    assert os.readlink(env / "bin" / "python") == HOST_PYTHON, "the host's environment stays"


def test_the_host_refuses_a_missing_base_in_an_environment_without_a_marker(tmp_path):
    repo = _fake_checkout(tmp_path)
    _host_environment(repo)

    done = _require(repo, container=False, python=sys.executable)

    assert done.returncode == 2
    assert f"{HOST_PYTHON} (the base) is missing; run 'papaia-ctl setup'" in done.stderr


def test_a_stale_or_foreign_environment_of_a_container_is_passed_over(tmp_path):
    repo = _fake_checkout(tmp_path)
    _host_environment(repo)
    for digest, base in (("b" * 64, os.path.realpath(sys.executable)),
                         ("c" * 64, "/nonexistent/older/image/python3.12")):
        shutil.rmtree(repo / "tools" / ".runtime-container", ignore_errors=True)
        _host_environment(repo, base=base, folder=".runtime-container", digest=digest)

        done = _require(repo, container=True, python=sys.executable)

        assert done.returncode == 0, done.stderr
        assert f"BIN={sys.executable}" in done.stdout


def test_an_unsafe_environment_of_a_container_is_refused_there(tmp_path):
    repo = _fake_checkout(tmp_path)
    _host_environment(repo)
    own = _host_environment(repo, base=os.path.realpath(sys.executable),
                            folder=".runtime-container", digest="b" * 64)
    own.chmod(0o775)

    done = _require(repo, container=True, python=sys.executable)

    assert done.returncode == 2
    assert "group- or world-writable" in done.stderr
    assert f"remove {repo}/tools/.runtime-container on the host" in done.stderr


def test_a_container_refuses_an_environment_that_is_broken_in_another_way(tmp_path):
    repo = _fake_checkout(tmp_path)
    env = _host_environment(repo, base=os.path.realpath(sys.executable))
    env.chmod(0o775)

    done = _require(repo, container=True, python=sys.executable)

    assert done.returncode == 2
    assert "group- or world-writable" in done.stderr
    assert "BIN=" not in done.stdout


def test_a_container_interpreter_without_the_imports_is_refused(tmp_path):
    repo = _fake_checkout(tmp_path)
    _host_environment(repo)
    bare = _bare_python(tmp_path / "bare") / "python3"

    done = _require(repo, container=True, python=str(bare))

    assert done.returncode == 2
    assert f"the interpreter of the container ({bare}) is refused: cannot import yaml" \
        in done.stderr


def test_an_environment_whose_base_is_not_here_was_built_elsewhere(tmp_path):
    repo = _fake_checkout(tmp_path)
    here = _host_environment(repo, base=os.path.realpath(sys.executable))
    assert not ctl_runtime.built_elsewhere(str(here))

    (here / ctl_runtime.BASE_PATHS).write_text(f"{sys.executable}\n{HOST_PYTHON}\n")
    assert ctl_runtime.built_elsewhere(str(here))

    elsewhere = _host_environment(_fake_checkout(tmp_path / "other"))
    assert ctl_runtime.built_elsewhere(str(elsewhere))


def _packages(folder: Path, monkeypatch, *, mode: int) -> None:
    """`yaml` and `papaia_kit` as `image_problem` finds them, installed in `folder`; the
    package files of `yaml` have `mode`."""
    modules = {}
    for name in ("yaml", "papaia_kit", "papaia_kit.erasure"):
        package = folder / name.replace(".", "/")
        package.mkdir(parents=True, exist_ok=True)
        package.chmod(0o755)
        (package / "__init__.py").write_text("")
        (package / "__init__.py").chmod(mode if name == "yaml" else 0o644)
        modules[name] = types.ModuleType(name)
        modules[name].__file__ = str(package / "__init__.py")
        monkeypatch.setitem(sys.modules, name, modules[name])
    modules["papaia_kit"].erasure = modules["papaia_kit.erasure"]
    folder.chmod(0o755)
    monkeypatch.setattr(ctl_runtime, "_unsafe_base_paths", lambda paths, owners: None)


def test_the_interpreter_of_a_container_passes_the_checks_of_the_environment(
    tmp_path, monkeypatch
):
    _packages(tmp_path / "site", monkeypatch, mode=0o644)
    assert ctl_runtime.image_problem(str(TOOLS)) is None


def test_a_group_writable_package_of_the_container_is_refused(tmp_path, monkeypatch):
    _packages(tmp_path / "site", monkeypatch, mode=0o664)
    problem = ctl_runtime.image_problem(str(TOOLS))
    assert problem == f"{tmp_path}/site/yaml/__init__.py is group- or world-writable"


@pytest.mark.parametrize("name", ["yaml", "papaia_kit"])
def test_a_container_interpreter_that_lacks_an_import_is_refused(monkeypatch, name):
    missing = "papaia_kit.erasure" if name == "papaia_kit" else name
    monkeypatch.setitem(sys.modules, missing, None)
    assert ctl_runtime.image_problem(str(TOOLS)) == f"cannot import {name}"


def test_an_interpreter_below_the_floor_is_refused(monkeypatch):
    monkeypatch.setattr(ctl_runtime, "MIN_PYTHON", (99, 0))
    assert "below 99.0" in ctl_runtime.image_problem(str(TOOLS))


@pytest.mark.parametrize("problem", [None, "cannot import yaml"])
def test_doctor_in_a_container_reports_the_interpreter_that_runs(
    tmp_path, monkeypatch, problem
):
    repo = _fake_checkout(tmp_path)
    _host_environment(repo)
    monkeypatch.setattr(doctor.common, "in_container", lambda: True)
    monkeypatch.setattr(ctl_runtime, "image_problem", lambda tools: problem)

    result = _doctor(repo, tmp_path / "config")

    assert "built on an interpreter this container does not have" in result.summary
    if problem:
        assert result.status == doctor.FAIL
        assert f"is refused: {problem}" in result.summary
    else:
        assert result.status == doctor.PASS
        assert result.details["in_container"] is True


def test_doctor_on_the_host_still_fails_for_a_missing_base(tmp_path, monkeypatch):
    repo = _fake_checkout(tmp_path)
    _host_environment(repo)
    monkeypatch.setattr(doctor.common, "in_container", lambda: False)

    assert _doctor(repo, tmp_path / "config").status == doctor.FAIL


# --- an upgrade in the management panel's container and the host after it ---------------------

IN_CONTAINER = "_ctl_runtime_in_container() { return 0; }\n"
CONTAINER_BASE = "/nonexistent/container/bin/python3.12"


def _built_in_a_container(env: Path) -> None:
    """Turn the environment `env` into what a container leaves: intact, on an interpreter and
    a standard library that this machine does not have."""
    (env / "bin" / "python").unlink()
    (env / "bin" / "python").symlink_to(CONTAINER_BASE)
    (env / ctl_runtime.BASE_PATHS).write_text(
        f"{CONTAINER_BASE}\n/nonexistent/container/lib/python3.12\n")


def _snapshot(folder: Path) -> dict[str, str]:
    """Every entry of a runtime directory with its link target or inode."""
    return {str(p.relative_to(folder)): os.readlink(p) if p.is_symlink() else
            str(p.lstat().st_ino) for p in folder.rglob("*")}


@pytest.fixture
def other_lock(host):
    """The checkout at another release: another runtime.lock, put back afterwards."""
    lock = host.tools / "runtime.lock"
    text = lock.read_text()
    lock.write_text(text + "# the target release\n")
    try:
        yield ctl_runtime.lock_digest(str(host.tools))
    finally:
        lock.write_text(text)
        shutil.rmtree(host.tools / ".runtime-container", ignore_errors=True)
        assert host.ctl(*SETUP_FLAGS).returncode == 0
        ctl_runtime.prune(str(host.runtime), set())


@pytest.mark.parametrize("command", [
    ["pairing", "list"], ["doctor", "ctl_runtime", "--json"], ["restore", "--help"],
])
def test_the_host_builds_again_what_a_container_put_in_its_place(host, command):
    # 1.15.0 built the container's environment over the host's and switched `current`.
    env = host.runtime / host.current()
    _built_in_a_container(env)
    done = host.ctl(*command, f"--config-dir={host.config}")
    assert done.returncode == 0, done.stdout + done.stderr
    assert f"is built again: it was built on {CONTAINER_BASE}" in done.stderr
    assert "Building" not in done.stdout and "built again" not in done.stdout
    if "--json" in command:
        checks = {c["name"]: c for c in json.loads(done.stdout)["checks"]}
        assert checks["ctl_runtime"]["status"] == doctor.PASS
    assert os.path.exists(env / "bin" / "python")
    done = host.ctl("pairing", "list", f"--config-dir={host.config}")
    assert done.returncode == 0
    assert "built again" not in done.stderr


def test_the_host_builds_again_after_an_upgrade_an_earlier_release_began(host, other_lock):
    # Phase 1 of 1.15.0 in the panel: the installed release's environment replaced, the
    # target's built beside it. Phase 2 is this release and leaves both alone.
    _built_in_a_container(host.runtime / host.current())
    target = host.runtime / other_lock
    shutil.copytree(host.runtime / host.current(), target, symlinks=True)
    marker = json.loads((target / ctl_runtime.MARKER).read_text())
    (target / ctl_runtime.MARKER).write_text(json.dumps({**marker, "lock_sha256": other_lock}))

    done = host.ctl("pairing", "list", f"--config-dir={host.config}")

    assert done.returncode == 0, done.stderr
    assert "is built again" in done.stderr
    assert host.current() == other_lock
    assert not ctl_runtime.built_elsewhere(str(target))


@pytest.mark.parametrize("current", ["stale", "missing"])
def test_the_host_builds_for_the_release_a_container_moved_the_checkout_to(
        host, other_lock, current):
    if current == "missing":
        (host.runtime / "current").unlink()
    # Without a trace of a container only setup may build.
    done = host.ctl("pairing", "list", f"--config-dir={host.config}")
    assert done.returncode == 2
    assert "run 'papaia-ctl setup'" in done.stderr

    done = _harness(host, IN_CONTAINER + "ctl_runtime_preflight upgrade\n")
    assert done.returncode == 0, done.stderr
    done = host.ctl("pairing", "list", f"--config-dir={host.config}")

    assert done.returncode == 0, done.stderr
    assert "a container moved this checkout to another runtime.lock" in done.stderr
    assert host.current() == other_lock


@pytest.mark.parametrize("command", ["setup", "upgrade", "rollback"])
def test_a_container_builds_beside_the_environment_of_the_host(host, other_lock, command):
    before = _snapshot(host.runtime)
    own = host.tools / ".runtime-container"

    done = _harness(host, IN_CONTAINER + f'ctl_runtime_preflight {command}; '
                                         'echo "BIN=$PYTHON_BIN"\n')

    assert done.returncode == 0, done.stderr
    assert _snapshot(host.runtime) == before, "tools/.runtime belongs to the host"
    assert os.readlink(own / "current") == other_lock
    assert f"BIN={own}/current/bin/python" in done.stdout
    # The commands that build nothing use it as well.
    done = _harness(host, IN_CONTAINER + 'ctl_runtime_preflight restore; '
                                         'echo "BIN=$PYTHON_BIN"\n')
    assert "Building" not in done.stderr
    assert f"BIN={own}/current/bin/python" in done.stdout


def test_the_target_of_an_upgrade_in_a_container_is_built_beside_the_host_too(host, tmp_path):
    before = _snapshot(host.runtime)
    target = tmp_path / "target"
    shutil.copytree(host.tools, target / "tools", symlinks=True,
                    ignore=shutil.ignore_patterns(".runtime", ".runtime-container"))
    with (target / "tools" / "runtime.lock").open("a") as handle:
        handle.write("# the target release\n")
    digest = ctl_runtime.lock_digest(str(target / "tools"))
    own = host.tools / ".runtime-container"
    try:
        done = _harness(host, IN_CONTAINER + f'ctl_runtime_preflight upgrade; '
                                             f'ctl_runtime_at "{target}"; '
                                             'echo "AT=$CTL_RUNTIME_AT_PYTHON"\n')
        assert done.returncode == 0, done.stderr
        assert f"AT={own}/{digest}/bin/python" in done.stdout
        assert os.readlink(own / "current") == host.current()
        assert _snapshot(host.runtime) == before
    finally:
        shutil.rmtree(own, ignore_errors=True)


def test_the_second_phase_in_a_container_needs_no_package_index(host, other_lock):
    # An earlier release built the target's environment in tools/.runtime in its first
    # phase; the stack is stopped by now, so the second one must not have to download it.
    done = subprocess.run(
        [str(host.bare / "python3"), "-I", str(host.tools / "lib" / "ctl_runtime.py"),
         "build", f"--tools={host.tools}", "--no-switch"],
        env=host.env(), capture_output=True, text=True, timeout=600, check=False)
    assert done.returncode == 0, done.stderr
    before = _snapshot(host.runtime)

    done = _harness(host, IN_CONTAINER + 'ctl_runtime_preflight upgrade; '
                                         'echo "BIN=$PYTHON_BIN"\n', PIP_FIND_LINKS=None)

    assert done.returncode == 0, done.stderr
    assert "Building" not in done.stderr
    assert f"BIN={host.tools}/.runtime-container/current/bin/python" in done.stdout
    assert _snapshot(host.runtime) == before


# --- what is never built again silently, and what stops the build -----------------------------


@pytest.mark.parametrize(("change", "message"), [
    ("mode", "group- or world-writable"),
    ("marker", "(the base) is missing; run 'papaia-ctl setup'"),
    ("record", f"{ctl_runtime.BASE_PATHS} is missing"),
    ("python", "unusable"),
])
def test_an_environment_that_is_broken_otherwise_is_refused_not_built_again(
        host, change, message):
    env = host.runtime / host.current()
    record, marker = env / ctl_runtime.BASE_PATHS, env / ctl_runtime.MARKER
    try:
        if change != "python":
            _built_in_a_container(env)
        if change == "mode":
            marker.chmod(0o666)
        elif change == "marker":
            marker.write_text(json.dumps({**json.loads(marker.read_text()),
                                          "lock_sha256": "0" * 64}))
        elif change == "record":
            record.unlink()
        else:
            (env / "bin" / "python").unlink()
        before = _snapshot(host.runtime)

        done = host.ctl("pairing", "list", f"--config-dir={host.config}")

        assert done.returncode == 2
        assert message in done.stderr
        assert "built again" not in done.stderr
        assert _snapshot(host.runtime) == before
    finally:
        assert host.ctl(*SETUP_FLAGS).returncode == 0


def test_a_base_this_account_may_not_see_is_not_a_missing_one(host, monkeypatch):
    env = host.runtime / host.current()
    text = (env / ctl_runtime.BASE_PATHS).read_text()

    def denied(path, *args, **kwargs):
        if str(path) in text.splitlines():
            raise PermissionError(13, "Permission denied")
        return real(path, *args, **kwargs)

    real = os.stat
    monkeypatch.setattr(ctl_runtime.os, "stat", denied)
    assert ctl_runtime.rebuild_reason(str(host.tools)) is None


@pytest.mark.skipif(os.getuid() == 0, reason="root writes everywhere")
def test_without_the_right_to_write_the_message_names_the_command(host):
    _built_in_a_container(host.runtime / host.current())
    mode = stat.S_IMODE(host.runtime.stat().st_mode)
    host.runtime.chmod(0o555)
    try:
        done = host.ctl("pairing", "list", f"--config-dir={host.config}")
    finally:
        host.runtime.chmod(mode)
        assert host.ctl(*SETUP_FLAGS).returncode == 0
    assert done.returncode == 2
    assert done.stdout == ""
    assert f"cannot write {host.runtime}" in done.stderr
    assert f"sudo {host.tools}/papaia-ctl doctor ctl_runtime" in done.stderr


def test_without_a_package_source_the_message_names_the_command(host, tmp_path):
    _built_in_a_container(host.runtime / host.current())
    before = _snapshot(host.runtime)
    try:
        done = host.ctl("pairing", "list", f"--config-dir={host.config}",
                        PIP_FIND_LINKS=str(tmp_path))
        assert done.returncode == 2
        assert done.stdout == ""
        assert f"PIP_FIND_LINKS=/path/to/wheels {host.tools}/papaia-ctl doctor ctl_runtime" \
            in done.stderr
        assert _snapshot(host.runtime) == before
        # The command it names does it.
        done = host.ctl("doctor", "ctl_runtime", f"--config-dir={host.config}")
        assert done.returncode == 0, done.stdout + done.stderr
    finally:
        assert host.ctl(*SETUP_FLAGS).returncode == 0


# --- two runs at the same time ------------------------------------------------------------------


def test_two_builds_at_the_same_time_build_once(host, tmp_path):
    runtime = tmp_path / "rt"
    # A umask of 077 (a root cron job) must not hide the result from other accounts.
    command = (f'umask 077; exec "{host.bare}/python3" -I "{host.tools}/lib/ctl_runtime.py" '
               f'build --tools="{host.tools}" --runtime="{runtime}"')
    runs = [subprocess.Popen(["/bin/bash", "-c", command], env=host.env(), text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
    results = [run.communicate(timeout=600) for run in runs]
    errors = "".join(err for _, err in results)
    assert [run.returncode for run in runs] == [0, 0], errors
    assert errors.count("Building the runtime environment") == 1, errors
    digest = ctl_runtime.lock_digest(str(host.tools))
    assert sorted(p.name for p in runtime.iterdir()) == sorted([digest, "current"])
    assert stat.S_IMODE((runtime / digest).stat().st_mode) == 0o755
    assert stat.S_IMODE((runtime / digest / ctl_runtime.MARKER).stat().st_mode) == 0o644


def test_two_commands_on_the_host_that_find_it_broken_both_run(host):
    _built_in_a_container(host.runtime / host.current())
    runs = [subprocess.Popen(
        ["/bin/bash", str(host.tools / "papaia-ctl"), "pairing", "list",
         f"--config-dir={host.config}"], cwd=host.root, env=host.env(), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
    errors = "".join(run.communicate(timeout=600)[1] for run in runs)
    assert [run.returncode for run in runs] == [0, 0], errors
    assert errors.count("Building the runtime environment") == 1, errors


def test_an_environment_another_command_built_in_the_meantime_is_used(host):
    # Found broken, then built by another command before the reason was asked for.
    done = _harness(host, """
eval "real$(declare -f _ctl_runtime_problem)"
marker="$(mktemp)"
_ctl_runtime_problem() {
    if [ -e "$marker" ]; then rm "$marker"; echo "missing (just now)"
    else real_ctl_runtime_problem "$@"; fi
}
ctl_runtime_require; echo "BIN=$PYTHON_BIN"
""")
    assert done.returncode == 0, done.stderr
    assert f"BIN={host.runtime}/current/bin/python" in done.stdout
    assert done.stderr == ""


def test_a_build_that_never_ends_stops_the_next_one_with_a_message(tmp_path, monkeypatch):
    monkeypatch.setattr(ctl_runtime, "LOCK_WAIT_SECONDS", 0.3)
    messages = []
    with ctl_runtime._locked(str(tmp_path), messages.append) as held:
        assert held
        with pytest.raises(ctl_runtime.RuntimeEnvError, match="has been building"):
            with ctl_runtime._locked(str(tmp_path), messages.append):
                pass
    assert len(messages) == 1


def test_left_overs_of_another_process_namespace_are_swept_under_the_lock(tmp_path):
    # Process 1 always runs: a container's builder number says nothing about the host's.
    for name in (".build-0123456789ab-1", ".stale-0123456789ab-1"):
        (tmp_path / name).mkdir()
    (tmp_path / "current").symlink_to("a" * 64)
    ctl_runtime._sweep(str(tmp_path), locked=False)
    assert len(list(tmp_path.iterdir())) == 3
    ctl_runtime._sweep(str(tmp_path), locked=True)
    assert [p.name for p in tmp_path.iterdir()] == ["current"]


def test_doctor_in_a_container_reports_the_environment_a_container_built(
        host, other_lock, monkeypatch):
    done = _harness(host, IN_CONTAINER + "ctl_runtime_preflight setup\n")
    assert done.returncode == 0, done.stderr
    monkeypatch.setattr(doctor.common, "in_container", lambda: True)

    result = _doctor(host.repo, host.config)

    assert result.status == doctor.PASS, result.summary
    assert result.summary.startswith(f"environment of the container {other_lock[:12]}")

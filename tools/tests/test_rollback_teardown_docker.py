"""The teardown of `papaia-ctl rollback` with real containers (`_rollback_teardown` in
lib/sh/upgrade.sh, with the real `stop`).

A small installation of the newer release runs: a service the older release has as well
(`kept`), one only the newer one has (`added`, on the network of an add-on), one of a profile
that is switched off now (`off`), and an add-on. After the teardown no container and no
network of the installation is left, its volume is, another project on the host runs on, and
the compose file of the older release starts.

Needs Docker; skipped without it. The names and the address range can be set with
PAPAIA_ROLLBACK_TEST_PROJECT and PAPAIA_ROLLBACK_TEST_SUBNET.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import live_names
import pytest
import yaml

TOOLS = Path(__file__).resolve().parents[1]
SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")
PROJECT = live_names.project("rollback-test", "PAPAIA_ROLLBACK_TEST_PROJECT")
ADDON = f"{PROJECT}-addon"
OTHER = f"{PROJECT}-other"
SUBNET = live_names.subnet("PAPAIA_ROLLBACK_TEST_SUBNET")
# The pinned base image of the core's own images (src/infra/egress/Dockerfile).
IMAGE = (
    "python:3.12.16-slim-trixie@sha256:"
    "5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
)


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        done = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                              capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


pytestmark = pytest.mark.skipif(
    BASH is None or not _docker_available(), reason="Docker is not available"
)

_HARNESS = r"""
set -euo pipefail
CONFIG_DIR="@CONFIG@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
PYTHON_BIN="@PYTHON@"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
py_cli() {
    # The restore point is not part of this test; src/.env is there.
    [ "$1" != "upgrade-stage" ] || return 0
    PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$REPO_ROOT" \
        --config-dir "$CONFIG_DIR" "$@"
}
source "@SH@/backup.sh"
source "@SH@/addon.sh"
source "@SH@/lifecycle.sh"
source "@SH@/upgrade.sh"
scope="$(printf 'CORE\tcore\t%s\t1\nADDON\tprobe\t%s\t0\n' "@PROJECT@" "@ADDON@")"
_rollback_teardown 1.0.0 1.1.0 - R0 "$scope"
echo "teardown passed"
"""


def _docker(*args: str, check: bool = True, env: dict | None = None) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300,
                          check=False, env={**os.environ, **(env or {})})
    if check and done.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)}: {done.stderr or done.stdout}")
    return done.stdout


def _service(*networks: str, **extra: object) -> dict:
    return {"image": IMAGE, "command": ["python3", "-I", "-c", "import time; time.sleep(3600)"],
            "init": True, "stop_grace_period": "2s", "networks": list(networks), **extra}


def _write(path: Path, document: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _containers(project: str) -> list[str]:
    return sorted(_docker("ps", "--all", "--filter",
                          f"label=com.docker.compose.project={project}",
                          "--format", '{{.Label "com.docker.compose.service"}}').split())


def _networks(project: str) -> list[str]:
    return sorted(_docker("network", "ls", "--filter",
                          f"label=com.docker.compose.project={project}",
                          "--format", "{{.Name}}").split())


def test_nothing_the_older_release_does_not_know_is_left(tmp_path: Path):
    core_net, addon_net, other_net, _spare = SUBNET.subnets(prefixlen_diff=2)
    repo, config, addon = tmp_path / "papaia", tmp_path / "config", tmp_path / "probe"
    shared = f"{ADDON}-net"

    def network(subnet: object, **extra: object) -> dict:
        return {"ipam": {"config": [{"subnet": str(subnet)}]}, **extra}

    older = {
        "services": {"kept": _service("main", volumes=["data:/data"])},
        "networks": {"main": network(core_net)},
        "volumes": {"data": {}},
    }
    newer = {
        "services": {**older["services"], "added": _service("main", "shared"),
                     "off": _service("main", profiles=["extra"])},
        "networks": {**older["networks"], "shared": {"name": shared, "external": True}},
        "volumes": older["volumes"],
    }
    compose = _write(repo / "src" / "docker-compose.yml", newer)
    older_file = _write(tmp_path / "older.yml", older)
    env = f"COMPOSE_PROJECT_NAME={PROJECT}\nPAPAIA_PROJECT={PROJECT}\nCOMPOSE_PROFILES=\n"
    for path in (repo / "src" / ".env", config / ".env"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(env, encoding="utf-8")
    addon_file = _write(addon / "docker-compose.yml", {
        "services": {"probe": _service("own")},
        "networks": {"own": network(addon_net, name=shared)},
    })
    _write(config / "deployment.yaml", {
        "platform_version": "1.1.0",
        "addons": [{"name": "probe", "path": str(addon), "project": ADDON, "active": True}],
    })
    other_file = _write(tmp_path / "other.yml", {
        "services": {"other": _service("main")}, "networks": {"main": network(other_net)}})
    harness = tmp_path / "harness.sh"
    text = _HARNESS
    for key, value in {"CONFIG": config, "ROOT": repo, "PYTHON": sys.executable, "SH": SH,
                       "TOOLS": TOOLS, "PROJECT": PROJECT, "ADDON": ADDON}.items():
        text = text.replace(f"@{key}@", str(value))
    harness.write_text(text, encoding="utf-8")

    root_env = str(repo / "src" / ".env")
    core = ("compose", "-p", PROJECT, "--env-file", root_env)
    volume = f"{PROJECT}_data"
    try:
        _docker("compose", "-p", ADDON, "-f", str(addon_file), "up", "-d")
        _docker("compose", "-p", OTHER, "-f", str(other_file), "up", "-d")
        # The profile was on when the service started and is off in the env file now.
        _docker(*core, "-f", str(compose), "up", "-d", env={"COMPOSE_PROFILES": "extra"})
        assert _containers(PROJECT) == ["added", "kept", "off"]

        assert BASH is not None
        done = subprocess.run([BASH, str(harness)], capture_output=True, text=True,
                              timeout=300, check=False)

        out = done.stdout + done.stderr
        assert done.returncode == 0 and "teardown passed" in done.stdout, out
        # `stop` does not know the service of the switched-off profile.
        assert f"Removing the containers left of project {PROJECT}:" in out
        for project in (PROJECT, ADDON):
            assert _containers(project) == [], out
            assert _networks(project) == [], out
        assert volume in _docker("volume", "ls", "--format", "{{.Name}}").split()
        assert _containers(OTHER) == ["other"] and len(_networks(OTHER)) == 1

        _docker(*core, "-f", str(older_file), "up", "-d")
        assert _containers(PROJECT) == ["kept"]
    finally:
        for project, file in ((PROJECT, compose), (ADDON, addon_file), (OTHER, other_file)):
            _docker("compose", "-p", project, "-f", str(file), "down", "-v", "--remove-orphans",
                    check=False, env={"COMPOSE_PROFILES": "extra"})

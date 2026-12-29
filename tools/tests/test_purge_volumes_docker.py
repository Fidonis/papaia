"""Deleting data with real volumes: `addon uninstall --purge-data` and `stop --clean-up
--volumes`, the way the volumes are after a restore of an earlier release (without the labels
of Compose), and what a restore creates now.

The volumes of the add-on: labelled by Compose, without a label, external, labelled for
another project, and labelled but held by a container of somebody else. The first and the
second go; the external one is not looked at; the last two stay, are named, and the command
fails until they are gone. The anonymous volume of the container goes as well.

What `docker compose down -v` does with the second and the fourth depends on the version of
Compose; test_purge_volumes.py has both kinds with a stub.

Needs Docker; skipped without it. The name can be set with PAPAIA_PURGE_TEST_PROJECT.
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
from test_rollback_teardown_docker import IMAGE, _docker, _docker_available

TOOLS = Path(__file__).resolve().parents[1]
SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")
PROJECT = live_names.project("purge-test", "PAPAIA_PURGE_TEST_PROJECT")
ADDON = f"{PROJECT}-flow"
OTHER = f"{PROJECT}-other"
HOLDER = f"{PROJECT}-holder"
EXTERNAL = f"{PROJECT}-external"
LABEL = "com.docker.compose.project"

pytestmark = pytest.mark.skipif(
    BASH is None or not _docker_available(), reason="Docker is not available"
)

_HARNESS = r"""
set -euo pipefail
CONFIG_DIR="@ROOT@/config"
DEFAULT_CONFIG_DIR="@ROOT@/config"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
is_tty() { return 1; }
py_cli() {
    case "$1" in
        purge-volumes|volume-labels|addon-path|addon-project|addon-core-env)
            PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$REPO_ROOT" \
                --config-dir "$CONFIG_DIR" "$@" ;;
    esac
}
source "@SH@/addon.sh"
source "@SH@/backup.sh"
source "@SH@/lifecycle.sh"
_topology_mode() { echo single; }
_require_setup_done() { :; }
_addon_uninstall_sync() { :; }
_addon_release_networks() { :; }
_docker_gate_refresh() { :; }
"""


def _service(*mounts: str, **extra: object) -> dict:
    return {"image": IMAGE, "command": ["python3", "-I", "-c", "import time; time.sleep(3600)"],
            "init": True, "stop_grace_period": "2s", "network_mode": "none",
            "volumes": list(mounts), **extra}


def _write(path: Path, doc: dict) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return str(path)


@pytest.fixture
def root(tmp_path: Path):
    core = _write(tmp_path / "src" / "docker-compose.yml", {
        "services": {"search": _service("index:/data", profiles=["rag"]),
                     "store": _service("store:/data", profiles=["keep"])},
        "volumes": {"index": None, "store": None}})
    addon = _write(tmp_path / "addons" / "flow" / "docker-compose.yml", {
        "services": {"app": _service("db:/db", "cache:/cache", "taken:/taken", "busy:/busy",
                                     "ext:/ext", "/anonymous")},
        "volumes": {"db": None, "cache": None, "taken": None, "busy": None,
                    "ext": {"external": True, "name": EXTERNAL}}})
    _write(tmp_path / "config" / "deployment.yaml", {"addons": [
        {"name": "flow", "path": str(Path(addon).parent), "project": ADDON, "active": True}]})
    for env in ("src", "config"):
        (tmp_path / env / ".env").write_text(
            f"COMPOSE_PROJECT_NAME={PROJECT}\nPAPAIA_PROJECT={PROJECT}\n", encoding="utf-8")
    try:
        yield tmp_path
    finally:
        _docker("rm", "--force", HOLDER, check=False)
        _docker("compose", "-p", ADDON, "-f", addon, "down", check=False)
        _docker("compose", "-p", PROJECT, "-f", core, "down", check=False,
                env={"COMPOSE_PROFILES": "rag,keep"})
        for name in _volumes():
            _docker("volume", "rm", name, check=False)


def _volumes() -> list[str]:
    """The volumes of this test alone, by the name of its own session."""
    names = _docker("volume", "ls", "--format", "{{.Name}}").split()
    return sorted(n for n in names if n.startswith((f"{PROJECT}_", f"{ADDON}_", EXTERNAL)))


def _run(root: Path, body: str) -> subprocess.CompletedProcess[str]:
    text = _HARNESS
    for key, value in {"@ROOT@": root, "@TOOLS@": TOOLS, "@PYTHON@": sys.executable,
                       "@SH@": SH}.items():
        text = text.replace(key, str(value))
    script = root / "harness.sh"
    script.write_text(text + body + "\n", encoding="utf-8")
    assert BASH is not None
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
    return subprocess.run([BASH, str(script)], capture_output=True, text=True, timeout=300,
                          check=False, env=env)


def test_an_add_on_is_purged_and_what_has_to_stay_is_named(root: Path):
    addon = str(root / "addons" / "flow" / "docker-compose.yml")
    _docker("volume", "create", f"{ADDON}_cache")
    _docker("volume", "create", "--label", f"{LABEL}={OTHER}", f"{ADDON}_taken")
    _docker("volume", "create", EXTERNAL)
    _docker("compose", "-p", ADDON, "-f", addon, "up", "-d")
    container = _docker("compose", "-p", ADDON, "-f", addon, "ps", "-q", "app").strip()
    anonymous = _docker("inspect", "--format", '{{range .Mounts}}{{if eq .Destination '
                        '"/anonymous"}}{{.Name}}{{end}}{{end}}', container).strip()
    _docker("run", "--detach", "--name", HOLDER, "--volume", f"{ADDON}_busy:/data", IMAGE,
            "sleep", "600")
    assert len(_volumes()) == 5 and anonymous

    done = _run(root, "cmd_addon_uninstall flow --purge-data")

    out = done.stdout + done.stderr
    assert done.returncode == 3, out
    assert _volumes() == sorted([EXTERNAL, f"{ADDON}_busy", f"{ADDON}_taken"]), out
    for name in ("busy", "taken"):
        assert f"Volume {ADDON}_{name} is still there with its data" in done.stderr, out
    assert EXTERNAL not in out and "uninstall complete" not in out
    assert anonymous not in _docker("volume", "ls", "-q").split()

    # Once the operator has settled both, the same command ends well.
    _docker("rm", "--force", HOLDER)
    _docker("volume", "rm", f"{ADDON}_taken")
    done = _run(root, "cmd_addon_uninstall flow --purge-data")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "OK: addon uninstall complete: flow" in done.stdout
    assert _volumes() == [EXTERNAL]


def test_stop_deletes_the_restored_volume_of_the_named_profile(root: Path):
    for key in ("index", "store"):
        _docker("volume", "create", f"{PROJECT}_{key}")
    core = str(root / "src" / "docker-compose.yml")
    _docker("compose", "-p", PROJECT, "-f", core, "up", "-d",
            env={"COMPOSE_PROFILES": "rag,keep"})

    done = _run(root, "cmd_stop --clean-up --volumes --profiles=rag")

    assert done.returncode == 0, done.stdout + done.stderr
    assert _volumes() == [f"{PROJECT}_store"]
    assert _docker("compose", "-p", PROJECT, "-f", core, "ps", "--services",
                   env={"COMPOSE_PROFILES": "rag,keep"}).split() == ["store"]


def test_compose_takes_a_restored_volume_for_its_own(root: Path):
    core = str(root / "src" / "docker-compose.yml")
    profile = {"COMPOSE_PROFILES": "rag"}
    done = _run(root, f"_restore_create_volume {PROJECT}_index")
    assert done.returncode == 0, done.stdout + done.stderr
    # The data is there before the first `up`, which must keep it and not ask about it.
    _docker("run", "--rm", "--volume", f"{PROJECT}_index:/data", IMAGE, "touch", "/data/kept")

    up = subprocess.run(["docker", "compose", "-p", PROJECT, "-f", core, "up", "-d"],
                        capture_output=True, text=True, timeout=300, check=False,
                        stdin=subprocess.DEVNULL, env={**os.environ, **profile})

    assert up.returncode == 0, up.stderr
    assert "not created by Docker Compose" not in up.stderr and "Recreate" not in up.stderr
    assert "kept" in _docker("run", "--rm", "--volume", f"{PROJECT}_index:/data", IMAGE,
                             "ls", "/data")
    _docker("compose", "-p", PROJECT, "-f", core, "down", "-v", env=profile)
    assert _volumes() == []

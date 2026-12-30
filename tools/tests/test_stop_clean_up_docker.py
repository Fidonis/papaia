"""`stop --clean-up` with real containers of a profile that was switched off while they ran.

That is the state after `setup --no-rag` and a start that brought two services of the profile
back: `stop --clean-up --addons` said "stop complete" and left them and their networks, and
the next `start` refused over the networks and named the same command. A network only a
generated override declared is left as well, since the render removes the override with the
profile. Now nothing of the project is left except its volumes, and another project on the
host runs on.

Needs Docker; skipped without it. The names and the address range can be set with
PAPAIA_STOP_TEST_PROJECT and PAPAIA_STOP_TEST_SUBNET.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import live_names
import pytest
import yaml
from test_rollback_teardown_docker import (
    _containers,
    _docker,
    _docker_available,
    _networks,
    _service,
)

SH = Path(__file__).resolve().parents[1] / "lib" / "sh"
BASH = shutil.which("bash")
PROJECT = live_names.project("stop-test", "PAPAIA_STOP_TEST_PROJECT")
OTHER = f"{PROJECT}-other"
SUBNET = live_names.subnet("PAPAIA_STOP_TEST_SUBNET")

pytestmark = pytest.mark.skipif(
    BASH is None or not _docker_available(), reason="Docker is not available"
)

_HARNESS = r"""
set -euo pipefail
DEFAULT_CONFIG_DIR="@ROOT@/config"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
py_cli() { return 0; }
source "@SH@/lifecycle.sh"
_topology_mode() { echo single; }
_addon_compose_all() { :; }
cmd_stop --clean-up --addons
"""


def _compose(path: Path, services: dict, networks: dict) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(
        {"services": services, "networks": networks, "volumes": {"data": {}, "index": {}}},
        sort_keys=False), encoding="utf-8")
    return str(path)


def test_nothing_but_the_volumes_is_left(tmp_path: Path):
    main, rag, generated, other = (
        {"ipam": {"config": [{"subnet": str(net)}]}} for net in SUBNET.subnets(prefixlen_diff=2))
    core = _compose(tmp_path / "src" / "docker-compose.yml", {
        "edge": _service("main", volumes=["data:/data"]),
        "search": _service("rag", profiles=["rag"], volumes=["index:/data"]),
        "ingest": _service("rag", profiles=["rag"]),
    }, {"main": main, "rag": rag})
    override = tmp_path / "rag.yml"
    override.write_text(yaml.safe_dump({
        "services": {"search": {"networks": ["rag", "generated"]}},
        "networks": {"generated": generated}}), encoding="utf-8")
    other_file = _compose(tmp_path / "other.yml", {"other": _service("main")}, {"main": other})
    env = tmp_path / "src" / ".env"
    env.write_text(f"COMPOSE_PROJECT_NAME={PROJECT}\nCOMPOSE_PROFILES=\n", encoding="utf-8")
    harness = tmp_path / "harness.sh"
    harness.write_text(_HARNESS.replace("@ROOT@", str(tmp_path)).replace("@SH@", str(SH)),
                       encoding="utf-8")
    project = ("compose", "-p", PROJECT, "--env-file", str(env), "-f", core)
    try:
        _docker("compose", "-p", OTHER, "-f", other_file, "up", "-d")
        _docker(*project, "-f", str(override), "up", "-d", env={"COMPOSE_PROFILES": "rag"})
        assert _containers(PROJECT) == ["edge", "ingest", "search"]
        assert len(_networks(PROJECT)) == 3

        assert BASH is not None
        shell = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
        done = subprocess.run([BASH, str(harness)], capture_output=True, text=True,
                              timeout=300, check=False, env=shell)

        out = done.stdout + done.stderr
        assert done.returncode == 0 and "OK: stop complete." in done.stdout, out
        assert _containers(PROJECT) == [], out
        assert _networks(PROJECT) == [], out
        volumes = _docker("volume", "ls", "--format", "{{.Name}}").split()
        assert {f"{PROJECT}_data", f"{PROJECT}_index"} <= set(volumes), out
        assert _containers(OTHER) == ["other"] and len(_networks(OTHER)) == 1
    finally:
        _docker(*project, "-f", str(override), "down", "-v", "--remove-orphans", check=False,
                env={"COMPOSE_PROFILES": "rag"})
        _docker("compose", "-p", OTHER, "-f", other_file, "down", "-v", check=False)

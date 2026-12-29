"""`uninstall --addons` takes the add-ons down a second time once the core is gone.

The core is attached to networks of its add-ons (the `networks.join_addons` overrides, and
the overrides that join an add-on's isolated and egress networks). The add-ons' `docker
compose down` runs while the core is still up, so Docker keeps those networks ("Resource is
still in use"), and the core's own clean-up removes only what carries the core's project
label. Empty add-on networks were left behind after `uninstall --clean-up --addons` on a
running stack. The uninstall now runs a second `down` of every active add-on after the core
containers are gone.

Hermetic: `docker`, `py_cli`, `_addon_path` and `_addon_compose` are shell functions that
record each call in one log, in the order they happen.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")

pytestmark = [
    pytest.mark.skipif(BASH is None, reason="bash is not available"),
    pytest.mark.skipif(os.name == "nt", reason="bash harness"),
]

PROJECT = "papaia-itest"
ADDONS = ["papaia-flow", "papaia-data"]

_HARNESS = """
set -euo pipefail
DEFAULT_CONFIG_DIR="/no/such/default"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
BACKUP_IMAGE="unused"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
usage() { echo "USAGE"; }
is_tty() { return 1; }
_topology_mode() { echo single; }
py_cli() {
    case "$1" in
        active-addons) printf '%s\\n' @ADDONS@ ;;
    esac
    return 0
}
docker() {
    echo "docker $*" >> "@LOG@"
    case "$*" in
        "compose "*" config --profiles") echo nginx ;;
        *) return 0 ;;
    esac
}
source "@SH@/addon.sh"
source "@SH@/backup.sh"
source "@SH@/lifecycle.sh"
_addon_path() { echo "@ROOT@/addons/$1"; }
_addon_compose() {
    local verb="$1" name="$2"
    shift 3
    echo "addon $name compose $verb${*:+ $*}" >> "@LOG@"
}
"""


def _setup(tmp_path: Path, *, addons: bool = True) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    (src / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    (src / ".env").write_text(f"COMPOSE_PROJECT_NAME={PROJECT}\n", encoding="utf-8")
    config = tmp_path / "config"
    (config / "overrides").mkdir(parents=True)
    (config / ".env").write_text(f"COMPOSE_PROJECT_NAME={PROJECT}\n", encoding="utf-8")
    if addons:
        (config / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    (tmp_path / "home").mkdir()
    return config


def _run(tmp_path: Path, args: str):
    assert BASH is not None
    log = tmp_path / "calls.log"
    config = tmp_path / "config"
    harness = (
        _HARNESS.replace("@ROOT@", tmp_path.as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@SH@", SH.as_posix())
        .replace("@ADDONS@", " ".join(ADDONS))
    )
    env = {**os.environ, "HOME": (tmp_path / "home").as_posix()}
    env.pop("COMPOSE_PROFILES", None)
    result = subprocess.run(
        [BASH, "-c", f"{harness}\ncmd_uninstall --config-dir='{config}' {args} -y"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        env=env,
    )
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return result, calls


def _core_down(calls: list[str]) -> int:
    return next(i for i, c in enumerate(calls) if c.startswith("docker compose ") and " down" in c)


def _addon_downs(calls: list[str]) -> list[tuple[int, str]]:
    return [(i, c) for i, c in enumerate(calls) if c.startswith("addon ")]


def test_clean_up_takes_the_addons_down_again_after_the_core(tmp_path):
    config = _setup(tmp_path)

    result, calls = _run(tmp_path, "--clean-up --addons")

    assert result.returncode == 0, result.stderr
    core = _core_down(calls)
    downs = _addon_downs(calls)
    # The volumes go in the first pass (test_purge_volumes.py); the second is for networks.
    assert [c for _, c in downs] == [
        f"addon {name} compose {verb}" for verb in ("down -v", "down") for name in ADDONS]
    # The first pass before the core, the second after it.
    assert all(i < core for i, _ in downs[: len(ADDONS)])
    assert all(i > core for i, _ in downs[len(ADDONS) :])
    # The core's own clean-up (its project's networks) still runs between them.
    listings = [i for i, c in enumerate(calls) if c.startswith("docker network ls")]
    assert listings
    assert all(core < i < downs[len(ADDONS)][0] for i in listings)
    assert "Removing the addon networks the core was attached to..." in result.stdout
    assert "OK: uninstall complete." in result.stdout
    assert not config.exists()


def test_without_clean_up_the_second_pass_keeps_the_volumes(tmp_path):
    _setup(tmp_path)

    result, calls = _run(tmp_path, "--addons")

    assert result.returncode == 0, result.stderr
    core = _core_down(calls)
    assert calls[core].endswith(" down")
    downs = _addon_downs(calls)
    assert [c for _, c in downs] == [f"addon {name} compose down" for name in ADDONS] * 2
    assert all(i > core for i, _ in downs[len(ADDONS) :])


def test_without_addons_no_addon_is_taken_down(tmp_path):
    _setup(tmp_path)

    result, calls = _run(tmp_path, "--clean-up")

    assert result.returncode == 0, result.stderr
    assert _addon_downs(calls) == []
    assert "Removing the addon networks" not in result.stdout


def test_without_a_deployment_file_there_is_no_second_pass(tmp_path):
    _setup(tmp_path, addons=False)

    result, calls = _run(tmp_path, "--clean-up --addons")

    assert result.returncode == 0, result.stderr
    assert _addon_downs(calls) == []
    assert "Removing the addon networks" not in result.stdout

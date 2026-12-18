"""`addon uninstall` frees the networks of the add-on that core services still joined.

The core services that join a network of an add-on (the proxy, the services a pairing reaches)
keep it after the add-on's own `docker compose down`: Docker answers "Resource is still in
use" and leaves the network, with the range it took from PAPAIA_SUBNET_POOL. The next `start`
then refuses, because the network is no longer in a project of the installation (#768, #822).
The uninstall now detaches the core containers from the networks that carry the add-on's
Compose project label and removes them, keeps and names one that something else still uses,
and never fails for it.

Hermetic: `docker` keeps a small table of networks and attached containers in files, and
`py_cli` answers the add-on's project until `addon-uninstall` ran, as the real one does.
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

CORE = "papaia-itest"
ADDON = "importer"

_HARNESS = """
set -euo pipefail
source "@SH@/lifecycle.sh"
source "@SH@/addon.sh"
CONFIG_DIR="@CONFIG@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
usage() { echo USAGE; }
_require_setup_done() { :; }
_topology_mode() { echo @MODE@; }
py_cli() {
    echo "py_cli $*" >> "@LOG@"
    case "$1" in
        addon-path) echo "@ADDON_PATH@" ;;
        addon-project)
            # The entry that records the project goes with `addon-uninstall`.
            if grep -q '^py_cli addon-uninstall ' "@LOG@"; then return 1; fi
            echo "@ADDON_PROJECT@"
            ;;
        addon-dependents|addon-uninstall-action) return 0 ;;
        active-addons) echo importer ;;
        *) ;;
    esac
}
# networks.tsv: <network> TAB <project>; members.tsv: <container> TAB <project> TAB <network>
docker() {
    echo "docker $*" >> "@LOG@"
    case "$1 ${2:-}" in
        "network ls")
            [ "@LIST_RC@" = 0 ] || return 1
            local wanted="${4#label=com.docker.compose.project=}"
            awk -F'\\t' -v p="$wanted" '$2 == p { print $2 "\\t" $1 }' "@STATE@/networks.tsv"
            ;;
        "ps -a")
            local net="${4#network=}"
            # A container name ending in -stopped stands for one that is not running.
            awk -F'\\t' -v n="$net" '$3 == n { s = ($1 ~ /-stopped$/) ? "exited" : "running"
                print $1 "\\t" s "\\t" $2 }' "@STATE@/members.tsv"
            ;;
        "network disconnect")
            [ "$4" != "@DISCONNECT_FAILS@" ] || { echo "disconnect refused" >&2; return 1; }
            grep -v -P "^$4\\t.*\\t$3\\$" "@STATE@/members.tsv" > "@STATE@/members.new" || true
            mv "@STATE@/members.new" "@STATE@/members.tsv"
            ;;
        "network rm")
            if awk -F'\\t' -v n="$3" '$3 == n { f = 1 } END { exit !f }' "@STATE@/members.tsv"; then
                echo "network $3 has active endpoints" >&2
                return 1
            fi
            grep -v -P "^$3\\t" "@STATE@/networks.tsv" > "@STATE@/networks.new" || true
            mv "@STATE@/networks.new" "@STATE@/networks.tsv"
            ;;
        *) ;;
    esac
}
"""

_DEFAULTS = {
    "MODE": "single",
    "ADDON_PROJECT": ADDON,
    "LIST_RC": "0",
    "DISCONNECT_FAILS": "-",
}


def _run(
    tmp_path: Path,
    networks: list[tuple[str, str]],
    members: list[tuple[str, str, str]],
    *args: str,
    **overrides: str,
) -> tuple[subprocess.CompletedProcess[str], list[str], Path]:
    assert BASH is not None
    settings = {**_DEFAULTS, **overrides}
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    (state / "networks.tsv").write_text(
        "".join(f"{name}\t{project}\n" for name, project in networks), encoding="utf-8"
    )
    (state / "members.tsv").write_text(
        "".join(f"{name}\t{project}\t{net}\n" for name, project, net in members),
        encoding="utf-8",
    )
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    addon = tmp_path / "addons" / ADDON
    addon.mkdir(parents=True, exist_ok=True)
    (addon / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    root = tmp_path / "root"
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / ".env").write_text(f"COMPOSE_PROJECT_NAME={CORE}\n", encoding="utf-8")
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    harness = (
        _HARNESS.replace("@SH@", SH.as_posix())
        .replace("@CONFIG@", config.as_posix())
        .replace("@ROOT@", root.as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@STATE@", state.as_posix())
        .replace("@ADDON_PATH@", addon.as_posix())
    )
    for key, value in settings.items():
        harness = harness.replace(f"@{key}@", value)
    done = subprocess.run(
        [BASH, "-c", f"{harness}\ncmd_addon_uninstall {ADDON} {' '.join(args)}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    calls = [line for line in log.read_text(encoding="utf-8").splitlines() if line]
    return done, calls, state


def _left(state: Path) -> list[str]:
    text = (state / "networks.tsv").read_text(encoding="utf-8")
    return [line.split("\t")[0] for line in text.splitlines() if line]


def _members(state: Path) -> list[str]:
    text = (state / "members.tsv").read_text(encoding="utf-8")
    return [line.split("\t")[0] for line in text.splitlines() if line]


def _index(calls: list[str], needle: str) -> int:
    return next(i for i, c in enumerate(calls) if needle in c)


def test_core_services_are_detached_and_the_networks_removed(tmp_path: Path) -> None:
    done, calls, state = _run(
        tmp_path,
        [("importer_net", ADDON), ("importer_front", ADDON)],
        [
            (f"{CORE}-edge-1", CORE, "importer_net"),
            (f"{CORE}-edge-1", CORE, "importer_front"),
            (f"{CORE}-papaia-egress-1", CORE, "importer_net"),
        ],
    )

    assert done.returncode == 0, done.stderr
    assert _left(state) == []
    # The containers keep running: they were detached, not recreated or stopped.
    assert _members(state) == []
    assert f"docker network disconnect importer_net {CORE}-edge-1" in calls
    assert f"docker network disconnect importer_front {CORE}-edge-1" in calls
    assert f"docker network disconnect importer_net {CORE}-papaia-egress-1" in calls
    assert not any(c.startswith("docker stop") or c.startswith("docker rm") for c in calls)
    assert "docker network rm importer_net" in calls
    assert "docker network rm importer_front" in calls
    # After the add-on's own down and its deregistration, once.
    release = _index(calls, "docker network ls")
    assert _index(calls, " down") < _index(calls, "py_cli addon-uninstall") < release
    assert _index(calls, "docker network disconnect") < _index(calls, "docker network rm")
    assert "Removed network importer_net." in done.stdout
    assert "WARN" not in done.stderr
    assert "OK: addon uninstall complete: importer" in done.stdout


def test_the_add_ons_project_is_read_before_it_is_deregistered(tmp_path: Path) -> None:
    done, calls, state = _run(
        tmp_path,
        [("importer_net", "proj-importer")],
        [(f"{CORE}-edge-1", CORE, "importer_net")],
        ADDON_PROJECT="proj-importer",
    )

    assert done.returncode == 0, done.stderr
    assert "docker network ls --filter label=com.docker.compose.project=proj-importer " in (
        "\n".join(c + " " for c in calls)
    )
    assert _left(state) == []


def test_a_network_another_container_still_uses_is_kept_and_named(tmp_path: Path) -> None:
    done, calls, state = _run(
        tmp_path,
        [("importer_net", ADDON), ("importer_front", ADDON)],
        [
            (f"{CORE}-edge-1", CORE, "importer_net"),
            ("other-addon-app-1", "other-addon", "importer_net"),
            (f"{CORE}-edge-1", CORE, "importer_front"),
        ],
    )

    assert done.returncode == 0, done.stderr
    assert _left(state) == ["importer_net"]
    # The core is off both; the other project's container keeps the first one.
    assert _members(state) == ["other-addon-app-1"]
    assert "docker network rm importer_front" in calls
    assert "docker network rm importer_net" not in calls
    assert "not every network it created was removed" in done.stderr
    assert "importer_net (in use by other-addon-app-1)" in done.stderr
    assert "docker network rm <network>" in done.stderr
    assert "OK: addon uninstall complete: importer" in done.stdout


def test_a_container_that_cannot_be_detached_keeps_its_network_and_is_named(
    tmp_path: Path,
) -> None:
    done, calls, state = _run(
        tmp_path,
        [("importer_net", ADDON)],
        [(f"{CORE}-edge-1", CORE, "importer_net")],
        DISCONNECT_FAILS=f"{CORE}-edge-1",
    )

    assert done.returncode == 0, done.stderr
    assert _left(state) == ["importer_net"]
    assert "docker network rm importer_net" not in calls
    assert f"docker network disconnect importer_net {CORE}-edge-1" in done.stderr
    assert "OK: addon uninstall complete: importer" in done.stdout


def test_a_stopped_leftover_of_the_add_on_does_not_keep_the_network(tmp_path: Path) -> None:
    done, calls, state = _run(
        tmp_path,
        [("importer_net", ADDON)],
        [("importer-job-stopped", ADDON, "importer_net")],
    )

    assert done.returncode == 0, done.stderr
    assert "docker network disconnect importer_net importer-job-stopped" in calls
    assert _left(state) == []


def test_networks_of_other_projects_are_never_touched(tmp_path: Path) -> None:
    done, calls, state = _run(
        tmp_path,
        [("importer_net", ADDON), ("other_net", "other-addon"), (f"{CORE}_papaia-net", CORE)],
        [
            (f"{CORE}-edge-1", CORE, "importer_net"),
            (f"{CORE}-edge-1", CORE, "other_net"),
            (f"{CORE}-edge-1", CORE, f"{CORE}_papaia-net"),
        ],
    )

    assert done.returncode == 0, done.stderr
    assert _left(state) == ["other_net", f"{CORE}_papaia-net"]
    assert not any("other_net" in c or "papaia-net" in c for c in calls)


def test_without_leftover_networks_nothing_is_said(tmp_path: Path) -> None:
    done, calls, _ = _run(tmp_path, [("other_net", "other-addon")], [])

    assert done.returncode == 0, done.stderr
    assert not any(c.startswith("docker network rm") for c in calls)
    assert not any(c.startswith("docker network disconnect") for c in calls)
    assert "WARN" not in done.stderr


def test_a_network_without_containers_is_removed(tmp_path: Path) -> None:
    done, calls, state = _run(tmp_path, [("importer_net", ADDON)], [])

    assert done.returncode == 0, done.stderr
    assert "docker network rm importer_net" in calls
    assert _left(state) == []


def test_a_listing_that_fails_is_named_and_the_uninstall_still_completes(
    tmp_path: Path,
) -> None:
    done, _, state = _run(
        tmp_path,
        [("importer_net", ADDON)],
        [(f"{CORE}-edge-1", CORE, "importer_net")],
        LIST_RC="1",
    )

    assert done.returncode == 0, done.stderr
    assert _left(state) == ["importer_net"]
    assert "docker network ls --filter label=com.docker.compose.project=importer" in done.stderr
    assert "OK: addon uninstall complete: importer" in done.stdout


def test_a_distributed_installation_is_left_alone(tmp_path: Path) -> None:
    done, calls, state = _run(
        tmp_path,
        [("importer_net", ADDON)],
        [(f"{CORE}-edge-1", CORE, "importer_net")],
        MODE="distributed",
    )

    assert done.returncode == 0, done.stderr
    assert not any(c.startswith(("docker network", "docker ps")) for c in calls)
    assert _left(state) == ["importer_net"]


def test_purge_data_frees_the_networks_too(tmp_path: Path) -> None:
    done, calls, state = _run(
        tmp_path,
        [("importer_net", ADDON)],
        [(f"{CORE}-edge-1", CORE, "importer_net")],
        "--purge-data",
    )

    assert done.returncode == 0, done.stderr
    assert any(" down" in c and " -v" in c for c in calls)
    assert _left(state) == []

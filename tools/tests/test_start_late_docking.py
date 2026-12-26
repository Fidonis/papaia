"""An add-on that starts before the one whose network it joins (`start`, `restore`).

`_addon_compose_up` leaves the join of an offered network out while the network does not
exist (addon_api 17). Two add-ons that dock onto each other have no order that serves both,
so `start` and a scoped `restore` recreate, once every add-on is up, the services that lack
a network which exists by now (lib/sh/lifecycle.sh, _addon_join_late_networks), and no
others. The steps are stubs; which service lacks what is decided by the stubbed
`addon-late-joins` as gen_override.late_joins does (tests/test_optional_docking.py).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SH = REPO / "tools" / "lib" / "sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not available")

# DOCKS="<add-on>=<network>:<service> ...": the add-on joins the network with the service.
# NETS holds the networks that exist, ATTACHED the "<add-on>:<network>" joins in place.
_STUBS = r"""
set -euo pipefail
DEFAULT_CONFIG_DIR="@CONFIG@"
CONFIG_DIR="@CONFIG@"
REPO_ROOT="@CONFIG@/repo"
COMPOSE_FILE="@CONFIG@/repo/src/docker-compose.yml"
error() { echo "ERROR: $*" >&2; }
warn() { echo "WARN: $*" >&2; }
info() { :; }
success() { echo "SUCCESS: $*"; }
usage() { :; }
source "@SH@/lifecycle.sh"
source "@SH@/backup.sh"
_require_setup_done() { :; }
_topology_mode() { echo "${TOPOLOGY:-single}"; }
_require_no_node() { :; }
_require_profiles_resolve() { :; }
_stopped_containers_go_stale() { return 1; }
_pull_quietly() { return 1; }
_verify_images() { :; }
_verify_addon_images() { :; }
_localai_native_start() { :; }
_post_restore_before_modules() { :; }
_addon_path() { echo "@CONFIG@/addons/$1"; }
_addon_image_list() { :; }
ATTACHED=""
_join_existing() {
    local pair net
    for pair in ${DOCKS:-}; do
        [ "${pair%%=*}" = "$1" ] || continue
        net="${pair#*=}"; net="${net%%:*}"
        case " ${NETS:-} " in *" $net "*) ATTACHED="$ATTACHED $1:$net" ;; esac
    done
}
_addon_compose_up() {
    echo "compose-up $1"
    case " ${FAIL_UP:-} " in *" $1 "*) return 1 ;; esac
    case " ${FAIL_UP_ONCE:-} " in *" $1 "*) FAIL_UP_ONCE="${FAIL_UP_ONCE/$1/}"; return 1 ;; esac
    _join_existing "$1"
    local pair
    for pair in ${UP_CREATES:-}; do
        [ "${pair%%=*}" = "$1" ] && NETS="${NETS:-} ${pair#*=}"
    done
    return 0
}
_addon_compose() {
    echo "compose $*"
    case " ${FAIL_JOIN:-} " in *" $2 "*) return 1 ;; esac
    _join_existing "$2"
}
docker() {
    if [ "$1 $2" = "network inspect" ]; then
        case " ${NETS:-} " in *" $3 "*) return 0 ;; esac
        return 1
    fi
    case " $* " in *" up "*) echo "docker-up" ;; esac
    return 0
}
py_cli() {
    case "$1" in
        addon-networks|override-external-nets) return 0 ;;
        addon-late-joins)
            local name="${2#--name=}" pair net
            echo "late-joins $name" >> "@CONFIG@/late.log"
            for pair in ${DOCKS:-}; do
                [ "${pair%%=*}" = "$name" ] || continue
                net="${pair#*=}"; net="${net%%:*}"
                case " ${NETS:-} " in *" $net "*) ;; *) continue ;; esac
                case " $ATTACHED " in *" $name:$net "*) ;; *) echo "${pair##*:}" ;; esac
            done
            return 0 ;;
    esac
    case "$1" in
        active-addons) printf '%s\n' ${ADDONS:-} ;;
        model-keys-sync)
            local key
            for key in ${KEYS_CHANGED:-}; do echo "MODEL_KEY_CHANGED=$key"; done ;;
    esac
    return 0
}
"""

STUDIO_ON_FLOW = "papaia-studio=flow-net:papaia-studio-gateway"
FLOW_ON_STUDIO = "papaia-flow=studio-net:flow-api"
CREATES = "papaia-studio=studio-net papaia-flow=flow-net"
JOIN_STUDIO = (
    "compose up papaia-studio {}/addons/papaia-studio -d --no-deps papaia-studio-gateway"
)
JOIN_FLOW = "compose up papaia-flow {}/addons/papaia-flow -d --no-deps flow-api"

_VARIABLES = ("ADDONS", "DOCKS", "NETS", "UP_CREATES", "FAIL_UP", "FAIL_UP_ONCE", "FAIL_JOIN",
              "KEYS_CHANGED", "TOPOLOGY", "COMPOSE_PROFILES")


def _run(tmp_path: Path, command: str, **env_vars: str) -> subprocess.CompletedProcess:
    for name in ("papaia-studio", "papaia-flow"):
        folder = tmp_path / "addons" / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    harness = _STUBS.replace("@CONFIG@", tmp_path.as_posix()).replace("@SH@", SH.as_posix())
    env = {k: v for k, v in os.environ.items() if k not in _VARIABLES}
    env.update(env_vars)
    assert BASH is not None
    return subprocess.run([BASH, "-c", harness + command], capture_output=True, text=True,
                          timeout=30, check=False, env=env)  # fmt: skip


def _joins(result: subprocess.CompletedProcess) -> list[str]:
    return [line for line in result.stdout.splitlines() if line.startswith("compose up ")]


def test_the_add_on_that_came_up_first_is_joined_before_the_core(tmp_path):
    result = _run(tmp_path, "cmd_start", ADDONS="papaia-studio papaia-flow",
                  DOCKS=STUDIO_ON_FLOW, UP_CREATES=CREATES)  # fmt: skip

    assert result.returncode == 0, result.stderr
    calls = result.stdout.splitlines()
    assert _joins(result) == [JOIN_STUDIO.format(tmp_path.as_posix())]
    assert calls.index("compose-up papaia-flow") < calls.index(_joins(result)[0])
    assert calls.index(_joins(result)[0]) < calls.index("docker-up")


@pytest.mark.parametrize("order,late", [
    ("papaia-studio papaia-flow", JOIN_STUDIO),
    ("papaia-flow papaia-studio", JOIN_FLOW),
])
def test_two_add_ons_that_dock_onto_each_other_are_joined_in_either_order(tmp_path, order, late):
    result = _run(tmp_path, "cmd_start", ADDONS=order,
                  DOCKS=f"{STUDIO_ON_FLOW} {FLOW_ON_STUDIO}", UP_CREATES=CREATES)  # fmt: skip

    assert result.returncode == 0, result.stderr
    assert _joins(result) == [late.format(tmp_path.as_posix())]


def test_nothing_is_recreated_when_every_network_was_there(tmp_path):
    result = _run(tmp_path, "cmd_start", ADDONS="papaia-flow papaia-studio",
                  DOCKS=STUDIO_ON_FLOW, UP_CREATES=CREATES)  # fmt: skip

    assert result.returncode == 0, result.stderr
    assert _joins(result) == []


def test_an_add_on_that_did_not_start_is_left_as_it_is(tmp_path):
    result = _run(tmp_path, "cmd_start", ADDONS="papaia-studio papaia-flow",
                  DOCKS=STUDIO_ON_FLOW, NETS="flow-net", FAIL_UP="papaia-studio",
                  UP_CREATES=CREATES)  # fmt: skip

    assert result.returncode == 4
    assert _joins(result) == []
    assert "late-joins papaia-studio" not in (tmp_path / "late.log").read_text("utf-8")


@pytest.mark.parametrize("args", ["--no-addons", "--profiles=nginx"])
def test_a_start_without_the_add_ons_touches_none(tmp_path, args):
    result = _run(tmp_path, f"cmd_start {args}", ADDONS="papaia-studio papaia-flow",
                  DOCKS=STUDIO_ON_FLOW, NETS="flow-net")  # fmt: skip

    assert result.returncode == 0, result.stderr
    assert _joins(result) == []
    assert not (tmp_path / "late.log").exists()


def test_an_add_on_started_again_with_its_model_key_brings_its_network(tmp_path):
    """The target fails before `up` of the core and comes up afterwards."""
    result = _run(tmp_path, "cmd_start", ADDONS="papaia-studio papaia-flow",
                  DOCKS=STUDIO_ON_FLOW, UP_CREATES=CREATES, FAIL_UP_ONCE="papaia-flow",
                  KEYS_CHANGED="papaia-flow")  # fmt: skip

    assert result.returncode == 0, result.stderr
    calls = result.stdout.splitlines()
    assert _joins(result) == [JOIN_STUDIO.format(tmp_path.as_posix())]
    assert calls.index("docker-up") < calls.index(_joins(result)[0])


def test_a_join_that_fails_is_named_and_does_not_fail_the_start(tmp_path):
    result = _run(tmp_path, "cmd_start", ADDONS="papaia-studio papaia-flow",
                  DOCKS=STUDIO_ON_FLOW, UP_CREATES=CREATES, FAIL_JOIN="papaia-studio")  # fmt: skip

    assert result.returncode == 0, result.stderr
    assert "run 'papaia-ctl addon start papaia-studio'" in result.stderr


def test_a_scoped_restore_joins_the_add_ons_it_restarted(tmp_path):
    result = _run(tmp_path, '_restore_restart_scoped "" "papaia-studio,papaia-flow"',
                  DOCKS=STUDIO_ON_FLOW, UP_CREATES=CREATES)  # fmt: skip

    assert result.returncode == 0, result.stderr
    assert _joins(result) == [JOIN_STUDIO.format(tmp_path.as_posix())]


def test_a_distributed_installation_is_left_alone(tmp_path):
    result = _run(tmp_path, '_restore_restart_scoped "" "papaia-studio,papaia-flow"',
                  DOCKS=STUDIO_ON_FLOW, UP_CREATES=CREATES, TOPOLOGY="distributed")  # fmt: skip

    assert result.returncode == 0, result.stderr
    assert _joins(result) == []
    assert not (tmp_path / "late.log").exists()


def test_only_a_service_name_reaches_compose(tmp_path):
    result = _run(tmp_path, """
py_cli() { printf '%s\\n' --remove-orphans 'two words' '' 'a;b'; }
_addon_join_late_networks papaia-studio
""")  # fmt: skip

    assert result.returncode == 0, result.stderr
    assert _joins(result) == []

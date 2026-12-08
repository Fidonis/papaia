"""`start` removes the containers of a profile that is switched off.

`docker compose up` acts on the services of the profiles that are on and leaves the
containers of the others running, so after `setup --no-librechat` the chat kept running.
Docker is replaced by a function that logs its calls and answers the few questions the
step asks (the declared profiles, the services of the active profiles, the containers).
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
LIFECYCLE = TOOLS / "lib" / "sh" / "lifecycle.sh"
ADDON = TOOLS / "lib" / "sh" / "addon.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not available")

_HARNESS = """
set -euo pipefail
DEFAULT_CONFIG_DIR="@CONFIG@"
CONFIG_DIR="@CONFIG@"
REPO_ROOT="@REPO@"
COMPOSE_FILE="@REPO@/src/docker-compose.yml"
error() { echo "ERROR: $*" >> "@LOG@"; }
info() { echo "INFO: $*" >> "@LOG@"; }
warn() { echo "WARN: $*" >> "@LOG@"; }
success() { echo "OK: $*" >> "@LOG@"; }
usage() { :; }
py_cli() { return 0; }
# Containers that exist: the chat of a profile that is off, and one service that is on.
docker() {
    case "$1" in
        info) return 0 ;;
        compose) ;;
        *) return 0 ;;
    esac
    shift
    local verb="" arg
    for arg in "$@"; do
        case "$arg" in config|ps|rm|up) verb="$arg"; break ;; esac
    done
    echo "docker[${COMPOSE_PROFILES:-}] $*" >> "@LOG@"
    case "$verb" in
        config)
            case " $* " in
                *" --profiles "*)
                    [ "@FAIL_PROFILES@" = 1 ] && return 1
                    printf 'librechat\\nrag\\n'
                    ;;
                *" --services "*)
                    printf 'keycloak\\nlitellm\\n'
                    on=",${COMPOSE_PROFILES:-@ACTIVE@},"
                    case "$on" in *,librechat,*) printf 'librechat\\nmongodb\\n' ;; esac
                    case "$on" in *,rag,*) printf 'rag-api\\n' ;; esac
                    ;;
            esac
            ;;
        ps) printf 'keycloak\\nlitellm\\nlibrechat\\nmongodb\\nmongodb\\nrag-api\\n' ;;
        rm) [ "@FAIL_RM@" = 1 ] && return 1 ;;
    esac
    return 0
}
source "@LIFECYCLE@"
source "@ADDON@"
_require_setup_done() { :; }
"""


def _run(
    tmp_path: Path,
    command: str,
    *,
    active: str = "",
    fail_profiles: bool = False,
    fail_rm: bool = False,
) -> list[str]:
    assert BASH is not None
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    harness = (
        _HARNESS.replace("@CONFIG@", (tmp_path / "config").as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@LIFECYCLE@", LIFECYCLE.as_posix())
        .replace("@ADDON@", ADDON.as_posix())
        .replace("@ACTIVE@", active)
        .replace("@FAIL_PROFILES@", "1" if fail_profiles else "0")
        .replace("@FAIL_RM@", "1" if fail_rm else "0")
    )
    done = subprocess.run(
        [BASH, "-c", f"{harness}\n{command}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, (done.stdout, done.stderr, log.read_text(encoding="utf-8"))
    return log.read_text(encoding="utf-8").splitlines()


def _rm(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("docker[") and " rm " in c]


def test_the_containers_of_a_profile_that_is_off_are_removed_with_their_volumes_kept(
    tmp_path: Path,
) -> None:
    # Only `rag` is on: the chat (librechat, mongodb) is off but has containers.
    calls = _run(tmp_path, "_remove_inactive_core_services -f c.yml", active="rag")

    removed = _rm(calls)
    assert len(removed) == 1, calls
    # Every declared profile, so Compose finds the services; the names are the off ones, once.
    assert removed[0] == (
        "docker[librechat,rag] -f c.yml rm --stop --force librechat mongodb"
    ), removed
    assert "-v" not in removed[0].split() and "--volumes" not in removed[0]
    assert any(
        "OK: Removed the containers of switched-off profiles: librechat mongodb" in c
        for c in calls
    )
    assert any("volumes are kept" in c for c in calls)


def test_nothing_is_removed_while_every_profile_is_on(tmp_path: Path) -> None:
    calls = _run(tmp_path, "_remove_inactive_core_services -f c.yml", active="librechat,rag")

    assert _rm(calls) == []


def test_a_failed_listing_only_warns(tmp_path: Path) -> None:
    calls = _run(
        tmp_path, "_remove_inactive_core_services -f c.yml", active="rag", fail_profiles=True
    )

    assert _rm(calls) == []
    assert any(c.startswith("WARN: Could not list the profiles") for c in calls)


def test_a_failed_removal_names_the_services_and_does_not_stop_start(tmp_path: Path) -> None:
    calls = _run(
        tmp_path, "_remove_inactive_core_services -f c.yml", active="rag", fail_rm=True
    )

    warned = [c for c in calls if c.startswith("WARN: Could not remove: librechat mongodb")]
    assert warned and "stop --clean-up --profiles=" in warned[0]


def _start(tmp_path: Path, *args: str) -> list[str]:
    calls = _run(tmp_path, f"cmd_start {' '.join(args)}", active="rag")
    return [c for c in calls if c.startswith("docker[") and (" rm " in c or " up " in f"{c} ")]


def test_start_removes_before_it_brings_the_stack_up(tmp_path: Path) -> None:
    steps = _start(tmp_path)

    kinds = ["rm" if " rm " in c else "up" for c in steps]
    assert kinds[:2] == ["rm", "up"], steps


def test_a_partial_start_leaves_the_other_profiles_alone(tmp_path: Path) -> None:
    steps = _start(tmp_path, "--profiles=rag")

    assert not any(" rm " in c for c in steps), steps
    assert any(" up " in f"{c} " for c in steps)

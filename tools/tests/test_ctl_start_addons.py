"""`start --addons` and the Keycloak clients of the add-ons.

`start` runs `addon-start` for every active add-on before the core's `docker compose up`,
when Keycloak may not be up yet (a cold start). The managed clients of the add-ons are
created by the `keycloak-role-sync` step after `up`, so `addon-start` is called with
`--no-keycloak` there and only fills in their secrets.

Hermetic: `py_cli`, `docker` and the add-on helpers are stubs that record their calls.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
LIFECYCLE = TOOLS / "lib" / "sh" / "lifecycle.sh"
BASH = shutil.which("bash")

_HARNESS = """
set -euo pipefail
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@CONFIG@/repo"
COMPOSE_FILE="@CONFIG@/repo/src/docker-compose.yml"
error() { echo "ERROR: $*" >&2; }
warn() { :; }
info() { :; }
success() { :; }
usage() { :; }
source "@LIFECYCLE@"
_require_setup_done() { :; }
_topology_mode() { echo single; }
_require_no_node() { :; }
_stopped_containers_go_stale() { return 1; }
_addon_path() { echo "/addons/$1"; }
_addon_compose_up() { echo "compose-up $1"; }
_addon_image_list() { :; }
docker() { :; }
py_cli() {
    echo "py_cli $*"
    if [ "$1" = "active-addons" ]; then echo wiki; fi
}
cmd_start --addons
"""


@pytest.mark.skipif(BASH is None, reason="bash is not available")
def test_start_leaves_the_addon_clients_to_its_keycloak_step(tmp_path):
    harness = _HARNESS.replace("@CONFIG@", tmp_path.as_posix())
    harness = harness.replace("@LIFECYCLE@", LIFECYCLE.as_posix())
    result = subprocess.run(
        [BASH, "-c", harness], capture_output=True, text=True, timeout=30, check=False
    )

    assert result.returncode == 0, result.stderr
    calls = result.stdout.splitlines()
    assert "py_cli addon-start --name=wiki --no-keycloak" in calls
    assert calls.index("py_cli addon-start --name=wiki --no-keycloak") < calls.index(
        "compose-up wiki"
    )
    # The step that creates the clients comes after the core's `up`, then the steps that
    # need the realm in order and the chat role of papaia-replay; papaia-ctl's own audit rows
    # go to papaia-audit last.
    assert calls[-5:] == ["py_cli keycloak-role-sync", "py_cli audit-token-keys --when-audit",
                          "py_cli agentgateway-ui-keys", "py_cli replay-chat-sync",
                          "py_cli audit-deliver --wait=60 --quiet"]  # fmt: skip


def _start(tmp_path, args: str) -> list[str]:
    harness = _HARNESS.replace("@CONFIG@", tmp_path.as_posix())
    harness = harness.replace("@LIFECYCLE@", LIFECYCLE.as_posix())
    harness = harness.replace(
        "cmd_start --addons\n", f"_require_profiles_resolve() {{ :; }}\ncmd_start {args}\n"
    )
    assert BASH is not None
    result = subprocess.run(
        [BASH, "-c", harness], capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.splitlines()


@pytest.mark.skipif(BASH is None, reason="bash is not available")
def test_start_without_a_switch_starts_the_active_addons_too(tmp_path):
    # BE-03: `start` without a switch brings up the core and every chosen module.
    calls = _start(tmp_path, "")
    assert "compose-up wiki" in calls
    assert "py_cli addon-start --name=wiki --no-keycloak" in calls


@pytest.mark.skipif(BASH is None, reason="bash is not available")
def test_start_no_addons_and_a_profile_subset_leave_the_addons_alone(tmp_path):
    assert "compose-up wiki" not in _start(tmp_path, "--no-addons")
    assert "compose-up wiki" not in _start(tmp_path, "--profiles=keycloak")
    assert "compose-up wiki" in _start(tmp_path, "--profiles=keycloak --addons")

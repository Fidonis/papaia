"""One add-on that fails does not keep the core down (`papaia-ctl start`).

`start` brings the add-ons up before the core's own `up`, so that their networks exist for
the core's overrides. An add-on that cannot be prepared (`addon-start`) or does not come
up is named and left out; the other add-ons and the core still start, every step after
`up` still runs, and `start` ends with exit 3 naming the add-ons. The same holds for a
distributed installation (lib/cluster.py). The steps are stubs that record their calls.

The core's overrides that join an add-on's network are chosen before the add-ons start,
counting the network of every active add-on as present. An add-on that then fails has
created no network, so its overrides are left out of the core's `up` again: before, `up`
failed for the whole core ("network ... declared as external, but could not be found").
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from lib import cluster

REPO = Path(__file__).resolve().parents[2]
LIFECYCLE = REPO / "tools" / "lib" / "sh" / "lifecycle.sh"
BASH = shutil.which("bash")

_HARNESS = """
set -euo pipefail
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@CONFIG@/repo"
COMPOSE_FILE="@CONFIG@/repo/src/docker-compose.yml"
error() { echo "ERROR: $*" >&2; }
warn() { :; }
info() { :; }
success() { echo "SUCCESS: $*"; }
usage() { :; }
source "@LIFECYCLE@"
_require_setup_done() { :; }
_topology_mode() { echo single; }
_require_no_node() { :; }
_require_profiles_resolve() { :; }
_stopped_containers_go_stale() { return 1; }
_pull_quietly() { return 1; }
_verify_images() { :; }
_localai_native_start() { :; }
_addon_path() { echo "/addons/$1"; }
_addon_compose_up() {
    echo "compose-up $1"
    case " ${FAIL_UP:-} " in *" $1 "*) return 1 ;; esac
}
_addon_image_list() { :; }
docker() {
    if [ "$1 $2" = "network inspect" ]; then
        case " ${NETS:-} " in *" $3 "*) return 0 ;; esac
        return 1
    fi
    case " $* " in *" up "*) echo "docker-up"; echo "docker-up-args $*" ;; esac
}
py_cli() {
    # Read as lists of network names: nothing else on stdout.
    case "$1" in
        addon-networks) printf '%s\\n' ${ADDON_NETS:-}; return 0 ;;
        override-external-nets)
            case "$2" in *docker-compose.papaia-flow.override.yml) echo papaia-flow-net ;; esac
            return 0 ;;
    esac
    echo "py_cli $*"
    case "$1" in
        active-addons) printf '%s\\n' ${ADDONS:-} ;;
        addon-start)
            case " ${FAIL_PREPARE:-} " in *" ${2#--name=} "*) return 1 ;; esac ;;
        keycloak-role-sync) [ -z "${FAIL_ROLES:-}" ] || return 1 ;;
    esac
    return 0
}
cmd_start @ARGS@
"""


def _start(tmp_path: Path, args: str = "", **env_vars: str) -> subprocess.CompletedProcess:
    harness = (
        _HARNESS.replace("@CONFIG@", tmp_path.as_posix())
        .replace("@LIFECYCLE@", LIFECYCLE.as_posix())
        .replace("@ARGS@", args)
    )
    env = {k: v for k, v in os.environ.items()
           if k not in ("ADDONS", "FAIL_UP", "FAIL_PREPARE", "FAIL_ROLES", "COMPOSE_PROFILES",
                        "ADDON_NETS", "NETS")}
    env.update(env_vars)
    assert BASH is not None
    return subprocess.run([BASH, "-c", harness], capture_output=True, text=True, timeout=30,
                          check=False, env=env)  # fmt: skip


needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")


@needs_bash
def test_every_add_on_and_the_core_start_when_nothing_fails(tmp_path):
    result = _start(tmp_path, ADDONS="papaia-data papaia-studio")
    assert result.returncode == 0, result.stderr
    calls = result.stdout.splitlines()
    assert calls.index("compose-up papaia-data") < calls.index("docker-up")
    assert "compose-up papaia-studio" in calls
    assert "SUCCESS: start complete." in calls


@needs_bash
def test_an_add_on_that_does_not_come_up_leaves_the_core_starting(tmp_path):
    result = _start(tmp_path, ADDONS="papaia-data papaia-studio papaia-flow",
                    FAIL_UP="papaia-studio")  # fmt: skip

    assert result.returncode == 3
    calls = result.stdout.splitlines()
    # The add-on after the failed one and the core still start, and so do the steps after up.
    assert "compose-up papaia-flow" in calls
    assert calls.index("compose-up papaia-flow") < calls.index("docker-up")
    assert "py_cli keycloak-role-sync" in calls
    assert "SUCCESS: start complete." not in calls
    assert "Add-on papaia-studio did not start; the core starts without it." in result.stderr
    assert "Add-on(s) not started: papaia-studio." in result.stderr
    assert "papaia-ctl addon start <name>" in result.stderr


@needs_bash
def test_an_add_on_that_cannot_be_prepared_is_left_out(tmp_path):
    result = _start(tmp_path, ADDONS="papaia-data papaia-studio papaia-flow",
                    FAIL_PREPARE="papaia-data", FAIL_UP="papaia-flow")  # fmt: skip

    assert result.returncode == 3
    calls = result.stdout.splitlines()
    assert "compose-up papaia-data" not in calls  # never brought up half-prepared
    assert "compose-up papaia-studio" in calls and "docker-up" in calls
    assert "Add-on papaia-data could not be prepared" in result.stderr
    assert "Add-on(s) not started: papaia-data papaia-flow." in result.stderr


@needs_bash
def test_a_failed_add_on_is_named_with_the_other_failed_steps(tmp_path):
    result = _start(tmp_path, ADDONS="papaia-studio", FAIL_UP="papaia-studio", FAIL_ROLES="1")
    assert result.returncode == 3
    assert "Keycloak role sync failed" in result.stderr
    assert "Add-on(s) not started: papaia-studio." in result.stderr
    assert "start did not complete" in result.stderr


@needs_bash
def test_without_add_ons_nothing_changes(tmp_path):
    result = _start(tmp_path, "--no-addons", ADDONS="papaia-studio", FAIL_UP="papaia-studio")
    assert result.returncode == 0, result.stderr
    assert not any(c.startswith("compose-up") for c in result.stdout.splitlines())


# ── the core's overrides that join an add-on network ──────────────────────


def _flow_override(tmp_path: Path) -> Path:
    """The override that attaches core services to papaia-flow's network (external)."""
    folder = tmp_path / "overrides"
    folder.mkdir()
    (folder / "docker-compose.ssl-cert.override.yml").write_text("services: {}\n", "utf-8")
    path = folder / "docker-compose.papaia-flow.override.yml"
    path.write_text("networks: {papaia-flow-net: {external: true}}\n", encoding="utf-8")
    return path


def _core_up_files(result: subprocess.CompletedProcess) -> list[str]:
    line = next(c for c in result.stdout.splitlines() if c.startswith("docker-up-args "))
    words = line.split()
    return [words[i + 1] for i, w in enumerate(words) if w == "-f"]


@needs_bash
def test_the_core_joins_the_network_of_an_add_on_that_started(tmp_path):
    override = _flow_override(tmp_path)
    result = _start(tmp_path, ADDONS="papaia-data papaia-flow", ADDON_NETS="papaia-flow-net",
                    NETS="papaia-flow-net")  # fmt: skip
    assert result.returncode == 0, result.stderr
    assert override.as_posix() in _core_up_files(result)


@needs_bash
def test_an_add_on_that_did_not_start_leaves_its_network_join_out_of_the_core(tmp_path):
    override = _flow_override(tmp_path)
    result = _start(tmp_path, ADDONS="papaia-data papaia-flow", ADDON_NETS="papaia-flow-net",
                    FAIL_UP="papaia-flow")  # fmt: skip

    assert result.returncode == 3
    files = _core_up_files(result)
    assert override.as_posix() not in files
    assert (tmp_path / "overrides" / "docker-compose.ssl-cert.override.yml").as_posix() in files
    assert "Add-on(s) not started: papaia-flow." in result.stderr


@needs_bash
def test_an_add_on_that_could_not_be_prepared_leaves_its_network_join_out(tmp_path):
    override = _flow_override(tmp_path)
    result = _start(tmp_path, ADDONS="papaia-flow", ADDON_NETS="papaia-flow-net",
                    FAIL_PREPARE="papaia-flow")  # fmt: skip

    assert result.returncode == 3
    assert override.as_posix() not in _core_up_files(result)


# ── a distributed installation ────────────────────────────────────────────


class _Cluster:
    """What cluster.start reads of a cluster, with the node calls recorded."""

    def __init__(self, tmp_path: Path, failing: set[str]) -> None:
        self.config_dir = tmp_path
        self.repo_root = tmp_path
        self.active = {"nginx", "keycloak"}
        self.failing = failing
        self.calls: list[tuple[str, tuple[str, ...]]] = []


def _cluster_start(monkeypatch, tmp_path, failing: set[str], roles_fail: bool = False):
    fake = _Cluster(tmp_path, failing)

    def run(cl, name, argv):
        fake.calls.append((name, tuple(argv)))
        if argv[0] == "compose-up" and argv[1].removeprefix("addon:") in fake.failing:
            return 1
        if argv[:2] == ["hook", "keycloak-role-sync"] and roles_fail:
            return 1
        return 0

    monkeypatch.setattr(cluster, "_nodes", lambda cl, node: ["n1", "n2"])
    monkeypatch.setattr(cluster, "push", lambda cl, names: None)
    monkeypatch.setattr(cluster, "_run", run)
    monkeypatch.setattr(cluster.nodes, "gateway_outdated", lambda *a: False)
    monkeypatch.setattr(cluster, "addons_by_node",
                        lambda cl: {"n1": ["papaia-data", "papaia-studio"], "n2": ["papaia-flow"]})
    monkeypatch.setattr(cluster, "_groups",
                        lambda cl, names, profiles, reverse: [(0, "n1", ["keycloak"]),
                                                              (0, "n2", ["nginx"])])
    monkeypatch.setattr(cluster.envtree, "load_config_dir_tree", lambda *a: {"": {}})
    monkeypatch.setattr(cluster.stack_network, "join", lambda network: (True, ""))

    class _Topology:
        @staticmethod
        def node_of(service):
            return {"keycloak": "n1", "nginx": "n2"}[service]

    fake.topology = _Topology()
    return fake, cluster.start(fake, addons=True)  # type: ignore[arg-type]


def test_a_distributed_start_goes_on_after_a_failed_add_on(monkeypatch, tmp_path, capsys):
    fake, code = _cluster_start(monkeypatch, tmp_path, {"papaia-data"})

    assert code == 3
    started = [argv for _, argv in fake.calls if argv[0] == "compose-up"]
    assert ("compose-up", "addon:papaia-studio") in started
    assert ("compose-up", "addon:papaia-flow") in started
    assert ("compose-up", "keycloak") in started and ("compose-up", "nginx") in started
    assert ("n1", ("hook", "keycloak-role-sync")) in fake.calls
    err = capsys.readouterr().err
    assert "add-on papaia-data did not start on node 'n1' (exit 1)" in err
    assert "add-on(s) not started: papaia-data." in err


def test_a_distributed_start_without_failures_ends_with_0(monkeypatch, tmp_path, capsys):
    _, code = _cluster_start(monkeypatch, tmp_path, set())
    assert code == 0
    assert capsys.readouterr().err == ""


def test_a_distributed_start_names_the_role_sync_and_the_add_ons(monkeypatch, tmp_path, capsys):
    _, code = _cluster_start(monkeypatch, tmp_path, {"papaia-flow"}, roles_fail=True)
    assert code == 3
    err = capsys.readouterr().err
    assert "the role sync failed" in err and "add-on(s) not started: papaia-flow." in err

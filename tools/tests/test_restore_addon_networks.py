"""The network of an add-on installed after the restore point was taken, in `papaia-ctl
restore`: the `down` of the add-on leaves it while the core is attached to it, and the
restored deployment.yaml no longer names the add-on. With PAPAIA_SUBNET_POOL the start then
refused over it as a network of another stack.

The bash harness is the one of test_restore_journal_cli. Docker's networks and the containers
on them are two files here: `down` removes what Compose removes. Whether the start refuses is
asked of the real check (lib/subnet_pool.py), with the configuration the restore left.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

from lib import subnet_pool
from tests.test_restore_journal_cli import BASH, TAR, _backup, _index, _run, _stack

pytestmark = pytest.mark.skipif(BASH is None or TAR is None, reason="bash or tar missing")

POOL = "10.232.0.0/16"
DATA_NET = "papaia-data-net"
# id, name, Compose project, range
NETWORKS = (
    ("n1", "papaia_default", "papaia", "10.232.0.0/24"),
    ("n2", "flow-net", "flow", "10.232.19.0/24"),
    ("n3", DATA_NET, "papaia-data", "10.232.20.0/24"),
    ("n4", "papaia-data-lab-net", "papaia-data-lab", "10.99.0.0/24"),
)
# container, Compose project, network id
CONTAINERS = (
    ("papaia-gateway-1", "papaia", "n1"),
    ("papaia-gateway-1", "papaia", "n2"),
    ("papaia-gateway-1", "papaia", "n3"),
    ("flow-app-1", "flow", "n2"),
    ("papaia-data-app-1", "papaia-data", "n3"),
)

# `docker network` and `docker ps` on the two files, the rest as in the harness. The label
# filter of `network ls` is not applied, so the caller has to look at the label itself.
_DOCKER = r"""
eval "_harness_$(declare -f docker)"
_down() {  # the containers of the projects "$@", then their networks that nothing is on
    local project id name owner range
    for project in "$@"; do
        awk -F'\t' -v p="$project" '$2 != p' "@CONTAINERS@" > "@CONTAINERS@.new"
        mv "@CONTAINERS@.new" "@CONTAINERS@"
        while IFS=$'\t' read -r id name owner range; do
            [ "$owner" != "$project" ] || docker network rm "$id" 2> /dev/null || true
        done < <(cat "@NETWORKS@")
    done
}
docker() {
    local want
    case "$1 ${2:-}" in
        "network ls")
            [ ! -e "@SILENT@" ] || return 1
            awk -F'\t' -v OFS='\t' '{ print $3, $1, $2 }' "@NETWORKS@" ;;
        "network inspect")
            awk -F'\t' -v n="$5" '$3 == n { printf "%s ", $1 }' "@CONTAINERS@"; echo ;;
        "network rm")
            echo "network-rm $3" >> "@LOG@"
            ! awk -F'\t' '{ print $3 }' "@CONTAINERS@" | grep -qx -- "$3" || return 1
            awk -F'\t' -v n="$3" '$1 != n' "@NETWORKS@" > "@NETWORKS@.new"
            mv "@NETWORKS@.new" "@NETWORKS@" ;;
        "network "*) echo "docker $*" >> "@LOG@" ;;
        "ps --all")
            case "$4" in
                network=*) awk -F'\t' -v n="${4#network=}" '$3 == n { print $1 }' "@CONTAINERS@"
                           cat "@STOPPED@" ;;
                *) want="${4##*=}"
                   awk -F'\t' -v OFS='\t' -v p="$want" '$2 == p { print $2, $1, $1 }' \
                       "@CONTAINERS@" ;;
            esac ;;
        "compose "*)
            echo "docker $*" >> "@LOG@"
            _down papaia ;;
        *) _harness_docker "$@" ;;
    esac
}
_addon_compose_all() { echo "compose-all $*" >> "@LOG@"; _down flow papaia-data; }
cmd_start() { echo "start $*" >> "@LOG@"; _post_restore_before_modules; }
"""


@pytest.fixture
def host(tmp_path: Path) -> dict:
    """A restore point with the add-on flow; papaia-data was installed after it."""
    stack = _stack(tmp_path)
    with (stack["config"] / ".env").open("a", encoding="utf-8") as env:
        env.write(f"{subnet_pool.POOL_KEY}={POOL}\n")
    _backup(tmp_path, stack)
    addon = stack["addons"] / "papaia-data"
    addon.mkdir()
    (addon / "docker-compose.yml").write_text(
        "services:\n  app:\n    image: stub\n    networks: [own]\n"
        f"networks:\n  own:\n    name: {DATA_NET}\n", encoding="utf-8")
    (addon / "papaia-app.yaml").write_text("name: papaia-data\n", encoding="utf-8")
    stack["networks"] = tmp_path / "networks.tsv"
    stack["containers"] = tmp_path / "containers.tsv"
    stack["stopped"] = tmp_path / "stopped.txt"
    stack["silent"] = tmp_path / "docker-is-silent"
    for name, rows in (("networks", NETWORKS), ("containers", CONTAINERS)):
        stack[name].write_text("".join("\t".join(row) + "\n" for row in rows), encoding="utf-8")
    stack["stopped"].write_text("", encoding="utf-8")
    _register(stack, active=True)
    return stack


def _register(stack: dict, *, active: bool) -> None:
    path = stack["config"] / "deployment.yaml"
    deployed = yaml.safe_load(path.read_text(encoding="utf-8"))
    deployed["addons"] = [a for a in deployed["addons"] if a["name"] != "papaia-data"] + [
        {"name": "papaia-data", "path": str(stack["addons"] / "papaia-data"), "active": active}]
    path.write_text(yaml.safe_dump(deployed), encoding="utf-8")


def _restore(tmp_path: Path, stack: dict, flags: str = "", docker: str = _DOCKER) -> tuple:
    body = docker.replace("@LOG@", (tmp_path / "calls.log").as_posix())
    for name in ("networks", "containers", "stopped", "silent"):
        body = body.replace(f"@{name.upper()}@", stack[name].as_posix())
    return _run(tmp_path, stack, body + f'cmd_restore -y --backup-dir="{stack["target"]}"'
                                        f' --identity="{stack["key"]}" {flags}')


def _rows(stack: dict) -> list[list[str]]:
    text = stack["networks"].read_text(encoding="utf-8")
    return [line.split("\t") for line in text.splitlines()]


def _names(stack: dict) -> list[str]:
    return [row[1] for row in _rows(stack)]


def _refusals(stack: dict) -> list[str]:
    """What the start refuses over, with Docker's networks as they are now."""
    def runner(argv: list[str], _timeout: int) -> subprocess.CompletedProcess:
        rows = [row[1:] if argv[2] == "inspect" else row[1:2] for row in _rows(stack)]
        out = "\n".join("\t".join(row) for row in rows)
        return subprocess.CompletedProcess(argv, 0, out, "")

    return subnet_pool.start_problems(stack["config"], stack["repo"], runner)


@pytest.mark.parametrize("active", [True, False], ids=["installed", "removed"])
def test_the_network_of_an_add_on_the_point_does_not_hold_goes(tmp_path, host, active):
    """Also after `addon remove`, which keeps the entry in deployment.yaml as inactive."""
    _register(host, active=active)
    assert _refusals(host) == []  # as long as the add-on is registered

    done, calls = _restore(tmp_path, host)

    assert done.returncode == 0, done.stdout + done.stderr
    assert "papaia-data" not in (host["config"] / "deployment.yaml").read_text(encoding="utf-8")
    assert _refusals(host) == []
    assert DATA_NET not in _names(host)
    # Once the core is down, and before the restored files forget the add-on.
    last = len(calls) - 1 - _index(calls[::-1], "network-rm n3")
    assert _index(calls, "docker compose") < last < _index(calls, "names-restore-stash")
    assert f"Removed network {DATA_NET} of project papaia-data." in done.stdout
    assert "a network of them stays" not in done.stderr


def test_other_networks_stay(tmp_path, host):
    """The one of the add-on the point holds is used again; the last one is another stack's."""
    done, calls = _restore(tmp_path, host)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _names(host) == ["flow-net", "papaia-data-lab-net"]
    assert _refusals(host) == []
    assert "network-rm n4" not in calls
    # Only its own `down` tried, while the core was on it.
    assert calls.count("network-rm n2") == 1


@pytest.mark.parametrize("state", ["running", "stopped"])
def test_a_network_in_use_stays_and_is_named(tmp_path, host, state):
    if state == "running":
        with host["containers"].open("a", encoding="utf-8") as rows:
            rows.write("report-1\treports\tn3\n")
    else:
        host["stopped"].write_text("report-1\n", encoding="utf-8")

    done, calls = _restore(tmp_path, host)

    assert done.returncode == 0, done.stdout + done.stderr
    assert DATA_NET in _names(host)
    assert not any("disconnect" in call for call in calls)
    said = (f"{DATA_NET} of add-on papaia-data, used by report-1: remove these containers or "
            f"take them off it (docker network disconnect {DATA_NET} <container>), then: "
            f"docker network rm {DATA_NET}")
    assert done.stderr.count(said) == 2  # after the teardown and right before the start
    assert "run 'papaia-ctl start --addons'" in done.stderr
    assert [text for text in _refusals(host) if DATA_NET in text]


def test_a_project_that_still_has_containers_keeps_its_network(tmp_path, host):
    """They may be on another network: the project may be somebody else's by now."""
    host["networks"].write_text(
        host["networks"].read_text(encoding="utf-8") + "n5\tspare\tpapaia-data\t10.98.0.0/24\n",
        encoding="utf-8")
    _register(host, active=False)
    done, calls = _restore(tmp_path, host, docker=_DOCKER + "_down() { :; }\n")
    assert done.returncode == 0, done.stdout + done.stderr
    assert not any(call.startswith("network-rm") for call in calls)
    assert "spare of add-on papaia-data, used by papaia-data-app-1:" in done.stderr


def test_the_restore_goes_on_when_docker_does_not_list(tmp_path, host):
    host["silent"].touch()
    done, _calls = _restore(tmp_path, host)
    assert done.returncode == 0, done.stdout + done.stderr
    assert DATA_NET in _names(host)
    assert ("Docker did not list the networks and containers of add-on papaia-data; see: docker "
            "network ls --filter label=com.docker.compose.project=papaia-data") in done.stderr


def test_the_restore_goes_on_when_the_add_ons_cannot_be_told(tmp_path, host):
    """The configuration of another project than the one the point was taken of."""
    env = host["config"] / ".env"
    env.write_text(env.read_text(encoding="utf-8").replace("=papaia\n", "=other\n"), "utf-8")
    done, _calls = _restore(tmp_path, host)
    assert done.returncode == 0, done.stdout + done.stderr
    assert DATA_NET in _names(host)
    assert "Which add-ons the restore point does not hold cannot be told" in done.stderr


@pytest.mark.parametrize("flags", ["--only=addon:flow", "--no-restart"])
def test_a_restore_that_leaves_the_add_on_running_touches_no_network(tmp_path, host, flags):
    done, calls = _restore(tmp_path, host, flags)
    assert done.returncode == 0, done.stdout + done.stderr
    assert not any(call.startswith("network-rm") for call in calls)
    assert DATA_NET in _names(host)

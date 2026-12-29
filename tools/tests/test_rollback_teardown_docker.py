"""The teardown of `papaia-ctl rollback` with real containers (`_rollback_teardown` in
lib/sh/upgrade.sh, with the real `stop`).

A small installation of the newer release runs: a service the older release has as well
(`kept`), one only the newer one has (`added`, on the network of an add-on), one of a profile
that is switched off now (`off`), and an add-on. After the teardown no container and no
network of the installation is left, its volumes are, another project on the host runs on, and
the compose file of the older release starts. The volume only the newer release has is then
found and deleted, the others stay.

The restore point does not hold the add-on, and its network lies in the address pool of the
installation. That is what the start of the older release refuses over (lib/subnet_pool.py):
the same check finds the network before the teardown and nothing after it, also when the
add-on was stopped before and only its network was left.

Needs Docker; skipped without it. The names and the address range can be set with
PAPAIA_ROLLBACK_TEST_PROJECT and PAPAIA_ROLLBACK_TEST_SUBNET.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import sys
from pathlib import Path

import live_names
import pytest
import yaml

from lib import subnet_pool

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
    # The restore point is not part of this test; src/.env is there. The volumes are sorted by
    # the real code, with a point that holds none.
    if [ "$1 ${2:-}" = "upgrade-stage rollback-volumes" ]; then
        PYTHONPATH="@TOOLS@" "@PYTHON@" "@SORT@" "@PROJECT@" "@ROOT@" "@OLDER@"
        return
    fi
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
found="$(_rollback_new_volumes "@PROJECT@" v1.0.0 R0)"
echo "found: $(tr '\t\n' ': ' <<< "$found")"
# In use first: it stays, and nothing stops.
docker run --detach --name "@PROJECT@-holder" --volume "@PROJECT@_added:/data" "@IMAGE@" \
    sleep 600 > /dev/null
_rollback_drop_volumes "@PROJECT@" "@PROJECT@_added"
docker volume inspect "@PROJECT@_added" > /dev/null && echo "in use: kept"
docker rm --force "@PROJECT@-holder" > /dev/null
# The second one is not of this project.
_rollback_drop_volumes "@PROJECT@" "@PROJECT@_added" "@OTHER@_data"
echo "volumes passed"
"""

_SORT = """
import sys
from pathlib import Path
from lib import rollback_scope as rs
project, root, older = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
found = rs.new_volumes(sys.stdin.read(), project, {}, root,
                       rs.declared_volumes(lambda name: older.read_bytes()))
for kind, names in (("DROP", found.drop), ("KEEP", found.keep)):
    for name in names:
        print(kind, name, sep="\\t")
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


def _refused_over(pool: ipaddress.IPv4Network) -> list[str]:
    """The networks the start of the older release refuses over, once the configuration of the
    restore point is back: without the add-on, only the project of the core is its own."""
    networks = subnet_pool.host_networks()
    assert networks is not None
    _outside, foreign = subnet_pool.review(pool, networks, {PROJECT, OTHER})
    return [net["name"] for net in foreign]


@pytest.mark.parametrize("addon_runs", [True, False], ids=["running", "network-only"])
def test_nothing_the_older_release_does_not_know_is_left(tmp_path: Path, addon_runs: bool):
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
        "services": {**older["services"],
                     "added": _service("main", "shared", volumes=["added:/data"]),
                     "off": _service("main", profiles=["extra"])},
        "networks": {**older["networks"], "shared": {"name": shared, "external": True}},
        "volumes": {**older["volumes"], "added": {}},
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
        "services": {"other": _service("main", volumes=["data:/data"])},
        "networks": {"main": network(other_net)}, "volumes": {"data": {}}})
    sort = tmp_path / "sort.py"
    sort.write_text(_SORT, encoding="utf-8")
    harness = tmp_path / "harness.sh"
    text = _HARNESS
    for key, value in {"CONFIG": config, "ROOT": repo, "PYTHON": sys.executable, "SH": SH,
                       "TOOLS": TOOLS, "PROJECT": PROJECT, "ADDON": ADDON, "OTHER": OTHER,
                       "IMAGE": IMAGE, "SORT": sort, "OLDER": older_file}.items():
        text = text.replace(f"@{key}@", str(value))
    harness.write_text(text, encoding="utf-8")

    root_env = str(repo / "src" / ".env")
    core = ("compose", "-p", PROJECT, "--env-file", root_env)
    try:
        _docker("compose", "-p", ADDON, "-f", str(addon_file), "up", "-d")
        _docker("compose", "-p", OTHER, "-f", str(other_file), "up", "-d")
        # The profile was on when the service started and is off in the env file now.
        _docker(*core, "-f", str(compose), "up", "-d", env={"COMPOSE_PROFILES": "extra"})
        assert _containers(PROJECT) == ["added", "kept", "off"]
        if not addon_runs:
            _docker("rm", "--force", f"{ADDON}-probe-1")
        assert _containers(ADDON) == (["probe"] if addon_runs else [])
        assert _refused_over(SUBNET) == [shared]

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
        # Every volume was still there after the teardown; only the new one is sorted out.
        assert f"found: DROP:{PROJECT}_added" in done.stdout, out
        assert "in use: kept" in done.stdout, out
        assert f"docker volume rm {PROJECT}_added" in done.stderr, out
        assert f"Deleted volume {PROJECT}_added." in done.stdout, out
        assert f"Volume {OTHER}_data was not deleted" in done.stderr, out
        volumes = _docker("volume", "ls", "--format", "{{.Name}}").split()
        assert f"{PROJECT}_added" not in volumes
        assert {f"{PROJECT}_data", f"{OTHER}_data"} <= set(volumes)
        assert _refused_over(SUBNET) == []
        assert _containers(OTHER) == ["other"] and len(_networks(OTHER)) == 1

        _docker(*core, "-f", str(older_file), "up", "-d")
        assert _containers(PROJECT) == ["kept"]
    finally:
        _docker("rm", "--force", f"{PROJECT}-holder", check=False)
        for project, file in ((PROJECT, compose), (ADDON, addon_file), (OTHER, other_file)):
            _docker("compose", "-p", project, "-f", str(file), "down", "-v", "--remove-orphans",
                    check=False, env={"COMPOSE_PROFILES": "extra"})

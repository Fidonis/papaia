"""The realm sync's commands bring the core services onto the add-on networks again.

A pairing confirmed after `addon start` (`papaia-me -> mcp-paperless`) takes effect at the
next realm sync; its service (me-web) has to join the add-on's network then, not at the next
`addon start`. And a core service recreated without the core's override files (a
`docker compose up -d <service>` by hand) has lost the add-on networks. So
`papaia-ctl keycloak-role-sync` and `papaia-ctl realm-sync` write the add-ons' core overrides
again (`addon-core-joins`, tests/test_pairing_networks.py) and bring the running services
those name, before or after, up with every usable core override: Compose recreates the
ones whose networks differ. `addon start` does not do it twice.

The harness is the one of tests/test_addon_start_core.py: py_cli and docker are functions
that log their arguments.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_addon_start_core import (
    _HARNESS,
    ATTACHES,
    DOCS_OVERRIDE,
    _checks,
    _core_ups,
    _override,
)
from tests.test_addon_start_egress import ADDON_SH, BASH, LIFECYCLE_SH, TOOLS

_JOINS = """        addon-core-joins) log py_cli "$1"; cat "@JOINS@"; return @JOINS_RC@ ;;
        realm-sync) log py_cli "$@"; return @SYNC_RC@ ;;
        topology-node-of) log py_cli "$1"; return @NODE_OF_RC@ ;;
        keycloak-role-sync) log py_cli "$1"; return @SYNC_RC@ ;;
"""
_SYNC_LINE = '        keycloak-role-sync) log py_cli "$1"; return @SYNC_RC@ ;;\n'


def _run(
    tmp_path: Path,
    command: str,
    *,
    joins: str = "papaia-work-bff\nnginx-proxy-manager\nme-web\nlibrechat\n",
    joins_rc: int = 0,
    running: str = "papaia-work-bff nginx-proxy-manager me-web",
    existing: str = "papaia-docs-net",
    mode: str = "single",
    verify_rc: int = 0,
    up_rc: int = 0,
    sync_rc: int = 0,
    node_of_rc: int = 0,
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    if BASH is None:
        pytest.skip("bash is not available")
    assert _HARNESS.count(_SYNC_LINE) == 1
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    _override(config, DOCS_OVERRIDE, ATTACHES, ["papaia-docs-net"])
    joins_file = tmp_path / "joins.txt"
    joins_file.write_text(joins, encoding="utf-8")
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    addon = tmp_path / "addons" / "docs"
    addon.mkdir(parents=True, exist_ok=True)
    (addon / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    harness = (
        _HARNESS.replace(_SYNC_LINE, _JOINS)
        .replace("@JOINS@", joins_file.as_posix())
        .replace("@JOINS_RC@", str(joins_rc))
        .replace("@CONFIG@", config.as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@ADDON_PATH@", addon.as_posix())
        .replace("@TOOLS@", TOOLS.as_posix())
        .replace("@PYTHON@", Path(sys.executable).as_posix())
        .replace("@MODE@", mode)
        .replace("@EXISTING@", existing)
        .replace("@CORE_RUNNING@", "1")
        .replace("@RUNNING@", running)
        .replace("@VERIFY_RC@", str(verify_rc))
        .replace("@UP_RC@", str(up_rc))
        .replace("@NPM_RC@", "0")
        .replace("@SYNC_RC@", str(sync_rc))
        .replace("@NODE_OF_RC@", str(node_of_rc))
        .replace("@LOG@", log.as_posix())
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@LIFECYCLE@", LIFECYCLE_SH.as_posix())
    )
    done = subprocess.run(
        [BASH, "-c", f"{harness}\n{command}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return done, [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def _joins(calls: list[str]) -> list[str]:
    return [c for c in calls if c == "py_cli|addon-core-joins|"]


@pytest.mark.parametrize("command", ["cmd_keycloak_role_sync", "cmd_realm_sync"])
def test_the_running_services_of_the_overrides_are_brought_up_after_the_sync(
    tmp_path, command
):
    done, calls = _run(tmp_path, command)

    assert done.returncode == 0, done.stderr
    override = tmp_path / "config" / "overrides" / DOCS_OVERRIDE
    # librechat is named but does not run: naming it to `up` would start it.
    assert _core_ups(calls) == [
        f"compose|-f|{tmp_path}/src/docker-compose.yml|-f|{override}|"
        f"--env-file|{tmp_path}/src/.env|up|-d|--no-deps|papaia-work-bff|nginx-proxy-manager|"
        "me-web|work-web|"
    ]
    sync = next(i for i, c in enumerate(calls) if c.startswith(("py_cli|keycloak-role-sync",
                                                                 "py_cli|realm-sync")))
    assert sync < calls.index("py_cli|addon-core-joins|") < calls.index(_core_ups(calls)[0])
    assert (
        "Bringing papaia-work-bff nginx-proxy-manager me-web work-web onto the networks"
        in done.stdout
    )


def test_the_images_are_checked_before_the_services_are_recreated(tmp_path):
    done, calls = _run(tmp_path, "cmd_keycloak_role_sync")

    assert done.returncode == 0, done.stderr
    (check,) = _checks(calls)
    assert "|--command=start|" in check and "|--insecure-images|" not in check
    assert calls.index(check) < calls.index(_core_ups(calls)[0])


def test_images_that_fail_the_check_are_not_started(tmp_path):
    done, calls = _run(tmp_path, "cmd_keycloak_role_sync", verify_rc=2)

    assert done.returncode == 0, done.stderr
    assert _core_ups(calls) == []
    assert "did not pass the check" in done.stderr


def test_a_failed_sync_still_rejoins_and_keeps_its_status(tmp_path):
    done, calls = _run(tmp_path, "cmd_keycloak_role_sync", sync_rc=1)

    assert done.returncode == 1
    assert len(_core_ups(calls)) == 1


def test_a_failed_recreate_is_a_warning(tmp_path):
    done, calls = _run(tmp_path, "cmd_keycloak_role_sync", up_rc=1)

    assert done.returncode == 0, done.stderr
    assert "run 'papaia-ctl start'" in done.stderr


def test_overrides_that_cannot_be_written_leave_the_services_alone(tmp_path):
    done, calls = _run(tmp_path, "cmd_keycloak_role_sync", joins="", joins_rc=1)

    assert done.returncode == 0, done.stderr
    assert _core_ups(calls) == []
    assert "'papaia-ctl start' does it" in done.stderr


def test_nothing_named_nothing_recreated(tmp_path):
    done, calls = _run(tmp_path, "cmd_keycloak_role_sync", joins="")

    assert done.returncode == 0, done.stderr
    assert _core_ups(calls) == [] and _checks(calls) == []


def test_an_override_whose_network_is_missing_is_left_out(tmp_path):
    # The add-on is stopped: its services come up without its networks, as with `start`.
    done, calls = _run(tmp_path, "cmd_keycloak_role_sync", existing="")

    assert done.returncode == 0, done.stderr
    (up,) = _core_ups(calls)
    assert DOCS_OVERRIDE not in up


def test_a_check_only_realm_sync_changes_nothing(tmp_path):
    done, calls = _run(tmp_path, "cmd_realm_sync --check")

    assert done.returncode == 0, done.stderr
    assert _joins(calls) == [] and _core_ups(calls) == []


def test_a_distributed_installation_is_left_to_the_next_start(tmp_path):
    done, calls = _run(tmp_path, "cmd_keycloak_role_sync", mode="distributed")

    assert _joins(calls) == [] and _core_ups(calls) == []


def test_an_unreadable_topology_is_an_error_and_no_skipped_step(tmp_path):
    done, calls = _run(
        tmp_path, "cmd_keycloak_role_sync", mode="distributed", node_of_rc=3
    )

    assert "py_cli|topology-node-of|" in calls
    assert done.returncode == 3
    assert "skipped" not in done.stdout + done.stderr


def test_a_distributed_installation_without_keycloak_skips_the_step(tmp_path):
    done, _ = _run(tmp_path, "cmd_keycloak_role_sync", mode="distributed")

    assert done.returncode == 0, done.stderr
    assert "skipped" in done.stdout + done.stderr


def test_addon_start_does_not_bring_the_services_up_twice(tmp_path):
    done, calls = _run(tmp_path, "cmd_addon_start docs")

    assert done.returncode == 0, done.stderr
    assert _joins(calls) == []
    assert len(_core_ups(calls)) == 1

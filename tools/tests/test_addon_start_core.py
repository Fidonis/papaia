"""`papaia-ctl addon start <addon>` connects the add-on to a running core at once.

Before, an add-on that serves a tool server for the workplace or has a host name of its own
ran after `addon start` but could not be used until the next `papaia-ctl start`: the core
services its override attaches had not joined its networks, the proxy had no host for it,
and the realm had none of its clients, `aud-*` scopes and pairings. On one host with the
core running, `addon start` now recreates the running core services the add-on's override
attaches (after the image check `start` runs), then runs npm-provision and
keycloak-role-sync. A failed step is reported, not fatal. With the core down, or in a
distributed installation, the next `start` does it.

py_cli and docker are replaced by functions, as in test_addon_start_egress.py: docker logs
its arguments, answers `network inspect` for the networks that exist and `compose ps` for
the services that run; py_cli answers `override-external-nets` from a `<override>.nets`
file and `override-services` with the real command, and logs the image check and the two
provisioning steps.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from lib import gen_override
from tests.test_addon_start_egress import ADDON_SH, BASH, LIFECYCLE_SH, TOOLS

_HARNESS = """
set -euo pipefail
source "@LIFECYCLE@"
source "@ADDON@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@REPO@"
COMPOSE_FILE="@REPO@/src/docker-compose.yml"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { :; }
usage() { :; }
_require_setup_done() { :; }
_topology_mode() { echo "@MODE@"; }
_stopped_containers_go_stale() { return 1; }
_pull_quietly() { return 1; }
_addon_path() { echo "@ADDON_PATH@"; }
_egress_attach() { :; }
_docker_gate_refresh() { :; }
log() { printf '%s|' "$@" >> "@LOG@"; echo >> "@LOG@"; }
py_cli() {
    case "$1" in
        addon-project) echo "${2#--name=}"; return 0 ;;
        override-external-nets)
            local file="${2#--file=}"
            [ -f "$file.nets" ] && cat "$file.nets"
            return 0
            ;;
        override-services)
            PYTHONPATH="@TOOLS@" "@PYTHON@" -c \
                'import sys; from lib import cli; sys.exit(cli.main(sys.argv[1:]))' \
                --repo-root "@REPO@" --config-dir "@CONFIG@" "$@"
            return
            ;;
        image-verify)
            [ "$2" = --command=start ] || return 0
            log py_cli "$@"
            return @VERIFY_RC@
            ;;
        npm-provision) log py_cli "$1"; return @NPM_RC@ ;;
        keycloak-role-sync) log py_cli "$1"; return @SYNC_RC@ ;;
        me-module-ca-due) log py_cli "$@"; return 1 ;;
    esac
    return 0
}
docker() {
    log "$@"
    if [ "$1" = inspect ]; then
        echo "2026-12-14T19:00:00.123456789Z"
        return 0
    fi
    if [ "$1" = network ] && [ "$2" = inspect ]; then
        case " @EXISTING@ " in *" $3 "*) return 0 ;; esac
        return 1
    fi
    if [ "$1" = compose ] && [ "$2" = -f ]; then
        local last="${*: -1}"
        case " $* " in
            *" ps "*)
                if [ "$last" = --quiet ]; then
                    [ "@CORE_RUNNING@" = 1 ] && echo 0123456789ab
                else
                    case " @RUNNING@ " in *" $last "*) echo 0123456789ab ;; esac
                fi
                return 0
                ;;
            *" config --images "*) echo "ghcr.io/example/core@sha256:00"; return 0 ;;
            *" up "*) return @UP_RC@ ;;
            *" restart "*) return 0 ;;
        esac
    fi
    return 0
}
"""

DOCS_OVERRIDE = "docker-compose.docs.override.yml"
ATTACHES = "services:\n  papaia-work-bff:\n    networks: [papaia-docs-net]\n" \
    "  nginx-proxy-manager:\n    networks: [papaia-docs-net]\n" \
    "  librechat:\n    networks: [papaia-docs-net]\n" \
    "networks:\n  papaia-docs-net:\n    external: true\n"


def _override(config: Path, name: str, text: str, nets: list[str]) -> Path:
    path = config / "overrides" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    (path.parent / f"{name}.nets").write_text("".join(f"{n}\n" for n in nets), encoding="utf-8")
    return path


def _run(
    tmp_path: Path,
    *,
    override: bool = True,
    existing: str = "papaia-docs-net",
    core_running: bool = True,
    running: str = "papaia-work-bff nginx-proxy-manager",
    mode: str = "single",
    verify_rc: int = 0,
    up_rc: int = 0,
    npm_rc: int = 0,
    sync_rc: int = 0,
    flags: str = "",
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    if BASH is None:
        pytest.skip("bash is not available")
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    if override:
        _override(config, DOCS_OVERRIDE, ATTACHES, ["papaia-docs-net"])
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    addon = tmp_path / "addons" / "docs"
    addon.mkdir(parents=True, exist_ok=True)
    (addon / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    harness = (
        _HARNESS.replace("@CONFIG@", config.as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@ADDON_PATH@", addon.as_posix())
        .replace("@TOOLS@", TOOLS.as_posix())
        .replace("@PYTHON@", Path(sys.executable).as_posix())
        .replace("@MODE@", mode)
        .replace("@EXISTING@", existing)
        .replace("@CORE_RUNNING@", "1" if core_running else "0")
        .replace("@RUNNING@", running)
        .replace("@VERIFY_RC@", str(verify_rc))
        .replace("@UP_RC@", str(up_rc))
        .replace("@NPM_RC@", str(npm_rc))
        .replace("@SYNC_RC@", str(sync_rc))
        .replace("@LOG@", log.as_posix())
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@LIFECYCLE@", LIFECYCLE_SH.as_posix())
    )
    done = subprocess.run(
        [BASH, "-c", f"{harness}\ncmd_addon_start docs {flags}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return done, [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def _core_ups(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("compose|-f|") and "|up|" in c]


def _steps(calls: list[str]) -> list[str]:
    return [c for c in calls if c in ("py_cli|npm-provision|", "py_cli|keycloak-role-sync|")]


def _checks(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("py_cli|image-verify|")]


def test_the_running_core_services_the_addon_attaches_join_its_network(tmp_path):
    done, calls = _run(tmp_path)

    assert done.returncode == 0, done.stderr
    override = tmp_path / "config" / "overrides" / DOCS_OVERRIDE
    # librechat is attached too, but does not run: naming it to `up` would start it.
    assert _core_ups(calls) == [
        f"compose|-f|{tmp_path}/src/docker-compose.yml|-f|{override}|"
        f"--env-file|{tmp_path}/src/.env|up|-d|--no-deps|papaia-work-bff|nginx-proxy-manager|work-web|"
    ]
    addon_up = next(i for i, c in enumerate(calls) if c.startswith("compose|-p|docs|"))
    assert calls.index(_core_ups(calls)[0]) > addon_up


def test_the_images_of_the_recreated_services_are_checked_first(tmp_path):
    done, calls = _run(tmp_path)

    assert done.returncode == 0, done.stderr
    (check,) = _checks(calls)
    assert "|--command=start|" in check and "|--images-file=" in check
    images = [c for c in calls if "|config|--images|" in c and c.startswith("compose|-f|")]
    assert len(images) == 1
    assert images[0].endswith("|config|--images|papaia-work-bff|nginx-proxy-manager|work-web|")
    assert calls.index(check) < calls.index(_core_ups(calls)[0])


def test_insecure_images_reaches_the_check_of_the_core_services(tmp_path):
    done, calls = _run(tmp_path, flags="--insecure-images")

    assert done.returncode == 0, done.stderr
    (check,) = _checks(calls)
    assert "|--insecure-images|" in check


def test_proxy_hosts_and_realm_follow_after_the_services(tmp_path):
    done, calls = _run(tmp_path)

    assert done.returncode == 0, done.stderr
    assert _steps(calls) == ["py_cli|npm-provision|", "py_cli|keycloak-role-sync|"]
    assert calls.index("py_cli|npm-provision|") > calls.index(_core_ups(calls)[0])


def test_an_addon_without_an_override_still_gets_its_proxy_hosts_and_realm(tmp_path):
    done, calls = _run(tmp_path, override=False)

    assert done.returncode == 0, done.stderr
    assert _core_ups(calls) == [] and _checks(calls) == []
    assert _steps(calls) == ["py_cli|npm-provision|", "py_cli|keycloak-role-sync|"]


def test_an_attached_service_that_does_not_run_stays_off(tmp_path):
    done, calls = _run(tmp_path, running="nginx-proxy-manager")

    assert done.returncode == 0, done.stderr
    (up,) = _core_ups(calls)
    assert up.endswith("|up|-d|--no-deps|nginx-proxy-manager|")


def test_with_the_core_down_nothing_of_the_core_is_touched(tmp_path):
    done, calls = _run(tmp_path, core_running=False)

    assert done.returncode == 0, done.stderr
    assert _core_ups(calls) == [] and _steps(calls) == [] and _checks(calls) == []
    assert "the next 'papaia-ctl start' connects docs" in done.stdout


def test_a_distributed_installation_is_left_to_the_next_start(tmp_path):
    done, calls = _run(tmp_path, mode="distributed")

    assert done.returncode == 0, done.stderr
    assert _core_ups(calls) == [] and _steps(calls) == []
    assert "The next 'papaia-ctl start' connects docs" in done.stdout


def test_a_missing_network_is_reported_and_the_other_steps_run(tmp_path):
    done, calls = _run(tmp_path, existing="")

    assert done.returncode == 0, done.stderr
    assert _core_ups(calls) == []
    assert "papaia-ctl start" in done.stderr
    assert _steps(calls) == ["py_cli|npm-provision|", "py_cli|keycloak-role-sync|"]


def test_images_that_fail_the_check_are_not_started(tmp_path):
    done, calls = _run(tmp_path, verify_rc=2)

    assert done.returncode == 0, done.stderr
    assert _core_ups(calls) == []
    assert "did not pass the check" in done.stderr
    assert _steps(calls) == ["py_cli|npm-provision|", "py_cli|keycloak-role-sync|"]


def test_a_failed_recreate_is_reported_without_failing_the_addon_start(tmp_path):
    done, calls = _run(tmp_path, up_rc=1)

    assert done.returncode == 0, done.stderr
    assert len(_core_ups(calls)) == 1
    assert "run 'papaia-ctl start'" in done.stderr
    assert len(_steps(calls)) == 2


@pytest.mark.parametrize("failing", ["npm-provision", "keycloak-role-sync"])
def test_a_failed_step_names_the_command_that_completes_it(tmp_path, failing):
    done, calls = _run(
        tmp_path,
        npm_rc=1 if failing == "npm-provision" else 0,
        sync_rc=1 if failing == "keycloak-role-sync" else 0,
    )

    assert done.returncode == 0, done.stderr
    assert f"Run 'papaia-ctl {failing}' (or 'papaia-ctl start')" in done.stderr
    # The other step runs either way.
    assert _steps(calls) == ["py_cli|npm-provision|", "py_cli|keycloak-role-sync|"]


# ── the services an override attaches ───────────────────────────────────────


def test_attached_services_are_read_in_file_order(tmp_path):
    path = _override(tmp_path, DOCS_OVERRIDE, ATTACHES, [])

    assert gen_override.attached_services(path) == [
        "papaia-work-bff", "nginx-proxy-manager", "librechat",
    ]


@pytest.mark.parametrize(
    "text", ["", "services: {}\n", "networks: {}\n", "- a\n", "services: [a]\n"]
)
def test_an_override_without_services_attaches_none(tmp_path, text):
    path = tmp_path / DOCS_OVERRIDE
    path.write_text(text, encoding="utf-8")

    assert gen_override.attached_services(path) == []
    assert gen_override.attached_services(tmp_path / "missing.yml") == []


def test_work_web_comes_up_with_its_backend_and_only_with_it(tmp_path):
    # Fidonis/papaia#786: nginx of work-web keeps the address papaia-work-bff had when it
    # started. Named in the same `up`, Compose restarts it when the backend is recreated.
    done, calls = _run(tmp_path)
    assert done.returncode == 0, done.stderr
    (up,) = _core_ups(calls)
    assert up.endswith("|up|-d|--no-deps|papaia-work-bff|nginx-proxy-manager|work-web|")

    (tmp_path / "other").mkdir()
    done, calls = _run(tmp_path / "other", running="nginx-proxy-manager")
    assert done.returncode == 0, done.stderr
    (up,) = _core_ups(calls)
    assert up.endswith("|up|-d|--no-deps|nginx-proxy-manager|")

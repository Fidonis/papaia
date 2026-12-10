"""`papaia-ctl addon start <addon>` names the add-on's compose project to the Docker gate.

The gate of the manager answers for the compose projects in DOCKER_GATE_PROJECTS only
(docs/docker-gate.md). The render writes the add-on projects into a core override
(test_render_core.py); `addon start` then recreates a running gate with every usable core
override, so the manager shows the add-on without waiting for the next `papaia-ctl start`.
The harness of test_addon_start_egress.py stands in for py_cli and docker; docker here
also answers `compose ps` with a container id while the gate runs.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tests.test_addon_start_egress import _HARNESS, ADDON_SH, BASH, LIFECYCLE_SH

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not available")

GATE_OVERRIDE = "docker-compose.docker-gate-projects.override.yml"

# Replaces the harness's docker(): `compose ... ps` prints a container id while the gate
# runs (@RUNNING@ = 1), `compose ... up` returns @UP_RC@.
_DOCKER = """
docker() {
    printf '%s|' "$@" >> "@LOG@"; echo >> "@LOG@"
    if [ "$1" = network ] && [ "$2" = inspect ]; then
        return 1
    fi
    if [ "$1" = compose ] && [ "$2" = -f ]; then
        case " $* " in
            *" ps "*) [ "@RUNNING@" = 1 ] && echo 0123456789ab; return 0 ;;
            *" up "*) return @UP_RC@ ;;
        esac
    fi
    return 0
}
"""


def _run(
    tmp_path: Path, *, override: bool = True, running: bool = True, mode: str = "single",
    up_rc: int = 0,
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    assert BASH is not None
    log = tmp_path / "docker.log"
    log.write_text("", encoding="utf-8")
    config = tmp_path / "config"
    if override:
        path = config / "overrides" / GATE_OVERRIDE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("services: {}\n", encoding="utf-8")
    addon = tmp_path / "addons" / "paperless"
    addon.mkdir(parents=True, exist_ok=True)
    (addon / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    harness = (
        (_HARNESS + _DOCKER)
        .replace("@CONFIG@", config.as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@ADDON_PATH@", addon.as_posix())
        .replace("@MODE@", mode)
        .replace("@EXISTING@", "")
        .replace("@CORE_RC@", "0")
        .replace("@RUNNING@", "1" if running else "0")
        .replace("@UP_RC@", str(up_rc))
        .replace("@LOG@", log.as_posix())
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@LIFECYCLE@", LIFECYCLE_SH.as_posix())
    )
    done = subprocess.run(
        [BASH, "-c", f"{harness}\ncmd_addon_start paperless"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return done, [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def _gate_ups(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("compose|-f|") and "|up|" in c]


def test_a_running_gate_is_recreated_with_the_core_overrides_after_the_addon(tmp_path):
    done, calls = _run(tmp_path)

    assert done.returncode == 0, done.stderr
    override = tmp_path / "config" / "overrides" / GATE_OVERRIDE
    assert _gate_ups(calls) == [
        f"compose|-f|{tmp_path}/src/docker-compose.yml|-f|{override}|"
        f"--env-file|{tmp_path}/src/.env|up|-d|--no-deps|papaia-docker-gate|"
    ]
    addon_up = next(i for i, c in enumerate(calls) if c.startswith("compose|-p|paperless|"))
    assert calls.index(_gate_ups(calls)[0]) > addon_up


def test_a_gate_that_does_not_run_is_never_started(tmp_path):
    # Naming the service to `up` would start it even with the manager profile off.
    done, calls = _run(tmp_path, running=False)

    assert done.returncode == 0, done.stderr
    assert _gate_ups(calls) == []


def test_without_add_on_projects_the_gate_is_left_alone(tmp_path):
    done, calls = _run(tmp_path, override=False)

    assert done.returncode == 0, done.stderr
    assert not [c for c in calls if "papaia-docker-gate" in c]


def test_a_failed_recreate_is_reported_without_failing_the_addon_start(tmp_path):
    done, calls = _run(tmp_path, up_rc=1)

    assert done.returncode == 0, done.stderr
    assert len(_gate_ups(calls)) == 1
    assert "papaia-ctl start" in done.stderr


def test_a_distributed_installation_is_left_to_its_nodes(tmp_path):
    _, calls = _run(tmp_path, mode="distributed")

    assert not [c for c in calls if "papaia-docker-gate" in c]

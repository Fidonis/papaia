"""`stop --clean-up --addons` takes the add-ons down a second time once the core is gone.

The core is attached to networks of its add-ons, so the add-ons' `docker compose down`,
which runs while the core is still up, leaves those networks ("Resource is still in use"),
and nothing removed them once the core was down. `stop --clean-up --addons` is the
documented step for a new address pool ("containers and networks go, volumes stay"), so it
now runs a second `down` of every active add-on after the core's, as `uninstall` does
(test_ctl_uninstall_addon_networks.py). Volumes stay in both passes.

Hermetic: `docker`, `py_cli`, `_addon_path` and `_addon_compose` are shell functions that
record each call in one log, in the order they happen.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_ctl_uninstall_addon_networks import _HARNESS, ADDONS, _addon_downs, _setup

TOOLS = Path(__file__).resolve().parents[1]
SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")

pytestmark = [
    pytest.mark.skipif(BASH is None, reason="bash is not available"),
    pytest.mark.skipif(os.name == "nt", reason="bash harness"),
]


def _run(tmp_path: Path, args: str):
    assert BASH is not None
    log = tmp_path / "calls.log"
    config = tmp_path / "config"
    harness = (
        _HARNESS.replace("@ROOT@", tmp_path.as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@SH@", SH.as_posix())
        .replace("@ADDONS@", " ".join(ADDONS))
        # --profiles is resolved against the core's services first.
        .replace(
            '"compose "*" config --profiles") echo nginx ;;',
            '"compose "*" config --profiles") echo nginx ;;\n'
            '        "compose "*" config --services") echo nginx ;;',
        )
    )
    env = {**os.environ, "HOME": (tmp_path / "home").as_posix()}
    env.pop("COMPOSE_PROFILES", None)
    result = subprocess.run(
        [BASH, "-c", f"{harness}\ncmd_stop --config-dir='{config}' {args}"],
        capture_output=True, text=True, timeout=30, check=False, env=env,
    )
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return result, calls


def _core(calls: list[str], verb: str) -> int:
    return next(
        i for i, c in enumerate(calls)
        if c.startswith("docker compose ") and c.endswith(f" {verb}")
    )


def test_clean_up_takes_the_addons_down_again_after_the_core(tmp_path):
    _setup(tmp_path)

    result, calls = _run(tmp_path, "--clean-up --addons")

    assert result.returncode == 0, result.stderr
    core = _core(calls, "down")
    downs = _addon_downs(calls)
    # No -v in either pass: the volumes stay.
    assert [c for _, c in downs] == [f"addon {name} compose down" for name in ADDONS] * 2
    assert all(i < core for i, _ in downs[: len(ADDONS)])
    assert all(i > core for i, _ in downs[len(ADDONS):])
    assert "Removing the addon networks the core was attached to..." in result.stdout
    assert "OK: stop complete." in result.stdout


def test_a_scoped_clean_up_also_tries_the_addon_networks_again(tmp_path):
    """The core's services outside --profiles may still hold a network; Compose then keeps
    it and says so, and the others go."""
    _setup(tmp_path)

    result, calls = _run(tmp_path, "--clean-up --addons --profiles=nginx")

    assert result.returncode == 0, result.stderr
    core = _core(calls, "down")
    downs = _addon_downs(calls)
    assert [c for _, c in downs] == [f"addon {name} compose down" for name in ADDONS] * 2
    assert all(i > core for i, _ in downs[len(ADDONS):])


def test_a_plain_stop_stops_each_addon_once(tmp_path):
    _setup(tmp_path)

    result, calls = _run(tmp_path, "--addons")

    assert result.returncode == 0, result.stderr
    assert [c for _, c in _addon_downs(calls)] == [f"addon {name} compose stop" for name in ADDONS]
    assert _core(calls, "stop") > 0
    assert "Removing the addon networks" not in result.stdout


def test_a_clean_up_without_addons_leaves_the_addons_alone(tmp_path):
    _setup(tmp_path)

    result, calls = _run(tmp_path, "--clean-up")

    assert result.returncode == 0, result.stderr
    assert _addon_downs(calls) == []
    assert "Removing the addon networks" not in result.stdout

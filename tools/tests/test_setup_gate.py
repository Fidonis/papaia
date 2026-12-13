"""The setup gate `_require_setup_done` (lib/sh/lifecycle.sh) and its use in `restore`.

A configuration directory the host account cannot read used to look exactly like a
missing setup: `[ -f "$CONFIG_DIR/.env" ]` is false in both cases. A second host account
that ran `pairing approve` without sudo was told to run `setup`, and `restore --from` took
the path for a lost host. The gate now names the path it cannot read and the account.

Runs the real shell functions in bash; permissions are real, so the tests skip as root
(root reads every directory).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")

pytestmark = [
    pytest.mark.skipif(BASH is None, reason="bash is not available"),
    pytest.mark.skipif(
        not hasattr(os, "geteuid") or os.geteuid() == 0,
        reason="needs a host account that file modes apply to (not root)",
    ),
]

_HARNESS = """
set -euo pipefail
DEFAULT_CONFIG_DIR="/no/such/default"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
usage() { echo "USAGE"; }
py_cli() { echo "py_cli $*"; }
docker() { echo "docker $*"; }
source "@SH@/lifecycle.sh"
source "@SH@/backup.sh"
source "@SH@/pairing.sh"
"""


@pytest.fixture
def locked():
    """chmod that is undone after the test, so pytest can remove tmp_path."""
    changed: list[tuple[Path, int]] = []

    def lock(path: Path, mode: int = 0) -> Path:
        changed.append((path, path.stat().st_mode & 0o7777))
        path.chmod(mode)
        return path

    yield lock
    for path, mode in reversed(changed):
        path.chmod(mode)


def _run(body: str) -> subprocess.CompletedProcess:
    assert BASH is not None
    harness = _HARNESS.replace("@SH@", SH.as_posix())
    return subprocess.run(
        [BASH, "-c", f"{harness}\n{body}"],
        capture_output=True, text=True, timeout=30, check=False,
    )


def _gate(config: Path, hint: str = "") -> subprocess.CompletedProcess:
    arg = f' "{hint}"' if hint else ""
    return _run(f'CONFIG_DIR="{config.as_posix()}"\n_require_setup_done{arg}\necho PASSED')


def _seeded(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / ".env").write_text("COMPOSE_PROJECT_NAME=papaia\n", encoding="utf-8")
    (path / "deployment.yaml").write_text("core: {}\n", encoding="utf-8")
    return path


def _account() -> str:
    return subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()


def test_a_readable_setup_passes(tmp_path):
    result = _gate(_seeded(tmp_path / "config"))

    assert result.returncode == 0, result.stderr
    assert "PASSED" in result.stdout


@pytest.mark.parametrize("layout", ["empty", "missing", "half"])
def test_a_missing_setup_keeps_the_message_to_run_setup(tmp_path, layout):
    config = tmp_path / "config"
    if layout != "missing":
        config.mkdir()
    if layout == "half":
        (config / ".env").write_text("X=1\n", encoding="utf-8")

    result = _gate(config)

    assert result.returncode == 2
    assert f"No setup found at {config.as_posix()}" in result.stderr
    assert "Cannot read" not in result.stderr


def test_a_directory_the_account_cannot_search_is_named_not_reported_missing(tmp_path, locked):
    config = locked(_seeded(tmp_path / "config"), 0)

    result = _gate(config)

    assert result.returncode == 2
    assert "No setup found" not in result.stderr
    assert f"Cannot read {config.as_posix()} as {_account()}: permission denied." in result.stderr
    assert "sudo" in result.stderr
    assert "PASSED" not in result.stdout


def test_a_directory_above_that_cannot_be_searched_is_the_one_named(tmp_path, locked):
    above = tmp_path / "srv"
    config = _seeded(above / "papaia-config")
    locked(above, 0)

    result = _gate(config)

    assert result.returncode == 2
    assert f"Cannot read {above.as_posix()} as {_account()}" in result.stderr
    assert "No setup found" not in result.stderr


def test_a_missing_directory_below_a_readable_one_is_a_missing_setup(tmp_path):
    config = tmp_path / "srv" / "papaia-config"

    result = _gate(config)

    assert result.returncode == 2
    assert "No setup found" in result.stderr


@pytest.mark.parametrize("name", [".env", "deployment.yaml"])
def test_an_unreadable_setup_file_is_named(tmp_path, locked, name):
    config = _seeded(tmp_path / "config")
    locked(config / name, 0)

    result = _gate(config)

    assert result.returncode == 2
    assert f"Cannot read {(config / name).as_posix()} as {_account()}" in result.stderr


def test_a_command_can_give_its_own_hint(tmp_path, locked):
    config = locked(_seeded(tmp_path / "config"), 0)

    result = _gate(config, hint="Use the other door.")

    assert result.returncode == 2
    assert "Use the other door." in result.stderr
    assert "run it as the host account" not in result.stderr


def test_pairing_approve_without_sudo_points_to_sudo(tmp_path, locked):
    config = locked(_seeded(tmp_path / "config"), 0)

    result = _run(
        f'cmd_pairing approve --client=papaia-me --audience=papaia-data'
        f' --config-dir="{config.as_posix()}"'
    )

    assert result.returncode == 2
    assert "No setup found" not in result.stderr
    assert f"Cannot read {config.as_posix()} as {_account()}: permission denied." in result.stderr
    assert "sudo tools/papaia-ctl pairing approve" in result.stderr
    assert "The second person" in result.stderr
    assert "py_cli" not in result.stdout


@pytest.mark.parametrize("flags", ["", "--from=/srv/backup"])
def test_restore_never_takes_an_unreadable_configuration_for_a_lost_host(
    tmp_path, locked, flags
):
    config = locked(_seeded(tmp_path / "config"), 0)

    result = _run(f'cmd_restore -y --config-dir="{config.as_posix()}" {flags}')

    assert result.returncode == 2
    assert f"Cannot read {config.as_posix()} as {_account()}" in result.stderr
    assert "No setup found" not in result.stderr
    assert "loss of the host" not in result.stderr
    assert "docker" not in result.stdout
    assert "py_cli" not in result.stdout


def test_restore_without_a_setup_still_offers_the_lost_host_path(tmp_path):
    config = tmp_path / "config"
    config.mkdir()

    result = _run(f'cmd_restore -y --config-dir="{config.as_posix()}"')

    assert result.returncode == 2
    assert f"No setup found at {config.as_posix()}" in result.stderr
    assert "--from=<target>" in result.stderr

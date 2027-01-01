"""`addon uninstall --purge-data` and `addon forget` with a folder of root in the config bundle.

An add-on with `client_keys` mounts `addons/<name>/keys`; the container engine makes the
missing folder for root, and a step of the add-on that runs as root writes its public keys
into it (Fidonis/papaia#1129). The account that owns the configuration cannot delete them,
so a short-lived container does, and what it cannot do is known before anything is removed.

Hermetic: `docker` is a shell function whose `run` stands in for a root container: it makes
the mounted folder writable first. A folder without write permission plays the one of root,
which does not work when the tests run as root. `addon-uninstall` and
`addon-forget` are the real commands.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from lib import addon_forget, cli_addon, envtree
from tests.test_addon import _install_args, _name_args

TOOLS = Path(__file__).resolve().parents[1]
SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")

pytestmark = [
    pytest.mark.skipif(BASH is None, reason="bash is not available"),
    pytest.mark.skipif(os.name == "nt", reason="file modes are not meaningful here"),
    pytest.mark.skipif(
        hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can delete anything"
    ),
]

_HARNESS = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@REPO@"
COMPOSE_FILE="@REPO@/src/docker-compose.yml"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
is_tty() { return 1; }
source "@SH@/backup.sh"
source "@SH@/lifecycle.sh"
source "@SH@/addon.sh"
source "@SH@/librechat.sh"
_require_setup_done() { :; }
_topology_mode() { echo single; }
_addon_down_purge() { echo "down" >> "@LOG@"; }
_addon_uninstall_sync() { :; }
_addon_release_networks() { :; }
_docker_gate_refresh() { :; }
py_cli() {
    case "$1" in
        addon-path) echo "@BUNDLE@" ;;
        addon-project)
            case "$*" in
                *--check=own*)
                    if [ -n "${FOREIGN:-}" ]; then
                        echo "ERROR: another installation" >&2
                        return 4
                    fi ;;
            esac
            echo paperless ;;
        addon-uninstall|addon-forget)
            case "$*" in
                *--apply*) echo "$1 --apply" >> "@LOG@" ;;
                *) echo "$1" >> "@LOG@" ;;
            esac
            PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$REPO_ROOT" \\
                --config-dir "$CONFIG_DIR" "$@"
            ;;
        *) ;;
    esac
}
docker() {
    [ "$1" = run ] || return 0
    local verb="" mount="" arg
    local -a command=()
    for arg in "$@"; do
        case "$arg" in
            *:/target) mount="${arg%:/target}" ;;
            rm|sh) [ -n "$verb" ] || verb="$arg" ;;
        esac
        [ -z "$verb" ] || command+=("${arg/#\\/target/$mount}")
    done
    echo "docker run $verb" >> "@LOG@"
    case " ${DOCKER_FAILS:-} " in *" $verb "*) return 1 ;; esac
    case "$mount" in "@CONFIG@"/*) ;; *) return 1 ;; esac
    [ "$verb" = rm ] || return 0
    chmod -R u+rwX "$mount"
    "${command[@]}"
}
"""


@pytest.fixture
def installed(repo_root: Path, config_dir: Path):
    """An installed add-on whose `keys` folder this account can read and not change."""
    envtree.init(config_dir, repo_root, env_name="papaia")
    assert cli_addon.cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    keys = config_dir / "addons" / "paperless" / "keys"
    keys.mkdir()
    (keys / "client.jwks.json").write_text("{}", encoding="utf-8")
    keys.chmod(stat.S_IRUSR | stat.S_IXUSR)
    yield keys
    if keys.is_dir():
        keys.chmod(stat.S_IRWXU)


def _uninstall(
    tmp_path: Path, config_dir: Path, repo_root: Path, *flags: str, fails: str = "",
    foreign: str = "", command: str = "uninstall",
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    assert BASH is not None
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    harness = _HARNESS
    for key, value in {
        "CONFIG": config_dir, "REPO": repo_root, "SH": SH, "TOOLS": TOOLS, "LOG": log,
        "BUNDLE": tmp_path, "PYTHON": Path(sys.executable),
    }.items():
        harness = harness.replace(f"@{key}@", value.as_posix())
    done = subprocess.run(
        [BASH, "-c", f"{harness}\ncmd_addon_{command} paperless {' '.join(flags)}"],
        capture_output=True, text=True, timeout=120, check=False,
        env={**os.environ, "DOCKER_FAILS": fails, "FOREIGN": foreign},
    )
    return done, log.read_text(encoding="utf-8").splitlines()


def _registered(config_dir: Path) -> bool:
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    return any(a.get("name") == "paperless" for a in deployed.get("addons") or [])


def test_a_folder_of_root_is_deleted_through_a_container(
    installed, tmp_path, config_dir, repo_root
):
    done, calls = _uninstall(tmp_path, config_dir, repo_root, "--purge-data")

    assert done.returncode == 0, done.stderr
    assert "Traceback" not in done.stderr
    assert calls == ["docker run sh", "down", "docker run rm", "addon-uninstall"]
    assert not installed.parent.exists()
    assert not _registered(config_dir)


def test_without_the_container_nothing_is_removed_and_the_command_is_named(
    installed, tmp_path, config_dir, repo_root
):
    done, calls = _uninstall(tmp_path, config_dir, repo_root, "--purge-data", fails="sh rm")

    assert done.returncode == 3
    assert calls == ["docker run sh"]
    assert f"sudo chown -R {os.getuid()}:{os.getgid()} '{installed}'" in done.stderr
    assert "Nothing was removed" in done.stderr
    assert (installed / "client.jwks.json").is_file()
    assert _registered(config_dir)


def test_a_deletion_that_fails_leaves_the_settings_for_a_second_run(
    installed, tmp_path, config_dir, repo_root
):
    done, calls = _uninstall(tmp_path, config_dir, repo_root, "--purge-data", fails="rm")

    assert done.returncode == 3
    assert calls == ["docker run sh", "down", "docker run rm"]
    assert "is not uninstalled" in done.stderr
    assert (installed.parent / ".env").is_file()
    assert _registered(config_dir)

    done, _ = _uninstall(tmp_path, config_dir, repo_root, "--purge-data")
    assert done.returncode == 0, done.stderr
    assert not installed.parent.exists() and not _registered(config_dir)


@pytest.mark.parametrize("empty", [True, False])
def test_folders_this_account_can_delete_need_no_container(
    installed, tmp_path, config_dir, repo_root, empty
):
    installed.chmod(stat.S_IRWXU)
    if empty:  # its parent is enough to delete an empty folder of root
        (installed / "client.jwks.json").unlink()
        installed.chmod(stat.S_IRUSR | stat.S_IXUSR)

    done, calls = _uninstall(tmp_path, config_dir, repo_root, "--purge-data", fails="sh rm")

    assert done.returncode == 0, done.stderr
    assert calls == ["down", "addon-uninstall"]
    assert not installed.parent.exists()


def test_without_purge_data_the_folder_stays(installed, tmp_path, config_dir, repo_root):
    done, calls = _uninstall(tmp_path, config_dir, repo_root)

    assert done.returncode == 0, done.stderr
    assert calls == ["addon-uninstall"]
    assert (installed / "client.jwks.json").is_file()
    assert not _registered(config_dir)


def test_a_bundle_that_cannot_be_deleted_is_no_longer_registered(
    installed, config_dir, repo_root, capsys
):
    """The last resort: `deployment.yaml` never names an add-on whose settings are half gone."""
    args = _name_args(config_dir, repo_root)
    args.purge_data = True

    assert cli_addon.cmd_addon_uninstall(args) == 0

    assert not _registered(config_dir)
    err = capsys.readouterr().err
    assert f"sudo rm -r '{installed.parent}'" in err


@pytest.mark.parametrize("fails", ["", "sh rm"])
def test_the_add_on_of_another_installation_is_refused_before_the_folders_are_looked_at(
    installed, tmp_path, config_dir, repo_root, fails
):
    done, calls = _uninstall(
        tmp_path, config_dir, repo_root, "--purge-data", fails=fails, foreign="1")

    assert done.returncode == 2
    assert "another installation" in done.stderr
    assert "chown" not in done.stderr
    assert calls == []
    assert (installed / "client.jwks.json").is_file() and _registered(config_dir)


@pytest.fixture
def held(installed, tmp_path, config_dir, repo_root):
    """The add-on uninstalled with its settings kept; no realm to ask when it is forgotten."""
    done, _ = _uninstall(tmp_path, config_dir, repo_root)
    assert done.returncode == 0, done.stderr
    with (config_dir / ".env").open("a", encoding="utf-8") as env:
        env.write("AUTH_PROVIDER=external_oidc\n")
    assert _is_held(config_dir)
    return installed


def _is_held(config_dir: Path) -> bool:
    return not addon_forget.tombstones(config_dir)["paperless"].lifted


def _forget(tmp_path, config_dir, repo_root, flags="-y", fails=""):
    return _uninstall(tmp_path, config_dir, repo_root, flags, fails=fails, command="forget")


def test_forget_deletes_a_folder_of_root_through_a_container(
    held, tmp_path, config_dir, repo_root
):
    done, calls = _forget(tmp_path, config_dir, repo_root)

    assert done.returncode == 0, done.stderr
    assert calls == ["addon-forget", "docker run sh", "docker run rm", "addon-forget --apply"]
    assert not held.parent.exists()
    assert not _is_held(config_dir)


def test_forget_without_the_container_changes_nothing(held, tmp_path, config_dir, repo_root):
    before = {p: p.read_bytes() for p in (config_dir / "security").rglob("*") if p.is_file()}

    done, calls = _forget(tmp_path, config_dir, repo_root, fails="sh rm")

    assert done.returncode == 3
    assert calls == ["addon-forget", "docker run sh"]
    assert f"sudo chown -R {os.getuid()}:{os.getgid()} '{held}'" in done.stderr
    assert "Nothing was changed" in done.stderr
    assert (held / "client.jwks.json").is_file() and (held.parent / ".env").is_file()
    assert before == {p: p.read_bytes() for p in (config_dir / "security").rglob("*")
                      if p.is_file()}


def test_a_forget_that_cannot_delete_keeps_the_name_and_runs_again(
    held, tmp_path, config_dir, repo_root
):
    done, calls = _forget(tmp_path, config_dir, repo_root, fails="rm")

    assert done.returncode == 3
    assert calls == ["addon-forget", "docker run sh", "docker run rm"]
    assert "still held" in done.stderr
    assert _is_held(config_dir) and (held.parent / ".env").is_file()

    done, _ = _forget(tmp_path, config_dir, repo_root)
    assert done.returncode == 0, done.stderr
    assert not held.parent.exists() and not _is_held(config_dir)


def test_forget_deletes_nothing_without_a_confirmation(held, tmp_path, config_dir, repo_root):
    done, calls = _forget(tmp_path, config_dir, repo_root, flags="")

    assert done.returncode == 2
    assert "docker run rm" not in calls and "addon-forget --apply" not in calls
    assert held.is_dir() and _is_held(config_dir)

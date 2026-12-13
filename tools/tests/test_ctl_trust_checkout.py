"""A checkout that belongs to another user than the one running papaia-ctl.

git refuses such a repository ("detected dubious ownership"): root running papaia-ctl from
an operator's clone, or the management panel's container, which runs as the UID setup was
run with. Every git call of papaia-ctl then read as if there were no checkout, and
`upgrade` asked for a fresh clone of a perfectly good one. `ctl_trust_checkout` names the
checkout safe.directory for papaia-ctl and its children when it and its .git belong to
root or to the owner of tools/, and the upgrade's preflight names git's own reason when it
still cannot use a .git.

git's own switch GIT_TEST_ASSUME_DIFFERENT_OWNER stands in for a foreign owner, so no test
needs root or a second user.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
CTL = TOOLS / "papaia-ctl"
RUNTIME = TOOLS / "lib" / "sh" / "runtime.sh"
UPGRADE = TOOLS / "lib" / "sh" / "upgrade.sh"
BASH = shutil.which("bash")
GIT = shutil.which("git")

pytestmark = pytest.mark.skipif(BASH is None or GIT is None, reason="bash or git missing")

_GIT_CONFIG = re.compile(r"^GIT_CONFIG_(COUNT|KEY_\d+|VALUE_\d+)$")

# The shell state of papaia-ctl once its libraries are sourced, up to the trust step.
_TRUST = """
set -euo pipefail
REPO_ROOT="$1"; shift
error() { echo "ERROR: $*" >&2; }
source "@RUNTIME@"
@BEFORE@
ctl_trust_checkout
"$@"
"""

# `cmd_upgrade` up to its preflight: the steps before it are stubs.
_UPGRADE = """
set -euo pipefail
REPO_ROOT="$1"; shift
DEFAULT_CONFIG_DIR="$REPO_ROOT/config"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
usage() { :; }
_require_setup_done() { :; }
_topology_mode() { echo single; }
py_cli() { echo "py_cli $*" >&2; return 1; }
source "@UPGRADE@"
cmd_upgrade -y
"""


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not _GIT_CONFIG.match(k)}
    # git's switch for "this repository belongs to someone else".
    env["GIT_TEST_ASSUME_DIFFERENT_OWNER"] = "1"
    # Without the host's own git configuration, which may trust every directory (the CI
    # runner images name safe.directory '*' in /etc/gitconfig): git's refusal is the premise.
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env.update(extra)
    return env


def _checkout(root: Path) -> Path:
    repo = root / "papaia"
    (repo / "tools").mkdir(parents=True)
    subprocess.run([GIT, "init", "-q", str(repo)], check=True, capture_output=True)
    return repo


def _trusted(repo: Path, *command: str, before: str = "", **env: str):
    assert BASH is not None
    script = _TRUST.replace("@RUNTIME@", RUNTIME.as_posix()).replace("@BEFORE@", before)
    return subprocess.run(
        [BASH, "-c", script, "trust", str(repo), *command],
        capture_output=True, text=True, timeout=30, check=False, env=_env(**env),
    )


def _rev_parse(repo: Path) -> list[str]:
    assert GIT is not None
    return [GIT, "-C", str(repo), "rev-parse", "--git-dir"]


def test_git_refuses_a_checkout_of_another_owner_without_the_trust(tmp_path: Path) -> None:
    # The premise: without the entry this git refuses the test checkout.
    done = subprocess.run(
        _rev_parse(_checkout(tmp_path)), capture_output=True, text=True, env=_env(), check=False
    )
    assert done.returncode != 0
    assert "dubious ownership" in done.stderr


def test_papaia_ctl_and_its_children_use_a_checkout_of_another_owner(tmp_path: Path) -> None:
    repo = _checkout(tmp_path)
    # A child of a child: lib.cli and the release an upgrade hands over to inherit it.
    done = _trusted(repo, BASH or "bash", "-c", 'exec "$@"', "child", *_rev_parse(repo))
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == ".git"


def test_the_entry_names_the_physical_path_after_the_callers_entries(tmp_path: Path) -> None:
    repo = _checkout(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(repo, target_is_directory=True)
    done = _trusted(
        link, "env",
        GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="core.pager", GIT_CONFIG_VALUE_0="cat",
    )
    assert done.returncode == 0, done.stderr
    env = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
    assert env["GIT_CONFIG_COUNT"] == "2"
    assert (env["GIT_CONFIG_KEY_0"], env["GIT_CONFIG_VALUE_0"]) == ("core.pager", "cat")
    assert env["GIT_CONFIG_KEY_1"] == "safe.directory"
    # git before 2.46 compares the value with the resolved path as it is.
    assert env["GIT_CONFIG_VALUE_1"] == str(repo.resolve())


def test_a_git_dir_of_a_third_owner_is_left_to_git(tmp_path: Path) -> None:
    repo = _checkout(tmp_path)
    # tools/ and the checkout belong to one user, .git to another: git's refusal stands.
    third = '_ctl_runtime_uid() { case "$1" in */.git) echo 4242 ;; *) echo 1000 ;; esac; }'
    done = _trusted(repo, *_rev_parse(repo), before=third)
    assert done.returncode != 0
    assert "dubious ownership" in done.stderr


@pytest.mark.parametrize("owner", ["0", "1000"])
def test_a_checkout_of_root_or_of_the_owner_of_tools_is_trusted(
    tmp_path: Path, owner: str
) -> None:
    repo = _checkout(tmp_path)
    same = f'_ctl_runtime_uid() {{ case "$1" in */tools) echo 1000 ;; *) echo {owner} ;; esac; }}'
    done = _trusted(repo, *_rev_parse(repo), before=same)
    assert done.returncode == 0, done.stderr


def test_a_linked_worktree_is_left_to_git(tmp_path: Path) -> None:
    # Its repository lives elsewhere, so the owners checked here say nothing about it.
    repo = tmp_path / "papaia"
    (repo / "tools").mkdir(parents=True)
    (repo / ".git").write_text("gitdir: /elsewhere/.git/worktrees/papaia\n", encoding="utf-8")
    done = _trusted(repo, "env")
    assert done.returncode == 0, done.stderr
    assert "GIT_CONFIG_COUNT=" not in done.stdout


@pytest.mark.parametrize("count", ["abc", "-1", "99999"])
def test_a_count_that_cannot_be_extended_is_left_alone(tmp_path: Path, count: str) -> None:
    done = _trusted(_checkout(tmp_path), "env", GIT_CONFIG_COUNT=count)
    assert done.returncode == 0, done.stderr
    assert f"GIT_CONFIG_COUNT={count}\n" in done.stdout
    assert "safe.directory" not in done.stdout


def test_papaia_ctl_trusts_the_checkout_before_any_command() -> None:
    text = CTL.read_text(encoding="utf-8")
    sourced = text.index('source "$SH_LIB/runtime.sh"')
    trusted = text.index("\nctl_trust_checkout\n")
    preflight = text.index('ctl_runtime_preflight "${1:-}"')
    assert sourced < trusted < preflight


# ---------------------------------------------------------------------------
# The upgrade's preflight
# ---------------------------------------------------------------------------


def _upgrade(repo: Path):
    assert BASH is not None
    script = _UPGRADE.replace("@UPGRADE@", UPGRADE.as_posix())
    return subprocess.run(
        [BASH, "-c", script, "upgrade", str(repo)],
        capture_output=True, text=True, timeout=30, check=False, env=_env(),
    )


def test_the_upgrade_names_gits_reason_for_a_checkout_it_cannot_use(tmp_path: Path) -> None:
    done = _upgrade(_checkout(tmp_path))
    assert done.returncode == 2
    assert f"git cannot use the checkout {tmp_path / 'papaia'}" in done.stderr
    assert "dubious ownership" in done.stderr
    # Not the advice for a missing checkout: a fresh clone would not help.
    assert "is not a git checkout" not in done.stderr
    assert "Re-clone" not in done.stderr


def test_a_directory_without_git_is_still_no_checkout(tmp_path: Path) -> None:
    repo = tmp_path / "papaia"
    repo.mkdir()
    done = _upgrade(repo)
    assert done.returncode == 2
    assert f"{repo} is not a git checkout." in done.stderr
    assert "Re-clone" in done.stderr

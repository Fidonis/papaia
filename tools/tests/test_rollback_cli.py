"""`papaia-ctl upgrade` and `papaia-ctl rollback` end to end in bash: the way back without
the operator key (MN-12, RE-11, BE-11, BE-13, PLT-62-A3).

A git test clone carries v1.10.0 (the release the upgrade starts from), v1.10.1 (a good
target) and v1.11.0 (a target whose migration fails; the fault sits in the test artifact).
`backup` and `restore` run the real planning, sealing, key check and decryption with the
docker steps replaced by host `tar`: R0 is a real encrypted restore point. `stop`,
`setup`, `start` and `doctor` record their call. The handoff to the papaia-ctl of the
checkout is replaced by a call into the same functions.

`docker` is a shell function over two lists (containers and networks with their Compose
project), so the teardown before the checkout is tested by what is left, and every call is in
the same log as the other steps.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import hang_guard
import pytest
import yaml

from lib import age, backup, backup_crypt, rollback_key
from lib import upgrade_stages as us

TOOLS = Path(__file__).resolve().parents[1]
UPGRADE_SH = TOOLS / "lib" / "sh" / "upgrade.sh"
ADDON_SH = TOOLS / "lib" / "sh" / "addon.sh"
BASH = shutil.which("bash")
GIT = shutil.which("git")
TAR = shutil.which("tar")

pytestmark = pytest.mark.skipif(
    BASH is None or GIT is None or TAR is None, reason="bash, git or tar missing"
)

HOUR = 3600

_HARNESS = r"""
set -euo pipefail
CONFIG_DIR="@CONFIG@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@ROOT@"
PYTHON_BIN="@PYTHON@"
ADDON_IMAGE_FLAGS=()
LAST_BACKUP_ID=""
RESTORE_TRIGGER="restore"
# First, for the functions `rollback` shares with `restore`; the stand-ins below replace the rest.
source "@ADDON@"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
usage() { :; }
is_tty() { return 1; }
confirm() { return 0; }
py_cli() {
    PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$REPO_ROOT" \
        --config-dir "$CONFIG_DIR" "$@"
}
_lock() { if [ -f "$CONFIG_DIR/state/write-lock.json" ]; then echo on; else echo off; fi; }
_require_setup_done() { :; }
_topology_mode() { echo single; }
_verify_images() { echo "verify-images" >> "@LOG@"; }
_addon_image_flags() { :; }
_addon_image_files_remove() { :; }
# The real plan, sealing and manifest; host tar in place of the docker sidecar.
cmd_backup() {
    local rk="" a
    for a in "$@"; do case "$a" in --rollback-key=*) rk="${a#*=}" ;; esac; done
    echo "backup lock=$(_lock) rollback-key=${rk:-none}" >> "@LOG@"
    local -a extra=()
    [ -n "$rk" ] && extra+=(--rollback-key="$rk")
    local plan snapshot="" kind archive source owner
    plan="$(py_cli backup-plan --backup-dir="@BACKUP@" ${extra[@]+"${extra[@]}"} | tr -d '\r')"
    while IFS=$'\t' read -r kind archive source owner; do
        case "$kind" in
            SNAPSHOT) snapshot="$archive" ;;
            configdir)
                tar czf - --exclude=./state -C "$source" . \
                    | py_cli backup-seal --snapshot="$snapshot" --archive="$archive"
                printf '%s\tok\n' "$archive" >> "$snapshot/results.tsv"
                ;;
        esac
    done <<< "$plan"
    LAST_BACKUP_ID="$(py_cli backup-finish --backup-dir="@BACKUP@" --snapshot="$snapshot" \
        | tr -d '\r' | awk -F'\t' '$1 == "ID" { print $2 }')"
}
# The real key check and decryption of R0 with the key on standard input; host tar unpacks.
cmd_restore() {
    echo "restore lock=$(_lock) trigger=$RESTORE_TRIGGER $*" >> "@LOG@"
    local point="" a
    for a in "$@"; do case "$a" in --restore-point=*) point="${a#*=}" ;; esac; done
    local ids snap="" kind archive rest
    ids="$(py_cli backup-identities --identity=-)"
    while IFS=$'\t' read -r kind archive rest; do
        case "$kind" in
            SNAPSHOT) snap="$archive" ;;
            configdir)
                printf '%s\n' "$ids" \
                    | py_cli restore-open --snapshot="$snap" --archive="$archive" --identity=- \
                    | tar xzf - -C "$CONFIG_DIR"
                echo "restored $archive" >> "@LOG@"
                ;;
        esac
    done < <(printf '%s\n' "$ids" | py_cli restore-resolve --restore-point="$point" \
        --identity=- | tr -d '\r')
    # As the erasure check after the start leaves it (test_erasure_verify.py covers that).
    [ ! -e "@DOCKER@/erasure-unfinished" ] \
        || _ERASURE_PROBLEM="the erasure check did not finish"
}
# Takes away what it knows (every name without "left"), or fails as told by a marker file.
cmd_stop() {
    echo "stop lock=$(_lock) head=$(git -C "$REPO_ROOT" rev-parse HEAD)" \
        "project=${COMPOSE_PROJECT_NAME:-} $*" >> "@LOG@"
    [ ! -e "@DOCKER@/stop-fails" ] || exit 2
    local list
    for list in containers networks; do
        [ -f "@DOCKER@/$list" ] || continue
        grep left "@DOCKER@/$list" > "@DOCKER@/tmp" || true
        mv "@DOCKER@/tmp" "@DOCKER@/$list"
    done
    [ ! -e "@DOCKER@/down-after-stop" ] || touch "@DOCKER@/down"
}
# `containers` and `networks`: id, project, name. `stuck-<id>`: cannot be removed.
# `holders-<id>`: who uses the network, so it cannot be removed. `down`: no daemon.
docker() {
    echo "docker $*" >> "@LOG@"
    if [ -e "@DOCKER@/down" ]; then echo "no docker daemon" >&2; return 1; fi
    local arg project="" list=containers rc=0
    case "$1 $2" in
        "ps --all"|"network ls")
            [ "$1" = "ps" ] || list=networks
            for arg in "$@"; do case "$arg" in label=*) project="${arg##*=}" ;; esac; done
            [ -f "@DOCKER@/$list" ] || return 0
            awk -v p="$project" '$2 == p { print $2 "\t" $1 "\t" $3 }' "@DOCKER@/$list"
            ;;
        "stop "*) ;;
        "rm --force"|"network rm")
            [ "$1" = "rm" ] || list=networks
            shift 2
            for arg in "$@"; do
                if [ "$list" = networks ]; then
                    echo "network-rm $arg head=$(git -C "$REPO_ROOT" rev-parse HEAD)" >> "@LOG@"
                    # `attached-<network>` names a container; while it is there, so is the network.
                    if [ -e "@DOCKER@/attached-$arg" ] && grep -q \
                            "^$(cat "@DOCKER@/attached-$arg") " "@DOCKER@/containers"; then
                        echo "network $arg has active endpoints" >&2; rc=1; continue
                    fi
                fi
                if [ -e "@DOCKER@/stuck-$arg" ] || [ -e "@DOCKER@/holders-$arg" ]; then
                    echo "cannot remove $arg" >&2; rc=1; continue
                fi
                awk -v i="$arg" '$1 != i' "@DOCKER@/$list" > "@DOCKER@/tmp"
                mv "@DOCKER@/tmp" "@DOCKER@/$list"
            done
            return "$rc"
            ;;
        "network inspect") cat "@DOCKER@/holders-${*: -1}" ;;
        "volume ls")
            if [ -e "@DOCKER@/no-volumes" ]; then echo "volumes: no answer" >&2; return 1; fi
            for arg in "$@"; do case "$arg" in label=*) project="${arg##*=}" ;; esac; done
            [ -f "@DOCKER@/volumes" ] || return 0
            # `name project key [erasure label]`, "-" for a label that is not there. Without a
            # filter: every volume, as `project label<TAB>name`.
            if [ -z "$project" ]; then
                awk '{ print ($2 == "-" ? "" : $2) "\t" $1 }' "@DOCKER@/volumes"
                return 0
            fi
            awk -v OFS='\t' -v p="$project" '
                $2 == p { if ($3 == "-") $3 = ""; print $1, $2, $3, $4 }' "@DOCKER@/volumes"
            ;;
        "volume inspect")
            if [ -e "@DOCKER@/gone-${*: -1}" ]; then echo "no such volume" >&2; return 1; fi
            if [ -e "@DOCKER@/other-${*: -1}" ]; then echo other; return 0; fi
            awk -v n="${*: -1}" '$1 == n { print ($2 == "-" ? "" : $2) }' "@DOCKER@/volumes"
            ;;
        "volume rm")
            echo "volume-rm $3 head=$(git -C "$REPO_ROOT" rev-parse HEAD)" >> "@LOG@"
            if [ -e "@DOCKER@/in-use-$3" ]; then echo "volume is in use" >&2; return 1; fi
            awk -v n="$3" '$1 != n' "@DOCKER@/volumes" > "@DOCKER@/tmp"
            mv "@DOCKER@/tmp" "@DOCKER@/volumes"
            ;;
        *) echo "unexpected: docker $*" >&2; return 97 ;;
    esac
}
cmd_setup() { echo "setup lock=$(_lock)" >> "@LOG@"; }
cmd_start() { echo "start lock=$(_lock)" >> "@LOG@"; }
cmd_doctor() { echo "doctor" >> "@LOG@"; }
cmd_addon_upgrade() { echo "addon-upgrade $*" >> "@LOG@"; }
_cli_at() {
    # The target's runtime environment (lib/sh/runtime.sh) is not built here.
    ctl_runtime_at() { :; }
    _py_cli_at() {
        local root="$1"; shift
        PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$root" \
            --config-dir "$CONFIG_DIR" "$@"
    }
}
source "@UPGRADE@"
_cli_at
# The handoff runs the papaia-ctl of the checkout; here it continues in this shell.
exec() { shift 2; local cmd="$1"; shift; source "@UPGRADE@"; _cli_at; "cmd_$cmd" "$@"; exit $?; }
cmd="$1"; shift
"cmd_$cmd" "$@"
"""


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    return subprocess.run(
        [GIT, "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-C", str(repo), *args],
        check=True, capture_output=True, text=True, env=env,
    ).stdout.strip()


def _release(repo: Path, version: str, files: dict[str, str]) -> None:
    (repo / "VERSION").write_text(version + "\n", encoding="utf-8")
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", f"release {version}")
    _git(repo, "tag", f"v{version}")


@pytest.fixture()
def clone(tmp_path: Path) -> dict:
    repo = tmp_path / "papaia"
    repo.mkdir()
    _git(repo, "init", "-q")
    # The release the upgrade starts from knows `rollback` (phase 2 runs its papaia-ctl).
    _release(repo, "1.10.0", {
        "src/docker-compose.yml": "services:\n  stub:\n    image: stub\n",
        "tools/lib/sh/upgrade.sh": UPGRADE_SH.read_text(encoding="utf-8"),
    })
    _release(repo, "1.10.1", {"README.md": "good target\n"})
    _release(repo, "1.11.0", {
        "tools/migrations/1.11.0__forced-failure.sh": "#!/usr/bin/env bash\nexit 1\n",
    })
    _git(repo, "checkout", "-q", "--detach", "v1.10.0")

    secret, public = age.generate_identity()
    target = tmp_path / "backup"
    target.mkdir()
    config = tmp_path / "papaia-config"
    config.mkdir()
    (config / ".env").write_text(
        "COMPOSE_PROJECT_NAME=papaia\n"
        f"PAPAIA_BACKUP_RECIPIENTS=betrieb:{public}\n"
        f"PAPAIA_BACKUP_DIR={target}\n",
        encoding="utf-8",
    )
    (config / "deployment.yaml").write_text(
        yaml.safe_dump({"platform_version": "1.10.0", "addons": []}), encoding="utf-8"
    )
    # A canary of the configuration: the restore of R0 must bring it back.
    (config / "canary.txt").write_text("before the upgrade\n", encoding="utf-8")
    backup_crypt.init_target(config, target)
    identity = tmp_path / "operator.key"
    identity.write_text(secret + "\n", encoding="utf-8")
    identity.chmod(0o600)
    docker = tmp_path / "docker"
    docker.mkdir()
    return {"repo": repo, "config": config, "backup": target, "identity": identity,
            "docker": docker,
            "secret": secret, "log": tmp_path / "calls.log",
            "harness": tmp_path / "harness.sh"}


def _run(
    clone: dict, *args: str, stdin: str | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    script = (
        _HARNESS.replace("@CONFIG@", str(clone["config"]))
        .replace("@ROOT@", str(clone["repo"]))
        .replace("@PYTHON@", sys.executable)
        .replace("@TOOLS@", str(TOOLS))
        .replace("@LOG@", str(clone["log"]))
        .replace("@BACKUP@", str(clone["backup"]))
        .replace("@ADDON@", str(ADDON_SH))
        .replace("@UPGRADE@", str(UPGRADE_SH))
        .replace("@DOCKER@", str(clone["docker"]))
    )
    clone["harness"].write_text(script, encoding="utf-8")
    clone["log"].touch()
    return subprocess.run(
        [BASH, str(clone["harness"]), *args], capture_output=True, text=True, input=stdin,
        timeout=hang_guard.seconds(), env=env,
    )


def _calls(clone: dict) -> list[str]:
    return clone["log"].read_text(encoding="utf-8").splitlines()


def _tag(clone: dict, version: str) -> str:
    return _git(clone["repo"], "rev-parse", f"v{version}^{{commit}}")


def _head(clone: dict) -> str:
    return _git(clone["repo"], "rev-parse", "HEAD")


def _keys(clone: dict) -> list[Path]:
    folder = clone["config"] / "state" / "rollback"
    return sorted(folder.iterdir()) if folder.is_dir() else []


def _audit(clone: dict) -> list[dict]:
    path = clone["config"] / "audit" / "papaia-ctl.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _no_secret_anywhere(clone: dict, *outputs: str) -> None:
    secret = clone["secret"].upper()
    texts = [*outputs, clone["log"].read_text(encoding="utf-8"),
             json.dumps(_audit(clone))]
    texts += [p.read_text(encoding="utf-8") for p in clone["config"].glob("*.log")]
    for text in texts:
        assert "AGE-SECRET-KEY" not in text.upper()
        assert secret not in text.upper()


def _has(clone: dict, kind: str, *rows: str) -> None:
    (clone["docker"] / kind).write_text("".join(f"{row}\n" for row in rows), encoding="utf-8")


def _left(clone: dict, kind: str) -> list[str]:
    """The names Docker still lists."""
    text = (clone["docker"] / kind).read_text(encoding="utf-8")
    return [line.split()[2] for line in text.splitlines()]


def _mark(clone: dict, name: str, text: str = "") -> Path:
    path = clone["docker"] / name
    path.write_text(text, encoding="utf-8")
    return path


def _addons(clone: dict, active: bool = True, **projects: str) -> None:
    (clone["config"] / "deployment.yaml").write_text(yaml.safe_dump({
        "platform_version": "1.10.0",
        "addons": [{"name": name.replace("_", "-"), "path": f"../{name}", "project": project,
                    "active": active} for name, project in projects.items()],
    }), encoding="utf-8")


def _upgrade_and_fail(clone: dict) -> subprocess.CompletedProcess:
    # Not a single operator key on this run.
    result = _run(clone, "upgrade", "--version=1.11.0", "-y", "--insecure-images")
    assert result.returncode == 3, result.stdout + result.stderr
    return result


# ── MN-12: the way back without the operator key ────────────────────────────


def test_a_failed_upgrade_goes_back_with_one_command_and_without_the_operator_key(clone):
    failed = _upgrade_and_fail(clone)
    out = failed.stdout + failed.stderr
    assert "1.11.0__forced-failure" in out
    assert "papaia-ctl rollback -y" in out
    state = us.load_state(clone["config"])
    (key,) = _keys(clone)
    assert key.name == f"{state['id']}.key"
    assert "backup lock=off rollback-key=" + state["id"] in _calls(clone)
    # R0 is encrypted to the operator recipient and to the rollback key.
    entry = backup.load_index(clone["backup"])["backups"][0]
    assert entry["id"] == state["restore_point"]
    assert [r["name"] for r in entry["recipients"]] == [
        "betrieb", rollback_key.recipient_name(state["id"]),
    ]
    assert us.read_lock(clone["config"]).active
    (clone["config"] / "canary.txt").write_text("changed by the failed upgrade\n")

    clone["log"].write_text("")
    back = _run(clone, "rollback", "-y")
    out = back.stdout + back.stderr
    assert back.returncode == 0, out
    assert "no operator key is needed" in out
    assert _head(clone) == _tag(clone, "1.10.0")
    calls = _calls(clone)
    restore = next(c for c in calls if c.startswith("restore "))
    assert "lock=on trigger=rollback" in restore
    assert f"--restore-point={state['restore_point']}" in restore
    assert "--restart-clean" in restore and "--identity=-" in restore
    assert "restored configdir.tar.gz.age" in calls or any(c.startswith("restored ") for c in calls)
    assert calls[-1] == "doctor"
    assert (clone["config"] / "canary.txt").read_text() == "before the upgrade\n"
    assert not us.read_lock(clone["config"]).active
    assert us.load_state(clone["config"])["abandoned"] is not None
    assert _keys(clone) == []
    operations = [r["operation"] for r in _audit(clone)]
    assert "upgrade.rollback" in operations
    deleted = [r for r in _audit(clone) if r["event"] == "rollback_key_deleted"]
    assert deleted[-1]["detail"]["reason"] == "rolled back"
    _no_secret_anywhere(clone, failed.stdout, failed.stderr, back.stdout, back.stderr)


def test_a_rollback_does_not_end_as_complete_after_an_unfinished_erasure_check(clone):
    """Doctor knows nothing of such a check, so the command has to say it itself (#1138)."""
    _upgrade_and_fail(clone)
    (clone["docker"] / "erasure-unfinished").touch()

    back = _run(clone, "rollback", "-y")

    assert back.returncode == 3, back.stdout + back.stderr
    assert "OK: rollback complete" not in back.stdout
    assert "the erasure check did not finish" in back.stderr
    assert "papaia-ctl person verify-erasures" in back.stderr
    # The rollback itself went through.
    assert _head(clone) == _tag(clone, "1.10.0")
    assert not us.read_lock(clone["config"]).active


@pytest.mark.parametrize("addons, profiles, said", [
    (["papaia-flow"], "librechat", True),
    (["papaia-flow"], "librechat,lifecycle", False),
    ([], "librechat", False),
])
def test_deletions_in_the_add_ons_are_named_before_the_confirmation(clone, addons, profiles, said):
    """Nothing applies them again without an erasure journal at the backup target."""
    _upgrade_and_fail(clone)
    with open(clone["config"] / ".env", "a", encoding="utf-8") as env:
        env.write(f"COMPOSE_PROFILES={profiles}\n")
    (clone["config"] / "deployment.yaml").write_text(yaml.safe_dump({
        "platform_version": "1.10.0",
        "addons": [{"name": name, "path": f"../{name}", "active": True} for name in addons],
    }), encoding="utf-8")

    asked = _run(clone, "rollback")

    assert asked.returncode == 2, asked.stdout + asked.stderr
    assert "without confirmation" in asked.stderr
    assert ("deleted in the add-ons themselves" in asked.stderr) is said
    assert _head(clone) == _tag(clone, "1.11.0")


def test_a_second_rollback_has_nothing_to_do(clone: dict):
    _upgrade_and_fail(clone)
    assert _run(clone, "rollback", "-y").returncode == 0
    again = _run(clone, "rollback", "-y")
    assert again.returncode == 2
    assert "already rolled back" in again.stderr


def test_a_key_that_does_not_open_r0_changes_nothing(clone: dict):
    _upgrade_and_fail(clone)
    head = _head(clone)
    stranger = clone["identity"].parent / "stranger.key"
    stranger.write_text(age.generate_identity()[0] + "\n", encoding="utf-8")
    result = _run(clone, "rollback", "-y", f"--identity={stranger}")
    assert result.returncode == 2
    assert "nothing was changed" in result.stderr
    assert _head(clone) == head
    assert us.read_lock(clone["config"]).active
    assert not any(c.startswith("restore") for c in _calls(clone))


# ── the window ──────────────────────────────────────────────────────────────


def _finished_upgrade(clone: dict) -> dict:
    result = _run(clone, "upgrade", "--version=1.10.1", "-y", "--insecure-images")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "The rollback key of this upgrade stays until" in result.stdout
    state = us.load_state(clone["config"])
    assert state["finished"] is not None
    assert len(_keys(clone)) == 1
    return state


def _age_run(clone: dict, hours: int) -> None:
    state = us.load_state(clone["config"])
    state["finished"] -= hours * HOUR
    us._save(clone["config"], state)


def _doctor(clone: dict) -> dict:
    out = subprocess.run(
        [sys.executable, "-m", "lib.cli", "--repo-root", str(clone["repo"]), "--config-dir",
         str(clone["config"]), "doctor", "rollback_window", "--json"],
        capture_output=True, text=True, cwd=TOOLS, env={**os.environ, "PYTHONPATH": str(TOOLS)},
        timeout=hang_guard.seconds(),
    )
    (check,) = json.loads(out.stdout)["checks"]
    return check


def test_after_the_window_the_key_is_gone_and_rollback_needs_the_operator_key(clone: dict):
    _finished_upgrade(clone)
    assert _doctor(clone)["status"] == "pass"
    _age_run(clone, 73)
    # A key left past its window is reported before anything removes it.
    assert _doctor(clone)["status"] == "fail"

    head = _head(clone)
    refused = _run(clone, "rollback", "-y", "--accept-data-loss")
    assert refused.returncode == 2
    assert "--identity" in refused.stderr and "Nothing was changed" in refused.stderr
    assert _keys(clone) == []
    assert _head(clone) == head
    assert _doctor(clone)["status"] == "skip"

    back = _run(clone, "rollback", "-y", "--accept-data-loss",
                f"--identity={clone['identity']}")
    assert back.returncode == 0, back.stdout + back.stderr
    assert _head(clone) == _tag(clone, "1.10.0")
    _no_secret_anywhere(clone, back.stdout, back.stderr)


def test_the_key_from_standard_input_works_after_the_window(clone: dict):
    _finished_upgrade(clone)
    _age_run(clone, 80)
    back = _run(clone, "rollback", "-y", "--accept-data-loss", "--identity=-",
                stdin=clone["identity"].read_text())
    assert back.returncode == 0, back.stdout + back.stderr


def test_rolling_back_a_finished_upgrade_needs_the_data_loss_confirmed(clone: dict):
    _finished_upgrade(clone)
    head = _head(clone)
    refused = _run(clone, "rollback", "-y")
    assert refused.returncode == 2
    assert "--accept-data-loss" in refused.stderr
    # The moment as a date the operator can read, not as epoch seconds.
    assert re.search(r"finished at \d{4}-\d\d-\d\d \d\d:\d\d \S+ and", refused.stderr)
    assert _head(clone) == head
    assert len(_keys(clone)) == 1
    back = _run(clone, "rollback", "-y", "--accept-data-loss")
    assert back.returncode == 0, back.stdout + back.stderr
    assert _keys(clone) == []


@pytest.mark.parametrize("profiles, release, warned", [
    ("keycloak,lifecycle", "", True),
    ("lifecycle,keycloak", "", True),
    ("keycloak,papaia-lifecycle", "", False),
    ("keycloak,lifecycle", "_restore_seed_startgate() { :; }\n", False),
])
def test_rollback_says_when_the_release_deactivates_accounts(
    clone: dict, profiles: str, release: str, warned: bool
):
    """Before anything changes: the guide for it is not in the checkout afterwards."""
    if release:
        _release(clone["repo"], "1.10.0-new", {"tools/lib/sh/backup.sh": release})
        _git(clone["repo"], "tag", "-f", "v1.10.0")
    with open(clone["config"] / ".env", "a", encoding="utf-8") as env:
        env.write(f"COMPOSE_PROFILES={profiles}\n")
    _finished_upgrade(clone)
    refused = _run(clone, "rollback", "-y")
    assert refused.returncode == 2
    assert ("deactivates every account" in refused.stderr) is warned


@pytest.mark.parametrize("profiles, release, warned", [
    ("keycloak,lifecycle", "_restore_seed_startgate() { :; }\n", True),
    ("keycloak", "_restore_seed_startgate() { :; }\n", False),
    ("keycloak,lifecycle", "_startgate_expect_replay() { :; }\n", False),
])
def test_rollback_says_when_the_doctor_of_the_release_asks_for_recover_snapshot(
    clone: dict, profiles: str, release: str, warned: bool
):
    """That release does not count the start gate's replay as part of the restore."""
    _release(clone["repo"], "1.10.0-new", {"tools/lib/sh/backup.sh": release})
    _git(clone["repo"], "tag", "-f", "v1.10.0")
    with open(clone["config"] / ".env", "a", encoding="utf-8") as env:
        env.write(f"COMPOSE_PROFILES={profiles}\n")
    _finished_upgrade(clone)
    refused = _run(clone, "rollback", "-y")
    assert refused.returncode == 2
    assert ("Do not run 'papaia-ctl recover-snapshot'" in refused.stderr) is warned


# A release whose erasure probe knows the core's own sources and nothing else, as 1.15.0.
_OLD_PROBE = 'CORE_SOURCES = ("identity", "core-chat", "model-gateway")\n'
_PROBE_FILES = ("host_restore.py", "erasure_journal.py", "core_journal.py")


def _entry(clone: dict, module: str, at: str = "2099-01-01T00:00:00Z", **changed: object) -> None:
    folder = clone["backup"] / "erasure-journal"
    folder.mkdir(exist_ok=True)
    with open(folder / f"{module}.jsonl", "a", encoding="utf-8") as journal:
        journal.write(json.dumps({"module": module, "seq": 1, "kind": "erase",
                                  "object_ref": "row-1", "at": at, **changed}) + "\n")


def _goes_back_to(clone: dict, files: dict[str, str]) -> None:
    repo = clone["repo"]
    _release(repo, "1.10.0-new", {f"tools/lib/{n}": text for n, text in files.items()})
    # The rollback compares VERSION with the release it goes back to.
    (repo / "VERSION").write_text("1.10.0\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-a", "--amend", "-m", "release 1.10.0")
    _git(repo, "tag", "-f", "v1.10.0")


@pytest.mark.parametrize("finished", [True, False])
def test_rollback_says_when_the_erasure_probe_of_the_release_will_fail(clone, finished):
    """Before anything changes: that release ends with exit 3 and asks for another restore."""
    _goes_back_to(clone, {"host_restore.py": _OLD_PROBE})
    (_finished_upgrade if finished else _upgrade_and_fail)(clone)
    head = _head(clone)
    for module in ("papaia-work", "papaia-work", "papaia-memory", "core-chat"):
        _entry(clone, module)

    refused = _run(clone, "rollback")

    assert refused.returncode == 2
    assert "papaia-memory (1), papaia-work (2)\n" in refused.stderr
    assert "exit code 3" in refused.stderr and "'erasure probe failed'" in refused.stderr
    # A finished run has no write lock: `--release-lock` would be refused there.
    after = "doctor" if finished else "upgrade --release-lock -y"
    assert f"papaia-ctl {after} --config-dir={clone['config']}" in refused.stderr
    assert ("--release-lock" in refused.stderr) is not finished
    assert _head(clone) == head


@pytest.mark.parametrize("case", ["no journal", "older", "known", "no probe", "add-on of R0"])
def test_rollback_says_nothing_when_the_erasure_probe_will_pass(clone, case):
    module, at = "papaia-work", "2099-01-01T00:00:00Z"
    files = {"host_restore.py": _OLD_PROBE}
    if case == "known":  # the files of this release, which applies both journals
        files = {name: (TOOLS / "lib" / name).read_text(encoding="utf-8")
                 for name in _PROBE_FILES}
        _entry(clone, "papaia-memory")
    elif case == "no probe":
        files = {"other.py": ""}
    elif case == "older":
        at = "2020-01-01T00:00:00Z"
    elif case == "add-on of R0":
        module = "flow"
    _goes_back_to(clone, files)
    _upgrade_and_fail(clone)
    if case == "add-on of R0":
        [manifest] = clone["backup"].rglob("manifest.yaml")
        manifest.write_text(yaml.safe_dump(
            {**yaml.safe_load(manifest.read_text(encoding="utf-8")), "addons": ["flow"]}),
            encoding="utf-8")
    if case != "no journal":
        _entry(clone, module, at)

    refused = _run(clone, "rollback")

    assert refused.returncode == 2
    assert "without confirmation" in refused.stderr
    assert "erasure probe" not in refused.stderr


@pytest.mark.parametrize("case", ["journal", "release"])
def test_rollback_goes_on_when_the_erasure_probe_cannot_be_told(clone, case):
    _goes_back_to(clone, {"host_restore.py": "def (" if case == "release" else _OLD_PROBE})
    _upgrade_and_fail(clone)
    _entry(clone, "papaia-work", **({"seq": "x"} if case == "journal" else {}))

    asked = _run(clone, "rollback")

    assert asked.returncode == 2
    assert "cannot be told (reason above)" in asked.stderr
    assert "without confirmation" in asked.stderr
    assert "Traceback" not in asked.stderr


def test_a_commit_the_checkout_does_not_have_is_no_release_without_a_probe(clone, tmp_path):
    _upgrade_and_fail(clone)
    _entry(clone, "papaia-work")
    point = us.load_state(clone["config"])["restore_point"]

    def journals(commit: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "lib.cli", "--repo-root", str(clone["repo"]),
             "--config-dir", str(clone["config"]), "upgrade-stage", "rollback-journals",
             f"--restore-point={point}", f"--from-commit={commit}"],
            capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(TOOLS)},
            check=False)

    missing = journals("0" * 40)
    assert missing.returncode == 2 and "does not have the commit" in missing.stderr
    there = journals(_tag(clone, "1.10.0"))
    assert there.returncode == 0 and there.stdout == "", there.stderr


def test_finalize_deletes_the_key(clone: dict):
    _finished_upgrade(clone)
    assert _run(clone, "upgrade", "--finalize").returncode == 2
    assert len(_keys(clone)) == 1
    done = _run(clone, "upgrade", "--finalize", "-y")
    assert done.returncode == 0, done.stderr
    assert _keys(clone) == []
    assert _doctor(clone)["status"] == "skip"
    refused = _run(clone, "rollback", "-y", "--accept-data-loss")
    assert refused.returncode == 2 and "--identity" in refused.stderr


def test_a_scheduled_backup_removes_a_key_past_its_window(clone: dict):
    _finished_upgrade(clone)
    _age_run(clone, 73)
    result = _run(clone, "backup")
    assert result.returncode == 0, result.stdout + result.stderr
    assert _keys(clone) == []
    assert "time is over" in result.stderr


# ── RE-85: without a rollback key ────────────────────────────────────────────


def test_without_a_rollback_key_the_upgrade_needs_the_operator_key(clone: dict):
    head = _head(clone)
    refused = _run(clone, "upgrade", "--version=1.11.0", "-y", "--insecure-images",
                   "--no-rollback-key")
    assert refused.returncode == 2
    assert us.NO_KEY_MESSAGE in refused.stderr
    assert _head(clone) == head
    assert us.load_state(clone["config"]) is None
    assert _keys(clone) == []

    failed = _run(clone, "upgrade", "--version=1.11.0", "-y", "--insecure-images",
                  "--no-rollback-key", f"--identity={clone['identity']}")
    assert failed.returncode == 3
    assert _keys(clone) == []
    entry = backup.load_index(clone["backup"])["backups"][0]
    assert [r["name"] for r in entry["recipients"]] == ["betrieb"]
    refused = _run(clone, "rollback", "-y")
    assert refused.returncode == 2 and "--identity" in refused.stderr
    back = _run(clone, "rollback", "-y", f"--identity={clone['identity']}")
    assert back.returncode == 0, back.stdout + back.stderr
    assert _head(clone) == _tag(clone, "1.10.0")


def test_a_run_that_stops_before_r0_leaves_no_key(clone: dict):
    # The confirmation is refused (no terminal, no -y): stage 1 never begins.
    result = _run(clone, "upgrade", "--version=1.11.0", "--insecure-images")
    assert result.returncode == 2
    assert _keys(clone) == []
    assert us.load_state(clone["config"]) is None


def test_a_retry_of_a_run_without_a_rollback_key_needs_the_operator_key(clone: dict):
    failed = _run(clone, "upgrade", "--version=1.11.0", "-y", "--insecure-images",
                  "--no-rollback-key", f"--identity={clone['identity']}")
    assert failed.returncode == 3, failed.stdout + failed.stderr
    state = us.load_state(clone["config"])
    assert state["finished"] is None and _keys(clone) == []
    head = _head(clone)
    clone["log"].write_text("")
    # The retry runs without --no-rollback-key and without --identity: the kept run has no
    # rollback key, so nothing in this call proves a way back to R0.
    retry = _run(clone, "upgrade", "--version=1.11.0", "-y", "--insecure-images")
    assert retry.returncode == 2, retry.stdout + retry.stderr
    assert us.NO_KEY_MESSAGE in retry.stderr
    assert _head(clone) == head
    assert us.load_state(clone["config"]) == state
    assert not any(c.startswith(("stop", "backup", "setup", "start")) for c in _calls(clone))
    assert _keys(clone) == []

    again = _run(clone, "upgrade", "--version=1.11.0", "-y", "--insecure-images",
                 f"--identity={clone['identity']}")
    assert again.returncode == 3, again.stdout + again.stderr
    assert any(c.startswith("stop") for c in _calls(clone))


def test_the_second_phase_of_rollback_alone_is_refused_for_another_point(clone: dict):
    _upgrade_and_fail(clone)
    state = us.load_state(clone["config"])
    head = _head(clone)
    clone["log"].write_text("")
    key = rollback_key.identity(clone["config"], state["id"])
    wrong_point = _run(clone, "rollback", f"--resume-upgrade-id={state['id']}",
                       "--resume-restore-point=20200101T000000Z", stdin=key + "\n")
    assert wrong_point.returncode == 2, wrong_point.stdout + wrong_point.stderr
    wrong_id = _run(clone, "rollback", "--resume-upgrade-id=00000000-0000-4000-8000-000000000000",
                    f"--resume-restore-point={state['restore_point']}", stdin=key + "\n")
    assert wrong_id.returncode == 2, wrong_id.stdout + wrong_id.stderr
    assert "not the run to roll back" in wrong_id.stderr
    assert not any(c.startswith("restore") for c in _calls(clone))
    assert _head(clone) == head
    assert us.read_lock(clone["config"]).active


def test_the_second_phase_alone_keeps_the_data_loss_guard(clone: dict):
    state = _finished_upgrade(clone)
    clone["log"].write_text("")
    key = rollback_key.identity(clone["config"], state["id"])
    refused = _run(clone, "rollback", f"--resume-upgrade-id={state['id']}",
                   f"--resume-restore-point={state['restore_point']}", "-y", stdin=key + "\n")
    assert refused.returncode == 2, refused.stdout + refused.stderr
    assert "--accept-data-loss" in refused.stderr
    assert not any(c.startswith("restore") for c in _calls(clone))
    assert len(_keys(clone)) == 1



# ── a reader that stops early under pipefail ────────────────────────────────

# A git that, for the upgrade script of a release, keeps writing long after the line that
# `rollback` looks for: a reader that stops at the first match leaves it writing into a
# closed pipe, and it dies of SIGPIPE.
_LATE_GIT = """#!/usr/bin/env bash
"$STUB_REAL_GIT" "$@" || exit
for arg in "$@"; do
    case "$arg" in
        *:tools/lib/sh/upgrade.sh) yes "# still writing" | head -c 4194304; exit ;;
    esac
done
"""


def _late_git(clone: dict) -> dict[str, str]:
    fake = clone["harness"].parent / "late-git"
    fake.mkdir(exist_ok=True)
    stub = fake / "git"
    stub.write_text(_LATE_GIT, encoding="utf-8")
    stub.chmod(0o755)
    assert GIT is not None
    return {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", "STUB_REAL_GIT": GIT}


def _retag(clone: dict, version: str, content: str | None) -> None:
    """Moves the tag v<version> to a commit whose upgrade script is `content` (None: gone)."""
    repo = clone["repo"]
    head = _head(clone)
    _git(repo, "checkout", "-q", "--detach", f"v{version}")
    if content is None:
        _git(repo, "rm", "-q", "tools/lib/sh/upgrade.sh")
    else:
        (repo / "tools/lib/sh/upgrade.sh").write_text(content, encoding="utf-8")
        _git(repo, "add", "tools/lib/sh/upgrade.sh")
    _git(repo, "commit", "-q", "-m", f"release {version}, changed")
    _git(repo, "tag", "-f", f"v{version}")
    _git(repo, "checkout", "-q", "--detach", head)


def test_the_late_git_is_killed_by_sigpipe_behind_an_early_reader(clone: dict):
    # The construction the next test relies on: under pipefail the old check fails.
    env = _late_git(clone)
    assert BASH is not None
    piped = subprocess.run(
        [BASH, "-c", f'set -o pipefail; git -C "{clone["repo"]}" show '
                     f'"{_tag(clone, "1.10.0")}:tools/lib/sh/upgrade.sh" '
                     "| grep -q '^cmd_rollback()'"],
        capture_output=True, env=env, check=False, timeout=hang_guard.seconds(),
    )
    assert piped.returncode == 141


def test_a_rollback_is_not_refused_when_the_reader_stops_early(clone: dict):
    _upgrade_and_fail(clone)
    clone["log"].write_text("")
    back = _run(clone, "rollback", "-y", env=_late_git(clone))
    out = back.stdout + back.stderr
    assert "has no 'rollback' command" not in out
    assert back.returncode == 0, out
    assert _head(clone) == _tag(clone, "1.10.0")
    assert _calls(clone)[-1] == "doctor"


def test_a_release_without_the_command_is_refused_as_before(clone: dict):
    _upgrade_and_fail(clone)
    _retag(clone, "1.10.0", "# an upgrade script without the rollback command\n")
    head = _head(clone)
    clone["log"].write_text("")
    refused = _run(clone, "rollback", "-y", env=_late_git(clone))
    assert refused.returncode == 2
    assert "Release 1.10.0 has no 'rollback' command. Go back step by step" in refused.stderr
    assert refused.stderr.index("papaia-ctl stop --clean-up --addons") < refused.stderr.index(
        "checkout v1.10.0")
    assert "papaia-ctl restore --restore-point=" in refused.stderr
    assert _head(clone) == head
    assert not any(c.startswith("restore") for c in _calls(clone))
    assert us.read_lock(clone["config"]).active


def test_an_unreadable_upgrade_script_of_the_release_has_its_own_error(clone: dict):
    _upgrade_and_fail(clone)
    _retag(clone, "1.10.0", None)
    head = _head(clone)
    clone["log"].write_text("")
    refused = _run(clone, "rollback", "-y")
    assert refused.returncode == 2
    assert "has no 'rollback' command" not in refused.stderr
    assert "Cannot read tools/lib/sh/upgrade.sh of release 1.10.0" in refused.stderr
    assert refused.stderr.index("papaia-ctl stop --clean-up --addons") < refused.stderr.index(
        "checkout v1.10.0")
    assert "papaia-ctl restore --restore-point=" in refused.stderr
    assert _head(clone) == head
    assert not any(c.startswith("restore") for c in _calls(clone))
    assert us.read_lock(clone["config"]).active


# ── the teardown before the checkout moves back ─────────────────────────────


def _index(calls: list[str], start: str) -> int:
    return next(i for i, c in enumerate(calls) if c.startswith(start))


def _never_a_volume(calls: list[str]) -> None:
    for call in calls:
        if call.startswith(("docker ", "stop ")) and not call.startswith("docker volume ls "):
            assert not {"-v", "--volumes", "volume"} & set(call.split()), call


def test_the_running_release_takes_everything_down_before_the_checkout_moves(clone: dict):
    _upgrade_and_fail(clone)
    _addons(clone, papaia_flow="papaia-flow")
    # "left": a service of a profile switched off since, or of an interrupted upgrade.
    _has(clone, "containers", "c1 papaia papaia-keycloak-1", "c2 papaia papaia-left-guard-1",
         "c3 papaia-flow papaia-flow-left-1", "c4 other other-left-1")
    _has(clone, "networks", "n1 papaia papaia-net", "n2 papaia papaia-left-net",
         "n3 papaia-flow papaia-flow-left-net", "n4 other other-left-net")
    target = _head(clone)
    clone["log"].write_text("")

    back = _run(clone, "rollback", "-y")

    out = back.stdout + back.stderr
    assert back.returncode == 0, out
    # Nothing of another project was touched, everything of this installation is gone.
    assert _left(clone, "containers") == ["other-left-1"]
    assert _left(clone, "networks") == ["other-left-net"]
    calls = _calls(clone)
    # The checkout was still the running release's when `stop` ran, with the core's project.
    assert calls[_index(calls, "stop ")] == (
        f"stop lock=on head={target} project=papaia --clean-up --addons"
        f" --config-dir={clone['config']}")
    assert (_index(calls, "stop ") < _index(calls, "docker stop c2")
            < _index(calls, "docker rm --force c2") < _index(calls, "docker rm --force c3")
            < _index(calls, "docker network rm n2") < _index(calls, "restore "))
    assert "Removing the containers left of project papaia: papaia-left-guard-1" in out
    _never_a_volume(calls)
    assert _head(clone) == _tag(clone, "1.10.0")


@pytest.mark.parametrize("env", [None, "", "OTHER=1\n", "COMPOSE_PROJECT_NAME=papaia\n"])
def test_without_a_usable_env_of_the_checkout_only_this_installation_is_touched(
    clone: dict, env: str | None
):
    """`papaia` is what a missing name usually means, and here another installation."""
    config = clone["config"] / ".env"
    config.write_text(config.read_text().replace(
        "COMPOSE_PROJECT_NAME=papaia\n", "COMPOSE_PROJECT_NAME=kunde\n"))
    _upgrade_and_fail(clone)
    checkout = clone["repo"] / "src" / ".env"
    if env is not None:
        checkout.write_text(env)
    _has(clone, "containers", "c1 kunde kunde-left-1", "c2 papaia papaia-left-1")
    _has(clone, "networks", "n1 kunde kunde-left-net", "n2 papaia papaia-left-net")

    back = _run(clone, "rollback", "-y")

    assert back.returncode == 0, back.stdout + back.stderr
    assert _left(clone, "containers") == ["papaia-left-1"]
    assert _left(clone, "networks") == ["papaia-left-net"]
    # The restore of the release gone back to takes src/.env and fails without it.
    assert "COMPOSE_PROJECT_NAME=kunde" in checkout.read_text()
    assert "project=kunde" in next(c for c in _calls(clone)[::-1] if c.startswith("stop "))


def test_a_stop_that_fails_does_not_hold_the_rollback(clone: dict):
    """An interrupted upgrade: the configuration does not resolve, `stop` ends with 2."""
    _upgrade_and_fail(clone)
    _mark(clone, "stop-fails")
    _has(clone, "containers", "c1 papaia papaia-keycloak-1")
    _has(clone, "networks", "n1 papaia papaia-net")

    back = _run(clone, "rollback", "-y")

    assert back.returncode == 0, back.stdout + back.stderr
    assert "'stop' did not finish (status 2)" in back.stderr
    assert _left(clone, "containers") == [] and _left(clone, "networks") == []


def _still_there(clone: dict, result: subprocess.CompletedProcess, head: str) -> None:
    """Stopped before the checkout: nothing moved, the key and the run are kept."""
    assert result.returncode == 3, result.stdout + result.stderr
    assert "run the same 'papaia-ctl rollback' again" in result.stderr
    assert _head(clone) == head
    assert not any(c.startswith("restore") for c in _calls(clone))
    assert len(_keys(clone)) == 1
    assert us.load_state(clone["config"])["abandoned"] is None


def test_a_container_that_stays_stops_the_rollback_and_a_second_one_finishes(clone: dict):
    _upgrade_and_fail(clone)
    head = _head(clone)
    _has(clone, "containers", "c1 papaia papaia-left-1")
    stuck = _mark(clone, "stuck-c1")

    first = _run(clone, "rollback", "-y")

    _still_there(clone, first, head)
    assert "container papaia-left-1 of project papaia (docker rm --force c1)" in first.stderr
    # The core stage failed, so that is how the upgrade goes on.
    assert "To go on with the upgrade instead: papaia-ctl upgrade --resume" in first.stderr
    assert us.read_lock(clone["config"]).active
    assert "stage=rollback-teardown" in (clone["config"] / "upgrade.log").read_text()

    stuck.unlink()
    second = _run(clone, "rollback", "-y")
    assert second.returncode == 0, second.stdout + second.stderr
    assert _head(clone) == _tag(clone, "1.10.0")
    assert _left(clone, "containers") == []


def test_without_docker_nothing_is_changed(clone: dict):
    _upgrade_and_fail(clone)
    head = _head(clone)
    clone["log"].write_text("")
    _mark(clone, "down")
    refused = _run(clone, "rollback", "-y")
    assert refused.returncode == 3
    assert "nothing was changed" in refused.stderr
    assert _head(clone) == head
    assert not any(c.startswith(("stop", "restore")) for c in _calls(clone))


def test_docker_gone_during_the_teardown_is_never_taken_for_nothing_left(clone: dict):
    _finished_upgrade(clone)
    head = _head(clone)
    _mark(clone, "down-after-stop")
    first = _run(clone, "rollback", "-y", "--accept-data-loss")
    _still_there(clone, first, head)
    assert "the containers of project papaia: Docker did not list them" in first.stderr
    assert "To stay on 1.10.1 instead: papaia-ctl start --addons" in first.stderr


def test_a_network_of_an_add_on_r0_does_not_hold_must_go(clone: dict):
    """The release gone back to does not know the add-on; with PAPAIA_SUBNET_POOL its `start`
    refuses over the network."""
    _upgrade_and_fail(clone)
    _addons(clone, papaia_flow="papaia-flow")
    head = _head(clone)
    _has(clone, "networks", "n1 papaia-flow papaia-flow-left-net")
    holders = _mark(clone, "holders-n1", "somebody-1 ")

    first = _run(clone, "rollback", "-y")

    _still_there(clone, first, head)
    assert ("network papaia-flow-left-net of project papaia-flow, used by somebody-1 "
            "(docker network disconnect papaia-flow-left-net <container>)") in first.stderr
    assert not any("disconnect" in c for c in _calls(clone))

    holders.unlink()
    assert _run(clone, "rollback", "-y").returncode == 0
    assert _left(clone, "networks") == []


@pytest.mark.parametrize("active", [True, False], ids=["stopped", "removed"])
def test_a_network_alone_of_an_add_on_r0_does_not_hold_goes_before_the_checkout(
    clone: dict, active: bool
):
    """`addon stop --clean-up` leaves the network the core is attached to: no container of the
    add-on is there any more. After `addon remove` the entry is inactive as well."""
    _upgrade_and_fail(clone)
    _addons(clone, active, papaia_flow="papaia-flow")
    head = _head(clone)
    _has(clone, "containers", "c1 papaia papaia-left-gateway-1")
    _has(clone, "networks", "n1 papaia-flow papaia-left-flow-net")
    _mark(clone, "attached-n1", "c1")
    clone["log"].write_text("")

    back = _run(clone, "rollback", "-y")

    assert back.returncode == 0, back.stdout + back.stderr
    assert _left(clone, "networks") == []
    calls = _calls(clone)
    assert [c for c in calls if c.startswith("network-rm")] == [f"network-rm n1 head={head}"]
    assert _index(calls, "docker rm --force c1") < _index(calls, "network-rm")
    # Only an add-on that is installed loses its data in the restore.
    assert ("The restore point does not hold these add-ons" in back.stderr) is active


def test_the_network_of_a_removed_add_on_stays_while_its_project_has_containers(clone: dict):
    """An operator may run a project of that name by now. Its containers may be stopped: Docker
    would remove their network then, and they would not start again."""
    _upgrade_and_fail(clone)
    _addons(clone, False, paperless="paperless")
    _has(clone, "containers", "c1 paperless paperless-left-web-1")
    _has(clone, "networks", "n1 paperless paperless-left-net")
    back = _run(clone, "rollback", "-y")
    assert back.returncode == 0, back.stdout + back.stderr
    assert _left(clone, "containers") == ["paperless-left-web-1"]
    assert _left(clone, "networks") == ["paperless-left-net"]
    assert not any(c.startswith("network-rm") for c in _calls(clone))
    assert ("Network paperless-left-net of the removed add-on project paperless stays: the "
            "project has containers (paperless-left-web-1)") in back.stderr


def test_a_network_the_old_release_uses_again_may_stay(clone: dict):
    """A container of the operator on the core's network does not block the way back."""
    _upgrade_and_fail(clone)
    _has(clone, "networks", "n1 papaia papaia-left-net")
    _mark(clone, "holders-n1", "monitoring-1 ")
    back = _run(clone, "rollback", "-y")
    assert back.returncode == 0, back.stdout + back.stderr
    assert "Network papaia-left-net, used by monitoring-1" in back.stderr
    assert not any("disconnect" in c for c in _calls(clone))


def test_a_checkout_that_does_not_move_says_so_and_a_second_rollback_finishes(clone: dict):
    _finished_upgrade(clone)
    head = _head(clone)
    lock = clone["repo"] / ".git" / "index.lock"
    lock.touch()
    first = _run(clone, "rollback", "-y", "--accept-data-loss")
    _still_there(clone, first, head)
    assert "Could not check out v1.10.0" in first.stderr
    assert "nothing was changed" not in first.stderr
    lock.unlink()
    second = _run(clone, "rollback", "-y", "--accept-data-loss")
    assert second.returncode == 0, second.stdout + second.stderr


def test_the_add_ons_r0_does_not_hold_are_named_before_the_confirmation(clone: dict):
    _upgrade_and_fail(clone)
    # As if papaia-data had been installed when R0 was taken.
    (path,) = clone["backup"].glob(f"**/{backup.MANIFEST_NAME}")
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert manifest["addons"] == []
    path.write_text(yaml.safe_dump({**manifest, "addons": ["papaia-data"]}), encoding="utf-8")
    _addons(clone, papaia_data="papaia-data", papaia_flow="papaia-flow",
            papaia_assist="papaia-assist")
    clone["log"].write_text("")

    asked = _run(clone, "rollback")

    assert asked.returncode == 2 and "without confirmation" in asked.stderr
    lines = [line.removeprefix("WARN: ") for line in asked.stderr.splitlines()]
    at = lines.index("The restore point does not hold these add-ons, and nothing brings them back:")
    assert lines[at + 1].split() == ["papaia-flow", "papaia-assist"]
    assert "their data is deleted for good" in lines[at + 2]
    assert not any(c.startswith(("stop", "docker")) and not c.startswith("docker volume ls ")
                   for c in _calls(clone))


def test_a_project_that_is_not_the_one_of_r0_is_refused(clone: dict):
    _upgrade_and_fail(clone)
    head = _head(clone)
    config = clone["config"] / ".env"
    config.write_text(config.read_text().replace(
        "COMPOSE_PROJECT_NAME=papaia\n", "COMPOSE_PROJECT_NAME=kunde\n"))
    clone["log"].write_text("")
    refused = _run(clone, "rollback", "-y")
    assert refused.returncode == 2
    assert "names the Compose project 'kunde'" in refused.stderr
    assert "nothing was changed" in refused.stderr
    assert _head(clone) == head
    assert not any(c.startswith(("stop", "docker")) for c in _calls(clone))


# ── the volumes only the newer release knows ────────────────────────────────


NEW, HELD, OLD = "papaia_new-db", "papaia_held-db", "papaia_old-db"


def _volumes(clone: dict) -> set[str]:
    text = (clone["docker"] / "volumes").read_text(encoding="utf-8")
    return {line.split()[0] for line in text.splitlines()}


def _with_volumes(clone: dict, fragment: str | None = "volumes:\n  old-db:\n") -> str:
    """Give v1.10.0 the volume `old-db` in an included fragment (None: it is missing), and the
    installation the volumes NEW, HELD and OLD. Returns the commit of the running release."""
    repo, head = clone["repo"], _head(clone)
    _git(repo, "checkout", "-q", "--detach", "v1.10.0")
    (repo / "src" / "docker-compose.yml").write_text(
        "include:\n  - path: ./infra/db/docker-compose.yml\n"
        "services:\n  stub:\n    image: stub\n", encoding="utf-8")
    if fragment is not None:
        path = repo / "src" / "infra" / "db" / "docker-compose.yml"
        path.parent.mkdir(parents=True)
        path.write_text(fragment, encoding="utf-8")
    _git(repo, "add", "src/docker-compose.yml", *(["src/infra"] if fragment is not None else []))
    _git(repo, "commit", "-q", "-m", "release 1.10.0, with volumes")
    _git(repo, "tag", "-f", "v1.10.0")
    _git(repo, "checkout", "-q", "--detach", head)

    (manifest,) = clone["backup"].glob(f"**/{backup.MANIFEST_NAME}")
    document = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    # Named by the point, and left out of the archives the restore of this test reads.
    document["excluded"] = [{"volume": HELD, "reason": "test"}]
    manifest.write_text(yaml.safe_dump(document), encoding="utf-8")
    _has(clone, "volumes", f"{NEW} papaia new-db", f"{HELD} papaia held-db",
         f"{OLD} papaia old-db", "papaia_work-erasure papaia work-erasure",
         "papaia_named papaia named its-journal", "papaia_by-hand papaia -",
         "restored-db - -", "other_new-db other new-db")
    clone["log"].write_text("")
    return head


def test_a_volume_only_the_newer_release_knows_goes_after_the_checkout(clone: dict):
    _upgrade_and_fail(clone)
    head = _with_volumes(clone)
    before = _volumes(clone)

    asked = _run(clone, "rollback")

    assert asked.returncode == 2 and "without confirmation" in asked.stderr
    lines = [line.removeprefix("WARN: ") for line in asked.stderr.splitlines()]
    at = next(i for i, line in enumerate(lines) if "deleted for good:" in line)
    assert lines[at + 1] == f"    {NEW}" and not lines[at + 2].startswith("    ")
    assert ("Kept, a module's own copy of its erasure journal: papaia_named papaia_work-erasure"
            in lines)
    assert _volumes(clone) == before and _head(clone) == head

    back = _run(clone, "rollback", "-y")

    assert back.returncode == 0, back.stdout + back.stderr
    assert _volumes(clone) == before - {NEW}
    calls = _calls(clone)
    # The checkout was already the one of the release gone back to, the restore still to come.
    assert [c for c in calls if c.startswith("volume-rm ")] == [
        f"volume-rm {NEW} head={_tag(clone, '1.10.0')}"]
    assert _index(calls, "stop ") < _index(calls, "volume-rm ") < _index(calls, "restore ")


@pytest.mark.parametrize("marker, said", [
    ("in-use", f"docker volume rm {NEW}"),
    ("gone", f"docker volume rm {NEW}"),
    ("other", "it does not belong to project papaia any more"),
])
def test_a_volume_that_cannot_be_deleted_is_named_and_the_rollback_goes_on(
    clone: dict, marker: str, said: str
):
    _upgrade_and_fail(clone)
    _with_volumes(clone)
    before = _volumes(clone)
    _mark(clone, f"{marker}-{NEW}")
    back = _run(clone, "rollback", "-y")
    assert back.returncode == 0, back.stdout + back.stderr
    assert f"Volume {NEW} was not deleted" in back.stderr and said in back.stderr
    assert _volumes(clone) == before
    assert any(c.startswith("volume-rm") for c in _calls(clone)) is (marker == "in-use")
    assert any(c.startswith("restore ") for c in _calls(clone))


@pytest.mark.parametrize("case", ["docker", "fragment"])
def test_volumes_that_cannot_be_told_stay_and_the_command_is_named(clone: dict, case: str):
    _upgrade_and_fail(clone)
    _with_volumes(clone, None if case == "fragment" else "volumes:\n  old-db:\n")
    before = _volumes(clone)
    if case == "docker":
        _mark(clone, "no-volumes")
    back = _run(clone, "rollback", "-y")
    assert back.returncode == 0, back.stdout + back.stderr
    assert "cannot be told (reason above); they stay with their data" in back.stderr
    assert ("docker volume ls --filter label=com.docker.compose.project=papaia"
            in back.stderr)
    assert "Keep papaia_work-erasure" in back.stderr
    assert ("volumes: no answer" if case == "docker"
            else "src/infra/db/docker-compose.yml of the release to go back to") in back.stderr
    assert _volumes(clone) == before
    assert not any(c.startswith("volume-rm") for c in _calls(clone))


# ── the volumes of the add-ons R0 does not hold ─────────────────────────────


RESTORED, MADE, COPY = "flow_pgdata", "flow_files", "flow_erasure"


def _with_addon_volumes(clone: dict) -> set[str]:
    """R0 holds the add-on `wiki`; `flow` and `assist` came after it, `old` was removed with
    its data kept. A restore made RESTORED and assist_db, without the labels of Compose."""
    (manifest,) = clone["backup"].glob(f"**/{backup.MANIFEST_NAME}")
    document = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    manifest.write_text(yaml.safe_dump({**document, "addons": ["wiki"]}), encoding="utf-8")
    declared = {"flow": ["pgdata", "files", "erasure"], "assist": ["db"], "wiki": ["db"],
                "old": ["db"]}
    _addons(clone, **{name: name for name in declared})
    path = clone["config"] / "deployment.yaml"
    deployed = yaml.safe_load(path.read_text(encoding="utf-8"))
    for entry in deployed["addons"]:
        entry["active"] = entry["name"] != "old"
    path.write_text(yaml.safe_dump(deployed), encoding="utf-8")
    for name, keys in declared.items():
        folder = clone["repo"].parent / name
        folder.mkdir()
        labels = {"de.fidonis.erasure.volume": "erasure"} if name == "flow" else {}
        (folder / "docker-compose.yml").write_text(yaml.safe_dump({
            "services": {"app": {"image": "x", "labels": labels}},
            "volumes": {key: {} for key in keys},
        }), encoding="utf-8")
    _has(clone, "volumes",
         f"{RESTORED} - -", f"{MADE} flow files", f"{COPY} - -", "assist_db - -",
         "wiki_db - -", "old_db - -", "papaia_qdrant - -",
         "flow_scratch - -", "somebody_flow_pgdata somebody flow_pgdata")
    clone["log"].write_text("")
    return _volumes(clone)


GONE = {RESTORED, MADE, "assist_db"}


def test_the_volumes_of_add_ons_r0_does_not_hold_go_without_their_labels(clone: dict):
    _goes_back_to(clone, {"sh/backup.sh": "_restore_teardown_addons_clean() {\n"})
    _upgrade_and_fail(clone)
    before = _with_addon_volumes(clone)
    head = _head(clone)

    asked = _run(clone, "rollback")

    assert asked.returncode == 2 and "without confirmation" in asked.stderr
    lines = [line.removeprefix("WARN: ") for line in asked.stderr.splitlines()]
    at = lines.index("Their volumes:")
    assert {line.strip() for line in lines[at + 1:at + 1 + len(GONE)]} == GONE
    assert not lines[at + 1 + len(GONE)].startswith("    ")
    # Nothing declares it: named, and left to the operator.
    assert any(line.startswith("    flow_scratch (flow): it carries no label") for line in lines)
    assert f"Kept, a module's own copy of its erasure journal: {COPY}" in lines
    for name in ("wiki_db", "old_db", "papaia_qdrant", "somebody_flow_pgdata"):
        assert name not in asked.stderr
    assert _volumes(clone) == before and _head(clone) == head

    back = _run(clone, "rollback", "-y")

    assert back.returncode == 0, back.stdout + back.stderr
    assert _volumes(clone) == before - GONE
    calls = _calls(clone)
    # Each by its name, with the checkout already moved and the restore still to come.
    target = _tag(clone, "1.10.0")
    assert sorted(c for c in calls if c.startswith("volume-rm ")) == sorted(
        f"volume-rm {name} head={target}" for name in GONE)
    assert _index(calls, "stop ") < _index(calls, "volume-rm ") < _index(calls, "restore ")


@pytest.mark.parametrize("marker, said", [
    ("in-use", f"docker volume rm {RESTORED}"),
    ("gone", f"docker volume rm {RESTORED}"),
    # Made again under the same name by somebody else since it was named.
    ("other", "it belongs to project other by now"),
])
def test_a_volume_of_an_add_on_that_cannot_be_deleted_is_named(clone: dict, marker, said):
    _upgrade_and_fail(clone)
    before = _with_addon_volumes(clone)
    _mark(clone, f"{marker}-{RESTORED}")

    back = _run(clone, "rollback", "-y")

    assert back.returncode == 0, back.stdout + back.stderr
    assert f"Volume {RESTORED} was not deleted" in back.stderr and said in back.stderr
    assert _volumes(clone) == before - GONE | {RESTORED}
    assert any(c.startswith("restore ") for c in _calls(clone))


def test_add_on_volumes_that_cannot_be_told_stay_and_are_named(clone: dict):
    _upgrade_and_fail(clone)
    before = _with_addon_volumes(clone)
    _mark(clone, "no-volumes")

    back = _run(clone, "rollback", "-y")

    assert back.returncode == 0, back.stdout + back.stderr
    assert "Which volumes they have cannot be told (reason above)" in back.stderr
    assert _volumes(clone) == before
    assert not any(c.startswith("volume-rm") for c in _calls(clone))


@pytest.mark.parametrize("stopped_by", ["teardown", "checkout"])
def test_no_volume_of_an_add_on_goes_before_the_checkout_has_moved(clone: dict, stopped_by: str):
    _upgrade_and_fail(clone)
    before = _with_addon_volumes(clone)
    head = _head(clone)
    if stopped_by == "teardown":
        _has(clone, "containers", "c1 flow flow-left-1")
        _mark(clone, "stuck-c1")
    else:
        (clone["repo"] / ".git" / "index.lock").touch()

    _still_there(clone, _run(clone, "rollback", "-y"), head)

    assert _volumes(clone) == before


@pytest.mark.parametrize("stopped_by", ["teardown", "checkout"])
def test_until_the_checkout_has_moved_no_volume_goes(clone: dict, stopped_by: str):
    """Who stays on the newer release instead keeps its data."""
    _upgrade_and_fail(clone)
    head = _with_volumes(clone)
    before = _volumes(clone)
    if stopped_by == "teardown":
        _has(clone, "containers", "c1 papaia papaia-left-1")
        block = _mark(clone, "stuck-c1")
    else:
        block = clone["repo"] / ".git" / "index.lock"
        block.touch()

    _still_there(clone, _run(clone, "rollback", "-y"), head)
    assert _volumes(clone) == before

    block.unlink()
    assert _run(clone, "rollback", "-y").returncode == 0
    assert _volumes(clone) == before - {NEW}

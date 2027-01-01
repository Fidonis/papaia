"""`papaia-ctl upgrade` end to end in bash against a git test clone of 1.8.0.

The clone carries the tags v1.8.0, v1.9.0 and v1.10.0; v1.10.0 ships a migration that
fails (the fault sits in the test artifact, not in the product). Docker-facing commands
(`backup`, `stop`, `setup`, `start`, `addon upgrade`, `addon stop`) are functions that
record their call; git, the add-on check, the migrations, the stage plan, the key check,
the state and the write lock are the real ones. The handoff to the target release's
papaia-ctl is replaced by a call into the same functions.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from test_images import _new_keypair
from test_pairing_approval import BOM_PAIRINGS, REGISTER, _bom_with
from test_suite import _sign

from lib import age, backup_crypt, provenance, suite
from lib import pairing_approval as pa
from lib import realm_sync as rs
from lib import upgrade_stages as us

TOOLS = Path(__file__).resolve().parents[1]
UPGRADE_SH = TOOLS / "lib" / "sh" / "upgrade.sh"
# The first phase of an installation that upgrades into this release: the upgrade.sh of
# releases/1.10.0, which has no stage state, no write lock and no key check.
PHASE1_1_10 = Path(__file__).resolve().parent / "fixtures" / "upgrade-1.10.0-phase1.sh"
BASH = shutil.which("bash")
GIT = shutil.which("git")

pytestmark = pytest.mark.skipif(BASH is None or GIT is None, reason="bash or git missing")

R0 = "2026-11-21_10-00-00"

_HARNESS = r"""
set -euo pipefail
CONFIG_DIR="@CONFIG@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@ROOT@"
PYTHON_BIN="@PYTHON@"
ADDON_IMAGE_FLAGS=()
LAST_BACKUP_ID=""
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
usage() { :; }
is_tty() { [ -n "${TTY:-}" ]; }
# The pairing question is recorded and answered by the test; every other one with yes.
confirm() {
    case "$1" in
        "Confirm these pairings"*)
            echo "confirm $1" >> "@LOG@"
            [ "${PAIRINGS_ANSWER:-n}" = "y" ]
            return ;;
    esac
    return 0
}
py_cli() {
    [ "$1" != "pairing-confirm" ] || echo "pairing-confirm $2" >> "@LOG@"
    PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$REPO_ROOT" \
        --config-dir "$CONFIG_DIR" "$@"
}
_lock() { if [ -f "$CONFIG_DIR/state/write-lock.json" ]; then echo on; else echo off; fi; }
_require_setup_done() { :; }
_topology_mode() { echo single; }
_verify_images() {
    echo "verify-images" >> "@LOG@"
    local a
    for a in "$@"; do [[ "$a" != --accept-unlisted=* ]] || echo "verify-accept $a" >> "@LOG@"; done
}
# The add-ons the run moves, whose new images are listed as well (lib/sh/lifecycle.sh,
# which declares the array; the stage 0 of an earlier release does not fill it).
ADDON_IMAGE_MOVED=()
_addon_image_flags() {
    [ "${#ADDON_IMAGE_MOVED[@]}" -eq 0 ] || echo "image-flags ${ADDON_IMAGE_MOVED[*]}" >> "@LOG@"
}
_addon_image_files_remove() { :; }
cmd_backup() {
    echo "backup lock=$(_lock)" >> "@LOG@"
    if [ -n "${LOG_BACKUP_FLAGS:-}" ]; then echo "backup-flags $*" >> "@LOG@"; fi
    LAST_BACKUP_ID="@R0@"
    LAST_BACKUP_RESULT="${BACKUP_RESULT:-ok}"
    LAST_BACKUP_FAILED="${BACKUP_FAILED:-0}"
    LAST_BACKUP_FAILED_LIST="${BACKUP_FAILED_LIST:-}"
}
cmd_stop() { echo "stop lock=$(_lock) $*" >> "@LOG@"; }
cmd_setup() { echo "setup lock=$(_lock)" >> "@LOG@"; }
cmd_start() { echo "start lock=$(_lock) $*" >> "@LOG@"; return "${START_RC:-0}"; }
cmd_addon_upgrade() {
    echo "addon-upgrade lock=$(_lock) $*" >> "@LOG@"
    # The image check of `addon upgrade` refusing the new version of the named add-on.
    [ "${REFUSE_IMAGES_OF:-}" != "$1" ] || [[ " $* " == *--accept-unlisted-images* ]] || return 2
}
cmd_addon_stop() { echo "addon-stop $*" >> "@LOG@"; }
_cli_at() {
    # The target's runtime environment (lib/sh/runtime.sh) is not built here.
    ctl_runtime_at() { :; }
    _py_cli_at() {
        local root="$1"; shift
        # A crashing add-on check, when the test asks for one.
        if [ -n "${CRASH_ADDON_CHECK:-}" ] && [ "$1" = "addon-check" ]; then
            echo "Traceback (most recent call last): check crashed" >&2
            return 1
        fi
        # A confirmation of source and names the test asks for (ADR 0049).
        if [ -n "${NAMES_STAGE_RC:-}" ] && [ "$1" = "addon-names-stage" ]; then
            printf 'ACCEPT\tpapaia-data=%s\n' "${NAMES_HASH:-}"
            return "$NAMES_STAGE_RC"
        fi
        PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$root" \
            --config-dir "$CONFIG_DIR" "$@"
    }
}
source "@PHASE1@"
_cli_at
# The handoff runs the target release's papaia-ctl; here it continues in this shell with
# this release's upgrade.sh.
exec() { shift 3; source "@UPGRADE@"; _cli_at; cmd_upgrade "$@"; exit $?; }
cmd_upgrade "$@"
"""

MATRIX_1_9 = {
    "schema": "papaia.compat-matrix/1",
    "components": ["papaia-data", "papaia-studio"],
    "suites": [
        {
            "suite": "1.9.0", "status": "released", "core": ">=1.9.0,<1.10.0",
            "addon_api": {"min": 1, "current": 6},
            "versions": {"papaia-data": ">=0.1.0,<0.2.0", "papaia-studio": ">=0.2.0,<0.3.0"},
        },
    ],
}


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


def _addon(tmp_path: Path, name: str, version: str) -> Path:
    path = tmp_path / "addons" / name
    path.mkdir(parents=True)
    (path / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": name, "version": version}), encoding="utf-8"
    )
    (path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    return path


@pytest.fixture()
def clone(tmp_path: Path) -> dict:
    repo = tmp_path / "papaia"
    repo.mkdir()
    _git(repo, "init", "-q")
    _release(repo, "1.8.0", {"README.md": "core\n"})
    _release(repo, "1.9.0", {"compat/suite.yaml": yaml.safe_dump(MATRIX_1_9, sort_keys=False)})
    _git(repo, "rm", "-q", "compat/suite.yaml")
    _release(repo, "1.10.0", {
        "tools/migrations/1.10.0__forced-failure.sh": "#!/usr/bin/env bash\nexit 1\n",
    })
    _git(repo, "checkout", "-q", "--detach", "v1.8.0")

    secret, public = age.generate_identity()
    config = tmp_path / "papaia-config"
    config.mkdir()
    backup_dir = tmp_path / "backup"
    backup_dir.mkdir()
    (config / ".env").write_text(
        f"COMPOSE_PROJECT_NAME=papaia\nPAPAIA_BACKUP_RECIPIENTS=betrieb:{public}\n"
        f"PAPAIA_BACKUP_DIR={backup_dir}\n",
        encoding="utf-8",
    )
    # A confirmed backup target, as stage 0's preflight requires before R0.
    backup_crypt.init_target(config, backup_dir)
    data = _addon(tmp_path, "papaia-data", "0.1.0")
    studio = _addon(tmp_path, "papaia-studio", "0.2.0")
    (config / "deployment.yaml").write_text(
        yaml.safe_dump({
            "platform_version": "1.8.0",
            "addons": [
                {"name": "papaia-studio", "path": str(studio), "active": True,
                 "state": "running"},
                {"name": "papaia-data", "path": str(data), "active": True, "state": "running"},
            ],
        }),
        encoding="utf-8",
    )
    identity = tmp_path / "operator.key"
    identity.write_text(secret + "\n", encoding="utf-8")
    identity.chmod(0o600)
    new_data = _addon(tmp_path / "new", "papaia-data", "0.1.1")
    new_studio = _addon(tmp_path / "new", "papaia-studio", "0.2.1")
    # No bill of materials lists the two modules: the operator confirmed their files.
    for path in (data, studio, new_data, new_studio):
        provenance.confirm(path.name, path, config, "addon-install", None)
    return {"repo": repo, "config": config, "identity": identity, "log": tmp_path / "calls.log",
            "harness": tmp_path / "harness.sh", "new_data": new_data, "new_studio": new_studio}


def _run(clone: dict, *args: str, stdin: str | None = None,
         phase1: Path = UPGRADE_SH, env: dict | None = None) -> subprocess.CompletedProcess:
    script = (
        _HARNESS.replace("@CONFIG@", str(clone["config"]))
        .replace("@ROOT@", str(clone["repo"]))
        .replace("@PYTHON@", sys.executable)
        .replace("@TOOLS@", str(TOOLS))
        .replace("@LOG@", str(clone["log"]))
        .replace("@R0@", R0)
        .replace("@UPGRADE@", str(UPGRADE_SH))
        .replace("@PHASE1@", str(phase1))
    )
    clone["harness"].write_text(script, encoding="utf-8")
    clone["log"].touch()
    return subprocess.run(
        [BASH, str(clone["harness"]), *args], capture_output=True, text=True, input=stdin,
        timeout=120, env={**os.environ, **(env or {})},
    )


def _calls(clone: dict) -> list[str]:
    return clone["log"].read_text(encoding="utf-8").splitlines()


def _head(clone: dict) -> str:
    return _git(clone["repo"], "rev-parse", "HEAD")


def _state(clone: dict) -> dict | None:
    return us.load_state(clone["config"])


# ── forced failure: the system stays at R0 ──────────────────────────────────


def test_a_forced_failure_leaves_the_installation_at_its_restore_point(clone: dict):
    before = _head(clone)
    result = _run(clone, "--version=1.10.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}")
    out = result.stdout + result.stderr
    assert result.returncode == 3, out
    calls = _calls(clone)
    # R0 first, the write lock from R0 on, then the stop; nothing ran before the restore point.
    assert calls.index("backup lock=off") < next(
        i for i, c in enumerate(calls) if c.startswith("stop lock=on")
    )
    assert not any(c.startswith(("setup", "start", "addon-upgrade")) for c in calls)
    state = _state(clone)
    assert state["restore_point"] == R0
    assert state["from"] == "1.8.0" and state["to"] == "1.10.0"
    assert state["stages"]["core"]["status"] == "failed"
    assert us.read_lock(clone["config"]).active
    # The way back names the tag of 1.8.0 and R0; the lock stays until it was taken.
    assert "1.10.0__forced-failure" in out
    assert f"git -C {clone['repo']} checkout v1.8.0" in out
    # The running release takes down what 1.8.0 does not know, before the checkout moves.
    assert out.index("papaia-ctl stop --clean-up --addons") < out.index("checkout v1.8.0")
    # The papaia-ctl of 1.8.0 needs its own runtime environment before the next command.
    assert out.index("checkout v1.8.0") < out.index("papaia-ctl setup --help >/dev/null")
    assert f"papaia-ctl restore --restore-point={R0}" in out
    assert "papaia-ctl upgrade --release-lock" in out
    assert _head(clone) != before
    deployed = yaml.safe_load((clone["config"] / "deployment.yaml").read_text())
    assert deployed["platform_version"] == "1.8.0"


def test_a_retry_after_a_failure_reuses_the_restore_point(clone: dict):
    _run(clone, "--version=1.10.0", "-y", "--insecure-images", f"--identity={clone['identity']}")
    _git(clone["repo"], "checkout", "-q", "--detach", "v1.8.0")
    clone["log"].write_text("")
    result = _run(clone, "--version=1.10.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}")
    assert result.returncode == 3
    assert not any(c.startswith("backup") for c in _calls(clone))
    assert f"Restore point {R0}" in result.stdout


def test_the_lock_is_released_after_the_way_back(clone: dict):
    _run(clone, "--version=1.10.0", "-y", "--insecure-images", f"--identity={clone['identity']}")
    refused = _run(clone, "--release-lock", "-y")
    assert refused.returncode == 2
    assert us.read_lock(clone["config"]).active
    # The restore of R0 brings the 1.8.0 bundle back.
    _git(clone["repo"], "checkout", "-q", "--detach", "v1.8.0")
    released = _run(clone, "--release-lock", "-y")
    assert released.returncode == 0, released.stderr
    assert not us.read_lock(clone["config"]).active


# ── stage 0: the operator key (RE-85) ───────────────────────────────────────


@pytest.mark.parametrize("key", ["missing", "wrong"])
def test_without_a_matching_key_nothing_is_changed(clone: dict, key: str):
    """Without a rollback key (RE-85) the operator key is required; a key given is checked
    in any case."""
    before = _head(clone)
    args = ["--version=1.9.0", "-y", "--insecure-images"]
    if key == "missing":
        args.append("--no-rollback-key")
    if key == "wrong":
        wrong = clone["identity"].parent / "wrong.key"
        wrong.write_text(age.generate_identity()[0] + "\n", encoding="utf-8")
        args.append(f"--identity={wrong}")
    result = _run(clone, *args)
    assert result.returncode == 2, result.stdout + result.stderr
    assert us.NO_KEY_MESSAGE in result.stderr
    assert _calls(clone) == ["verify-images"]
    assert _head(clone) == before
    assert _state(clone) is None
    assert not us.read_lock(clone["config"]).active


def test_the_key_can_come_from_standard_input(clone: dict):
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images", "--identity=-",
                  f"--addon-path=papaia-data={clone['new_data']}",
                  f"--addon-path=papaia-studio={clone['new_studio']}",
                  stdin=clone["identity"].read_text())
    assert result.returncode == 0, result.stdout + result.stderr


# ── staged success ──────────────────────────────────────────────────────────


def test_a_staged_upgrade_runs_data_before_studio_under_the_write_lock(clone: dict):
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}",
                  f"--addon-path=papaia-studio={clone['new_studio']}",
                  f"--addon-path=papaia-data={clone['new_data']}")
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    calls = _calls(clone)
    upgrades = [c for c in calls if c.startswith("addon-upgrade")]
    assert [c.split()[2] for c in upgrades] == ["papaia-data", "papaia-studio"]
    assert all("lock=on" in c for c in upgrades)
    assert any(c.startswith("start lock=on") for c in calls)
    assert all("--no-backup" in c for c in upgrades)
    state = _state(clone)
    assert state["finished"] is not None
    assert {s: v["status"] for s, v in state["stages"].items()} == {
        "preflight": "ok", "restore-point": "ok", "core": "ok", "me": "skipped",
        "data": "ok", "studio": "ok", "flow": "skipped", "assist": "skipped", "finish": "ok",
    }
    assert not us.read_lock(clone["config"]).active
    assert "Stage durations" in out


def test_a_core_only_run_keeps_the_lock_until_the_module_stages_ran(clone: dict):
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images", "--stage=core",
                  f"--identity={clone['identity']}",
                  f"--addon-path=papaia-data={clone['new_data']}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert us.read_lock(clone["config"]).active
    assert not any(c.startswith("addon-upgrade") for c in _calls(clone))
    resumed = _run(clone, "--resume", "-y", "--stage=data", f"--identity={clone['identity']}")
    assert resumed.returncode == 0, resumed.stdout + resumed.stderr
    assert any(c.startswith("addon-upgrade lock=on papaia-data") for c in _calls(clone))
    assert us.read_lock(clone["config"]).active
    rest = _run(clone, "--resume", "-y", f"--identity={clone['identity']}")
    assert rest.returncode == 0, rest.stdout + rest.stderr
    assert not us.read_lock(clone["config"]).active


def test_the_preflight_names_every_finding_before_any_change(clone: dict):
    env = clone["config"] / ".env"
    lines = [
        line for line in env.read_text(encoding="utf-8").splitlines()
        if not line.startswith("PAPAIA_BACKUP_RECIPIENTS=")
    ]
    env.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (Path(env.read_text().split("PAPAIA_BACKUP_DIR=")[1].strip()) / ".papaia-target").unlink()
    before = _head(clone)
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}")
    assert result.returncode == 2, result.stdout + result.stderr
    assert "No backup recipient is configured" in result.stderr
    assert "not a confirmed backup target" in result.stderr
    assert "Nothing has been changed." in result.stderr
    assert _calls(clone) == [] or all(c == "verify-images" for c in _calls(clone))
    assert _head(clone) == before
    assert us.load_state(clone["config"]) is None


def test_an_incompatible_module_stops_the_upgrade_before_any_change(clone: dict):
    deployed = yaml.safe_load((clone["config"] / "deployment.yaml").read_text())
    studio = Path(deployed["addons"][0]["path"])
    (studio / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": "papaia-studio", "version": "0.1.0"}), encoding="utf-8"
    )
    before = _head(clone)
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}")
    assert result.returncode == 2
    assert "papaia-studio" in result.stderr and ">=0.2.0" in result.stderr
    assert _calls(clone) == []
    assert _head(clone) == before

    forced = _run(clone, "--version=1.9.0", "-y", "--insecure-images", "--force",
                  f"--identity={clone['identity']}")
    assert forced.returncode == 0, forced.stdout + forced.stderr
    entry = yaml.safe_load((clone["config"] / "deployment.yaml").read_text())["addons"][0]
    assert entry["active"] is False and entry["blocked"]["core"] == "1.9.0"
    calls = _calls(clone)
    stop = next(i for i, c in enumerate(calls) if c.startswith("stop lock=on"))
    assert stop < next(i for i, c in enumerate(calls) if c.startswith("start"))


def test_a_dry_run_names_every_stage_and_changes_nothing(clone: dict):
    before = _head(clone)
    result = _run(clone, "--version=1.10.0", "--dry-run", "--insecure-images",
                  f"--addon-path=papaia-data={clone['new_data']}")
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    for line in ("stage 0 preflight", "stage 1 restore-point", "stage 2 core",
                 "stage 4 data: upgrade papaia-data", "stage 5 studio: keep papaia-studio",
                 "stage 8 finish", "1.10.0__forced-failure", "--identity"):
        assert line in out, line
    # The image check is read-only and part of the dry run.
    assert _calls(clone) == ["verify-images"]
    assert _head(clone) == before
    assert _state(clone) is None


def test_an_incomplete_restore_point_stops_the_upgrade_before_the_stack_is_touched(clone: dict):
    before = _head(clone)
    result = _run(
        clone, "--version=1.9.0", "-y", "--insecure-images", f"--identity={clone['identity']}",
        env={"BACKUP_RESULT": "partial", "BACKUP_FAILED": "1",
             "BACKUP_FAILED_LIST": "volumes/papaia_localai-models.tar.gz.age"},
    )
    assert result.returncode == 3, result.stdout + result.stderr
    assert f"Restore point {R0} is incomplete" in result.stderr
    assert "volumes/papaia_localai-models.tar.gz.age" in result.stderr
    assert "-y does not change that" in result.stderr
    assert "--exclude-volume=NAME" in result.stderr
    calls = _calls(clone)
    assert "backup lock=off" in calls
    assert not any(c.startswith(("stop", "setup", "start", "addon-upgrade")) for c in calls)
    assert _head(clone) == before
    assert us.load_state(clone["config"]) is None
    assert not us.read_lock(clone["config"]).active


def test_a_partial_point_without_a_failed_archive_does_not_stop_the_upgrade(clone: dict):
    """A partial result from an erasure mirror that did not answer lacks no archive."""
    result = _run(
        clone, "--version=1.9.0", "-y", "--insecure-images", f"--identity={clone['identity']}",
        env={"BACKUP_RESULT": "partial", "BACKUP_FAILED": "0"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert any(c.startswith("stop") for c in _calls(clone))


def test_excluded_volumes_reach_the_backup_of_r0(clone: dict):
    _run(
        clone, "--version=1.9.0", "-y", "--insecure-images", f"--identity={clone['identity']}",
        "--exclude-volume=papaia_localai-models,papaia_x", "--exclude-volume=flow_cache",
        env={"LOG_BACKUP_FLAGS": "1"},
    )
    flags = [c for c in _calls(clone) if c.startswith("backup-flags")]
    assert len(flags) == 1
    assert "--exclude-volume=papaia_localai-models,papaia_x,flow_cache" in flags[0].split()


def test_an_upgrade_without_a_restore_point_is_refused(clone: dict):
    result = _run(clone, "--version=1.9.0", "-y", "--no-backup",
                  f"--identity={clone['identity']}")
    assert result.returncode == 2
    assert "restore point" in result.stderr
    assert _calls(clone) == []


def test_every_write_of_the_upgrade_is_audited_under_one_correlation_id(clone: dict):
    _run(clone, "--version=1.9.0", "-y", "--insecure-images", f"--identity={clone['identity']}")
    path = clone["config"] / "audit" / "papaia-ctl.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows = [r for r in rows if r["operation"].startswith("upgrade.")]
    assert [r["operation"] for r in rows][0] == "upgrade.begin"
    assert rows[-1]["operation"] == "upgrade.finish"
    assert len({r["correlation_id"] for r in rows}) == 1
    assert all("AGE-SECRET-KEY" not in json.dumps(r) for r in rows)


# ── first upgrade into this release: phase 1 of a release without stages ─────


def test_the_first_upgrade_from_a_release_without_stages_completes(clone: dict):
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images", phase1=PHASE1_1_10)
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    calls = _calls(clone)
    # The old first phase took the restore point and stopped the stack without a lock;
    # the second phase takes the run over with that restore point and locks from there on.
    assert calls.index("backup lock=off") < next(
        i for i, c in enumerate(calls) if c.startswith("stop lock=off")
    )
    assert any(c.startswith("setup lock=on") for c in calls)
    assert any(c.startswith("start lock=on") for c in calls)
    state = _state(clone)
    assert state["restore_point"] == R0
    assert state["from"] == "1.8.0" and state["to"] == "1.9.0"
    assert state["finished"] is not None
    assert {s: v["status"] for s, v in state["stages"].items()} == {
        "preflight": "ok", "restore-point": "ok", "core": "ok", "me": "skipped",
        "data": "kept", "studio": "kept", "flow": "skipped", "assist": "skipped",
        "finish": "ok",
    }
    assert not us.read_lock(clone["config"]).active
    assert "upgrade complete" in out
    assert "no key check" in out


def test_the_first_upgrade_keeps_the_lock_when_the_core_stage_fails(clone: dict):
    result = _run(clone, "--version=1.10.0", "-y", "--insecure-images", phase1=PHASE1_1_10)
    out = result.stdout + result.stderr
    assert result.returncode == 3, out
    state = _state(clone)
    assert state["restore_point"] == R0
    assert state["stages"]["core"]["status"] == "failed"
    assert us.read_lock(clone["config"]).active
    assert f"papaia-ctl restore --restore-point={R0}" in out


def test_the_first_upgrade_without_a_restore_point_stops_before_the_core_stage(clone: dict):
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images", "--no-backup",
                  phase1=PHASE1_1_10)
    out = result.stdout + result.stderr
    assert result.returncode == 3, out
    calls = _calls(clone)
    assert not any(c.startswith(("backup", "setup", "start")) for c in calls)
    assert "restore point" in result.stderr
    assert f"git -C {clone['repo']} checkout v1.8.0" in out
    # The running release takes down what 1.8.0 does not know, before the checkout moves.
    assert out.index("papaia-ctl stop --clean-up --addons") < out.index("checkout v1.8.0")
    # The papaia-ctl of 1.8.0 needs its own runtime environment before the next command.
    assert out.index("checkout v1.8.0") < out.index("papaia-ctl setup --help >/dev/null")
    assert "papaia-ctl start --addons" in out
    assert _state(clone) is None
    assert not us.read_lock(clone["config"]).active
    deployed = yaml.safe_load((clone["config"] / "deployment.yaml").read_text())
    assert deployed["platform_version"] == "1.8.0"


# ── stage 0: the add-on check must answer ──────────────────────────────────


def test_a_failing_add_on_check_stops_the_upgrade_before_any_change(clone: dict):
    before = _head(clone)
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}", env={"CRASH_ADDON_CHECK": "1"})
    assert result.returncode == 2, result.stdout + result.stderr
    assert "add-on check" in result.stderr
    assert "check crashed" in result.stderr
    assert "Nothing has been changed" in result.stderr
    assert _calls(clone) == []
    assert _head(clone) == before
    assert _state(clone) is None


# ── the final start: add-ons that do not start, a failed core stage ────────────


def _stamp(clone: dict, version: str) -> None:
    """What the setup pass of a failed run leaves: the target recorded as installed."""
    path = clone["config"] / "deployment.yaml"
    deployed = yaml.safe_load(path.read_text(encoding="utf-8"))
    deployed["platform_version"] = version
    path.write_text(yaml.safe_dump(deployed), encoding="utf-8")


def test_an_add_on_that_does_not_start_does_not_keep_the_write_lock(clone: dict):
    """Status 4 of `start`: the core runs and only add-ons did not start."""
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}", env={"START_RC": "4"})
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    state = _state(clone)
    assert state["finished"] is not None
    assert state["stages"]["core"]["status"] == "ok"
    assert {s: v["status"] for s, v in state["stages"].items()} == {
        "preflight": "ok", "restore-point": "ok", "core": "ok", "me": "skipped",
        "data": "kept", "studio": "kept", "flow": "skipped", "assist": "skipped",
        "finish": "ok",
    }
    assert not us.read_lock(clone["config"]).active
    # It names the way out, once when the start ended and once when the upgrade did.
    assert out.count("papaia-ctl addon start <name>") == 2
    assert "The core runs on 1.9.0; the add-on(s) named above did not start" in out
    assert "upgrade complete" in out
    assert "The stack did not come up" not in out
    log = (clone["config"] / "upgrade.log").read_text(encoding="utf-8")
    assert "result=ok" in log and "addons_not_started=1" in log
    assert "result=failed" not in log


def test_a_start_that_fails_otherwise_keeps_the_lock_and_names_the_command_that_continues(
    clone: dict,
):
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}", env={"START_RC": "3"})
    out = result.stdout + result.stderr
    assert result.returncode == 3, out
    state = _state(clone)
    assert state["stages"]["core"]["status"] == "failed"
    assert us.read_lock(clone["config"]).active
    assert "The stack did not come up on 1.9.0." in out
    # `upgrade --version=1.9.0` finds the installation at 1.9.0 and does nothing: the
    # report names the command that goes on.
    assert "papaia-ctl upgrade --resume" in out
    assert "To retry after fixing the cause, run 'papaia-ctl upgrade --version=" not in out


def test_resume_runs_the_core_stage_again_after_a_failed_start(clone: dict):
    _run(clone, "--version=1.9.0", "-y", "--insecure-images",
         f"--identity={clone['identity']}", env={"START_RC": "3"})
    _stamp(clone, "1.9.0")
    clone["log"].write_text("")
    resumed = _run(clone, "--resume", "-y", "--insecure-images")
    out = resumed.stdout + resumed.stderr
    assert resumed.returncode == 0, out
    calls = _calls(clone)
    # The configuration is applied and the stack started again, under the write lock.
    assert [c.split()[0] for c in calls if c.split()[0] in ("setup", "start", "backup",
                                                            "stop")] == ["setup", "start"]
    assert all("lock=on" in c for c in calls if c.startswith(("setup", "start")))
    state = _state(clone)
    assert state["stages"]["core"]["status"] == "ok"
    assert state["finished"] is not None
    assert not us.read_lock(clone["config"]).active
    assert "the core stage of the upgrade to 1.9.0 did not complete" in out.lower()
    assert "upgrade complete" in out


def test_resume_skips_the_migrations_a_failed_core_stage_already_ran(clone: dict):
    """A migration that succeeded stays recorded: the retry does not run it again."""
    migrations = clone["config"] / "migrations"
    migrations.mkdir()
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images",
                  f"--identity={clone['identity']}", env={"START_RC": "3"})
    assert result.returncode == 3
    _stamp(clone, "1.9.0")
    clone["log"].write_text("")
    resumed = _run(clone, "--resume", "-y", "--insecure-images")
    assert resumed.returncode == 0, resumed.stdout + resumed.stderr
    assert "No migrations to run" in resumed.stdout


def test_resume_stops_the_stack_before_it_runs_a_pending_migration(clone: dict):
    """The stack may have been started since the migration failed."""
    _run(clone, "--version=1.10.0", "-y", "--insecure-images",
         f"--identity={clone['identity']}")
    clone["log"].write_text("")
    resumed = _run(clone, "--resume", "-y", "--insecure-images")
    out = resumed.stdout + resumed.stderr
    assert resumed.returncode == 3, out
    calls = _calls(clone)
    assert calls and calls[0].startswith("stop lock=on"), calls
    assert not any(c.startswith(("setup", "start", "backup")) for c in calls)
    assert "1.10.0__forced-failure" in out


def test_a_retry_of_the_same_target_continues_a_run_the_setup_pass_stamped(clone: dict):
    _run(clone, "--version=1.9.0", "-y", "--insecure-images",
         f"--identity={clone['identity']}", env={"START_RC": "3"})
    _stamp(clone, "1.9.0")
    clone["log"].write_text("")
    retried = _run(clone, "--version=1.9.0", "-y", "--insecure-images")
    out = retried.stdout + retried.stderr
    assert retried.returncode == 0, out
    assert "Already at" not in out
    assert "its core stage did not complete. Continuing it." in out
    assert any(c.startswith("start lock=on") for c in _calls(clone))
    assert _state(clone)["finished"] is not None
    assert not us.read_lock(clone["config"]).active


def test_a_retry_without_a_run_in_progress_still_says_it_is_up_to_date(clone: dict):
    _run(clone, "--version=1.9.0", "-y", "--insecure-images", f"--identity={clone['identity']}")
    _stamp(clone, "1.9.0")
    clone["log"].write_text("")
    again = _run(clone, "--version=1.9.0", "-y", "--insecure-images")
    assert again.returncode == 0
    assert "Already at 1.9.0" in again.stdout
    assert _calls(clone) == []


def test_a_dry_run_of_an_unfinished_target_only_says_so(clone: dict):
    _run(clone, "--version=1.9.0", "-y", "--insecure-images",
         f"--identity={clone['identity']}", env={"START_RC": "3"})
    _stamp(clone, "1.9.0")
    clone["log"].write_text("")
    dry = _run(clone, "--version=1.9.0", "--dry-run")
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "unfinished" in dry.stderr
    assert _calls(clone) == []
    assert us.read_lock(clone["config"]).active


def test_resume_before_the_checkout_moved_points_back_to_the_upgrade(clone: dict):
    _run(clone, "--version=1.10.0", "-y", "--insecure-images", f"--identity={clone['identity']}")
    _git(clone["repo"], "checkout", "-q", "--detach", "v1.8.0")
    resumed = _run(clone, "--resume", "-y", "--insecure-images")
    assert resumed.returncode == 2
    assert "The checkout is at 1.8.0" in resumed.stderr
    assert "papaia-ctl upgrade --version=1.10.0' again" in resumed.stderr


# ── confirmation of source and names (ADR 0049) ─────────────────────────────


def _staged(clone: dict, *args: str, **env: str) -> subprocess.CompletedProcess:
    return _run(clone, "--version=1.9.0", "-y", "--insecure-images",
                f"--identity={clone['identity']}",
                f"--addon-path=papaia-data={clone['new_data']}",
                f"--addon-path=papaia-studio={clone['new_studio']}", *args, env=env)


def test_what_stage_0_confirms_reaches_the_module_stage(clone: dict):
    confirmed = "sha256:" + "a" * 64
    result = _staged(clone, NAMES_STAGE_RC="0", NAMES_HASH=confirmed)
    assert result.returncode == 0, result.stdout + result.stderr
    upgrades = {c.split()[2]: c for c in _calls(clone) if c.startswith("addon-upgrade")}
    assert f"--accept-names={confirmed}" in upgrades["papaia-data"]
    assert "--accept-names" not in upgrades["papaia-studio"]


def test_a_missing_confirmation_stops_the_upgrade_before_any_change(clone: dict):
    result = _staged(clone, NAMES_STAGE_RC="4")
    assert result.returncode == 4, result.stdout + result.stderr
    assert not any(c.startswith(("backup", "stop", "addon-upgrade")) for c in _calls(clone))


@pytest.mark.parametrize(("status", "expected"), [("4", 0), ("2", 2)])
def test_a_dry_run_shows_a_missing_confirmation_and_fails_on_a_refusal(
    clone: dict, status: str, expected: int
):
    result = _staged(clone, "--dry-run", NAMES_STAGE_RC=status)
    assert result.returncode == expected, result.stdout + result.stderr
    assert not any(c.startswith(("backup", "stop", "addon-upgrade")) for c in _calls(clone))


# ── add-ons the target would leave out (lib/provenance.py) ───────────────────


def test_a_changed_module_stops_the_upgrade_unless_the_run_moves_it(clone: dict):
    """The preflight judges the files the module runs from afterwards: upgrade.sh hands it
    the stage plan."""
    deployed = yaml.safe_load((clone["config"] / "deployment.yaml").read_text())
    old_data = next(Path(a["path"]) for a in deployed["addons"] if a["name"] == "papaia-data")
    (old_data / "changed.txt").write_text("x", encoding="utf-8")
    before = _head(clone)
    args = ("--version=1.9.0", "-y", "--insecure-images", f"--identity={clone['identity']}")
    result = _run(clone, *args)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "add-on papaia-data: the target core would leave it out" in result.stderr
    assert "--accept-unlisted-images=papaia-data" in result.stderr
    assert _head(clone) == before and _calls(clone) == ["verify-images"]

    moved = _run(clone, *args, f"--addon-path=papaia-data={clone['new_data']}")
    assert moved.returncode == 0, moved.stdout + moved.stderr
    (upgrade,) = [c for c in _calls(clone) if c.startswith("addon-upgrade")]
    assert "--withheld-ok" in upgrade


@pytest.mark.real_provenance
def test_the_accepted_modules_are_confirmed_under_the_write_lock(clone: dict):
    text = UPGRADE_SH.read_text(encoding="utf-8")
    record = text[text.index("_upgrade_accept_record() {"):text.index("\ncmd_upgrade() {")]
    (clone["new_data"] / "changed.txt").write_text("x", encoding="utf-8")
    steps = clone["config"].parent / "steps.json"
    steps.write_text(json.dumps([{"stage": "data", "addon": "papaia-data", "action": "upgrade",
                                  "path": str(clone["new_data"])}]), encoding="utf-8")
    (clone["config"].parent / "files-shown").write_text(json.dumps({
        "papaia-data": provenance.files_digest("papaia-data", clone["new_data"],
                                               clone["config"])}), encoding="utf-8")
    script = "\n".join([
        "set -euo pipefail", f'CONFIG_DIR="{clone["config"]}"',
        f'_UPGRADE_TMPDIR="{clone["config"].parent}"', 'IMAGES_CORRELATION_ID=""',
        "error() { echo \"$*\" >&2; }", "_upgrade_log() { :; }", "py_cli() { :; }",
        "_py_cli_at() { local root=\"$1\"; shift; "
        f'PYTHONPATH="{TOOLS}" "{sys.executable}" -m lib.cli --repo-root "$root" '
        '--config-dir "$CONFIG_DIR" "$@"; }',
        record,
        f'_upgrade_accept_record "{clone["repo"]}" 1.9.0 1.8.0 "{steps}" papaia-data',
    ])
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert "Confirmed the files of add-on papaia-data" in done.stdout
    found = provenance.verdict(
        "papaia-data", clone["new_data"], clone["repo"], clone["config"], {})
    assert found.confirmed
    assert text.index("cmd_backup") < text.index('_upgrade_accept_record "$worktree"')
    assert text.index('_upgrade_accept_record "$worktree"') < text.index(
        "Stopping and removing the containers")


# ── the images of the version --addon-path moves to (Fidonis/papaia#1113) ────


def _pinned_key(clone: dict) -> None:
    """A release key in the checkout, so that a run without --insecure-images finds its
    trust anchor; the image check itself is the stand-in of the harness."""
    _, public = _new_keypair(clone["repo"].parent)
    key = clone["repo"] / "compat" / "release-key.pub"
    key.parent.mkdir(parents=True, exist_ok=True)
    key.write_text(public, encoding="ascii")


def test_stage_0_lists_the_new_version_of_a_moved_add_on(clone: dict):
    _pinned_key(clone)
    result = _run(clone, "--version=1.9.0", "--dry-run", "--accept-unlisted-images=papaia-data",
                  f"--addon-path=papaia-data={clone['new_data']}")
    assert result.returncode == 0, result.stdout + result.stderr
    calls = _calls(clone)
    assert f"image-flags papaia-data={clone['new_data']}" in calls
    (accept,) = [c for c in calls if c.startswith("verify-accept ")]
    # Disclosed as the new version declares it.
    assert accept.startswith("verify-accept --accept-unlisted=papaia-data=")
    assert accept.endswith(f"/accept-papaia-data={clone['new_data']}")


def test_a_refused_image_of_a_new_version_names_how_to_continue(clone: dict):
    """A stage 0 of an earlier release accepted only what ran then: the stage refuses the
    new image, and `--resume` takes the option for exactly that add-on."""
    _pinned_key(clone)
    moves = (f"--addon-path=papaia-data={clone['new_data']}",
             f"--addon-path=papaia-studio={clone['new_studio']}")
    failed = _run(clone, "--version=1.9.0", "-y", f"--identity={clone['identity']}", *moves,
                  env={"REFUSE_IMAGES_OF": "papaia-data"})
    assert failed.returncode == 3, failed.stdout + failed.stderr
    assert "papaia-ctl upgrade --resume --accept-unlisted-images=papaia-data" in failed.stderr
    assert us.read_lock(clone["config"]).active

    clone["log"].write_text("")
    resumed = _run(clone, "--resume", "-y", "--accept-unlisted-images=papaia-data",
                   f"--identity={clone['identity']}", env={"REFUSE_IMAGES_OF": "papaia-data"})
    assert resumed.returncode == 0, resumed.stdout + resumed.stderr
    upgrades = {c.split()[2]: c for c in _calls(clone) if c.startswith("addon-upgrade")}
    assert "--accept-unlisted-images" in upgrades["papaia-data"]
    assert "--accept-unlisted-images" not in upgrades["papaia-studio"]
    assert not us.read_lock(clone["config"]).active


def test_resume_names_an_add_on_no_stage_upgrades_and_accepts_nothing_for_it(clone: dict):
    _run(clone, "--version=1.9.0", "-y", "--insecure-images", "--stage=core",
         f"--identity={clone['identity']}", f"--addon-path=papaia-data={clone['new_data']}")
    clone["log"].write_text("")
    resumed = _run(clone, "--resume", "-y", "--accept-unlisted-images=papaia-studio",
                   f"--identity={clone['identity']}")
    assert resumed.returncode == 0, resumed.stdout + resumed.stderr
    assert "no stage still upgrades papaia-studio" in resumed.stderr
    assert not any("--accept-unlisted-images" in c for c in _calls(clone))


# ── the fetch of the release tags (Fidonis/papaia#1114) ─────────────────────


def test_a_failed_fetch_names_the_reason_and_goes_on_with_the_tags_of_the_checkout(
        clone: dict):
    result = _run(clone, "--version=1.9.0", "--dry-run", "--insecure-images")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Could not reach the remote: " in result.stderr
    assert "'origin' does not appear to be a git repository" in result.stderr
    assert "Falling back to the tags already in this checkout" in result.stderr


@pytest.mark.skipif(os.name != "posix", reason="no POSIX stand-in for ssh")
def test_a_host_ssh_does_not_know_ends_in_the_fallback(clone: dict, tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch):
    _git(clone["repo"], "remote", "add", "origin", "git@github.invalid:Fidonis/papaia.git")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    ssh = bin_dir / "ssh"
    ssh.write_text(
        f'#!/bin/sh\necho "$@" > "{tmp_path / "ssh-call"}"\n'
        'echo "Host key verification failed." >&2\nexit 255\n',
        encoding="utf-8",
    )
    ssh.chmod(0o755)
    for name in ("GIT_SSH", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT"):
        monkeypatch.delenv(name, raising=False)
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    result = _run(clone, "--version=1.9.0", "--dry-run", "--insecure-images", env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Host key verification failed." in result.stderr
    assert "-oBatchMode=yes" in (tmp_path / "ssh-call").read_text("utf-8")


# ── the pairings the target suite brings ─────────────────────────────────────


def _digest() -> str:
    return pa.list_digest(pa.bom_pairings(_bom_with(BOM_PAIRINGS), REGISTER))


def _with_bill(clone: dict) -> None:
    """Both releases pin one release key; 1.9.0 ships a bill of materials, signed with
    it, that names three pairings, none of them recorded."""
    repo = clone["repo"]
    private, public = _new_keypair(repo.parent)
    for version in ("1.8.0", "1.9.0"):
        _git(repo, "checkout", "-q", "--detach", f"v{version}")
        (repo / "compat").mkdir(exist_ok=True)
        (repo / "compat" / "release-key.pub").write_text(public, encoding="ascii")
        if version == "1.9.0":
            doc = _bom_with(BOM_PAIRINGS)
            doc["suite"] = version
            doc["signing_key"] = {**doc["signing_key"], "public_key": public,
                                  "fingerprint": suite.key_fingerprint(public)}
            bill = repo / "compat" / f"suite-{version}.yaml"
            bill.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            _sign(private, bill)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", f"release {version} with a key")
        _git(repo, "tag", "-f", f"v{version}")
    _git(repo, "checkout", "-q", "--detach", "v1.8.0")


def _upgrade(clone: dict, *args: str, **kwargs) -> subprocess.CompletedProcess:
    return _run(clone, "--version=1.9.0", f"--identity={clone['identity']}", *args, **kwargs)


def _recorded(clone: dict) -> dict[tuple[str, str], bool]:
    """(client, audience) -> confirmed, of the pairings the installation recorded."""
    path = rs.pairings_path(clone["config"])
    if not path.is_file():
        return {}
    return {(x.client, x.audience): x.confirmed for x in rs.load_pairings(path, REGISTER)}


def _asked(clone: dict) -> list[str]:
    return [c for c in _calls(clone) if c.startswith("confirm Confirm these pairings")]


def _confirmed_before_start(clone: dict) -> bool:
    calls = _calls(clone)
    confirmed = calls.index(f"pairing-confirm --approve-pairings={_digest()}")
    return any(c.startswith("start ") for c in calls[confirmed:])


ALL_CONFIRMED = {(x["client"], x["audience"]): True for x in BOM_PAIRINGS}


def test_an_interactive_upgrade_asks_once_and_confirms_before_the_start(clone: dict):
    _with_bill(clone)
    result = _upgrade(clone, env={"TTY": "1", "PAIRINGS_ANSWER": "y"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert _asked(clone) == [f"confirm Confirm these pairings ({_digest()})?"]
    assert "read   papaia-studio-gateway -> mcp-paperless (r)  [not recorded]" in result.stdout
    assert "write  flow-engine -> mcp-paperless (rwd)  [not recorded]" in result.stdout
    assert _confirmed_before_start(clone)
    assert _recorded(clone) == ALL_CONFIRMED
    assert "not confirmed" not in result.stderr


def test_a_no_to_the_pairings_leaves_the_upgrade_going_and_names_them_at_the_end(clone: dict):
    _with_bill(clone)
    result = _upgrade(clone, env={"TTY": "1"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert len(_asked(clone)) == 1
    assert _recorded(clone) == {}
    assert "Pairings of suite 1.9.0 not confirmed: 3" in result.stderr


def test_minus_y_confirms_nothing_and_the_closing_report_names_the_command(clone: dict):
    _with_bill(clone)
    result = _upgrade(clone, "-y", env={"TTY": "1"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert _asked(clone) == []
    assert _recorded(clone) == {}
    assert "-y never confirms exchange rights" in result.stderr
    assert "Pairings of suite 1.9.0 not confirmed: 3" in result.stderr
    assert f"papaia-ctl pairing confirm --approve-pairings={_digest()}" in result.stderr


def test_approve_pairings_confirms_them_without_a_terminal(clone: dict):
    _with_bill(clone)
    result = _upgrade(clone, "-y", f"--approve-pairings={_digest()}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert _confirmed_before_start(clone)
    assert _recorded(clone) == ALL_CONFIRMED
    assert "not confirmed" not in result.stderr


@pytest.mark.parametrize("extra", [[], ["--dry-run"]])
def test_the_digest_of_another_list_is_refused_before_anything_changes(clone: dict, extra):
    _with_bill(clone)
    before = _head(clone)
    result = _upgrade(clone, "-y", f"--approve-pairings=sha256:{'0' * 64}", *extra)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "--approve-pairings does not match the pairing list" in result.stderr
    assert _head(clone) == before
    assert not any(c.startswith(("backup", "stop", "start")) for c in _calls(clone))
    assert _recorded(clone) == {}


def test_a_dry_run_shows_the_open_pairings_and_changes_nothing(clone: dict):
    _with_bill(clone)
    result = _upgrade(clone, "--dry-run", env={"TTY": "1", "PAIRINGS_ANSWER": "y"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "write  flow-engine -> mcp-paperless (rwd)  [not recorded]" in result.stdout
    assert f"sha256 of the list: {_digest()}" in result.stdout
    assert _asked(clone) == []
    assert _recorded(clone) == {}
    assert not rs.audit_path(clone["config"]).is_file()


def test_an_upgrade_without_new_pairings_asks_nothing(clone: dict):
    _with_bill(clone)
    entries = pa.bom_pairings(_bom_with(BOM_PAIRINGS), REGISTER)
    pa.confirm_installation(clone["config"], REGISTER, entries, _digest(), person="host:ops")
    result = _upgrade(clone, env={"TTY": "1"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert _asked(clone) == []
    assert "Pairings of suite" not in result.stdout + result.stderr


def test_with_four_eyes_a_write_pairing_confirmed_by_the_upgrade_still_waits(clone: dict):
    _with_bill(clone)
    overlay = clone["config"] / "overlay" / "platform"
    overlay.mkdir(parents=True)
    (overlay / "approvals.yaml").write_text('four_eyes: "on"\n', encoding="utf-8")
    result = _upgrade(clone, "-y", f"--approve-pairings={_digest()}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert _recorded(clone)[("flow-engine", "mcp-paperless")] is False
    assert _recorded(clone)[("papaia-studio-gateway", "mcp-paperless")] is True


def test_resume_takes_approve_pairings_and_refuses_another_digest_first(clone: dict):
    _with_bill(clone)
    failed = _upgrade(clone, "-y", env={"START_RC": "3"})
    assert failed.returncode == 3, failed.stdout + failed.stderr
    calls = _calls(clone)
    wrong = _run(clone, "--resume", "-y", f"--approve-pairings={'0' * 64}")
    assert wrong.returncode == 2, wrong.stdout + wrong.stderr
    # Only the refused confirmation ran, for its audit row: nothing was stopped or started.
    assert _calls(clone)[len(calls):] == [f"pairing-confirm --approve-pairings={'0' * 64}"]
    resumed = _run(clone, "--resume", "-y", f"--approve-pairings={_digest()}")
    assert resumed.returncode == 0, resumed.stdout + resumed.stderr
    assert _recorded(clone) == ALL_CONFIRMED


def test_a_retry_hands_approve_pairings_to_the_continuation(clone: dict):
    _with_bill(clone)
    failed = _upgrade(clone, "-y", env={"START_RC": "3"})
    assert failed.returncode == 3, failed.stdout + failed.stderr
    retried = _upgrade(clone, "-y", f"--approve-pairings={_digest()}")
    assert retried.returncode == 0, retried.stdout + retried.stderr
    assert _recorded(clone) == ALL_CONFIRMED


def test_the_second_phase_after_an_earlier_release_asks_nothing(clone: dict):
    _with_bill(clone)
    result = _run(clone, "--version=1.9.0", "-y", "--insecure-images", phase1=PHASE1_1_10,
                  env={"TTY": "1", "PAIRINGS_ANSWER": "y"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert _asked(clone) == []
    assert _recorded(clone) == {}
    assert "Pairings of suite 1.9.0 not confirmed: 3" in result.stderr


@pytest.mark.parametrize("option", ["--release-lock", "--finalize", "--verify-changes"])
def test_approve_pairings_goes_with_an_upgrade_only(clone: dict, option: str):
    result = _run(clone, option, "-y", f"--approve-pairings={'0' * 64}")
    assert result.returncode == 2
    assert "--approve-pairings goes with an upgrade" in result.stderr

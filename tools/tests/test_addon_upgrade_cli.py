"""The bash half of `addon upgrade | rollback | list`, with `py_cli`, `docker` and the
backup and restore verbs replaced by functions that record what they were called with.

What is checked is the order bash does things in and what it refuses to do: nothing
reaches a backup or the registration before the plan step and the image check of the
new version have said yes, a failed restore point stops the upgrade, the answers travel
by file, the containers are recreated only when they were running, a refused image check
after the switch moves the registration back, and every outcome is recorded. What the
plan says is covered by test_addon_upgrade.py.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
ADDON_SH = TOOLS / "lib" / "sh" / "addon.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not available")

_HARNESS = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
usage() { echo USAGE; }
is_tty() { return 1; }
_require_setup_done() { :; }
_topology_mode() { echo "@MODE@"; }
py_cli() {
    echo "py_cli $*" >> "@LOG@"
    case "$1" in
        new-correlation-id) echo "@CID@" ;;
        addon-path) echo "@ADDON_PATH@" ;;
        addon-override-files) ;;
        addon-project) echo "${2#--name=}" ;;
        addon-upgrade-plan)
            for a in "$@"; do
                case "$a" in
                    --answers-out=*) echo "KEY=secret-value" > "${a#*=}" ;;
                    --names-out=*) printf '%s' "@NAMES@" > "${a#*=}" ;;
                    --files-out=*) printf '%s' "sha256:shown" > "${a#*=}" ;;
                esac
            done
            echo "PLAN"
            return @PLAN_RC@
            ;;
        addon-upgrade-apply)
            for a in "$@"; do
                case "$a" in --answers-file=*) cp "${a#*=}" "@LOG@.answers" ;; esac
            done
            @APPLY_HOOK@
            return @APPLY_RC@
            ;;
        addon-rollback-plan)
            printf 'FROM\\t1.1.0\\nTO\\t1.0.0\\nPATH\\t@ADDON_PATH@\\nRESTORE_POINT\\t@POINT@\\n'
            [ -z "@NAMES@" ] || printf 'NAMES\\t%s\\n' "@NAMES@"
            return @PLAN_RC@
            ;;
        addon-rollback-apply) @APPLY_HOOK@; return @ROLLBACK_RC@ ;;
        image-accept) return @ACCEPT_RC@ ;;
        addon-install) return @INSTALL_RC@ ;;
        restore-resolve) return @RESOLVE_RC@ ;;
        addon-dependents) return @DEPS_RC@ ;;
        pki-issue) return @PKI_RC@ ;;
        addon-account-folders) return @FOLDERS_RC@ ;;
        *) ;;
    esac
}
docker() {
    echo "docker $*" >> "@LOG@"
    case " $* " in
        *" ps "*" papaia-egress "*) [ "@EGRESS_RUNNING@" = 1 ] && echo e9 || true ;;
        *" up -d --no-deps papaia-egress "*) return @EGRESS_UP_RC@ ;;
        *" -f @ROOT@/src/docker-compose.yml "*" ps "*)  # the core
            [ "@CORE_RUNNING@" = 1 ] && echo c0re || true ;;
        *" ps "*) [ "@RUNNING@" = 1 ] && echo abc123 || true ;;
        *" up "*) return @UP_RC@ ;;
    esac
}
cmd_backup() {
    echo "cmd_backup $*" >> "@LOG@"
    case "@BACKUP_RC@" in
        0) LAST_BACKUP_ID="2026-10-25_10-00-00" ;;
        *) exit @BACKUP_RC@ ;;
    esac
}
cmd_restore_scoped() { echo "cmd_restore_scoped $*" >> "@LOG@"; }
# lifecycle.sh's image check (tests/test_images_trust.py covers it). IMAGES_REFUSE lists
# the checks, counted from 1, that refuse, as "[1]" or "[2]".
_verify_images() {
    echo "image-verify $*" >> "@LOG@"
    local a
    for a in "$@"; do  # --accept-unlisted-images: the images handed over for the acceptance
        case "$a" in --pending-file=*) echo "ref" > "${a#*=}" ;; esac
    done
    local n
    n="$(grep -c '^image-verify' "@LOG@")"
    case "@IMAGES_REFUSE@" in *"[$n]"*) return 2 ;; esac
}
# lifecycle.sh's core overrides (the Docker gate's refresh, test_addon_start_docker_gate.py).
# The files that exist stand for the usable ones (their networks exist).
_core_overrides() {
    local f
    CORE_OVERRIDES=()
    for f in "$CONFIG_DIR"/overrides/docker-compose.*.override.yml; do
        [ -f "$f" ] && CORE_OVERRIDES+=(-f "$f")
    done
    return 0
}
# lifecycle.sh's npm-provision and keycloak-role-sync; test_addon_start_core.py covers what
# connects an add-on to the core. STEP_FAILS names the step that fails.
_provisioning_step() {
    echo "step $1" >> "@LOG@"
    [ "$1" != "@STEP_FAILS@" ]
}
source "@ADDON@"
# The restart of me-web for a changed module CA (test_me_module_ca.py).
_me_web_reload_module_ca() { echo "me-web-reload" >> "@LOG@"; }
"""

_DEFAULTS = {
    "PLAN_RC": "0",
    "APPLY_RC": "0",
    "BACKUP_RC": "0",
    "RESOLVE_RC": "0",
    "UP_RC": "0",
    "RUNNING": "1",
    "CORE_RUNNING": "1",
    "MODE": "single",
    "STEP_FAILS": "",
    "POINT": "2026-10-25_10-00-00",
    "DEPS_RC": "0",
    "PKI_RC": "0",
    "FOLDERS_RC": "0",
    "INSTALL_RC": "0",
    # The confirmed hash of source and names, for an add-on that needs one (ADR 0049).
    "NAMES": "",
    "ROLLBACK_RC": "0",
    "ACCEPT_RC": "0",
    "IMAGES_REFUSE": "",
    # What the apply step does to the egress attachment (test_addon_upgrade_egress.py).
    "APPLY_HOOK": ":",
    "EGRESS_RUNNING": "0",
    "EGRESS_UP_RC": "0",
    "CID": "0b5c8a52-6f0e-4d4e-9a77-2f1f3e1d2c3b",
}


def _run(tmp_path: Path, body: str, **overrides: str) -> tuple[
    subprocess.CompletedProcess[str], list[str]
]:
    assert BASH is not None
    settings = {**_DEFAULTS, **overrides}
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    addon = tmp_path / "addons" / "paperless"
    addon.mkdir(parents=True, exist_ok=True)
    (addon / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    # The new version: a directory of its own with the same name.
    new = tmp_path / "v2" / "paperless"
    new.mkdir(parents=True, exist_ok=True)
    (new / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    body = body.replace("@V2@", new.as_posix())
    (tmp_path / "root" / "src").mkdir(parents=True, exist_ok=True)
    harness = (
        _HARNESS.replace("@CONFIG@", (tmp_path / "config").as_posix())
        .replace("@ROOT@", (tmp_path / "root").as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@ADDON_PATH@", addon.as_posix())
        .replace("@ADDON@", ADDON_SH.as_posix())
    )
    for key, value in settings.items():
        harness = harness.replace(f"@{key}@", value)
    done = subprocess.run(
        [BASH, "-c", f"{harness}\n{body}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return done, log.read_text(encoding="utf-8").splitlines()


def _verbs(calls: list[str]) -> list[str]:
    """The calls reduced to their first two words, in order."""
    return [" ".join(c.split()[:2]) for c in calls]


# ── upgrade ───────────────────────────────────────────────────────────────────


def test_a_dry_run_asks_for_the_plan_only_after_checking_the_images(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --dry-run --json")

    assert done.returncode == 0, done.stderr
    v2 = (tmp_path / "v2" / "paperless").as_posix()
    assert _verbs(calls) == [
        "py_cli addon-project",  # is it this installation's? (test_addon_owner.py)
        "py_cli new-correlation-id",
        *_RUNNING_CHECK,  # the real run checks the images only when it recreates
        "py_cli addon-image-env",  # listed twice, as addon install lists them
        "py_cli addon-project",
        "py_cli addon-image-mirror",
        "docker compose",  # config --images
        "py_cli addon-image-env",
        "py_cli addon-project",
        "py_cli addon-image-mirror",
        "docker compose",
        "image-verify addon-upgrade",
        "py_cli addon-upgrade-plan",
    ]
    env_calls = [c for c in calls if c.startswith("py_cli addon-image-env")]
    assert all("--for=install" in c and f"--path={v2}" in c for c in env_calls)
    assert calls[-1] == (
        f"py_cli addon-upgrade-plan --name=paperless --path={v2} "
        f"--correlation-id={_DEFAULTS['CID']} --json --images=verified"
    )
    # Only the document goes to standard output with --json.
    assert done.stdout.strip() == "PLAN"
    # A dry run accepts nothing and records nothing.
    assert not any("addon-upgrade-record" in c or "addon-upgrade-apply" in c for c in calls)


def test_a_dry_run_reports_a_refused_image_check_to_the_plan(tmp_path: Path) -> None:
    done, calls = _run(
        tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --dry-run", IMAGES_REFUSE="[1]"
    )

    assert calls[-1].endswith("--images=refused")
    assert not any("addon-upgrade-record" in c for c in calls)


def test_a_dry_run_of_an_add_on_that_is_not_running_leaves_the_images_to_its_start(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --dry-run",
                       RUNNING="0")

    assert done.returncode == 0, done.stderr
    assert not any(c.startswith("image-verify") for c in calls)
    assert calls[-1].endswith("--images=not-checked")


def test_a_dry_run_with_insecure_images_checks_nothing_and_writes_nothing(
    tmp_path: Path,
) -> None:
    done, calls = _run(
        tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --dry-run --insecure-images"
    )

    assert done.returncode == 0, done.stderr
    assert _verbs(calls) == [
        "py_cli addon-project", "py_cli new-correlation-id", "py_cli addon-upgrade-plan"]
    assert calls[-1].endswith("--images=not-checked")


def test_a_dry_run_hands_the_gate_override_on(tmp_path: Path) -> None:
    _, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=/v2/p --dry-run --force")

    # A directory that is not there is the plan's to name; its images are not checked.
    assert calls[-1] == (
        "py_cli addon-upgrade-plan --name=paperless --path=/v2/p --force "
        f"--correlation-id={_DEFAULTS['CID']} --images=not-checked"
    )


def test_a_refused_dry_run_exits_with_the_status_of_the_plan(tmp_path: Path) -> None:
    done, _ = _run(
        tmp_path, "cmd_addon_upgrade paperless --path=/v2/p --dry-run --json", PLAN_RC="2"
    )

    assert done.returncode == 2


def test_json_without_a_dry_run_is_refused_before_anything_runs(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=/v2/p --json -y")

    assert done.returncode == 2
    assert "--dry-run" in done.stderr
    assert calls == []


@pytest.mark.parametrize("args", ["", "paperless", "--path=/v2/p"])
def test_the_name_and_the_path_are_both_required(tmp_path: Path, args: str) -> None:
    done, calls = _run(tmp_path, f"cmd_addon_upgrade {args}")

    assert done.returncode == 2
    assert "Usage: papaia-ctl addon upgrade" in done.stderr
    assert calls == []


_RUNNING_CHECK = [
    "py_cli addon-path",
    "py_cli addon-project",  # the add-on's Compose project, for every call below
    "py_cli addon-image-mirror",  # PAPAIA_IMAGE_MIRROR, also for every call below
    "docker compose",  # config -q: do its files load? (test_addon_compose_unloadable.py)
    "docker compose",  # ps: is it running?
]

_CONNECT = [
    "docker compose",  # ps: does the core run?
    "step npm-provision",
    "step keycloak-role-sync",  # with the realm sync at its end
]

_IMAGE_CHECK = [
    "py_cli addon-image-env",  # the image check lists twice (lib/sh/addon.sh)
    "py_cli addon-project",
    "py_cli addon-image-mirror",
    "docker compose",  # config --images
    "py_cli addon-image-env",
    "py_cli addon-project",
    "py_cli addon-image-mirror",
    "docker compose",  # config --images
    "image-verify addon-upgrade",
]


def test_an_upgrade_checks_images_backs_up_applies_and_recreates_in_that_order(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y")

    assert done.returncode == 0, done.stderr
    assert _verbs(calls) == [
        "py_cli addon-project",  # is it this installation's? (test_addon_owner.py)
        "py_cli new-correlation-id",
        "py_cli addon-upgrade-plan",
        *_RUNNING_CHECK,
        *_IMAGE_CHECK,  # the new version, before anything is written
        "py_cli addon-dropped-roles-review",  # which realm roles the new version drops
        "cmd_backup --only=addon:paperless",
        "py_cli addon-upgrade-apply",
        "py_cli addon-path",
        *_IMAGE_CHECK,  # again, with the .env the switch wrote
        "py_cli addon-account-folders",  # key folders of service accounts the version adds
        "py_cli pki-issue",  # the certificates of the new version, after its check
        "py_cli addon-project",
        "py_cli addon-image-mirror",
        "docker compose",  # up
        "py_cli addon-upgrade-record",
        *_CONNECT,
        "me-web-reload",  # a module CA the issue changed reaches me-web
    ]
    v2 = (tmp_path / "v2" / "paperless").as_posix()
    first_env = next(c for c in calls if c.startswith("py_cli addon-image-env"))
    assert "--for=install" in first_env and f"--path={v2}" in first_env
    cid = _DEFAULTS["CID"]
    apply_call = next(c for c in calls if c.startswith("py_cli addon-upgrade-apply"))
    assert "--restore-point=2026-10-25_10-00-00" in apply_call
    assert f"--path={v2}" in apply_call
    assert f"--correlation-id={cid}" in apply_call
    up = next(c for c in calls if " up " in c)
    assert " up -d --remove-orphans" in up
    assert "-p paperless" in up
    assert calls[-2 - len(_CONNECT)] == (
        f"py_cli addon-upgrade-record --name=paperless --path={v2} --correlation-id={cid}"
        " --outcome=completed"
    )
    assert "OK: addon upgrade complete: paperless" in done.stdout
    assert "Restore point: 2026-10-25_10-00-00" in done.stdout


def test_refused_images_of_the_new_version_stop_before_anything_is_written(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y",
                       IMAGES_REFUSE="[1]")

    assert done.returncode == 2
    assert "Nothing was changed" in done.stderr
    assert _verbs(calls) == [
        "py_cli addon-project",  # is it this installation's? (test_addon_owner.py)
        "py_cli new-correlation-id",
        "py_cli addon-upgrade-plan",
        *_RUNNING_CHECK,
        *_IMAGE_CHECK,
        "py_cli addon-upgrade-record",
    ]
    assert calls[-1].endswith("--outcome=images-refused")
    assert not any(c.startswith(("cmd_backup", "py_cli addon-upgrade-apply")) for c in calls)


def test_refused_images_need_no_confirmation_to_stop(tmp_path: Path) -> None:
    # Checked before the confirmation: a run without -y is refused for its images first.
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@",
                       IMAGES_REFUSE="[1]")

    assert done.returncode == 2
    assert "Re-run with -y" not in done.stderr
    assert calls[-1].endswith("--outcome=images-refused")


def test_insecure_images_reaches_both_image_checks(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --insecure-images -y")

    assert done.returncode == 0, done.stderr
    checks = [c for c in calls if c.startswith("image-verify")]
    assert len(checks) == 2
    assert all(" 1 --addon-images=" in c for c in checks)  # $5 = 1: --insecure-images


def test_the_answers_travel_in_a_private_file_and_are_gone_afterwards(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y")

    assert done.returncode == 0, done.stderr
    assert not any("secret-value" in c for c in calls)
    plan_call = next(c for c in calls if c.startswith("py_cli addon-upgrade-plan"))
    apply_call = next(c for c in calls if c.startswith("py_cli addon-upgrade-apply"))
    handed_in = plan_call.split("--answers-out=")[1].split()[0]
    assert f"--answers-file={handed_in}" in apply_call
    assert (tmp_path / "calls.log.answers").read_text(encoding="utf-8") == "KEY=secret-value\n"
    assert not Path(handed_in).exists()


def test_an_answers_file_of_the_caller_goes_to_the_plan_step(tmp_path: Path) -> None:
    _, calls = _run(
        tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --answers-file=/tmp/in -y"
    )

    plan_call = next(c for c in calls if c.startswith("py_cli addon-upgrade-plan"))
    assert "--answers-file=/tmp/in" in plan_call
    apply_call = next(c for c in calls if c.startswith("py_cli addon-upgrade-apply"))
    assert "/tmp/in" not in apply_call


def test_a_plan_that_says_no_stops_before_a_restore_point_is_taken(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", PLAN_RC="2")

    assert done.returncode == 2
    assert _verbs(calls) == [
        "py_cli addon-project", "py_cli new-correlation-id", "py_cli addon-upgrade-plan"]


def test_without_a_terminal_an_upgrade_needs_the_flag_to_confirm(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@")

    assert done.returncode == 2
    assert "Re-run with -y" in done.stderr
    assert _verbs(calls) == [
        "py_cli addon-project",  # is it this installation's? (test_addon_owner.py)
        "py_cli new-correlation-id", "py_cli addon-upgrade-plan", *_RUNNING_CHECK,
        *_IMAGE_CHECK,
    ]


def test_no_backup_skips_the_restore_point_and_says_so(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --no-backup -y")

    assert done.returncode == 0, done.stderr
    assert not any(c.startswith("cmd_backup") for c in calls)
    apply_call = next(c for c in calls if c.startswith("py_cli addon-upgrade-apply"))
    assert "--restore-point" not in apply_call
    assert "no restore point is created" in done.stderr


def test_an_add_on_without_data_is_upgraded_without_a_restore_point(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", BACKUP_RC="2")

    assert done.returncode == 0, done.stderr
    assert "no volumes or data directories" in done.stderr
    apply_call = next(c for c in calls if c.startswith("py_cli addon-upgrade-apply"))
    assert "--restore-point" not in apply_call


def test_a_failed_restore_point_stops_the_upgrade_before_anything_is_changed(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", BACKUP_RC="3")

    assert done.returncode == 3
    assert "Nothing was changed" in done.stderr
    assert not any(c.startswith("py_cli addon-upgrade-apply") for c in calls)


def test_an_add_on_that_was_not_running_is_not_started(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", RUNNING="0")

    assert done.returncode == 0, done.stderr
    assert not any(" up " in c for c in calls)
    # Nothing is recreated: `addon start` checks the images, as before.
    assert not any(c.startswith("image-verify") for c in calls)
    assert "was not running" in done.stdout
    # Its certificates are issued by `addon start`, like its images checked.
    assert "py_cli pki-issue" not in calls
    assert calls[-2].endswith("--outcome=completed") and calls[-1] == "me-web-reload"


def test_no_restart_leaves_the_containers_alone(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --no-restart -y")

    assert done.returncode == 0, done.stderr
    assert not any(c.startswith(("docker", "image-verify")) for c in calls)
    assert "py_cli pki-issue" not in calls
    assert calls[-2].endswith("--outcome=completed") and calls[-1] == "me-web-reload"


def test_certificates_that_cannot_be_issued_are_a_warning(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", PKI_RC="3")

    assert done.returncode == 0, done.stderr
    assert "'papaia-ctl pki renew'" in done.stderr
    assert any(" up " in c for c in calls)
    assert "OK: addon upgrade complete: paperless" in done.stdout


def test_a_failed_up_is_reported_with_the_way_back_and_not_rolled_back(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", UP_RC="1")

    assert done.returncode == 3
    assert "papaia-ctl addon rollback paperless" in done.stderr
    assert not any(c.startswith("py_cli addon-rollback") for c in calls)
    assert calls[-1].endswith("--outcome=recreate-failed")


def test_images_refused_after_the_switch_move_the_registration_back(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y",
                       IMAGES_REFUSE="[2]")

    assert done.returncode == 3
    assert not any(" up " in c for c in calls)
    verbs = _verbs(calls)
    assert verbs[-2:] == ["py_cli addon-rollback-apply", "py_cli addon-upgrade-record"]
    assert calls[-2] == "py_cli addon-rollback-apply --automatic --name=paperless"
    assert calls[-1].endswith("--outcome=rolled-back")
    assert "moved back" in done.stderr
    assert "OK: addon upgrade complete" not in done.stdout
    # The containers of the old version still run: their certificates stay as they are.
    assert "py_cli pki-issue" not in calls


def test_a_key_folder_that_cannot_be_made_moves_the_registration_back(tmp_path: Path) -> None:
    """No container of the new version has started then, as after refused images."""
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", FOLDERS_RC="2")

    assert done.returncode == 3
    assert not any(" up " in c for c in calls)
    assert _verbs(calls)[-3:] == [
        "py_cli addon-account-folders", "py_cli addon-rollback-apply",
        "py_cli addon-upgrade-record",
    ]
    assert calls[-1].endswith("--outcome=rolled-back")
    assert "moved back" in done.stderr
    assert "py_cli pki-issue" not in calls


# ── --accept-unlisted-images ─────────────────────────────────────────────────


def test_accept_unlisted_images_records_after_the_switch_and_before_the_recreate(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path,
                       "cmd_addon_upgrade paperless --path=@V2@ --accept-unlisted-images -y")

    assert done.returncode == 0, done.stderr
    v2 = (tmp_path / "v2" / "paperless").as_posix()
    checks = [c for c in calls if c.startswith("image-verify")]
    assert len(checks) == 2
    # Before the switch the check shows and hands over the images; after it, they pass.
    assert "--accept-unlisted-images" in checks[0] and "--pending-file=" in checks[0]
    assert "--addon=paperless" in checks[0] and f"--addon-path={v2}" in checks[0]
    assert "--accept-unlisted-images" not in checks[1]
    verbs = _verbs(calls)
    apply_at = verbs.index("py_cli addon-upgrade-apply")
    accept_at = verbs.index("py_cli image-accept")
    recreate_at = verbs.index("py_cli pki-issue")
    assert apply_at < accept_at < recreate_at
    # The files as well, for a module no bill of materials lists (lib/provenance.py).
    assert "--accept-files" in calls[apply_at] and "--withheld-ok" not in calls[apply_at]
    # Exactly the files the plan step showed.
    assert "--files-shown=sha256:shown" in calls[apply_at]
    accept = calls[accept_at]
    assert "--addon=paperless" in accept and "--command=addon-upgrade" in accept
    assert f"--correlation-id={_DEFAULTS['CID']}" in accept
    assert "--test-trust-anchor" not in accept
    assert calls[calls.index(next(c for c in calls if "addon-upgrade-record" in c))].endswith(
        "--outcome=completed")


def test_the_stage_of_a_resumed_upgrade_accepts_as_well(tmp_path: Path) -> None:
    """The flags of `upgrade --resume --accept-unlisted-images` for one module stage."""
    done, calls = _run(tmp_path,
                       "cmd_addon_upgrade paperless --path=@V2@ --no-backup -y --withheld-ok"
                       " --accept-unlisted-images")

    assert done.returncode == 0, done.stderr
    verbs = _verbs(calls)
    for step in ("py_cli addon-upgrade-plan", "py_cli addon-upgrade-apply"):
        call = calls[verbs.index(step)]
        assert "--accept-files" in call and "--withheld-ok" in call
    assert "py_cli image-accept" in verbs
    assert not any(c.startswith("cmd_backup") for c in calls)


def test_without_the_option_nothing_is_accepted(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y")

    assert done.returncode == 0, done.stderr
    assert not any("image-accept" in c or "--accept-unlisted-images" in c for c in calls)
    assert not any("--accept-files" in c or "--files-shown" in c for c in calls)


def test_a_refused_check_accepts_nothing(tmp_path: Path) -> None:
    done, calls = _run(tmp_path,
                       "cmd_addon_upgrade paperless --path=@V2@ --accept-unlisted-images -y",
                       IMAGES_REFUSE="[1]")

    assert done.returncode == 2
    assert not any("image-accept" in c or "addon-upgrade-apply" in c for c in calls)


def test_the_option_checks_an_add_on_that_is_not_running_too(tmp_path: Path) -> None:
    done, calls = _run(tmp_path,
                       "cmd_addon_upgrade paperless --path=@V2@ --accept-unlisted-images -y",
                       RUNNING="0")

    assert done.returncode == 0, done.stderr
    checks = [c for c in calls if c.startswith("image-verify")]
    assert len(checks) == 1 and "--accept-unlisted-images" in checks[0]
    assert any(c.startswith("py_cli image-accept") for c in calls)


def test_a_failed_acceptance_moves_the_registration_back(tmp_path: Path) -> None:
    done, calls = _run(tmp_path,
                       "cmd_addon_upgrade paperless --path=@V2@ --accept-unlisted-images -y",
                       ACCEPT_RC="2")

    assert done.returncode == 3
    assert not any(" up " in c for c in calls)
    assert calls[-2] == "py_cli addon-rollback-apply --automatic --name=paperless"
    assert calls[-1].endswith("--outcome=rolled-back")


def test_a_dry_run_with_the_option_shows_the_images_and_records_nothing(
    tmp_path: Path,
) -> None:
    done, calls = _run(
        tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --accept-unlisted-images --dry-run",
        RUNNING="0")

    assert done.returncode == 0, done.stderr
    assert any(c.startswith("image-verify") and "--accept-unlisted-images" in c for c in calls)
    assert calls[-1].endswith("--images=verified")
    assert not any("image-accept" in c or "addon-upgrade-apply" in c for c in calls)


def test_the_option_does_not_go_with_insecure_images(tmp_path: Path) -> None:
    done, calls = _run(
        tmp_path,
        "cmd_addon_upgrade paperless --path=@V2@ --accept-unlisted-images --insecure-images -y")

    assert done.returncode == 2
    assert "--insecure-images" in done.stderr
    assert calls == []


def test_the_acceptance_gets_the_test_anchor(tmp_path: Path) -> None:
    done, calls = _run(
        tmp_path,
        _ANCHORED + "cmd_addon_upgrade paperless --path=@V2@ --accept-unlisted-images -y")

    assert done.returncode == 0, done.stderr
    accept = next(c for c in calls if c.startswith("py_cli image-accept"))
    assert "--test-trust-anchor=/keys/test.pub" in accept


# ── --test-trust-anchor=FILE (ADR 0030, amendment 5; trust.sh sets the variables) ──

_ANCHORED = ('TEST_TRUST_ANCHOR="/keys/test.pub"; '
             'IMAGES_CORRELATION_ID="7d0f4c1e-3f0a-4f36-9a4e-0d0c5a7d1e11"; ')
_ANCHOR_FLAGS = ("--test-trust-anchor=/keys/test.pub "
                 "--correlation-id=7d0f4c1e-3f0a-4f36-9a4e-0d0c5a7d1e11")


def _python_steps(calls: list[str], *verbs: str) -> list[str]:
    return [c for c in calls if c.startswith(tuple(f"py_cli {v}" for v in verbs))]


def test_upgrade_hands_the_anchor_and_its_correlation_id_to_the_plan_and_the_switch(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, _ANCHORED + "cmd_addon_upgrade paperless --path=@V2@ -y")

    assert done.returncode == 0, done.stderr
    steps = _python_steps(calls, "addon-upgrade-plan", "addon-upgrade-apply")
    assert len(steps) == 2 and all(_ANCHOR_FLAGS in c for c in steps)
    # The rows of the command carry the id the banner names.
    assert "py_cli new-correlation-id" not in calls
    (record,) = _python_steps(calls, "addon-upgrade-record")
    assert _ANCHOR_FLAGS.split()[1] in record and "--test-trust-anchor" not in record


def test_a_dry_run_hands_the_anchor_to_the_plan(tmp_path: Path) -> None:
    done, calls = _run(tmp_path,
                       _ANCHORED + "cmd_addon_upgrade paperless --path=@V2@ --dry-run --json")

    assert done.returncode == 0, done.stderr
    assert _ANCHOR_FLAGS in calls[-1] and calls[-1].endswith("--json --images=verified")


def test_the_move_back_after_refused_images_reads_the_offer_with_the_anchor(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, _ANCHORED + "cmd_addon_upgrade paperless --path=@V2@ -y",
                       IMAGES_REFUSE="[2]")

    assert done.returncode == 3
    assert calls[-2] == f"py_cli addon-rollback-apply --automatic --name=paperless {_ANCHOR_FLAGS}"


def test_rollback_hands_the_anchor_to_the_plan_and_the_switch(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, _ANCHORED + "cmd_addon_rollback paperless -y")

    assert done.returncode == 0, done.stderr
    steps = _python_steps(calls, "addon-rollback-plan", "addon-rollback-apply")
    assert steps == [f"py_cli addon-rollback-plan --name=paperless {_ANCHOR_FLAGS}",
                     f"py_cli addon-rollback-apply --name=paperless {_ANCHOR_FLAGS}"]


@pytest.mark.parametrize("call", ["cmd_addon_upgrade paperless --path=@V2@ -y",
                                  "cmd_addon_rollback paperless -y"])
def test_without_the_option_no_step_gets_an_anchor(tmp_path: Path, call: str) -> None:
    done, calls = _run(tmp_path, call)

    assert done.returncode == 0, done.stderr
    assert not any("--test-trust-anchor" in c for c in calls)


@pytest.mark.parametrize("call", [
    "cmd_addon_upgrade paperless --path=@V2@ --no-restart --insecure-images -y",
    "cmd_addon_upgrade paperless --path=@V2@ --dry-run --insecure-images",
    "cmd_addon_rollback paperless --no-restart --insecure-images -y",
])
def test_the_anchor_does_not_go_with_insecure_images(tmp_path: Path, call: str) -> None:
    done, calls = _run(tmp_path, _ANCHORED + call)

    assert done.returncode == 2
    assert "--insecure-images" in done.stderr
    assert calls == []


def test_a_failed_move_back_is_reported_as_a_failed_recreate(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ --force -y",
                       IMAGES_REFUSE="[2]", ROLLBACK_RC="2")

    assert done.returncode == 3
    assert "py_cli addon-rollback-apply --automatic --name=paperless --force" in calls
    assert calls[-1].endswith("--outcome=recreate-failed")
    assert "papaia-ctl addon rollback paperless" in done.stderr


def test_a_refused_apply_exits_with_its_status_and_recreates_nothing(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", APPLY_RC="2")

    assert done.returncode == 2
    assert not any(" up " in c for c in calls)


# ── rollback ─────────────────────────────────────────────────────────────────


def test_a_rollback_without_data_repoints_and_recreates(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless -y")

    assert done.returncode == 0, done.stderr
    assert _verbs(calls) == [
        "py_cli addon-project",  # is it this installation's? (test_addon_owner.py)
        "py_cli addon-rollback-plan",
        "py_cli addon-path",
        "py_cli addon-project",
        "py_cli addon-image-mirror",
        "docker compose",  # config -q
        "docker compose",  # ps
        "py_cli addon-dropped-roles-review",
        "py_cli addon-rollback-apply",
        "py_cli addon-path",
        "py_cli addon-image-env",
        "py_cli addon-project",
        "py_cli addon-image-mirror",
        "docker compose",  # config --images
        "py_cli addon-image-env",
        "py_cli addon-project",
        "py_cli addon-image-mirror",
        "docker compose",  # config --images
        "image-verify addon-rollback",
        "py_cli addon-account-folders",
        "py_cli pki-issue",  # the certificates of the old version, after its check
        "py_cli addon-project",
        "py_cli addon-image-mirror",
        "docker compose",  # up
        *_CONNECT,
        "me-web-reload",
    ]
    assert " up -d --remove-orphans" in calls[-2 - len(_CONNECT)]
    assert "Its data is not touched" in done.stdout
    assert "--restore-data" in done.stdout
    assert not any(c.startswith("cmd_restore_scoped") for c in calls)
    assert "OK: addon rollback complete: paperless" in done.stdout


def test_a_rollback_with_data_restores_the_recorded_point_after_repointing(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless --restore-data -y")

    assert done.returncode == 0, done.stderr
    verbs = _verbs(calls)
    assert verbs.index("py_cli restore-resolve") < verbs.index("py_cli addon-rollback-apply")
    restore_at = verbs.index("cmd_restore_scoped --only=addon:paperless")
    assert verbs.index("py_cli addon-rollback-apply") < restore_at
    # The certificates of the version it goes back to, before restore-scoped starts it.
    assert verbs.index("py_cli addon-rollback-apply") < verbs.index("py_cli pki-issue") \
        < restore_at
    restore = next(c for c in calls if c.startswith("cmd_restore_scoped"))
    assert "--restore-point=2026-10-25_10-00-00" in restore
    assert restore.endswith("-y")
    assert not any(" up " in c for c in calls), "restore-scoped starts the add-on itself"
    assert "reset to restore point 2026-10-25_10-00-00" in done.stderr


def test_a_rollback_with_data_that_leaves_the_platform_held_ends_with_a_failure(
    tmp_path: Path,
) -> None:
    done, calls = _run(
        tmp_path,
        "cmd_restore_scoped() { _ERASURE_PROBLEM='the platform is not in order'; }\n"
        "cmd_addon_rollback paperless --restore-data -y",
    )

    assert done.returncode == 3
    assert calls[-1] == "me-web-reload", "every step of the rollback ran"
    assert "OK: addon rollback complete" not in done.stdout
    assert "the platform is not in order" in done.stderr and "person verify-erasures" in done.stderr


def test_a_rollback_with_data_and_no_recorded_point_is_refused_before_anything_changes(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless --restore-data -y", POINT="")

    assert done.returncode == 2
    assert "No restore point was recorded" in done.stderr
    changed = ("py_cli addon-rollback-apply", "cmd_restore_scoped")
    assert not any(c.startswith(changed) for c in calls)


def test_a_restore_point_that_is_gone_stops_the_rollback_before_repointing(
    tmp_path: Path,
) -> None:
    done, calls = _run(
        tmp_path, "cmd_addon_rollback paperless --restore-data -y", RESOLVE_RC="3"
    )

    assert done.returncode == 3
    assert not any(c.startswith("py_cli addon-rollback-apply") for c in calls)


def test_restoring_data_cannot_be_combined_with_no_restart(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless --restore-data --no-restart -y")

    assert done.returncode == 2
    assert "--no-restart" in done.stderr
    assert calls == []


def test_a_rollback_without_a_previous_version_exits_2_and_goes_no_further(
    tmp_path: Path,
) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless -y", PLAN_RC="2")

    assert done.returncode == 2
    assert _verbs(calls) == ["py_cli addon-project", "py_cli addon-rollback-plan"]


def test_without_a_terminal_a_rollback_needs_the_flag_to_confirm(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless")

    assert done.returncode == 2
    assert "Re-run with -y" in done.stderr
    assert not any(c.startswith("py_cli addon-rollback-apply") for c in calls)


def test_a_rollback_of_a_stopped_add_on_starts_nothing(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless -y", RUNNING="0")

    assert done.returncode == 0, done.stderr
    assert not any(" up " in c for c in calls)


# ── the core learns the version the containers now run ───────────────────────

_SWITCHES = {
    "upgrade": "cmd_addon_upgrade paperless --path=@V2@ -y",
    "rollback": "cmd_addon_rollback paperless -y",
    "rollback with data": "cmd_addon_rollback paperless --restore-data -y",
}
_REALM = "step keycloak-role-sync"


def _steps(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("step ")]


@pytest.mark.parametrize("switch", _SWITCHES)
def test_proxy_hosts_and_realm_follow_the_recreated_containers(
    tmp_path: Path, switch: str
) -> None:
    done, calls = _run(tmp_path, _SWITCHES[switch])

    assert done.returncode == 0, done.stderr
    assert _steps(calls) == ["step npm-provision", _REALM]
    started = next(i for i, c in enumerate(calls)
                   if " up " in c or c.startswith("cmd_restore_scoped"))
    # A key file the new containers write at their start is there when the realm is synced.
    assert started < calls.index("step npm-provision")
    assert calls[-1] == "me-web-reload"


@pytest.mark.parametrize("failing", ["npm-provision", "keycloak-role-sync"])
@pytest.mark.parametrize("switch", _SWITCHES)
def test_a_failed_step_is_a_warning_with_the_command_that_completes_it(
    tmp_path: Path, switch: str, failing: str
) -> None:
    done, calls = _run(tmp_path, _SWITCHES[switch], STEP_FAILS=failing)

    assert done.returncode == 0, done.stderr
    assert f"Run 'papaia-ctl {failing}' (or 'papaia-ctl start')" in done.stderr
    assert _steps(calls) == ["step npm-provision", _REALM]  # the other one runs either way
    assert f"OK: addon {switch.split()[0]} complete: paperless" in done.stdout


@pytest.mark.parametrize("switch", ["upgrade", "rollback"])
def test_an_add_on_that_does_not_run_leaves_the_core_to_its_start(
    tmp_path: Path, switch: str
) -> None:
    done, calls = _run(tmp_path, _SWITCHES[switch], RUNNING="0")

    assert done.returncode == 0, done.stderr
    assert _steps(calls) == []


@pytest.mark.parametrize("switch", ["upgrade", "rollback"])
def test_no_restart_leaves_the_core_alone(tmp_path: Path, switch: str) -> None:
    done, calls = _run(tmp_path, f"{_SWITCHES[switch]} --no-restart")

    assert done.returncode == 0, done.stderr
    assert _steps(calls) == []
    assert not any(c.startswith("docker") for c in calls)


@pytest.mark.parametrize("switch", ["upgrade", "rollback"])
def test_containers_that_do_not_start_leave_the_core_alone(tmp_path: Path, switch: str) -> None:
    done, calls = _run(tmp_path, _SWITCHES[switch], UP_RC="1")

    assert done.returncode == 3
    assert _steps(calls) == []


@pytest.mark.parametrize("switch", _SWITCHES)
def test_with_the_core_down_the_next_start_connects_it(tmp_path: Path, switch: str) -> None:
    done, calls = _run(tmp_path, _SWITCHES[switch], CORE_RUNNING="0")

    assert done.returncode == 0, done.stderr
    assert _steps(calls) == []
    assert "the next 'papaia-ctl start' connects paperless" in done.stdout


@pytest.mark.parametrize("switch", _SWITCHES)
def test_a_distributed_installation_is_left_to_the_next_start(
    tmp_path: Path, switch: str
) -> None:
    # `upgrade` and `rollback` recreate nothing there: the add-on runs on its node.
    done, calls = _run(tmp_path, _SWITCHES[switch], MODE="distributed")

    assert done.returncode == 0, done.stderr
    assert _steps(calls) == []
    expected = ("The next 'papaia-ctl start' connects paperless" if "data" in switch
                else "addon start paperless" if switch == "upgrade" else "complete")
    assert expected in done.stdout


# ── list ─────────────────────────────────────────────────────────────────────


def test_list_passes_json_through(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_list --json")

    assert done.returncode == 0, done.stderr
    assert calls == ["py_cli addon-list --json"]


def test_list_rejects_unknown_options(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_list --verbose")

    assert done.returncode == 2
    assert calls == []


# ── names ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("args", "hint"),
    [
        (["update"], "papaia-ctl upgrade"),
        (["addon", "update", "paperless"], "papaia-ctl addon upgrade"),
    ],
)
def test_update_is_not_a_verb_and_points_at_upgrade(
    tmp_path: Path, args: list[str], hint: str
) -> None:
    done = subprocess.run(
        [BASH, str(TOOLS / "papaia-ctl"), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PAPAIA_CONFIG_DIR": str(tmp_path)},
        check=False,
    )

    assert done.returncode == 2
    assert f"Did you mean '{hint}'?" in done.stdout + done.stderr


# ── remove / uninstall while another add-on requires it ───────────────────────


@pytest.mark.parametrize("command", ["remove paperless", "uninstall paperless --clean-up"])
def test_a_required_addon_is_not_taken_away(tmp_path: Path, command: str) -> None:
    done, calls = _run(tmp_path, f"cmd_addon_{command}", DEPS_RC="2")

    assert done.returncode == 2
    # Refused before the registration or a container is touched.
    assert calls == ["py_cli addon-dependents --name=paperless"]


@pytest.mark.parametrize("verb", ["remove", "uninstall"])
def test_force_hands_the_override_on_and_continues(tmp_path: Path, verb: str) -> None:
    done, calls = _run(tmp_path, f"cmd_addon_{verb} paperless --force")

    assert done.returncode == 0, done.stderr
    assert calls[0] == "py_cli addon-dependents --name=paperless --force"
    assert f"py_cli addon-{verb} --name=paperless" in [" ".join(c.split()[:3]) for c in calls]


# ── confirmation of source and names (ADR 0049) ───────────────────────────────

_HASH = "sha256:" + "a" * 64


def _call(calls: list[str], verb: str) -> str:
    return next(c for c in calls if c.startswith(f"py_cli {verb} "))


def test_the_confirmed_hash_travels_from_the_plan_to_the_switch(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, f"cmd_addon_upgrade paperless --path=@V2@ -y "
                       f"--accept-names={_HASH}", NAMES=_HASH)

    assert done.returncode == 0, done.stderr
    assert f"--accept-names={_HASH}" in _call(calls, "addon-upgrade-plan")
    assert f"--accept-names={_HASH}" in _call(calls, "addon-upgrade-apply")


def test_an_upgrade_without_the_confirmation_stops_with_its_status(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_upgrade paperless --path=@V2@ -y", PLAN_RC="4")

    assert done.returncode == 4
    assert not any(c.startswith(("cmd_backup", "py_cli addon-upgrade-apply")) for c in calls)


def test_the_hash_of_a_rollback_reaches_the_switch(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless -y", NAMES=_HASH)

    assert done.returncode == 0, done.stderr
    assert f"--accept-names={_HASH}" in _call(calls, "addon-rollback-apply")


def test_a_rollback_without_the_confirmation_stops_with_its_status(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_rollback paperless -y", PLAN_RC="4")

    assert done.returncode == 4
    assert not any(c.startswith("py_cli addon-rollback-apply") for c in calls)


def test_an_install_without_the_confirmation_stops_with_its_status(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, "cmd_addon_install paperless --path=@V2@", INSTALL_RC="4")

    assert done.returncode == 4, done.stderr
    assert _call(calls, "addon-install")


def test_a_dry_run_of_an_install_checks_no_image(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, f"cmd_addon_install paperless --path=@V2@ --dry-run --json "
                       f"--accept-names={_HASH}")

    assert done.returncode == 0, done.stderr
    install = _call(calls, "addon-install")
    assert "--dry-run" in install and "--json" in install
    assert not any(c.startswith(("image-verify", "docker ")) for c in calls)

"""`addon rollback --restore-data` with an encrypted restore point (Fidonis/papaia#1130).

Backups are always encrypted and the private key is not on the host, so the command takes
the operator's key like `restore` and `rollback`, checks it before the add-on goes back a
version, and hands it on to the scoped restore. The harness is the one of
test_restore_journal_cli: a real restore point, the real `py_cli` for the backup and the key,
and the real `restore-scoped`. Which version the add-on goes back to is told by a stub.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from lib import age, backup
from tests.test_restore_journal_cli import BASH, TAR, _index, _run, _stack

pytestmark = pytest.mark.skipif(BASH is None or TAR is None, reason="bash or tar missing")

_ROLLBACK = r"""
eval "_harness_$(declare -f py_cli)"
py_cli() {
    case "$1" in
        addon-rollback-plan)
            printf 'FROM\t1.1.0\nTO\t1.0.0\nPATH\t%s\nRESTORE_POINT\t%s\n' "@ADDON@" "@POINT@" ;;
        addon-rollback-apply) echo "py_cli $*" >> "@LOG@" ;;
        *) _harness_py_cli "$@" ;;
    esac
}
_topology_mode() { echo "@MODE@"; }
_addon_review_dropped_roles() { return 1; }
_addon_settle_dropped_roles() { :; }
_addon_roles_after_restore() { echo "result ${RESTORE_RESULT:-lost}" >> "@LOG@"; echo 0; }
_addon_switch_certificates() { :; }
_addon_connect_core() { :; }
_egress_follow() { :; }
_me_web_reload_module_ca() { :; }
"""


@pytest.fixture
def stack(tmp_path: Path) -> dict:
    """The add-on flow, its restore point as `addon upgrade` makes it, and newer data."""
    made = _stack(tmp_path)
    with (made["config"] / ".env").open("a", encoding="utf-8") as env:
        env.write(f"PAPAIA_BACKUP_DIR={made['target']}\n")
    done, _ = _run(tmp_path, made, "cmd_backup --only=addon:flow")
    assert done.returncode == 0, done.stdout + done.stderr
    made["point"] = backup.load_index(made["target"])["backups"][0]["id"]
    made["data"] = made["volumes"] / "flow_flow-db" / "run-1"
    made["data"].write_text("written by the newer version", encoding="utf-8")
    return made


def _rollback(tmp_path: Path, stack: dict, flags: str, *, stdin: str = "",
              mode: str = "single") -> tuple:
    body = _ROLLBACK
    for key, value in {
        "LOG": (tmp_path / "calls.log").as_posix(), "POINT": stack["point"], "MODE": mode,
        "ADDON": (stack["addons"] / "flow").as_posix(),
    }.items():
        body = body.replace(f"@{key}@", value)
    return _run(tmp_path, stack, f"{body}\ncmd_addon_rollback flow {flags}", stdin=stdin)


def _unchanged(stack: dict, calls: list[str]) -> bool:
    return (
        not any("addon-rollback-apply" in c or c.startswith("compose down") for c in calls)
        and stack["data"].read_text(encoding="utf-8") == "written by the newer version"
    )


@pytest.mark.parametrize("source", ["file", "standard input"])
def test_the_key_opens_the_restore_point_of_the_upgrade(tmp_path, stack, source):
    identity = stack["key"] if source == "file" else "-"
    done, calls = _rollback(
        tmp_path, stack, f"--restore-data --identity={identity} -y",
        stdin="" if source == "file" else f"{stack['identity']}\n",
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert "OK: addon rollback complete: flow" in done.stdout
    assert stack["data"].read_text(encoding="utf-8") == "canary-flow-4410"
    # Checked before the add-on goes back, and what the restore reports is not lost.
    assert _index(calls, "restore-resolve") < _index(calls, "addon-rollback-apply")
    assert "result ok" in calls
    assert stack["identity"] not in "\n".join(calls) + done.stdout + done.stderr


def test_a_missing_key_is_asked_for_before_anything_changes(tmp_path, stack):
    done, calls = _rollback(tmp_path, stack, "--restore-data -y")

    assert done.returncode == 2
    assert "Pass --identity=FILE or --identity=-" in done.stderr
    assert _unchanged(stack, calls)


def test_a_key_that_is_no_recipient_is_refused_before_anything_changes(tmp_path, stack):
    done, calls = _rollback(
        tmp_path, stack, "--restore-data --identity=- -y", stdin=age.generate_identity()[0])

    assert done.returncode != 0
    assert "Unknown option" not in done.stderr
    assert any("restore-resolve" in c for c in calls)
    assert _unchanged(stack, calls)


@pytest.mark.parametrize("flags, mode, why", [
    ("--restore-data --identity= -y", "single", "--identity needs a key file"),
    ("--restore-data --identity=-", "single", "Add -y to confirm"),
    ("--identity=- -y", "single", "goes with --restore-data"),
    ("--restore-data --identity=- -y", "distributed", "not available in a distributed"),
])
def test_what_the_option_cannot_do_is_refused_up_front(tmp_path, stack, flags, mode, why):
    done, calls = _rollback(tmp_path, stack, flags, mode=mode, stdin=stack["identity"])

    assert done.returncode == 2
    assert why in done.stderr
    assert calls == []

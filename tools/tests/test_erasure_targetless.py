"""A restore without an erasure journal at the backup target (lib/erasure_targetless.py): the
`lifecycle` profile is off, the default. Units first, then `restore`, `addon start` and
`recover-snapshot` end to end in bash with the harness of test_restore_journal_cli.py.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from lib import (
    cli,
    common,
    doctor,
    erasure_mirror,
    erasure_targetless,
    module_actions,
    realm_sync,
    render_core,
    status,
)
from lib.erasure_targetless import TargetRefused
from tests.test_recover_snapshot_cli import _start
from tests.test_restore_journal_cli import (
    FLOW_MANIFEST,
    _actions,
    _audit,
    _backup,
    _index,
    _run,
    _stack,
)

CID = "0199a000-0000-7000-8000-00000000c0de"
POINT = "2026-12-01_02-30-00"
LABEL = {erasure_targetless.LABEL: "1"}


def _entry(module: str = "flow", at: str = "2026-12-02T10:00:00.000Z") -> str:
    return json.dumps({"id": "0199a000-0000-7000-8000-0000000000e1", "module": module, "seq": 1,
                       "kind": "erase", "object_ref": "doc-7", "subject_ref": "ab" * 32,
                       "at": at, "reason": "person_request"}) + "\n"


def _epoch(folder: Path, seq: dict) -> None:
    (folder / "epoch").write_text(json.dumps(
        {"format": "papaia.erasure-epoch/1", "generation": 1, "seq": seq}), "utf-8")


# ── the target ───────────────────────────────────────────────────────────────


@pytest.fixture
def host(tmp_path) -> dict:
    config, target = tmp_path / "config", tmp_path / "backup"
    (config / "security").mkdir(parents=True)
    target.mkdir()
    made = {"config": config, "target": target, "folder": target / "erasure-journal",
            "recorded": config / "security" / "erasure-journal-target", "tmp": tmp_path}
    _env(made)
    return made


def _env(host: dict, **more: str) -> None:
    values = {"PAPAIA_BACKUP_DIR": str(host["target"]), "COMPOSE_PROFILES": "chat,manager", **more}
    (host["config"] / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()), "utf-8")


def test_the_recorded_target_is_the_file_render_writes():
    assert erasure_targetless.TARGET_FILE == render_core.JOURNAL_TARGET_FILE
    assert erasure_targetless.MIRROR_VAR == erasure_mirror.MIRROR_VAR


def test_with_the_profile_everything_stays_as_it_is(host):
    _env(host, COMPOSE_PROFILES="chat, lifecycle")
    host["target"].rmdir()  # not looked at: the module decides
    assert erasure_targetless.find_target(host["config"], "flow") == "kept"


def test_a_target_that_never_had_a_journal_is_none(host):
    assert erasure_targetless.find_target(host["config"], "flow") == "none"
    assert not erasure_targetless.ever_kept(host["config"])


def test_a_folder_without_an_entry_of_the_module_is_none(host):
    host["folder"].mkdir()
    (host["folder"] / "flow.jsonl").write_text("", "utf-8")
    (host["folder"] / "wiki.jsonl").write_text(_entry("wiki"), "utf-8")
    _epoch(host["folder"], {"wiki": 1})
    assert erasure_targetless.find_target(host["config"], "flow") == "none"
    assert erasure_targetless.ever_kept(host["config"])


def _entries(host):
    host["folder"].mkdir()
    (host["folder"] / "flow.jsonl").write_text(_entry(), "utf-8")


def _counted(host):
    host["folder"].mkdir()
    _epoch(host["folder"], {"flow": 3})


def _damaged_epoch(host):
    host["folder"].mkdir()
    (host["folder"] / "epoch").write_text("{", "utf-8")


def _link(host):
    (host["tmp"] / "elsewhere").mkdir()
    host["folder"].symlink_to(host["tmp"] / "elsewhere")


def _no_target(host):
    host["target"].rmdir()


def _gone(host):
    host["recorded"].write_text(f"{host['target']}\n", "utf-8")


def _entries_at_the_former_target(host):
    former = host["tmp"] / "former" / "erasure-journal"
    former.mkdir(parents=True)
    (former / "flow.jsonl").write_text(_entry(), "utf-8")
    host["recorded"].write_text(f"{former.parent}\n", "utf-8")


def _entries_in_the_mirror(host):
    mirror = host["tmp"] / "mirror"
    mirror.mkdir()
    (mirror / "flow.jsonl").write_text(_entry(), "utf-8")
    _env(host, PAPAIA_ERASURE_MIRROR_DIR=str(mirror))


def _no_mirror(host):
    _env(host, PAPAIA_ERASURE_MIRROR_DIR=str(host["tmp"] / "unmounted"))


@pytest.mark.parametrize("prepare, says, way_out", [
    (_entries, "holds entries", "add 'lifecycle' to COMPOSE_PROFILES"),
    (_counted, "counts 3 entries of 'flow'", "add 'lifecycle' to COMPOSE_PROFILES"),
    (_entries_at_the_former_target, "former", "add 'lifecycle' to COMPOSE_PROFILES"),
    (_entries_in_the_mirror, "mirror", "add 'lifecycle' to COMPOSE_PROFILES"),
    (_damaged_epoch, "epoch", "addon start flow"),
    (_link, "is not a directory", "addon start flow"),
    (_no_target, "is not reachable", "addon start flow"),
    (_gone, "was there and is gone", "addon start flow"),
    (_no_mirror, "is not reachable", "addon start flow"),
])
def test_what_may_hold_deletions_is_refused(host, prepare, says, way_out):
    prepare(host)
    with pytest.raises(TargetRefused) as refused:
        erasure_targetless.find_target(host["config"], "flow")
    text = erasure_targetless.refusal(host["config"], "flow", refused.value)
    assert says in text and way_out in text


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads all")
def test_a_folder_nobody_may_read_is_refused(host):
    host["folder"].mkdir(mode=0o000)
    try:
        with pytest.raises(TargetRefused, match="cannot be read"):
            erasure_targetless.find_target(host["config"], "flow")
    finally:
        host["folder"].chmod(0o700)


# ── the answer of the module ─────────────────────────────────────────────────


@pytest.mark.parametrize("labels, knows", [
    (LABEL, True),
    ({erasure_targetless.LABEL: 1}, True),
    ([f"{erasure_targetless.LABEL}=1"], True),
    ({erasure_targetless.LABEL: "0"}, False),
    (["other=1"], False),
    (None, False),
])
def test_the_label_is_read_from_the_service_of_the_action(tmp_path, labels, knows):
    service = {"image": "x", **({"labels": labels} if labels is not None else {})}
    (tmp_path / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"migrate": service, "app": {"labels": LABEL}}}), "utf-8")
    assert erasure_targetless.applies_local_copy(tmp_path, "migrate") is knows
    assert not erasure_targetless.applies_local_copy(tmp_path, "absent")


def _detail(copy: object, source: object = "local_copy") -> dict:
    return {"by_kind": {"erase": 1}, "source": source, "local_copy": copy}


@pytest.mark.parametrize("knows, code, detail, trigger, error, loss", [
    # The module knows the case: only exit 0 with the row counts.
    (True, 0, _detail("complete"), "restore", None, None),
    (True, 0, _detail("behind"), "rollback", None, "behind"),
    (True, 0, _detail("missing"), "restore", None, "missing"),
    (True, 0, _detail("complete"), "recover-snapshot", None, "snapshot"),
    (True, 0, _detail("behind"), "recover-snapshot", None, "behind"),
    (True, 0, None, "restore", "erasure_replay_unproven", None),
    (True, 0, _detail("unknown"), "restore", "erasure_replay_unproven", None),
    (True, 0, _detail("complete", "target"), "restore", "erasure_replay_unproven", None),
    (True, 1, None, "restore", "module_action_failed", None),
    # It does not: it succeeds by itself, or starts without the step.
    (False, 0, None, "restore", None, None),
    (False, 0, {"by_kind": {}, "journal_behind": True}, "restore", None, "behind"),
    (False, 0, None, "recover-snapshot", None, "snapshot"),
    (False, 1, None, "restore", None, "omitted"),
    # Docker or a signal ended it, not the module.
    (False, 125, None, "restore", "module_action_failed", None),
    (False, 137, None, "restore", "module_action_failed", None),
])
def test_the_verdict(knows, code, detail, trigger, error, loss):
    verdict = erasure_targetless.judge(knows, code, detail, trigger)
    assert (verdict.error, verdict.loss) == (error, loss)


# ── what is not proven ───────────────────────────────────────────────────────


def _remember(config: Path, module: str = "flow", **more: str) -> None:
    erasure_targetless.remember(config, module, **{
        "reason": "omitted", "restore_point": POINT, "trigger": "restore",
        "correlation_id": CID, **more})


def test_a_loss_is_kept_per_restore_point_until_it_is_confirmed(host):
    config = host["config"]
    _remember(config)
    _remember(config, reason="behind")  # the same point again: the last one counts
    _remember(config, restore_point="2026-12-02_02-30-00")
    _remember(config, "wiki")
    assert [r["reason"] for r in erasure_targetless.load(config)["flow"]] == ["behind", "omitted"]
    erasure_targetless.confirm(config, "flow")
    assert list(erasure_targetless.load(config)) == ["wiki"]
    erasure_targetless.confirm(config, "wiki")
    assert not (config / erasure_targetless.STATE_FILE).exists()


def test_a_damaged_file_is_reported_and_set_aside_by_the_next_loss(host):
    path = host["config"] / erasure_targetless.STATE_FILE
    path.parent.mkdir()
    path.write_text('{"format": "other"}', "utf-8")
    with pytest.raises(ValueError, match="format"):
        erasure_targetless.load(host["config"])
    _remember(host["config"])
    assert list(erasure_targetless.load(host["config"])) == ["flow"]
    assert path.with_name(f"{path.name}.damaged").read_text("utf-8") == '{"format": "other"}'


def _accept(host: dict, *args: str) -> int:
    return cli.main(["--repo-root", str(host["tmp"]), "--config-dir", str(host["config"]),
                     "erasure-journal-accept-loss", "--module=flow", *args])


def test_accept_loss_confirms_it_with_an_audit_row(host, capsys):
    assert _accept(host, "--confirm") == 2  # nothing to accept
    _remember(host["config"])
    capsys.readouterr()

    assert _accept(host) == 2
    out = capsys.readouterr()
    assert POINT in out.out and "Repeat these deletions in flow" in out.out
    assert "person" not in out.out and "--confirm" in out.err
    assert "flow" in erasure_targetless.load(host["config"])

    assert _accept(host, "--confirm") == 0
    assert erasure_targetless.load(host["config"]) == {}
    row = json.loads(realm_sync.audit_path(host["config"]).read_text("utf-8").splitlines()[-1])
    assert "accept_loss" in json.dumps(row) and row["detail"]["count"] == 1


def _doctor(host: dict) -> doctor.CheckResult:
    # No container runs: with the profile on, the check asks Docker.
    ctx = doctor.Context(host["config"], host["tmp"],
                         run=lambda *a, **k: status.CommandResult(0, ""),
                         probes=doctor.Probes(), now=datetime.now(timezone.utc))
    return doctor.check_state_epoch(ctx)


def _due(host: dict) -> None:
    addon = host["tmp"] / "flow"
    addon.mkdir()
    (addon / "papaia-app.yaml").write_text(yaml.safe_dump(FLOW_MANIFEST), "utf-8")
    (host["config"] / "deployment.yaml").write_text(yaml.safe_dump(
        {"addons": [{"name": "flow", "path": str(addon), "active": True}]}), "utf-8")
    module_actions.mark(host["config"], host["tmp"], addons=None, trigger="restore",
                        restore_point=POINT, correlation_id=CID)


def test_doctor_is_silent_where_no_journal_is_kept(host):
    (host["config"] / "deployment.yaml").write_text("addons: []\n", "utf-8")
    assert _doctor(host).status == doctor.SKIP


def test_doctor_names_the_start_that_settles_a_due_step(host):
    _due(host)
    result = _doctor(host)
    assert result.status == doctor.FAIL
    assert "papaia-ctl addon start flow" in result.summary
    assert "S-10" not in result.summary  # not a returned snapshot


def test_doctor_names_the_profile_when_the_target_holds_entries(host):
    _due(host)
    _entries(host)
    result = _doctor(host)
    assert result.status == doctor.FAIL
    assert "add 'lifecycle' to COMPOSE_PROFILES" in result.summary


def test_doctor_warns_about_a_loss_until_it_is_confirmed(host, capsys):
    (host["config"] / "deployment.yaml").write_text("addons: []\n", "utf-8")
    _remember(host["config"])
    result = _doctor(host)
    assert result.status == doctor.WARN
    assert POINT in result.summary and "accept-loss --module=flow" in result.summary
    assert result.details["not_applied"] == ["flow"]
    assert _accept(host, "--confirm") == 0
    assert _doctor(host).status == doctor.SKIP


# ── end to end ───────────────────────────────────────────────────────────────

# The module's migration image without a journal at the target. `mode` says how it ends:
# `refuse` like one that takes the target for the only complete journal.
STUB = r"""
import json, os, sys
from pathlib import Path
service, action = sys.argv[1], sys.argv[2]
with open("@ACTIONS_LOG@", "a", encoding="utf-8") as log:
    log.write(json.dumps({"action": action, "target": os.environ.get("PAPAIA_ERASURE_TARGET"),
                          "trigger": os.environ.get("PAPAIA_ERASURE_TRIGGER")}) + "\n")
db = Path("@VOLUMES@") / "flow_flow-db"
mode = Path("@MODE@").read_text().strip()
if action == "post-restore":
    sys.exit(0)
target = Path("@TARGET@") / "erasure-journal" / "flow.jsonl"
if target.is_file() and target.stat().st_size and mode != "target_behind":
    mode = "target"
if mode == "refuse":
    print("journal_unavailable")
    sys.exit(1)
(db / "doc-7").unlink(missing_ok=True)
detail = {"count": 1, "by_kind": {"erase": 1}}
if mode == "target_behind":  # the journal at the target ends before the module's data
    detail.update(journal_end=0, journal_behind=True)
elif mode not in ("target", "silent"):
    detail.update(source="local_copy", local_copy=mode)
if mode != "silent":
    print(json.dumps({"event": "erasure_replayed", "result": "allowed", "detail": detail,
                      "correlation_id": os.environ["PAPAIA_CORRELATION_ID"]}))
"""


def _without_lifecycle(tmp_path: Path, *, mode: str, label: bool,
                       profiles: str = "chat") -> dict:
    """The stack of the harness in the default: the profile off, no journal folder."""
    stack = _stack(tmp_path)
    common.write_env_file(stack["config"] / ".env", {
        "COMPOSE_PROFILES": profiles, "PAPAIA_BACKUP_DIR": str(stack["target"])})
    compose = stack["addons"] / "flow" / "docker-compose.yml"
    doc = yaml.safe_load(compose.read_text("utf-8"))
    doc["services"]["flow-migrate"] = {"image": "stub", **({"labels": LABEL} if label else {})}
    compose.write_text(yaml.safe_dump(doc), "utf-8")
    stack["mode"] = tmp_path / "mode"
    stack["mode"].write_text(mode, "utf-8")
    stack["stub"].write_text(
        STUB.replace("@ACTIONS_LOG@", (tmp_path / "actions.log").as_posix())
        .replace("@MODE@", stack["mode"].as_posix())
        .replace("@TARGET@", stack["target"].as_posix())
        .replace("@VOLUMES@", stack["volumes"].as_posix()), "utf-8")
    return stack


def _restore(tmp_path: Path, stack: dict) -> tuple:
    return _run(tmp_path, stack, f'cmd_restore -y --only=addon:flow --identity="{stack["key"]}"'
                                 f' --backup-dir="{stack["target"]}"')


def _restored(tmp_path: Path, *, mode: str, label: bool) -> tuple:
    stack = _without_lifecycle(tmp_path, mode=mode, label=label)
    point = _backup(tmp_path, stack)
    return stack, point, *_restore(tmp_path, stack)


def _start_flow(tmp_path: Path, stack: dict) -> tuple:
    return _run(tmp_path, stack, f'_addon_compose_up flow "{stack["addons"]}/flow"')


def _replay_row(stack: dict) -> dict:
    return [r for r in _audit(stack["config"]) if r["event"] == "module_action_run"
            and r["detail"]["action"] == "erasure-replay"][-1]


def test_a_module_that_needs_the_target_starts_with_a_warning(tmp_path):
    stack, point, done, calls = _restored(tmp_path, mode="refuse", label=False)

    assert done.returncode == 0, done.stderr + done.stdout
    assert [a["action"] for a in _actions(tmp_path)] == ["erasure-replay", "post-restore"]
    assert _index(calls, "flow-migrate post-restore") < _index(calls, "compose up flow")
    assert module_actions.load(stack["config"]) is None
    assert f"flow: what was deleted in it since restore point {point} may be back" in done.stderr
    assert "accept-loss --module=flow --confirm" in done.stderr
    assert "nothing deleted since" not in done.stdout
    row = _replay_row(stack)
    assert (row["result"], row["error_code"]) == ("error", "erasure_replay_omitted")
    assert row["detail"]["target"] == "none" and row["detail"]["not_applied"] == "omitted"
    assert [r["restore_point"] for r in erasure_targetless.load(stack["config"])["flow"]] == [point]
    log = (stack["target"] / "backup.log").read_text("utf-8")
    assert "module_actions=ok" in log and "erasure_probe=open" in log


def test_a_module_that_applies_its_local_copy_starts_without_a_warning(tmp_path):
    stack, _point, done, calls = _restored(tmp_path, mode="complete", label=True)

    assert done.returncode == 0, done.stderr + done.stdout
    ran = _actions(tmp_path)
    assert [(a["action"], a["target"]) for a in ran] == [
        ("erasure-replay", "none"), ("post-restore", None)]
    assert not (stack["volumes"] / "flow_flow-db" / "doc-7").exists()
    assert "1 deletion(s), 0 revocation(s) applied again" in done.stdout
    assert "may be back" not in done.stderr
    assert erasure_targetless.load(stack["config"]) == {}
    row = _replay_row(stack)
    assert row["result"] == "allowed" and row["detail"]["not_applied"] is None
    _index(calls, "compose up flow")


def test_a_local_copy_that_is_too_old_is_named(tmp_path):
    stack, point, done, calls = _restored(tmp_path, mode="behind", label=True)

    assert done.returncode == 0, done.stderr + done.stdout
    assert "ends before the restore point" in done.stderr
    assert erasure_targetless.load(stack["config"])["flow"][0]["reason"] == "behind"
    _index(calls, "compose up flow")


@pytest.mark.parametrize("mode, says", [
    ("refuse", "erasure-replay of add-on flow failed (exit 1)"),
    ("silent", "without the row that says what it applied"),
])
def test_a_module_that_knows_the_case_and_fails_stays_down(tmp_path, mode, says):
    stack, _point, done, calls = _restored(tmp_path, mode=mode, label=True)

    assert done.returncode == 3, done.stderr + done.stdout
    assert says in done.stderr
    assert not any(c.startswith("compose up flow") for c in calls)
    assert module_actions.load(stack["config"])["modules"] == {
        "flow": ["erasure-replay", "post-restore"]}
    assert erasure_targetless.load(stack["config"]) == {}
    assert _replay_row(stack)["result"] == "error"

    stack["mode"].write_text("complete", "utf-8")
    done, calls = _start_flow(tmp_path, stack)
    assert done.returncode == 0, done.stderr
    _index(calls, "compose up flow")


@pytest.mark.parametrize("label", [True, False])
def test_entries_at_the_target_keep_the_module_down_until_the_profile_is_on(tmp_path, label):
    stack = _without_lifecycle(tmp_path, mode="complete" if label else "refuse", label=label)
    _backup(tmp_path, stack)
    folder = stack["target"] / "erasure-journal"
    folder.mkdir()
    (folder / "flow.jsonl").write_text(_entry(at="2030-01-01T00:00:00.000Z"), "utf-8")

    done, calls = _restore(tmp_path, stack)
    assert done.returncode == 3, done.stderr + done.stdout
    assert "add 'lifecycle' to COMPOSE_PROFILES" in done.stderr
    assert "cannot be read" not in done.stderr
    assert _actions(tmp_path) == []  # not even tried
    assert not any(c.startswith("compose up flow") for c in calls)
    assert (stack["volumes"] / "flow_flow-db" / "doc-7").exists()

    env = stack["config"] / ".env"
    env.write_text(env.read_text("utf-8").replace("PROFILES=chat", "PROFILES=chat,lifecycle"),
                   "utf-8")
    done, calls = _start_flow(tmp_path, stack)
    assert done.returncode == 0, done.stderr
    assert _actions(tmp_path)[0]["target"] is None
    assert not (stack["volumes"] / "flow_flow-db" / "doc-7").exists()
    _index(calls, "compose up flow")


@pytest.mark.parametrize("trigger", ["restore", "rollback", "recover-snapshot"])
def test_a_step_an_earlier_core_left_due_is_settled_by_the_next_start(tmp_path, trigger):
    stack = _without_lifecycle(tmp_path, mode="refuse", label=False)
    # The file of core 1.13.0: the step failed there and the add-on stayed down.
    (stack["config"] / "module-actions.pending").write_text(json.dumps({
        "format": "papaia.module-actions-pending/1", "trigger": trigger, "correlation_id": CID,
        "restore_point": POINT, "modules": {"flow": ["erasure-replay", "post-restore"]},
    }), "utf-8")

    done, calls = _start_flow(tmp_path, stack)

    assert done.returncode == 0, done.stderr
    _index(calls, "compose up flow")
    assert module_actions.load(stack["config"]) is None
    assert erasure_targetless.load(stack["config"])["flow"][0]["trigger"] == trigger
    # Nothing is due any more: the next start runs no step and warns no more.
    done, _calls = _start_flow(tmp_path, stack)
    assert done.returncode == 0 and done.stderr == ""


def test_a_returned_snapshot_is_never_called_complete(tmp_path):
    """The folder is there from a time with the profile, without an entry of the add-on. The
    local copy came back with the snapshot, so it cannot know what was deleted since."""
    stack = _without_lifecycle(tmp_path, mode="complete", label=True)
    (stack["target"] / "erasure-journal").mkdir()

    done, calls = _run(tmp_path, stack, _start(tmp_path, stack) + "cmd_recover_snapshot")

    assert done.returncode == 0, done.stderr + done.stdout
    assert _actions(tmp_path)[0] == {"action": "erasure-replay", "target": "none",
                                     "trigger": "recover-snapshot"}
    assert "what was deleted in it since the returned snapshot may be back" in done.stderr
    assert erasure_targetless.load(stack["config"])["flow"][0]["reason"] == "snapshot"
    assert "the erasure journal is applied in every add-on" not in done.stdout
    _index(calls, "compose up flow")


def test_recover_snapshot_says_that_there_is_no_journal_to_apply(tmp_path):
    stack = _without_lifecycle(tmp_path, mode="complete", label=True)

    done, calls = _run(tmp_path, stack, _start(tmp_path, stack) + "cmd_recover_snapshot")

    assert done.returncode == 3
    assert "keeps no erasure journal" in done.stderr and "mount" not in done.stderr
    assert not any("compose" in c for c in calls)
    assert module_actions.load(stack["config"]) is None


# ── a journal at the target that ends too early ─────────────────────────────


def _at_the_target(tmp_path: Path, *, behind: bool) -> dict:
    """The profile is on and the journal of the add-on is at the backup target; the module
    says in its row `erasure_replayed` whether that journal ends before its data."""
    stack = _without_lifecycle(tmp_path, mode="target_behind" if behind else "complete",
                               label=False, profiles="chat,lifecycle")
    folder = stack["target"] / "erasure-journal"
    folder.mkdir()
    (folder / "flow.jsonl").write_text(_entry(at="2030-01-01T00:00:00.000Z"), "utf-8")
    return stack


def _journal_behind_is_warned_about(stack: dict, done, calls, trigger: str) -> None:
    assert done.returncode == 0, done.stderr + done.stdout
    _index(calls, "compose up flow")  # the add-on still starts
    assert module_actions.load(stack["config"]) is None
    assert "flow: deletions may not be applied: the erasure journal at the backup target ends " \
        "before the state of the add-on's data" in done.stderr
    assert "accept-loss --module=flow --confirm" in done.stderr
    # Not the text of an add-on whose own copy is behind or missing.
    assert "own copy" not in done.stderr and "may be back, because" not in done.stderr
    (record,) = erasure_targetless.load(stack["config"])["flow"]
    assert (record["reason"], record["trigger"]) == ("target_behind", trigger)
    row = _replay_row(stack)
    assert row["result"] == "allowed" and row["error_code"] is None
    assert row["detail"]["target"] == "kept" and row["detail"]["not_applied"] == "target_behind"
    assert row["detail"]["by_kind"] == {"erase": 1}


def _journal_is_complete(stack: dict, done, calls) -> None:
    assert done.returncode == 0, done.stderr + done.stdout
    _index(calls, "compose up flow")
    assert "may not be applied" not in done.stderr and "may be back" not in done.stderr
    assert erasure_targetless.load(stack["config"]) == {}
    assert "not_applied" not in _replay_row(stack)["detail"]


def test_a_restore_warns_when_the_journal_at_the_target_ends_too_early(tmp_path):
    stack = _at_the_target(tmp_path, behind=True)
    _backup(tmp_path, stack)

    done, calls = _restore(tmp_path, stack)

    _journal_behind_is_warned_about(stack, done, calls, "restore")
    assert [a["target"] for a in _actions(tmp_path)][0] is None  # the target was read
    log = (stack["target"] / "backup.log").read_text("utf-8")
    assert "module_actions=ok" in log and "erasure_probe=open" in log


def test_a_restore_with_a_complete_journal_at_the_target_warns_about_nothing(tmp_path):
    stack = _at_the_target(tmp_path, behind=False)
    _backup(tmp_path, stack)

    done, calls = _restore(tmp_path, stack)

    _journal_is_complete(stack, done, calls)
    assert "1 deletion(s), 0 revocation(s) applied again" in done.stdout


@pytest.mark.parametrize("behind", [True, False])
def test_an_add_on_start_settles_a_step_left_due_by_what_the_journal_says(tmp_path, behind):
    stack = _at_the_target(tmp_path, behind=behind)
    (stack["config"] / "module-actions.pending").write_text(json.dumps({
        "format": "papaia.module-actions-pending/1", "trigger": "rollback",
        "correlation_id": CID, "restore_point": POINT,
        "modules": {"flow": ["erasure-replay", "post-restore"]},
    }), "utf-8")

    done, calls = _start_flow(tmp_path, stack)

    if behind:
        _journal_behind_is_warned_about(stack, done, calls, "rollback")
        # The next start has nothing due: the warning is not repeated, doctor keeps it.
        again, _calls = _start_flow(tmp_path, stack)
        assert again.returncode == 0 and again.stderr == ""
    else:
        _journal_is_complete(stack, done, calls)


@pytest.mark.parametrize("behind", [True, False])
def test_recover_snapshot_with_a_journal_at_the_target(tmp_path, behind):
    stack = _at_the_target(tmp_path, behind=behind)

    done, calls = _run(tmp_path, stack, _start(tmp_path, stack) + "cmd_recover_snapshot")

    if behind:
        _journal_behind_is_warned_about(stack, done, calls, "recover-snapshot")
        assert "the erasure journal is applied in every add-on" not in done.stdout
        assert "deletions may be back" in done.stdout + done.stderr
    else:
        _journal_is_complete(stack, done, calls)
        assert "the erasure journal is applied in every add-on" in done.stdout


def test_doctor_and_accept_loss_keep_the_two_cases_of_one_add_on_apart(tmp_path, capsys):
    stack = _at_the_target(tmp_path, behind=True)
    _backup(tmp_path, stack)
    done, _calls = _restore(tmp_path, stack)
    assert done.returncode == 0, done.stderr
    host = {"config": stack["config"], "tmp": stack["repo"]}

    result = _doctor(host)
    assert result.status == doctor.WARN
    assert "flow: deletions may not be applied: the erasure journal at the backup target" \
        in result.summary
    assert "Repeat the deletions whose entries are missing from the journal in flow" \
        in result.summary

    assert _accept(host) == 2
    out = capsys.readouterr()
    assert "deletions may not be applied" in out.out and "nothing was changed" in out.err
    assert _accept(host, "--confirm") == 0
    after = _doctor(host)
    assert after.status == doctor.PASS, after.summary  # the profile is on: the journal is read
    assert "may not be applied" not in after.summary
    assert erasure_targetless.load(stack["config"]) == {}
    assert any("accept_loss" in json.dumps(r) for r in _audit(stack["config"]))


def test_a_lost_journal_and_an_incomplete_replay_are_confirmed_one_after_the_other(
    tmp_path, capsys, monkeypatch
):
    stack = _at_the_target(tmp_path, behind=True)
    _backup(tmp_path, stack)
    done, _calls = _restore(tmp_path, stack)
    assert done.returncode == 0, done.stderr
    host = {"config": stack["config"], "tmp": stack["repo"]}
    # Later the journal itself is gone while the epoch at the target still counts entries.
    folder = stack["target"] / "erasure-journal"
    (folder / "flow.jsonl").unlink()
    (folder / "epoch").write_text(json.dumps(
        {"format": "papaia.erasure-epoch/1", "generation": 2, "seq": {"flow": 2}}) + "\n", "utf-8")
    monkeypatch.setattr(cli, "_running_containers", lambda *a, **k: [])
    capsys.readouterr()

    assert _accept(host, "--confirm") == 0

    out = capsys.readouterr().out
    assert "2 erasure entries of 'flow' are lost" in out
    assert "Another case is open for 'flow' and is confirmed on its own" in out
    assert "deletions may not be applied" in out
    assert "This did not confirm the other case of 'flow'" in out
    assert [r["reason"] for r in erasure_targetless.load(stack["config"])["flow"]] \
        == ["target_behind"]

    assert _accept(host, "--confirm") == 0

    assert "doctor no longer warns about these deletions" in capsys.readouterr().out
    assert erasure_targetless.load(stack["config"]) == {}


def test_doctor_names_every_case_of_an_add_on(host):
    (host["config"] / "deployment.yaml").write_text("addons: []\n", "utf-8")
    _remember(host["config"])
    erasure_targetless.remember(
        host["config"], "flow", reason=erasure_targetless.TARGET_BEHIND,
        restore_point="2030-02-02T00:00:00Z", trigger="restore", correlation_id=CID)

    summary = _doctor(host).summary

    assert "may be back, because" in summary
    assert "the erasure journal at the backup target ends before" in summary
    assert "Repeat these deletions in flow" in summary

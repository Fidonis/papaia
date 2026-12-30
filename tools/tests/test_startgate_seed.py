"""The start gate after a restore into an empty volume (lib/startgate_seed.py): what the
restore point already holds deactivates nobody, everything else is replayed as before.

The gate is the real one of src/infra/lifecycle/lifecycle.py over a fake Keycloak; the
restore is the bash of test_host_loss_restore, where a named volume is a directory.
"""

from __future__ import annotations

import io
import json
import re
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from lib import backup, doctor, erasure_mirror, module_actions, startgate_seed
from tests import test_host_loss_restore as host
from tests import test_restore_journal_cli as harness
from tests.test_lifecycle import GROUP, OTHER, PERSON, FakeKeycloak
from tests.test_lifecycle import stack as stack  # noqa: F401 - a fixture
from tests.test_startgate import (
    FakeReplay,
    _gate,
    _keycloak_copy,
    _open_for,
    _roll_back,
    _running,
    lc,
)
from tests.test_startgate_unreplayed import _apply, _open_request

THIRD = "3c1d2e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
VOLUME = "papaia_papaia-lifecycle-key"
DATABASE = "papaia_keycloak-postgresql"
POINT = "2026-01-02_03-04-05"


@pytest.fixture(autouse=True)
def _keycloak_deletes(monkeypatch):
    """The fake of test_lifecycle has no DELETE of an account or of a group membership."""
    call = FakeKeycloak.call

    def with_delete(self, method, path, body=None):
        parts = path.strip("/").split("/")
        if method == "DELETE" and len(parts) == 2 and parts[1] in self.users:
            self.calls.append((method, path))
            del self.users[parts[1]]
            return None
        if method == "DELETE" and len(parts) == 4 and parts[2] == "groups":
            self.calls.append((method, path))
            return None
        return call(self, method, path, body)

    monkeypatch.setattr(FakeKeycloak, "call", with_delete)


def _config(tmp_path: Path, key: bytes) -> Path:
    config = tmp_path / "config"
    (config / "security").mkdir(parents=True)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,lifecycle\n", encoding="utf-8")
    _key(config, key)
    return config


def _key(config: Path, key: bytes) -> None:
    path = config / "security" / "erasure-hmac"
    path.touch(mode=0o600)
    path.write_text(key.hex() + "\n", encoding="ascii")


def _point(config: Path, target: Path) -> None:
    """A restore point whose backup begins now."""
    plan = backup.BackupPlan(target / POINT, POINT, "papaia", config)
    plan.artifacts = [backup.Artifact("volume", "k.tar.gz.age", DATABASE, "core", "papaia")]
    plan.journal = startgate_seed.mark(config, host.REPO, target)
    plan.snapshot.mkdir()
    (plan.snapshot / backup.CHECKSUMS_NAME).write_text(f"k.tar.gz.age\t{'a' * 64}\n")
    manifest = backup.write_manifest(
        plan.snapshot, plan, {"k.tar.gz.age": "ok"}, papaia_version="1",
        sign_journal=lambda *a: startgate_seed.sign(config, host.REPO, *a),
    )
    backup.record_backup(target, plan, manifest, "ok")


def _history(stack, tmp_path: Path):
    """Before the point: PERSON changed the password, lost a realm role and a group and was
    deactivated and activated again; THIRD was deleted; a chat was erased. After it: OTHER
    changed the password. Returns (Keycloak at the point, the configuration)."""
    stack.clock.now = int(datetime.now(timezone.utc).timestamp()) - 86_400
    _running(stack, PERSON, OTHER, THIRD)
    write = stack.journal.record
    write("credential_reset", object_ref="password", sub=PERSON, reason="credential_changed")
    write("role_revoke", object_ref="realm-roles", sub=PERSON, reason="role_removed")
    write("role_revoke", object_ref=f"group:{GROUP}", sub=PERSON, reason="role_removed")
    write("account_disable", object_ref="account", sub=PERSON, reason="account_disabled")
    write("account_delete", object_ref="account", sub=THIRD, reason="account_deleted")
    lc.ErasureJournal(
        "core-chat", key=stack.erasure_key, target_dir=stack.target,
        local_dir=stack.target.parent / "core-chat-local", clock=stack.clock,
    ).record("erase_subject", object_ref="person", sub=PERSON, reason="person_request")
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    stack.clock.now += 3600
    config, point = _config(tmp_path, stack.erasure_key), _keycloak_copy(stack.keycloak)
    _point(config, stack.target.parent)
    stack.clock.now += 3600
    write("credential_reset", object_ref="password", sub=OTHER, reason="credential_changed")
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    return point, config


def _prepare(stack, config: Path):
    return startgate_seed.prepare(config, host.REPO, stack.target.parent, POINT)


def _start_with(stack, tmp_path: Path, keycloak, archive: bytes | None, journal: bool = True):
    """The stack starts with Keycloak from the point and the service's volume empty, or
    with what papaia-ctl wrote into it."""
    copy = tmp_path / "volumes"
    for name in ("key", "state"):
        (copy / name).mkdir(parents=True)
        (copy / name).chmod(0o700)
    if archive is not None:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(copy / "key", filter="tar")
    if not journal:
        shutil.rmtree(copy / "key" / startgate_seed.LOCAL_DIR, ignore_errors=True)
    _roll_back(stack, copy, keycloak)
    _gate(stack)
    stack.gate.modules = None  # Compose configures no module endpoints
    stack.service.start()


def _distributed_set_back(stack, tmp_path: Path, replay):
    """A distributed restore (`since_plan`, `apply_since`) on the real gate, to a point
    before a gateway key was revoked; the gate has compared and replayed. Returns
    (the gate, Keycloak at the point)."""
    point, config = _history(stack, tmp_path)
    # Between the point and the password change after it (see _history).
    taken = datetime.fromtimestamp(
        stack.clock.now - lc.GATE_CHECK_SECONDS - 1800, timezone.utc)
    lc.ErasureJournal(
        "model-gateway", key=stack.erasure_key, target_dir=stack.target,
        local_dir=stack.target.parent / "gateway-local", clock=stack.clock,
    ).record("key_revoke", object_ref="key:k-7f3a", sub=OTHER, reason="rotated")
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    plan = startgate_seed.since_plan(
        POINT, {"started_at": (taken + startgate_seed.REPLAY_MARGIN).isoformat()})
    rewind = startgate_seed.apply_since(
        config, host.REPO, plan, (stack.key_dir / lc.GATE_STATE_FILE).read_bytes(),
        (stack.target / "identity.jsonl").read_bytes())
    assert rewind.due == 3

    # What `startgate-state put` does: the state replaces the one in the volume.
    copy = tmp_path / "volumes"
    shutil.copytree(stack.key_dir, copy / "key", symlinks=True)
    shutil.copytree(stack.state_dir, copy / "state", symlinks=True)
    with tarfile.open(fileobj=io.BytesIO(rewind.archive)) as tar:
        member = tar.extractfile(lc.GATE_STATE_FILE + startgate_seed.REWIND_SUFFIX)
        (copy / "key" / lc.GATE_STATE_FILE).write_bytes(member.read())
    _roll_back(stack, copy, point)
    gate = _gate(stack, replay=replay)
    stack.gate.modules = None
    stack.service.start()
    return gate, point


def test_a_distributed_set_back_applies_what_changed_since_the_point_and_opens(stack, tmp_path):
    """Of what the point already holds, `identity` applies only the deleted account and the
    removed group again, and every later change. Chat and gateway are replayed from the
    beginning of their journals, as after a rollback."""
    replay = FakeReplay()
    gate, point = _distributed_set_back(stack, tmp_path, replay)

    assert gate.status()["status"] == "open" and _open_for(stack, "core")
    enabled = _enabled(point)
    assert THIRD not in enabled
    assert enabled[PERSON] and not enabled[OTHER]
    assert [(j["kind"], j["sub"], j["key_id"]) for j in replay.jobs] == [
        ("erase_subject", PERSON, None),
        ("key_revoke", None, "k-7f3a"),
        ("chat_sessions_reset", None, None),
    ]


def test_a_distributed_set_back_whose_jobs_cannot_run_stays_closed_until_two_persons_open_it(
    stack, tmp_path
):
    replay = FakeReplay()
    replay.fail = True
    gate, point = _distributed_set_back(stack, tmp_path, replay)
    assert gate.status()["status"] == "replay_failed" and not _open_for(stack, "core")

    # `identity` was applied once: an account enabled again while the gate is closed stays
    # so, though everyone is logged out at each comparison.
    assert not _enabled(point)[OTHER]
    point.users[OTHER]["enabled"] = True
    logout = ("POST", f"/users/{OTHER}/logout")
    logouts = point.calls.count(logout)
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    assert gate.status()["status"] == "replay_failed"
    assert _enabled(point)[OTHER] and point.calls.count(logout) == logouts + 1

    assert _apply(stack, _open_request(stack)) == "applied"
    assert gate.status()["status"] == "open" and _open_for(stack, "core")


def _enabled(keycloak) -> dict[str, bool]:
    return {uid: user["enabled"] for uid, user in keycloak.users.items()}


def test_what_the_point_holds_deactivates_nobody_and_the_rest_is_replayed(stack, tmp_path):
    keycloak, config = _history(stack, tmp_path)
    seed = _prepare(stack, config)
    assert (seed.contained, seed.due) == (5, 3)

    _start_with(stack, tmp_path, keycloak, seed.archive)

    # OTHER changed the password after the point; THIRD stays deleted.
    assert _enabled(keycloak) == {PERSON: True, OTHER: False}
    assert ("DELETE", f"/users/{PERSON}/groups/{GROUP}") in keycloak.calls
    # Everyone is logged out, and the chat is erased again, as with an empty volume.
    assert ("POST", f"/users/{PERSON}/logout") in keycloak.calls
    assert {"erase_subject", "chat_sessions_reset"} <= {j["kind"] for j in stack.replay.jobs}
    assert _open_for(stack, "core") and stack.gate.status()["status"] == "open"
    assert stack.gate.status()["credential_replay"] == [OTHER]


@pytest.mark.parametrize("due", [True, False])
def test_an_add_on_is_open_only_when_the_host_replays_its_journal(stack, tmp_path, due):
    keycloak, config = _history(stack, tmp_path)
    epoch = lc.read_epoch(stack.target)
    lc.write_epoch(stack.target, epoch["generation"], {**epoch["seq"], "flow": 3})
    if due:
        module_actions._store(config, {
            "format": module_actions.FORMAT, "trigger": "restore", "restore_point": POINT,
            "correlation_id": "00000000-0000-4000-8000-000000000001",
            "modules": {"flow": ["erasure-replay", "post-restore"]}})
    seed = _prepare(stack, config)
    _start_with(stack, tmp_path, keycloak, seed.archive)
    assert _open_for(stack, "core")
    assert _open_for(stack, "flow") is due


def test_an_empty_volume_still_replays_the_whole_journal(stack, tmp_path):
    keycloak, _config = _history(stack, tmp_path)
    _start_with(stack, tmp_path, keycloak, None)
    assert _enabled(keycloak) == {PERSON: False, OTHER: False}


def test_a_state_without_its_journal_replays_the_whole_journal(stack, tmp_path):
    """The archive was cut off while it was written into the volume."""
    keycloak, config = _history(stack, tmp_path)
    seed = _prepare(stack, config)
    with tarfile.open(fileobj=io.BytesIO(seed.archive)) as tar:
        names = tar.getnames()
    assert names.index(lc.GATE_STATE_FILE) < names.index(startgate_seed.LOCAL_DIR)
    _start_with(stack, tmp_path, keycloak, seed.archive, journal=False)
    assert _enabled(keycloak) == {PERSON: False, OTHER: False}


def test_an_entry_the_state_does_not_know_is_replayed_whatever_its_time(stack, tmp_path):
    """The journal gets an entry between the preparation and the start."""
    keycloak, config = _history(stack, tmp_path)
    seed = _prepare(stack, config)
    late = tmp_path / "late"
    late.mkdir()
    lc.ErasureJournal(
        "identity", key=stack.erasure_key, target_dir=stack.target, local_dir=late,
        clock=lambda: stack.clock.now - 90_000,
    ).record("credential_reset", object_ref="password", sub=PERSON, reason="credential_changed")
    _start_with(stack, tmp_path, keycloak, seed.archive)
    assert not keycloak.users[PERSON]["enabled"]


def test_an_older_time_behind_a_later_entry_does_not_count_as_held(stack, tmp_path):
    """An entry delivered after the point has a later seq, whatever time it names."""
    keycloak, config = _history(stack, tmp_path)
    lc.ErasureJournal(
        "identity", key=stack.erasure_key, target_dir=stack.target,
        local_dir=stack.local, clock=lambda: stack.clock.now - 90_000,
    ).record("credential_reset", object_ref="password", sub=PERSON, reason="credential_changed")
    seed = _prepare(stack, config)
    assert (seed.contained, seed.due) == (5, 4)
    _start_with(stack, tmp_path, keycloak, seed.archive)
    assert not keycloak.users[PERSON]["enabled"]


def _change(target: Path, change, point: str = POINT) -> None:
    path = target / point / backup.MANIFEST_NAME
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(manifest)
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")


CHANGES = {
    "an older release wrote the point": lambda m: m.pop("erasure_journal"),
    "a later entry": lambda m: m["erasure_journal"].update(seq=6),
    "other entries": lambda m: m["erasure_journal"].update(sha256="c" * 64),
    "no authentication": lambda m: m["erasure_journal"].pop("hmac"),
    "an older database": lambda m: m["artifacts"][0].update(sha256="b" * 64),
    "no database": lambda m: m.update(artifacts=[]),
    "another point": lambda m: m.update(id="2026-01-01_00-00-00"),
}


@pytest.mark.parametrize("change", CHANGES)
def test_a_changed_point_prepares_nothing(stack, tmp_path, change):
    _keycloak, config = _history(stack, tmp_path)
    _change(stack.target.parent, CHANGES[change])
    with pytest.raises(startgate_seed.SeedError):
        _prepare(stack, config)


def _rewrite(path: Path, change) -> None:
    path.write_text("".join(change(path.read_text().splitlines(keepends=True))), encoding="utf-8")


@pytest.mark.parametrize("damage", [
    "no epoch", "damaged epoch", "damaged journal", "short journal", "entry gone",
    "entry moved", "another key",
])
def test_a_damaged_journal_prepares_nothing(stack, tmp_path, damage):
    _keycloak, config = _history(stack, tmp_path)
    journal, epoch = stack.target / "identity.jsonl", stack.target / "epoch"
    if damage == "no epoch":
        epoch.unlink()
    elif damage == "damaged epoch":
        epoch.write_text("{}", encoding="utf-8")
    elif damage == "damaged journal":
        _rewrite(journal, lambda lines: [*lines, "{}\n"])
    elif damage == "short journal":
        _rewrite(journal, lambda lines: lines[:-1])
    elif damage == "entry gone":
        _rewrite(journal, lambda lines: [*lines[:4], *lines[5:]])
    elif damage == "entry moved":
        # The later change takes the place of an entry the point holds.
        first, last = (json.loads(line) for line in journal.read_text().splitlines()[::5])
        lines = [{**first, "seq": 9}, {**last, "seq": first["seq"]}]
        _rewrite(journal, lambda old: [*old, *(json.dumps(e) + "\n" for e in lines)])
        assert lc._Place("target", stack.target, "identity").state == "ok"
    else:
        _key(config, b"x" * 32)
    with pytest.raises(startgate_seed.SeedError):
        _prepare(stack, config)


def test_a_backup_without_a_journal_records_nothing(tmp_path):
    config, target = _config(tmp_path, b"k" * 32), tmp_path / "target"
    target.mkdir()
    _point(config, target)
    assert "erasure_journal" not in backup.read_manifest(target / POINT)


# ─────────────────────────────────────────────────────────────────────────
# the restore
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture
def installation(tmp_path, monkeypatch):
    """The stack of test_host_loss_restore with the profile `lifecycle`, a person who
    changed the password before the backup, and the journal at the backup target."""
    rm = 'create) mkdir -p "@VOLUMES@/$3" ;;'
    assert harness._HARNESS.count(rm) == 1
    monkeypatch.setattr(harness, "_HARNESS", harness._HARNESS.replace(
        rm, rm + '\n                rm) rm -rf "@VOLUMES@/$3" ;;'))
    stack = host._host_stack(tmp_path)
    with open(stack["config"] / ".env", "a", encoding="utf-8") as env:
        env.write(f"COMPOSE_PROFILES=keycloak,lifecycle\nPAPAIA_BACKUP_DIR={stack['target']}\n")
    (stack["config"] / "security").mkdir(exist_ok=True)
    _key(stack["config"], b"k" * 32)
    journal = stack["target"] / "erasure-journal"
    journal.mkdir()
    _entry(stack)
    lc.write_epoch(journal, 4, {"identity": 1})
    return stack


def _entry(stack: dict) -> None:
    folder = stack["target"] / "erasure-journal"
    local = stack["target"].parent / "writer"
    local.mkdir(exist_ok=True)
    lc.ErasureJournal(
        "identity", key=b"k" * 32, target_dir=folder, local_dir=local,
    ).record("credential_reset", object_ref="password", sub=PERSON, reason="credential_changed")


def _state(stack: dict) -> dict | None:
    path = stack["volumes"] / VOLUME / lc.GATE_STATE_FILE
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _restart_clean(tmp_path: Path, stack: dict, flags: str = "--restart-clean"):
    """`restore` on the installation as it is; `down -v` deletes the named volumes."""
    stub = host._start_stub(tmp_path, stack)
    stub += "_require_profiles_resolve() { :; }\n"
    stub += (
        '_restore_teardown() { if [ "$1" -eq 1 ]; then rm -rf "' + stack["volumes"].as_posix()
        + '"/*; fi; }\n'
    )
    return harness._run(
        tmp_path, stack,
        stub + f'cmd_restore -y --backup-dir="{stack["target"]}" '
        f'--identity="{stack["key"]}" {flags}',
    )


@pytest.mark.parametrize("way", ["restart-clean", "host loss"])
def test_a_restore_into_an_empty_volume_prepares_the_gate(tmp_path, installation, way):
    point = host._backup(tmp_path, installation)
    _entry(installation)
    if way == "host loss":
        host._lose_the_host(installation)
        done, calls = host._restore(tmp_path, installation)
    else:
        done, calls = _restart_clean(tmp_path, installation)
    assert done.returncode == 0, done.stderr + done.stdout

    state = _state(installation)
    assert state is not None, "the start gate would replay the whole journal"
    assert erasure_mirror.confirmed_generation(installation["config"]) == 5
    assert state["generation"] == 4 and state["pending_core"] is True
    assert [e["seq"] for e in state["pending"]] == [2]
    assert "1 entries of the erasure journal are replayed, 1 are older" in done.stdout
    # Written before anything started.
    order = [c for c in calls if c.startswith(("start ", "py_cli startgate-seed --backup-dir"))]
    assert re.match("py_cli", order[0]) and order[1].startswith("start")
    row = next(r for r in harness._audit(installation["config"]) if r["event"] == "startgate_seed")
    assert {k: row["detail"][k] for k in ("id", "due", "contained")} == {
        "id": point, "due": 1, "contained": 1}


def _own_state(stack: dict) -> Path:
    """The service's volume as the gate left it: both entries of `identity` applied, open."""
    own = stack["volumes"] / VOLUME
    own.mkdir()
    state = lc._new_gate_state()
    state.update(generation=4, applied={"identity": 2, "core-chat": 1, "flow": 3},
                 status="open", credential_replay=[OTHER])
    (own / lc.GATE_STATE_FILE).write_bytes(lc.canonical(lc._check_gate_state(state)))
    (own / "signing.key").write_bytes(b"stays")
    return own


def _marker(stack: dict) -> Path:
    return stack["config"] / startgate_seed.PLAN_FILE


def _keycloak_profile(stack: dict) -> None:
    """The database in a profile, so a scoped restore can name it (before the backup)."""
    path = stack["repo"] / "src" / "infra" / "docker-compose.yml"
    path.write_text(path.read_text(encoding="utf-8").replace(
        "    image: stub\n", "    image: stub\n    profiles: [keycloak]\n"), encoding="utf-8")


@pytest.mark.parametrize("only", ["", "--only=volume:papaia_keycloak-postgresql"])
def test_a_plain_restore_takes_the_gate_back_to_the_point(tmp_path, installation, only):
    _keycloak_profile(installation)
    point = host._backup(tmp_path, installation)
    _entry(installation)  # after the point, and applied by the gate
    own = _own_state(installation)
    (own / startgate_seed.MARK_FILE).write_text("2026-01-01_00-00-00\n", encoding="utf-8")

    done, calls = _restart_clean(tmp_path, installation, only)
    assert done.returncode == 0, done.stderr + done.stdout

    state = _state(installation)
    # What the point holds stays applied; the rest of `identity`, chat and gateway are due.
    assert state["applied"] == {"identity": 1, "flow": 3}
    assert [e["seq"] for e in state["pending"]] == [2]
    assert state["pending_core"] is True and state["chat_built"] is False
    assert state["generation"] == 4 and state["credential_replay"] == [OTHER]
    assert sorted(p.name for p in own.iterdir()) == ["signing.key", lc.GATE_STATE_FILE]
    assert (own / "signing.key").read_bytes() == b"stays"
    assert not _marker(installation).exists()
    assert "Start gate: set back to the restore point" in done.stdout
    assert not any(c.startswith("docker volume rm") for c in calls)
    row = next(r for r in harness._audit(installation["config"])
               if r["event"] == "startgate_rewind")
    assert {k: row["detail"][k] for k in ("id", "due", "seq")} == {
        "id": point, "due": 1, "seq": 1}


def test_a_point_without_the_record_replays_the_whole_journal(tmp_path, installation):
    point = host._backup(tmp_path, installation)
    _change(installation["target"], lambda m: m.pop("erasure_journal"), point)
    _entry(installation)
    _own_state(installation)
    done, _calls = _restart_clean(tmp_path, installation, "")
    assert done.returncode == 0, done.stderr + done.stdout
    state = _state(installation)
    assert state["applied"] == {"identity": 0, "flow": 3}
    assert [e["seq"] for e in state["pending"]] == [1, 2]
    assert "replays the whole erasure journal" in done.stderr


def test_a_running_service_is_stopped_for_the_change(tmp_path, installation):
    _keycloak_profile(installation)
    host._backup(tmp_path, installation)
    _entry(installation)
    _own_state(installation)
    (tmp_path / "in-use.tsv").write_text(f"{VOLUME}\tlifecycle-1\n", encoding="utf-8")
    done, calls = _restart_clean(tmp_path, installation, "--only=volume:papaia_keycloak-postgresql")
    assert done.returncode == 0, done.stderr + done.stdout
    assert _state(installation)["applied"]["identity"] == 1
    stop = calls.index("docker stop lifecycle-1")
    written = next(i for i, c in enumerate(calls)
                   if c.startswith("py_cli startgate-rewind --state="))
    assert stop < written < calls.index("docker start lifecycle-1")


def test_no_restart_leaves_a_running_service_and_the_next_start_takes_it_back(
        tmp_path, installation):
    host._backup(tmp_path, installation)
    _entry(installation)
    _own_state(installation)
    (tmp_path / "in-use.tsv").write_text(f"{VOLUME}\tlifecycle-1\n", encoding="utf-8")
    done, calls = _restart_clean(tmp_path, installation, "--no-restart")
    assert done.returncode == 0, done.stderr + done.stdout
    assert _state(installation)["applied"]["identity"] == 2
    assert _marker(installation).is_file() and "docker stop lifecycle-1" not in calls
    assert "papaia-ctl start" in done.stderr
    ctx = SimpleNamespace(configured=True, active_profiles={"lifecycle"},
                          config_dir=installation["config"])
    check = doctor.check_startgate(ctx)
    assert (check.status, check.details) == (doctor.FAIL, {"status": "rewind_pending"})

    again, calls = harness._run(tmp_path, installation, "_startgate_rewind_pending 0")
    assert again.returncode == 0, again.stderr + again.stdout
    assert _state(installation)["applied"]["identity"] == 1
    assert not _marker(installation).exists()
    assert "docker stop lifecycle-1" in calls and "docker start lifecycle-1" in calls
    # Set back by the start, so the replay is expected from here on.
    assert erasure_mirror.confirmed_generation(installation["config"]) == 5


def test_a_state_that_cannot_be_written_leaves_the_service_stopped(tmp_path, installation):
    host._backup(tmp_path, installation)
    _entry(installation)
    _own_state(installation)
    (tmp_path / "in-use.tsv").write_text(f"{VOLUME}\tlifecycle-1\n", encoding="utf-8")
    stub = host._start_stub(tmp_path, installation)
    stub += "_STARTGATE_REWIND_WRITE='exit 1'\n"
    done, calls = harness._run(
        tmp_path, installation,
        stub + "_restore_teardown() { :; }\n"
        f'cmd_restore -y --backup-dir="{installation["target"]}" '
        f'--identity="{installation["key"]}"',
    )
    assert done.returncode == 3, done.stderr + done.stdout
    assert "left stopped" in done.stderr
    assert "docker start lifecycle-1" not in calls
    assert not any(c.startswith("start ") for c in calls)
    assert _marker(installation).is_file()


def test_a_restore_without_keycloaks_database_leaves_the_state_of_the_gate(
        tmp_path, installation):
    host._backup(tmp_path, installation)
    _entry(installation)
    _own_state(installation)
    done, calls = _restart_clean(tmp_path, installation, "--only=addon:flow")
    assert done.returncode == 0, done.stderr + done.stdout
    assert _state(installation)["applied"]["identity"] == 2
    assert not _marker(installation).exists()
    assert not any("startgate-rewind" in c for c in calls)


def _state_epoch(stack: dict, monkeypatch, generation: int) -> doctor.CheckResult:
    """`doctor state_epoch` with the start gate at `generation`."""
    lc.write_epoch(stack["target"] / "erasure-journal", generation, {"identity": 2})
    monkeypatch.setattr(doctor, "_lifecycle_container", lambda _ctx: None)
    return doctor.check_state_epoch(doctor.Context(
        stack["config"], stack["repo"], run=lambda *a, **k: None, probes=doctor.Probes(),
        now=datetime.now(timezone.utc),
    ))


@pytest.mark.parametrize("flags", ["", "--restart-clean", "--no-restart"])
def test_the_replay_after_a_restore_is_not_taken_for_a_returned_snapshot(
        tmp_path, installation, monkeypatch, flags):
    host._backup(tmp_path, installation)
    _entry(installation)
    _own_state(installation)
    done, _calls = _restart_clean(tmp_path, installation, flags)
    assert done.returncode == 0, done.stderr + done.stdout

    # The gate replayed what the restore left due, which raises its generation by one.
    result = _state_epoch(installation, monkeypatch, 5)
    assert "returned snapshot" not in result.summary, result.summary
    # A replay after that one is not the restore's.
    assert "returned snapshot" in _state_epoch(installation, monkeypatch, 6).summary


def test_a_restore_without_keycloaks_database_expects_no_replay_of_the_gate(
        tmp_path, installation, monkeypatch):
    host._backup(tmp_path, installation)
    _own_state(installation)
    done, _calls = _restart_clean(tmp_path, installation, "--only=addon:flow")
    assert done.returncode == 0, done.stderr + done.stdout
    assert "returned snapshot" in _state_epoch(installation, monkeypatch, 5).summary


def test_a_damaged_plan_goes_back_to_the_beginning(tmp_path):
    (tmp_path / startgate_seed.PLAN_FILE).write_text("{", encoding="utf-8")
    plan = startgate_seed.read_plan(tmp_path)
    assert (plan["seq"], plan["entries"]) == (0, [])


def _timed_plan(restore_point: str, since: str) -> dict:
    return {**startgate_seed._plan(restore_point, 0, []), "since": since}


@pytest.mark.parametrize(
    ("pending", "new", "kept"),
    [
        ("2026-10-01T00:00:00+00:00", "2026-11-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00"),
        ("2026-11-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00"),
        # Compared as instants: the first is the earlier one, although it reads as the later.
        ("2026-10-01T01:00:00+02:00", "2026-10-01T00:00:00+00:00", "2026-09-30T23:00:00+00:00"),
        # No time means every entry, whichever of the two says it.
        ("", "2026-10-01T00:00:00+00:00", ""),
        ("2026-10-01T00:00:00+00:00", "", ""),
    ],
)
def test_a_pending_plan_is_not_narrowed_by_the_next_one(tmp_path, pending, new, kept):
    startgate_seed.keep_plan(tmp_path, _timed_plan("first", pending))
    assert startgate_seed.read_plan(tmp_path)["since"] == pending
    startgate_seed.keep_plan(tmp_path, _timed_plan("second", new))
    plan = startgate_seed.read_plan(tmp_path)
    assert (plan["restore_point"], plan["since"]) == ("second", kept)


def test_a_damaged_pending_plan_stays_one_that_goes_back_to_the_beginning(tmp_path):
    (tmp_path / startgate_seed.PLAN_FILE).write_text("{", encoding="utf-8")
    startgate_seed.keep_plan(tmp_path, _timed_plan("second", "2026-10-01T00:00:00+00:00"))
    assert startgate_seed.read_plan(tmp_path)["since"] == ""


def test_a_restore_cut_off_after_keycloaks_database_leaves_the_plan(tmp_path, installation):
    host._backup(tmp_path, installation)
    _entry(installation)
    _own_state(installation)
    stub = host._start_stub(tmp_path, installation)
    # The run ends right after the database is written, as with an interrupt or a lost session.
    stub += (
        'eval "_written_$(declare -f _restore_artifact)"\n'
        '_restore_artifact() { _written__restore_artifact "$@";'
        ' case "$4" in *_keycloak-postgresql) exit 9 ;; esac; }\n'
        "_restore_teardown() { :; }\n"
    )
    done, _calls = harness._run(
        tmp_path, installation,
        stub + f'cmd_restore -y --backup-dir="{installation["target"]}" '
        f'--identity="{installation["key"]}"',
    )
    assert done.returncode == 9, done.stderr + done.stdout
    assert _state(installation)["applied"]["identity"] == 2
    assert startgate_seed.read_plan(installation["config"])["seq"] == 0

    again, _calls = harness._run(tmp_path, installation, "_startgate_rewind_pending 0")
    assert again.returncode == 0, again.stderr + again.stdout
    assert _state(installation)["applied"]["identity"] == 0
    assert not _marker(installation).exists()


@pytest.mark.parametrize("state_reads", [True, False])
def test_a_plan_not_applied_starts_the_service_only_over_a_state_it_cannot_read(
        tmp_path, installation, state_reads):
    host._backup(tmp_path, installation)
    _entry(installation)
    own = _own_state(installation)
    (tmp_path / "in-use.tsv").write_text(f"{VOLUME}\tlifecycle-1\n", encoding="utf-8")
    startgate_seed.write_plan(installation["config"], startgate_seed._plan("point", 0, []))
    if state_reads:
        with open(installation["config"] / ".env", "a", encoding="utf-8") as env:
            env.write("UID=nobody\n")
    else:
        (own / lc.GATE_STATE_FILE).write_bytes(b"{")

    done, calls = harness._run(tmp_path, installation, "_startgate_rewind_pending 0")
    # A state that reads says "applied": the service must not open on it.
    assert done.returncode == (1 if state_reads else 0), done.stderr + done.stdout
    assert ("docker start lifecycle-1" in calls) is not state_reads
    assert _marker(installation).is_file()


def test_a_plan_with_a_damaged_entry_goes_back_to_the_beginning(tmp_path):
    state = lc._new_gate_state()
    state.update(generation=4, applied={"identity": 2}, status="open")
    (tmp_path / ".env").write_text("UID=1000\nGID=1000\n", encoding="utf-8")
    rewind = startgate_seed.apply_rewind(
        tmp_path, host.REPO, startgate_seed._plan("point", 2, [{"id": "x"}]), lc.canonical(state))
    assert (rewind.seq, rewind.due) == (0, 0)


def test_after_a_plain_restore_the_gate_deletes_again_and_only_then_opens(stack, tmp_path):
    keycloak, config = _history(stack, tmp_path)
    stack.journal.record("account_delete", object_ref="account", sub=PERSON,
                         reason="account_deleted")
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()

    plan, reason = startgate_seed.plan_rewind(config, host.REPO, stack.target.parent, POINT)
    assert reason is None and plan["seq"] == 5
    path = stack.key_dir / lc.GATE_STATE_FILE
    rewind = startgate_seed.apply_rewind(config, host.REPO, plan, path.read_bytes())
    with tarfile.open(fileobj=io.BytesIO(rewind.archive)) as tar:
        tar.extractall(stack.key_dir, filter="tar")
    (stack.key_dir / (lc.GATE_STATE_FILE + startgate_seed.REWIND_SUFFIX)).replace(path)

    # The service's volume and the lease volume stay; Keycloak is the one of the point.
    generation = lc.read_epoch(stack.target)["generation"]
    copy = tmp_path / "kept"
    for name, folder in (("key", stack.key_dir), ("state", stack.state_dir)):
        shutil.copytree(folder, copy / name)
    assert PERSON in keycloak.users
    _roll_back(stack, copy, keycloak)
    _gate(stack)
    stack.gate.modules = None
    stack.service.start()

    assert _enabled(keycloak) == {OTHER: False}
    assert "erase_subject" in {j["kind"] for j in stack.replay.jobs}
    assert _open_for(stack, "core") and stack.gate.status()["status"] == "open"
    # One generation per replay: what `restore` expects in `doctor state_epoch`.
    assert lc.read_epoch(stack.target)["generation"] == generation + 1


def test_a_state_no_start_has_used_is_not_taken_for_another_point(tmp_path, installation):
    host._backup(tmp_path, installation)
    own = installation["volumes"] / VOLUME
    own.mkdir()
    (own / startgate_seed.MARK_FILE).write_text("2026-01-01_00-00-00\n", encoding="utf-8")
    (own / lc.GATE_STATE_FILE).write_text('{"pending_core":true}', encoding="utf-8")
    done, _calls = _restart_clean(tmp_path, installation, "")
    assert done.returncode == 0, done.stderr + done.stdout
    assert [e["seq"] for e in _state(installation)["pending"]] == []


def test_a_journal_that_cannot_be_read_leaves_the_volume_empty(tmp_path, installation):
    host._backup(tmp_path, installation)
    (installation["target"] / "erasure-journal" / "epoch").write_text("{}", encoding="utf-8")
    done, _calls = _restart_clean(tmp_path, installation)
    assert done.returncode == 0, done.stderr + done.stdout
    assert not (installation["volumes"] / VOLUME).exists()
    assert "replays the whole erasure journal" in done.stderr

"""Jobs of the core start gate that cannot run in this installation: two persons open the
gate without them (docs/lifecycle.md, lib/startgate_unreplayed.py).

The service side runs `StartGate` as in test_startgate.py; papaia-replay is a fake whose
jobs fail by kind.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import types
from pathlib import Path

import pytest

from lib import cluster, doctor, replay_access, startgate, startgate_unreplayed, topology
from lib import realm_sync as rs
from tests.test_lifecycle import OTHER, PERSON, lc
from tests.test_lifecycle import stack as stack  # noqa: F401 - the shared fixture
from tests.test_replay import rp
from tests.test_startgate import (
    ADMIN,
    SECOND_ADMIN,
    FakeReplay,
    _gate,
    _keycloak_copy,
    _open_for,
    _ops,
    _roll_back,
    _running,
    _snapshot,
)

CORE_KEYS = ("core", "identity", "core-chat", "model-gateway")
ALL_KINDS = ["chat_sessions_reset", "erase_subject", "key_revoke"]


class PartReplay(FakeReplay):
    """papaia-replay that cannot run the kinds in `failing`."""

    def __init__(self, failing=ALL_KINDS) -> None:
        super().__init__()
        self.failing = set(failing)

    def run(self, kind: str, correlation: str, *, sub=None, key_id=None) -> dict:
        if kind in self.failing:
            raise lc.LifecycleError("the chat database cannot be reached")
        return super().run(kind, correlation, sub=sub, key_id=key_id)


def _journal(stack, source: str, local: str):
    return lc.ErasureJournal(
        source,
        key=stack.erasure_key,
        target_dir=stack.target,
        local_dir=stack.target.parent / local,
        clock=stack.clock,
    )


def _behind(stack, tmp_path, replay=None):
    """A VM snapshot taken before a person was erased in the chat and a gateway key was
    revoked, then rolled back; the gate has compared and run its jobs."""
    _running(stack, PERSON, OTHER)
    stack.copy = _snapshot(stack, tmp_path)
    stack.kc_at_snapshot = _keycloak_copy(stack.keycloak)
    _journal(stack, "core-chat", "chat-local").record(
        "erase_subject", object_ref="person", sub=OTHER, reason="art17"
    )
    _journal(stack, "model-gateway", "gw-local").record(
        "key_revoke", object_ref="key:k-7f3a", sub=OTHER, reason="rotated"
    )
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    _roll_back(stack, stack.copy, _keycloak_copy(stack.kc_at_snapshot))
    gate = _gate(stack, replay=replay if replay is not None else PartReplay())
    stack.service.start()
    return gate


def _run(stack, monkeypatch, capsys, request) -> tuple[int, dict]:
    raw = request if isinstance(request, str) else json.dumps(request)
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw.encode())))
    code = lc.main(["startgate-unreplayed", f"--key-dir={stack.key_dir}"])
    out = capsys.readouterr().out.strip().splitlines()
    return code, json.loads(out[-1]) if out and out[-1].startswith("{") else {}


def _open_request(stack, **over) -> dict:
    jobs = lc._open_jobs(stack.gate.store.load())
    request = {
        "action": "open",
        "reason": "chat on another node, checked by hand",
        "requested_by": ADMIN,
        "confirmed_by": SECOND_ADMIN,
        "kinds": ALL_KINDS,
        "checked": _code(stack, jobs) if jobs else "0" * 16,
    }
    return {**request, **over}


def _code(stack, jobs) -> str:
    return lc.job_code(jobs, lc.read_unreplayed(stack.key_dir)["start"])


def _record(stack, request) -> str:
    """Record a request at the time of the service's clock."""
    return lc.request_unreplayed(stack.gate.store, request, now=int(stack.clock.now))


def _apply(stack, request) -> str:
    """Record a request and let the service take it; its outcome."""
    cid = _record(stack, request)
    stack.clock.now += 1
    stack.service.step()
    last = lc.read_unreplayed(stack.key_dir)["last"]
    assert last["correlation_id"] == cid
    return last["outcome"]


def _closed(stack) -> bool:
    return not any(_open_for(stack, key) for key in CORE_KEYS)


# ─────────────────────────────────────────────────────────────────────────
# papaia-lifecycle
# ─────────────────────────────────────────────────────────────────────────


def test_two_persons_open_a_gate_whose_jobs_cannot_run(stack, tmp_path, monkeypatch, capsys):
    gate = _behind(stack, tmp_path)
    assert gate.status()["status"] == "replay_failed" and _closed(stack)

    code, found = _run(stack, monkeypatch, capsys, {"action": "list"})
    assert code == 0 and found["status"] == "replay_failed" and found["waiting"] == []
    assert sorted(job["kind"] for job in found["jobs"]) == ALL_KINDS
    state_keys = set(gate.store.load())

    assert _apply(stack, _open_request(stack, checked=found["code"])) == "applied"
    assert gate.status()["status"] == "open"
    for key in CORE_KEYS:
        assert _open_for(stack, key)
    # The state keeps its format: an older image of the service reads it.
    assert set(gate.store.load()) == state_keys

    rows = [r for r in _ops(stack.out, "startgate_replay") if r["result"] == "denied"]
    assert {r["error_code"] for r in rows} == {"not_replayed"}
    assert sorted(r["detail"]["kind"] for r in rows) == ALL_KINDS
    (row,) = [r for r in _ops(stack.out, "startgate_override") if r["result"] == "allowed"]
    assert (row["detail"]["requested_by"], row["detail"]["confirmed_by"]) == (ADMIN, SECOND_ADMIN)
    assert row["detail"]["not_replayed"] == 3
    text = stack.mailer.sent[-1][1]
    assert "CORE-STARTGATE-UNREPLAYED" in text and ADMIN in text and SECOND_ADMIN in text

    view = gate.status()["unreplayed"]
    assert view["jobs"] == dict.fromkeys(ALL_KINDS, 1)
    assert (view["requested_by"], view["confirmed_by"]) == (ADMIN, SECOND_ADMIN)

    # The next comparison finds nothing due.
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    assert gate.status()["status"] == "open"
    assert lc._open_jobs(gate.store.load()) is None


def test_settling_ends_the_warning(stack, tmp_path, monkeypatch, capsys):
    gate = _behind(stack, tmp_path)
    assert _apply(stack, _open_request(stack)) == "applied"
    settle = {"action": "settle", "reason": "sessions ended, key gone", "by": ADMIN}

    assert _apply(stack, settle) == "applied"
    assert gate.status()["unreplayed"] is None
    (record,) = lc.read_unreplayed(stack.key_dir)["records"]
    assert record["settled"]["by"] == ADMIN
    assert _ops(stack.out, "startgate_override_settled")[-1]["result"] == "allowed"
    with pytest.raises(lc.OverrideDenied, match="nothing to settle"):
        lc.request_unreplayed(gate.store, settle)


def test_the_confirmation_does_not_stand_for_a_later_backlog(stack, tmp_path):
    """A second restored snapshot closes the gate again, also with the record of the first
    confirmation in the volume."""
    gate = _behind(stack, tmp_path)
    assert _apply(stack, _open_request(stack)) == "applied"
    kept = (stack.key_dir / lc.GATE_UNREPLAYED_FILE).read_bytes()

    _roll_back(stack, stack.copy, _keycloak_copy(stack.kc_at_snapshot))
    (stack.key_dir / lc.GATE_UNREPLAYED_FILE).write_bytes(kept)
    os.chmod(stack.key_dir / lc.GATE_UNREPLAYED_FILE, 0o600)
    gate = _gate(stack, replay=PartReplay())
    stack.service.start()

    assert gate.status()["status"] == "replay_failed" and _closed(stack)


def test_a_restart_drops_a_recorded_request(stack, tmp_path):
    """The service stopped before it took the request: the next start does not take it, also
    where the open jobs are the same again."""
    gate = _behind(stack, tmp_path)
    cid = _record(stack, _open_request(stack))
    gate = _gate(stack, replay=PartReplay())
    stack.service.start()
    stack.clock.now += 1
    stack.service.step()

    doc = lc.read_unreplayed(stack.key_dir)
    assert doc["request"] is None and doc["records"] == []
    assert doc["last"] == {"correlation_id": cid, "outcome": "refused"}
    assert gate.status()["status"] == "replay_failed" and _closed(stack)


def test_a_request_that_waited_too_long_is_not_taken(stack, tmp_path):
    _behind(stack, tmp_path)
    _record(stack, _open_request(stack))
    stack.clock.now += lc.MAX_UNREPLAYED_WAIT_SECONDS + 1
    stack.service.step()

    assert lc.read_unreplayed(stack.key_dir)["last"]["outcome"] == "refused"
    assert lc.read_unreplayed(stack.key_dir)["records"] == []
    assert _closed(stack)
    (row,) = [r for r in _ops(stack.out, "startgate_override") if r["result"] == "denied"]
    assert row["error_code"] == "expired"


def test_a_job_that_joined_after_the_look_keeps_the_gate_closed(stack, tmp_path):
    """An entry that arrives between the request and the comparison is not one the two
    persons saw: nothing is taken over."""
    gate = _behind(stack, tmp_path)
    _record(stack, _open_request(stack))
    _journal(stack, "core-chat", "chat-local").record(
        "erase_subject", object_ref="person", sub=PERSON, reason="art17"
    )
    stack.clock.now += 1
    stack.service.step()

    assert lc.read_unreplayed(stack.key_dir)["last"]["outcome"] == "still_closed"
    assert lc.read_unreplayed(stack.key_dir)["records"] == []
    assert gate.status()["status"] == "replay_failed" and _closed(stack)
    assert _ops(stack.out, "startgate_override")[-1]["error_code"] == "still_closed"


def test_an_ordinary_failure_is_not_taken_over(stack, tmp_path):
    """Jobs of the chat cannot run, the gateway runs beside papaia-replay: its failed job
    is repeated, never confirmed away."""
    gate = _behind(stack, tmp_path)
    with pytest.raises(lc.OverrideDenied, match="can run in this installation"):
        lc.request_unreplayed(
            gate.store, _open_request(stack, kinds=["chat_sessions_reset", "erase_subject"])
        )
    assert gate.status()["status"] == "replay_failed" and _closed(stack)


def test_the_jobs_that_can_run_are_done_before(stack, tmp_path):
    """The gateway job succeeds, so only the chat jobs are open and taken over."""
    gate = _behind(stack, tmp_path, replay=PartReplay(["chat_sessions_reset", "erase_subject"]))
    assert ("key_revoke", "k-7f3a") in [(j["kind"], j["key_id"]) for j in stack.replay.jobs]
    request = _open_request(stack, kinds=["chat_sessions_reset", "erase_subject"])

    assert _apply(stack, request) == "applied"
    (record,) = lc.read_unreplayed(stack.key_dir)["records"]
    assert sorted(j["kind"] for j in record["jobs"]) == ["chat_sessions_reset", "erase_subject"]
    assert gate.status()["status"] == "open"


def test_a_failed_identity_replay_keeps_the_gate_closed(stack, tmp_path):
    _behind(stack, tmp_path)
    _record(stack, _open_request(stack))
    stack.keycloak.users_error = lc.HttpError(503)
    stack.clock.now += 1
    stack.service.step()

    assert lc.read_unreplayed(stack.key_dir)["records"] == []
    assert _closed(stack)


@pytest.mark.parametrize(
    "over, error",
    [
        ({"confirmed_by": ADMIN}, "two different persons"),
        ({"checked": "0" * 16}, "not the ones that were checked"),
    ],
)
def test_a_request_that_does_not_fit_is_refused(stack, tmp_path, over, error):
    gate = _behind(stack, tmp_path)
    with pytest.raises(lc.OverrideDenied, match=error):
        lc.request_unreplayed(gate.store, _open_request(stack, **over))
    assert _closed(stack)


def test_a_second_request_waits_for_the_first(stack, tmp_path):
    gate = _behind(stack, tmp_path)
    lc.request_unreplayed(gate.store, _open_request(stack))
    with pytest.raises(lc.OverrideDenied, match="another request"):
        lc.request_unreplayed(gate.store, _open_request(stack))


def test_an_open_gate_takes_no_request(stack):
    _running(stack, PERSON)
    with pytest.raises(lc.OverrideDenied, match="the gate is open"):
        lc.request_unreplayed(stack.gate.store, _open_request(stack))


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        json.dumps({"action": "open"}),
        json.dumps({"action": "settle", "reason": "x", "by": "some body"}),
        json.dumps({"action": "drop", "reason": "x", "by": ADMIN}),
    ],
)
def test_the_command_refuses_a_malformed_request(stack, monkeypatch, capsys, text):
    _running(stack, PERSON)
    code, _ = _run(stack, monkeypatch, capsys, text)
    assert code == 2
    assert lc.read_unreplayed(stack.key_dir)["request"] is None


def test_the_command_reports_a_refusal(stack, monkeypatch, capsys):
    _running(stack, PERSON)
    code, _ = _run(stack, monkeypatch, capsys, _open_request(stack))
    assert code == 3


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b'{"format":"papaia.startgate-unreplayed/2","start":null,"request":null,"last":null,"records":[]}',
        b'{"format":"papaia.startgate-unreplayed/1","start":null,"request":null,"last":null,"records":[{}]}',
    ],
)
def test_an_unreadable_file_takes_nothing_over(stack, tmp_path, content):
    gate = _behind(stack, tmp_path)
    request = _open_request(stack)
    path = stack.key_dir / lc.GATE_UNREPLAYED_FILE
    path.write_bytes(content)
    os.chmod(path, 0o600)

    with pytest.raises(lc.LifecycleError):
        lc.request_unreplayed(gate.store, request)
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    assert gate.status()["status"] == "replay_failed" and _closed(stack)
    assert gate.status()["unreplayed"] == {"unreadable": True}
    assert path.read_bytes() == content


def test_a_request_of_one_person_written_into_the_file_is_not_taken(stack, tmp_path):
    gate = _behind(stack, tmp_path)
    request = {**_open_request(stack), "confirmed_by": ADMIN,
               "correlation_id": "0190f0c8-0000-7000-8000-000000000001",
               "at": int(stack.clock.now)}  # fmt: skip
    doc = {"format": lc.GATE_UNREPLAYED_FORMAT, "request": request, "last": None, "records": []}
    path = stack.key_dir / lc.GATE_UNREPLAYED_FILE
    path.write_bytes(lc.canonical(doc))
    os.chmod(path, 0o600)
    stack.clock.now += 1
    stack.service.step()

    assert gate.status()["status"] == "replay_failed" and _closed(stack)


def test_the_persons_are_watched_like_those_of_an_override(stack, tmp_path):
    gate = _behind(stack, tmp_path)
    assert _apply(stack, _open_request(stack)) == "applied"
    override = gate.store.load()["override"]
    assert (override["requested_by"], override["confirmed_by"]) == (ADMIN, SECOND_ADMIN)
    assert override["active"] is False and override["single_person"] is False


def test_the_job_kinds_are_those_the_placement_knows():
    assert set(replay_access.JOB_BACKENDS) == set(lc.REPLAY_KINDS)


def test_the_chat_collections_are_those_papaia_replay_deletes():
    assert startgate_unreplayed.CHAT_OBJECTS == tuple((c, f) for c, f, _ in rp.CHAT_OBJECTS)


# ─────────────────────────────────────────────────────────────────────────
# placement
# ─────────────────────────────────────────────────────────────────────────


def _topology(**placement) -> topology.Topology:
    return topology.parse(
        {
            "mode": "distributed",
            "controller": "a",
            "nodes": {
                "a": {"address": "10.0.0.1", "executor": "local"},
                "b": {"address": "10.0.0.2"},
            },
            "placement": placement,
        }
    )


PROFILES = {"keycloak", "lifecycle", "librechat", "litellm"}


def test_one_host_reaches_every_backend():
    assert replay_access.unreachable_backends(topology.parse({}), PROFILES) == {}


def test_a_distributed_installation_with_everything_on_the_controller_reaches_every_backend():
    assert replay_access.unreachable_backends(_topology(), PROFILES) == {}


def test_a_replay_on_another_node_than_the_controller_reaches_no_backend():
    topo = _topology(keycloak="b", lifecycle="b")
    assert replay_access.unreachable_backends(topo, PROFILES) == {
        "chat_sessions_reset": ["librechat"],
        "erase_subject": ["librechat", "litellm"],
        "key_revoke": ["litellm"],
    }


def test_a_chat_on_another_node_than_papaia_replay_is_the_only_one_out_of_reach():
    reach = replay_access.unreachable_backends(_topology(librechat="b"), PROFILES)
    assert reach == {"chat_sessions_reset": ["librechat"], "erase_subject": ["librechat"]}


def test_agentgateway_takes_litellms_node_and_has_no_key_to_revoke():
    profiles = {"keycloak", "lifecycle", "librechat", "agentgateway"}
    assert replay_access.unreachable_backends(_topology(litellm="b"), profiles) == {
        "erase_subject": ["agentgateway"],
    }


def test_a_backend_the_installation_does_not_have_is_not_out_of_reach():
    profiles = {"keycloak", "lifecycle", "librechat"}
    reach = replay_access.unreachable_backends(_topology(librechat="b"), profiles)
    assert "key_revoke" not in reach
    assert replay_access.unreachable_backends(_topology(librechat="b"), {"librechat"}) == {}


# ─────────────────────────────────────────────────────────────────────────
# papaia-ctl on the node of papaia-lifecycle
# ─────────────────────────────────────────────────────────────────────────

NOW = 1_800_000_000


class Realm:
    """The admin calls of the check of a person: enabled, papaia-admin, last sign-in."""

    def __init__(self, ages=None, plain=()) -> None:
        self.ages = ages or {ADMIN: 60, SECOND_ADMIN: 60}
        self.plain = set(plain)  # accounts without papaia-admin

    def call(self, method: str, path: str, body=None):
        assert method == "GET", path
        base, _, query = path.partition("?")
        parts = base.strip("/").split("/")
        if parts == ["events"]:
            uid = dict(p.split("=", 1) for p in query.split("&"))["user"]
            return [{"time": (NOW - self.ages[uid]) * 1000, "type": "LOGIN", "userId": uid}]
        if len(parts) == 2:
            return {"id": parts[1], "enabled": True}
        return [] if parts[1] in self.plain else [{"name": "papaia-admin"}]


class Service:
    """`lifecycle.py startgate-unreplayed` as `docker exec` reaches it."""

    def __init__(self, jobs=None, code: int = 0, later: str | None = None,
                 taken=None, status: str = "replay_failed") -> None:
        self.jobs = [{"kind": "chat_sessions_reset", "sub": None, "key_id": None,
                      "service": "core-chat"},
                     {"kind": "erase_subject", "sub": PERSON, "key_id": None,
                      "service": "core-chat"}] if jobs is None else jobs  # fmt: skip
        self.code = code
        self.later = later  # the outcome `list` names once a request is recorded
        self.taken = self.jobs if taken is None else taken  # recorded as not replayed
        self.status = status
        self.args: list[list[str]] = []

    def __call__(self, args: list[str]) -> subprocess.CompletedProcess:
        self.args.append(args)
        if "--action=list" in args:
            last, waiting = None, []
            if any("--action=list" not in call for call in self.args):
                if self.later:
                    last = {"correlation_id": "c", "outcome": self.later}
                if self.taken:
                    waiting = [{"correlation_id": "c", "jobs": self.taken}]
            answer = {"status": self.status, "failed": ["core-chat"], "jobs": self.jobs,
                      "code": "a" * 16, "waiting": waiting, "last": last}  # fmt: skip
            return subprocess.CompletedProcess(args, 0, json.dumps(answer) + "\n", "")
        return subprocess.CompletedProcess(
            args, self.code, json.dumps({"correlation_id": "c"}) + "\n", ""
        )


KINDS = ["chat_sessions_reset", "erase_subject"]


def _open(tmp_path, realm, service, **over) -> tuple[int, list[dict]]:
    """`open_unreplayed` with the audit log of papaia-ctl; its rows. conftest.py holds
    them to papaia.audit/1."""
    request = {"reason": "checked by hand", "requested_by": ADMIN, "confirmed_by": SECOND_ADMIN,
               "checked": "a" * 16, "kinds": KINDS, **over}  # fmt: skip
    path = tmp_path / "outbox" / "papaia-ctl.jsonl"
    path.parent.mkdir(exist_ok=True)
    with rs.AuditLog(path, rs.new_correlation_id(), writer=startgate.WRITER) as audit:
        code = startgate_unreplayed.open_unreplayed(
            realm.call, service, audit, now=NOW, **request
        )
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return code, rows


def test_the_rows_name_both_persons_and_what_was_not_done(tmp_path, capsys):
    service = Service()
    code, rows = _open(tmp_path, Realm(), service)

    assert code == 0
    (request,) = [call for call in service.args if "--action=open" in call]
    assert f"--requested-by={ADMIN}" in request
    by_operation: dict[str, list[dict]] = {}
    for row in rows:
        by_operation.setdefault(row["operation"], []).append(row)
    (requested,) = by_operation["startgate.startgate_override_requested_by"]
    (confirmed,) = by_operation["startgate.startgate_override_confirmed_by"]
    assert (requested["object_ref"]["id"], confirmed["object_ref"]["id"]) == (ADMIN, SECOND_ADMIN)
    skipped = by_operation["startgate.startgate_override_not_replayed"]
    assert [r["object_ref"]["id"] for r in skipped] == [
        "chat_sessions_reset", f"erase_subject:{PERSON}",
    ]  # fmt: skip
    assert {(r["result"], r["error_code"]) for r in skipped} == {("denied", "not_replayed")}
    (done,) = by_operation["startgate.startgate_override"]
    assert done["detail"]["count"] == 2


@pytest.mark.parametrize(
    "ages",
    [{ADMIN: 301, SECOND_ADMIN: 60}, {ADMIN: 60, SECOND_ADMIN: 301}],
)
def test_both_persons_need_a_fresh_sign_in(tmp_path, capsys, ages):
    service = Service()
    code, rows = _open(tmp_path, Realm(ages), service)

    assert code == 2
    assert not any("--action=open" in args for args in service.args)
    assert rows[-1]["result"] == "denied"


def test_one_person_cannot_open(tmp_path, capsys):
    service = Service()
    code, rows = _open(tmp_path, Realm(), service, confirmed_by=ADMIN)
    assert code == 2 and service.args == []
    assert rows[-1]["error_code"] == "same_person"


@pytest.mark.parametrize(
    "over",
    [{"checked": "b" * 16}, {"kinds": ["chat_sessions_reset"]}],
)
def test_jobs_that_were_not_checked_are_not_handed_to_the_service(tmp_path, capsys, over):
    service = Service()
    code, _ = _open(tmp_path, Realm(), service, **over)
    assert code == 2
    assert not any("--action=open" in args for args in service.args)


@pytest.mark.parametrize("exit_code, expected", [(2, 2), (3, 2), (4, 1)])
def test_the_answer_of_the_service_is_the_result(
    tmp_path, capsys, monkeypatch, exit_code, expected
):
    monkeypatch.setattr(startgate_unreplayed, "_FOLLOW_SECONDS", 0.05)
    monkeypatch.setattr(startgate_unreplayed, "_FOLLOW_STEP", 0.01)
    code, rows = _open(tmp_path, Realm(), Service(code=exit_code))
    assert code == expected
    assert not any(r["operation"] == "startgate.startgate_override_not_replayed" for r in rows)


@pytest.mark.parametrize(
    "outcome, expected", [("applied", 0), ("still_closed", 2), ("refused", 2)]
)
def test_a_comparison_that_takes_longer_is_waited_for(
    tmp_path, capsys, monkeypatch, outcome, expected
):
    """The rows naming what was not done are written from the outcome, also when the
    service had not finished within the call that recorded the request."""
    monkeypatch.setattr(startgate_unreplayed, "_FOLLOW_STEP", 0.01)
    code, rows = _open(tmp_path, Realm(), Service(code=4, later=outcome))
    assert code == expected
    skipped = [r for r in rows if r["operation"] == "startgate.startgate_override_not_replayed"]
    assert len(skipped) == (2 if outcome == "applied" else 0)


def test_a_service_of_an_older_release_is_named():
    def old(args):
        return subprocess.CompletedProcess(args, 2, "", "invalid choice")

    with pytest.raises(startgate.StartgateError, match="older release"):
        startgate_unreplayed.listing(old)


def test_a_request_on_stdin_is_bounded():
    assert startgate_unreplayed.read_request(io.StringIO('{"action":"list"}')) == {
        "action": "list"
    }
    assert startgate_unreplayed.read_request(io.StringIO("x")) is None
    assert startgate_unreplayed.read_request(io.StringIO('"' + "x" * 9000 + '"')) is None


def test_one_host_is_no_node_of_this_command(tmp_path, capsys):
    (tmp_path / "deployment.yaml").write_text("customer: papaia\n", encoding="utf-8")
    request = {"action": "open", "reason": "x", "requested_by": ADMIN,
               "confirmed_by": SECOND_ADMIN, "checked": "a" * 16, "kinds": ALL_KINDS}  # fmt: skip
    assert startgate_unreplayed.on_node({}, tmp_path, request) == 2
    assert "not a node of a distributed installation" in capsys.readouterr().err


# ─────────────────────────────────────────────────────────────────────────
# `papaia-ctl startgate` (lib/sh/report.sh)
# ─────────────────────────────────────────────────────────────────────────

_STUBS = """
set -euo pipefail
DEFAULT_CONFIG_DIR=/nowhere
error() { echo "ERROR: $*" >&2; }
usage() { echo usage; }
_report_unknown() { echo "unknown: $*" >&2; exit 2; }
_require_setup_done() { :; }
_topology_mode() { echo "$MODE"; }
py_cli() { printf 'py'; printf ' <%s>' "$@"; printf '\\n'; }
source "$1"
shift
cmd_startgate "$@"
"""


def _ctl(mode: str, *args: str) -> subprocess.CompletedProcess:
    library = Path(__file__).resolve().parents[1] / "lib" / "sh" / "report.sh"
    return subprocess.run(
        ["bash", "-c", _STUBS, "stubs", str(library), *args],
        capture_output=True, text=True, env={**os.environ, "MODE": mode}, check=False,
    )  # fmt: skip


def _action(done: subprocess.CompletedProcess) -> str | None:
    found = re.search(r"<startgate-unreplayed> <--action> <(\w+)>", done.stdout)
    return found[1] if found else None


OPEN = ("--reason=r", f"--requested-by={ADMIN}", f"--confirmed-by={SECOND_ADMIN}")


@pytest.mark.parametrize(
    "args, action",
    [
        (("open", "--unreplayed"), "list"),
        (("open", "--unreplayed", f"--checked={'a' * 16}", *OPEN), "open"),
        (("acknowledge", "--unreplayed", "--reason=r", f"--by={ADMIN}"), "settle"),
        (("acknowledge", "--reason=r", f"--by={ADMIN}"), "acknowledge"),
    ],
)
def test_the_commands_of_a_distributed_installation(args, action):
    done = _ctl("distributed", *args)
    assert done.returncode == 0, done.stderr
    assert _action(done) == action
    # The rows written on the node are delivered at once; `list` writes none.
    assert ("<audit-deliver>" in done.stdout) == (action != "list")


@pytest.mark.parametrize(
    "args",
    [
        ("open", "--unreplayed", *OPEN),
        ("open", "--unreplayed", f"--checked={'a' * 16}"),
        ("open", "--unreplayed", "--unverified"),
        ("open", "--unverified", f"--checked={'a' * 16}", *OPEN),
        ("open", "--unverified", *OPEN),
    ],
)
def test_nothing_else_reaches_the_command_of_a_distributed_installation(args):
    done = _ctl("distributed", *args)
    assert done.returncode == 2
    assert done.stdout == ""


@pytest.mark.parametrize(
    "args, command",
    [
        (("open", "--unverified", *OPEN), "startgate-open"),
        (("acknowledge", "--reason=r", f"--by={ADMIN}"), "startgate-acknowledge"),
    ],
)
def test_one_host_keeps_its_commands(args, command):
    done = _ctl("single", *args)
    assert done.returncode == 0, done.stderr
    assert f"<{command}>" in done.stdout and "startgate-unreplayed" not in done.stdout


# ─────────────────────────────────────────────────────────────────────────
# what is checked by hand, and doctor
# ─────────────────────────────────────────────────────────────────────────


def test_the_checks_name_sessions_keys_and_persons():
    jobs = [
        {"kind": "chat_sessions_reset", "sub": None, "key_id": None},
        {"kind": "key_revoke", "sub": None, "key_id": "k-7f3a"},
        {"kind": "erase_subject", "sub": PERSON, "key_id": None},
    ]
    text = "\n".join(
        startgate_unreplayed.manual_checks(
            jobs,
            node_of=lambda service: "b",
            profiles=PROFILES,
            project="papaia",
            revoked_ids=["k-7f3a", "k-older"],
            erasures=[("2026-12-01", "DSR-1")],
        )
    )
    assert "db.sessions.deleteMany" in text and "countDocuments" in text
    assert "k-7f3a (open job)" in text and "k-older (controller's journal)" in text
    assert f"Account {PERSON}" in text and "DSR-1" in text
    for collection, _, _ in rp.CHAT_OBJECTS:
        assert f'"{collection}"' in text


def test_an_unreadable_gateway_journal_is_said():
    text = "\n".join(
        startgate_unreplayed.manual_checks(
            [], node_of=lambda s: "a", profiles={"litellm"}, project="papaia",
            revoked_ids=None, erasures=[],
        )
    )  # fmt: skip
    assert "cannot be read" in text


def test_the_erase_script_is_one_line_for_eval():
    """mongosh reads piped input line by line, so the printed command passes one
    expression; the accounts are deleted after their data."""
    script = startgate_unreplayed.chat_erase_script(PERSON)
    assert "\n" not in script and "'" not in script
    assert script.startswith("(() => {") and script.endswith("})()")
    assert script.index("if (!u.length)") < script.index("deleteMany")
    assert script.index('"sessions"') < script.index("db.users.deleteMany")


def test_the_erase_script_takes_an_account_id_only():
    with pytest.raises(startgate.StartgateError):
        startgate_unreplayed.chat_erase_script('x"}); db.dropDatabase(); //')


@pytest.mark.parametrize(
    "unreplayed, expected",
    [
        ({"records": 1, "jobs": {"erase_subject": 2}, "requested_by": ADMIN,
          "confirmed_by": SECOND_ADMIN, "at": NOW}, (doctor.WARN, "UNREPLAYED")),
        ({"unreadable": True}, (doctor.FAIL, "UNREPLAYED-UNREADABLE")),
    ],
)  # fmt: skip
def test_doctor_names_it_until_it_is_settled(monkeypatch, unreplayed, expected):
    report = {"status": "open", "correlation_id": ADMIN, "failed": [], "credential_replay": [],
              "role_replay": [], "revoked_actors": [], "unreplayed": unreplayed}  # fmt: skip
    result, message = startgate.doctor_result(report)
    assert result == expected[0]
    assert f"CORE-STARTGATE-{expected[1]}" in message


class Node:
    def __init__(self, answer: subprocess.CompletedProcess) -> None:
        self.answer = answer
        self.calls: list[tuple] = []

    def run(self, args, **kwargs):
        self.calls.append((args, kwargs))
        return self.answer


def test_the_controller_refuses_where_every_backend_is_in_reach(tmp_path, capsys):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,lifecycle,librechat\n")
    code = startgate_unreplayed.main(tmp_path, tmp_path, action="open")
    assert code == 2
    assert "reaches every backend" in capsys.readouterr().err


def test_the_controller_lists_the_jobs_with_the_checks(tmp_path, monkeypatch, capsys):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,lifecycle,librechat\n")
    topo = _topology(keycloak="b", lifecycle="b")
    answer = {"status": "replay_failed", "failed": ["core-chat"], "project": "papaia",
              "jobs": Service().jobs, "code": "a" * 16, "waiting": []}  # fmt: skip
    node = Node(subprocess.CompletedProcess([], 0, json.dumps(answer) + "\n", ""))
    monkeypatch.setattr(topology, "load_config", lambda config_dir: topo)
    monkeypatch.setattr(
        cluster, "load", lambda *a, **k: types.SimpleNamespace(executor=lambda name: node)
    )

    assert startgate_unreplayed.main(tmp_path, tmp_path, action="list") == 0
    out = capsys.readouterr().out
    assert f"--checked={'a' * 16}" in out and "db.sessions.deleteMany" in out
    ((args, kwargs),) = node.calls
    assert args == ["startgate"] and json.loads(kwargs["stdin"]) == {"action": "list"}


def test_the_controller_fixes_nothing_that_can_run(tmp_path, monkeypatch, capsys):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,lifecycle,librechat,litellm\n")
    topo = _topology(librechat="b")
    jobs = [{"kind": "key_revoke", "sub": None, "key_id": "k-1", "service": "model-gateway"}]
    answer = {"status": "replay_failed", "failed": ["model-gateway"], "project": "papaia",
              "jobs": jobs, "code": "a" * 16, "waiting": []}  # fmt: skip
    node = Node(subprocess.CompletedProcess([], 0, json.dumps(answer) + "\n", ""))
    monkeypatch.setattr(topology, "load_config", lambda config_dir: topo)
    monkeypatch.setattr(
        cluster, "load", lambda *a, **k: types.SimpleNamespace(executor=lambda name: node)
    )

    assert startgate_unreplayed.main(tmp_path, tmp_path, action="list") == 2
    assert "key_revoke can run" in capsys.readouterr().out


# ─────────────────────────────────────────────────────────────────────────
# doctor on the controller
# ─────────────────────────────────────────────────────────────────────────


def _controller_report(status: str, node: str, answer: dict | None) -> doctor.DoctorReport:
    report = doctor.DoctorReport(
        "2026-10-30T12:00:00Z", "1.16.0",
        [doctor.CheckResult("startgate", status, "from the controller", {})],
    )  # fmt: skip
    found = types.SimpleNamespace(
        topology=_topology(keycloak=node, lifecycle=node), active={"keycloak", "lifecycle"}
    )
    asked: dict[str, dict | None] = {}
    cluster._startgate_of_node(
        found, report, asked, {node: "timed out"}, lambda name: asked.update({name: answer})
    )
    return report


def _node_answer(status: str) -> dict:
    check = {"name": "startgate", "status": status, "summary": "CORE-STARTGATE-X", "details": {}}
    return {"doctor": {"checks": [check]}}


@pytest.mark.parametrize("status", [doctor.PASS, doctor.WARN, doctor.FAIL])
def test_the_controller_shows_the_gate_of_the_node_that_runs_it(status):
    (check,) = _controller_report(doctor.SKIP, "b", _node_answer(status)).checks
    assert (check.status, check.summary) == (status, "node b: CORE-STARTGATE-X")


def test_an_unreachable_node_is_not_a_passed_gate():
    (check,) = _controller_report(doctor.SKIP, "b", None).checks
    assert check.status == doctor.FAIL and "unreachable" in check.summary


@pytest.mark.parametrize("status, node", [(doctor.FAIL, "b"), (doctor.SKIP, "a")])
def test_the_result_of_the_controller_stays(status, node):
    (check,) = _controller_report(status, node, _node_answer(doctor.PASS)).checks
    assert (check.status, check.summary) == (status, "from the controller")


# ─────────────────────────────────────────────────────────────────────────
# long comparisons, restarts, jobs that run after all
# ─────────────────────────────────────────────────────────────────────────


class SlowReplay(PartReplay):
    """papaia-replay whose failing jobs take longer than the time between comparisons."""

    def __init__(self, stack) -> None:
        super().__init__()
        self.stack = stack
        self.calls = 0

    def run(self, kind: str, correlation: str, *, sub=None, key_id=None) -> dict:
        self.calls += 1
        self.stack.clock.now += 90
        return super().run(kind, correlation, sub=sub, key_id=key_id)


def test_a_long_comparison_leaves_its_result_in_view(stack, tmp_path, monkeypatch, capsys):
    replay = SlowReplay(stack)
    _behind(stack, tmp_path, replay)
    calls = replay.calls
    assert calls

    stack.clock.now += 1
    stack.service.step()

    assert replay.calls == calls
    code, answer = _run(stack, monkeypatch, capsys, {"action": "list"})
    assert (code, answer["status"]) == (0, "replay_failed")
    assert answer["jobs"] and answer["code"]

    # A minute after it ended, the next one is due.
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    assert replay.calls > calls


def test_a_request_during_a_comparison_says_so(stack, tmp_path):
    _behind(stack, tmp_path)
    request = _open_request(stack)
    with stack.gate.store.locked():
        state = stack.gate.store.load()
        state["status"] = "behind"
        stack.gate.store.save(state)

    with pytest.raises(lc.OverrideDenied, match="a comparison is running"):
        _record(stack, request)


def test_the_code_holds_through_comparisons_and_not_past_a_start(stack, tmp_path, monkeypatch,
                                                                 capsys):  # fmt: skip
    gate = _behind(stack, tmp_path)
    first = _run(stack, monkeypatch, capsys, {"action": "list"})[1]["code"]

    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()
    assert _run(stack, monkeypatch, capsys, {"action": "list"})[1]["code"] == first

    stale = _open_request(stack, checked=first)
    gate.begin()
    stack.clock.now += lc.GATE_CHECK_SECONDS
    stack.service.step()

    assert _run(stack, monkeypatch, capsys, {"action": "list"})[1]["code"] != first
    with pytest.raises(lc.OverrideDenied, match="restarted since"):
        _record(stack, stale)


@pytest.mark.parametrize("still_failing", [(), ("chat_sessions_reset",)])
def test_only_the_jobs_that_fail_again_are_taken_over(stack, tmp_path, still_failing):
    replay = PartReplay()
    _behind(stack, tmp_path, replay)
    request = _open_request(stack)
    replay.failing = set(still_failing)

    assert _apply(stack, request) == "applied"

    assert not _closed(stack)
    records = lc.read_unreplayed(stack.key_dir)["records"]
    assert [j["kind"] for r in records for j in r["jobs"]] == list(still_failing)
    last = _ops(stack.out, "startgate_override")[-1]
    if still_failing:
        assert last["result"] == "allowed"
    else:
        assert last["error_code"] == "not_needed"


@pytest.mark.parametrize("taken", [[], [{"kind": "chat_sessions_reset", "sub": None,
                                         "key_id": None, "service": "core-chat"}]])  # fmt: skip
def test_the_rows_name_only_what_was_taken_over(tmp_path, capsys, taken):
    code, rows = _open(tmp_path, Realm(), Service(taken=taken))

    assert code == 0
    skipped = [r["object_ref"]["id"] for r in rows
               if r["operation"] == "startgate.startgate_override_not_replayed"]  # fmt: skip
    assert skipped == [j["kind"] for j in taken]
    (done,) = [r for r in rows if r["operation"] == "startgate.startgate_override"]
    assert done["detail"]["count"] == len(taken)
    assert ("none was taken over" in capsys.readouterr().out) is not bool(taken)


@pytest.mark.parametrize("plain", [ADMIN, SECOND_ADMIN])
def test_both_persons_need_papaia_admin(tmp_path, plain):
    service = Service()
    code, rows = _open(tmp_path, Realm(plain=[plain]), service)

    assert code == 2
    assert not any("--action=open" in call for call in service.args)
    assert rows[-1]["result"] == "denied" and rows[-1]["object_ref"]["id"] == plain


def test_settling_needs_papaia_admin(tmp_path):
    service = Service()
    path = tmp_path / "outbox" / "papaia-ctl.jsonl"
    path.parent.mkdir()
    with rs.AuditLog(path, rs.new_correlation_id(), writer=startgate.WRITER) as audit:
        code = startgate_unreplayed.settle(
            Realm(plain=[ADMIN]).call, service, audit, reason="checked", by=ADMIN, now=NOW
        )

    assert code == 2 and service.args == []


def test_the_command_refuses_while_a_comparison_runs(tmp_path, capsys):
    service = Service(jobs=[], status="behind")
    code, _rows = _open(tmp_path, Realm(), service)

    assert code == 2
    assert "a comparison is running" in capsys.readouterr().err
    assert not any("--action=open" in call for call in service.args)

"""`papaia-ctl person export|erase` for the core services without a module contract
(security 1.14 no. 2, 2a; RE-64, RE-100): the chat by `sub`, the model gateway's usage
rows by `sub`, mail or chat account, the identity provider's account and sessions through
`svc-papaia-lifecycle`. The order of an erasure (sessions ended first, the account deleted
last, `partial` with the account kept disabled when a step fails), the journal entries
`core-chat` and `model-gateway`, and the reconciliation after it (GV-30 for the core
services, by `sub`, chat account and mail).

The three backends are simulated by FakeCore, which answers as the real paths do; the
real paths are tested against their command lines (the chat database, the gateway's
management API) and against an in-memory Keycloak (papaia-lifecycle's `person`)."""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import doctor, lifecycle_account, model_gateway, model_usage, person, person_core
from lib import person_chat_ids as chat_ids
from lib import person_request as pr
from lib import realm_sync as rs
from tests import test_person as tp
from tests.test_audit_read import signer as signer  # noqa: F401 - the shared fixture
from tests.test_lifecycle import FakeKeycloak, lc
from tests.test_person import ANNA, BEN, REPO, SUBMISSION, Modules, _gate, _open_archive

MAIL = "anna.berger@example.org"
CHAT_ID = "65a1b2c3d4e5f60718293a4b"
CONTENT = "Gehaltsverhandlung am Freitag, vertraulich"
PROFILES = "librechat,litellm,keycloak,lifecycle,audit"


@pytest.fixture()
def install(tmp_path):
    """The installation of test_person (two modules with the person actions, one without)
    with chat, model gateway and identity provider switched on."""
    return tp.make_install(tmp_path, PROFILES)


@pytest.fixture()
def desk(install, signer):  # noqa: F811
    return tp.make_desk(install, signer)


class FakeCore:
    """Chat database, gateway and identity provider of one installation, answering as the
    core paths do. `fail` makes one (service, operation) fail like an unreachable backend."""

    def __init__(self, *, account: bool = False) -> None:
        self.chat_accounts = {CHAT_ID: {"openidId": ANNA, "email": MAIL}}
        self.chat: dict[str, list[dict]] = {
            "conversations": [
                {"conversationId": f"c{i}", "user": CHAT_ID, "title": f"{CONTENT} {i}"}
                for i in range(3)
            ],
            "messages": [{"messageId": f"m{i}", "user": CHAT_ID, "text": CONTENT}
                         for i in range(5)],
            "presets": [{"presetId": "p1", "user": CHAT_ID}],
        }
        # End users of the gateway with their spend: the sub, the chat account, the mail.
        self.usage = {ANNA: 0.25, CHAT_ID: 1.5, MAIL: 0.125, "someone-else": 9.0}
        self.accounts = {ANNA: {"email": MAIL, "enabled": True}} if account else {}
        # The person's own collection in the search server and her grants (profile rag).
        self.documents = [{"document_id": "d1", "title": "Notiz", "text": CONTENT}]
        self.grants = [{"collection": "projekte", "access": "read"}]
        self.fail: set[tuple[str, str]] = set()
        # The path does its work and its answer does not arrive.
        self.lose: set[tuple[str, str]] = set()
        self.calls: list[tuple[str, str, dict]] = []

    def _mine(self, accounts: list[str]) -> dict[str, list[dict]]:
        return {name: [d for d in docs if d["user"] in accounts]
                for name, docs in self.chat.items()}

    def call(self, service: str, operation: str, request: dict) -> dict:
        self.calls.append((service, operation, {k: list(v) if isinstance(v, list) else v
                                                for k, v in request.items()}))
        if (service, operation) in self.fail:
            raise person_core.CoreError("backend_failed")
        answer = self._answer(service, operation, request)
        if (service, operation) in self.lose:
            raise person_core.CoreError("backend_failed")
        return answer

    def _answer(self, service: str, operation: str, request: dict) -> dict:
        if service == person_core.CHAT:
            accounts = sorted(i for i, a in self.chat_accounts.items()
                              if a["openidId"] == request["sub"])
            mails = sorted({self.chat_accounts[i]["email"] for i in accounts})
            if operation == "lookup":
                return {"accounts": accounts, "mails": mails}
            refs = sorted(set(accounts) | set(request["accounts"]))
            if operation == "export":
                return {"accounts": accounts, "mails": mails,
                        "data": {"accounts": [{"email": m} for m in mails],
                                 **self._mine(refs)}}
            if operation == "erase":
                counts = {}
                for name, docs in self.chat.items():
                    keep = [d for d in docs if d["user"] not in refs]
                    counts[f"chat_{name}"] = len(docs) - len(keep)
                    self.chat[name] = keep
                for i in accounts:
                    del self.chat_accounts[i]
                counts["chat_accounts"] = len(accounts)
                return {"accounts": accounts, "mails": mails, "counts": counts}
            left = set(request["accounts"]) | set(accounts)
            counts = {f"chat_{n}": len(d) for n, d in self._mine(sorted(left)).items()}
            counts["chat_accounts"] = len(accounts) + sum(
                1 for a in self.chat_accounts.values() if a["email"] in request["mails"])
            return {"counts": counts}
        if service == person_core.GATEWAY:
            found = [i for i in request["ids"] if i in self.usage]
            if operation == "export":
                return {"data": {"end_users": [{"end_user_id": i, "spend": self.usage[i]}
                                               for i in found]}}
            if operation == "erase":
                for i in found:
                    del self.usage[i]
            return {"counts": {"gateway_end_users": len(found)}}
        if service == person_core.KNOWLEDGE:
            if operation == "export":
                return {"data": {"collection": "personal-x", "exists": bool(self.documents),
                                 "documents": list(self.documents),
                                 "grants": list(self.grants)}}
            counts = {"personal_points": len(self.documents),
                      "personal_grants": len(self.grants)}
            if operation == "erase":
                counts["personal_collection"] = int(bool(self.documents))
                self.documents, self.grants = [], []
            return {"counts": counts}
        account = self.accounts.get(request["sub"])
        if operation == "export":
            return {"found": account is not None,
                    "mails": [account["email"]] if account else [],
                    "data": {"account": dict(account) if account else None}}
        if operation == "revoke":
            if account is None:
                return {"found": False, "mails": [], "counts": {}}
            account["enabled"] = False
            return {"found": True, "mails": [account["email"]],
                    "counts": {"accounts_disabled": 1, "sessions_ended": 1}}
        if operation == "delete":
            gone = self.accounts.pop(request["sub"], None)
            return {"counts": {"identity_accounts": 0 if gone is None else 1}}
        return {"counts": {"identity_accounts": int(account is not None)}}


def _run(install, desk, operation: str, core: FakeCore, *, sub: str = ANNA, **kw):
    request = tp._confirmed(install, desk, operation, sub=sub, **kw)
    report = person.run(install["config"], REPO, request=request, gate=_gate(desk),
                        runner=Modules(install), core=core)
    return report, request


def _journal(install, source: str) -> list[dict]:
    path = install["backup"] / "erasure-journal" / f"{source}.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


# ─────────────────────────────────────────────────────────────────────────
# the case of the ticket: a person without an account, three chat conversations and
# usage rows at the gateway
# ─────────────────────────────────────────────────────────────────────────


def test_export_of_a_person_without_account_contains_chat_and_gateway_usage(install, desk):
    core = FakeCore()
    report, request = _run(install, desk, "export", core)

    assert report.ok
    rows = {(r.module, r.entry): r for r in report.rows}
    for row in (("core:chat", "librechat"), ("core:model-gateway", "litellm"),
                ("core:identity", "keycloak")):
        assert rows[row].included, row
    # The chat's uploaded file contents and its search index are named, not hidden.
    assert not rows[("core:chat", "librechat-files")].included
    assert rows[("core:chat", "librechat-files")].reason

    archive = _open_archive(report.archive, desk.passphrases[request])
    chat = json.loads(archive.read("core-chat.json"))
    assert len(chat["data"]["conversations"]) == 3
    assert chat["data"]["conversations"][0]["title"].startswith(CONTENT)
    usage = json.loads(archive.read("model-gateway.json"))["data"]["end_users"]
    # Found by the sub, by the chat account and by the mail the chat account carries.
    assert {u["end_user_id"] for u in usage} == {ANNA, CHAT_ID, MAIL}
    assert "someone-else" not in json.dumps(usage)
    identity = json.loads(archive.read("identity.json"))
    assert identity["found"] is False
    index = json.loads(archive.read("index.json"))
    states = {m["module"]: m["status"] for m in index["modules"]}
    assert states["core-chat"] == states["model-gateway"] == states["identity"] == "ok"
    # The gateway was asked with the ids the chat step found.
    asked = next(r for s, o, r in core.calls if s == person_core.GATEWAY)
    assert set(asked["ids"]) == {ANNA, CHAT_ID, MAIL}


def test_erase_removes_chat_and_usage_and_the_reconciliation_finds_nothing_it_checks(
    install, desk
):
    core = FakeCore()
    report, request = _run(install, desk, "erase", core)

    assert report.state == "done", person.render(report)
    assert core.chat_accounts == {}
    assert all(not docs for docs in core.chat.values())
    assert set(core.usage) == {"someone-else"}
    assert report.findings == []
    text = person.render(report)
    # Nothing is left in the places it asked; it does not claim more than that.
    assert "reconciliation: nothing of the person left in the places checked" in text
    assert "nothing of the person left in the core services" not in text
    proof = {(p["module"], p["category"]): p for p in report.proof}
    assert proof[("core-chat", "chat_conversations")]["deleted"] == 3
    assert proof[("core-chat", "chat_messages")]["deleted"] == 5
    assert proof[("model-gateway", "gateway_end_users")]["deleted"] == 3
    # One journal entry per core service, naming the person by HMAC only.
    ref = hmac.new(install["key"], ANNA.encode(), hashlib.sha256).hexdigest()
    for source in ("core-chat", "model-gateway"):
        lines = _journal(install, source)
        assert [(e["kind"], e["subject_ref"]) for e in lines] == [("erase_subject", ref)]
        assert ANNA not in json.dumps(lines)
        assert proof[(source, "chat_conversations" if source == "core-chat"
                      else "gateway_end_users")]["journal"] == "at_target"
    assert pr.get(_gate(desk), request)["state"] == "done"


def test_a_failing_gateway_leaves_the_request_partial(install, desk):
    core = FakeCore()
    core.fail.add((person_core.GATEWAY, "erase"))
    report, request = _run(install, desk, "erase", core)

    assert report.state == "partial"
    assert pr.get(_gate(desk), request)["state"] == "partial"
    assert report.modules["model-gateway"] == "failed"
    # The chat went; the reconciliation names what the gateway still holds.
    assert core.chat_accounts == {}
    assert {f["place"] for f in report.findings} == {"model-gateway/gateway_end_users"}
    assert report.findings[0]["count"] == 3
    assert _journal(install, "model-gateway") == []
    errors = [r for r in tp._rows(install["config"]) if r["catalog_id"] == "core.model-gateway"]
    assert [(r["operation"], r["result"], r["error_code"]) for r in errors][0] == (
        "person.erase", "error", "backend_failed")


# ─────────────────────────────────────────────────────────────────────────
# what the core paths do not reach: the gateway's usage rows (MN-17 found that the
# gateway's erase removes only the end-user record) and the container logs
# ─────────────────────────────────────────────────────────────────────────

USAGE = ("core:model-gateway", "litellm-usage")
LOGS = (("core:chat", "librechat-logs"), ("core:model-gateway", "litellm-logs"))


@pytest.mark.parametrize("operation", ["export", "erase"])
def test_the_gateway_usage_rows_and_the_logs_are_named_not_included_with_retention(
    install, desk, operation
):
    report, _ = _run(install, desk, operation, FakeCore())
    rows = {(r.module, r.entry): r for r in report.rows}
    usage = rows[USAGE]
    assert not usage.included
    for word in ("LiteLLM_SpendLogs", "LiteLLM_DailyEndUserSpend", "chat account id",
                 "MN-17", "retention"):
        assert word in usage.reason, word
    if operation == "erase":
        assert usage.reason.startswith("not erased")
    for row in LOGS:
        assert not rows[row].included, row
        for word in ("10 MiB", "retention", "GV-24"):
            assert word in rows[row].reason, (row, word)
    text = person.render(report)
    assert "not included  core:model-gateway (litellm-usage): " in text


def test_the_export_archive_names_the_usage_rows_as_not_connected(install, desk):
    report, request = _run(install, desk, "export", FakeCore())
    archive = _open_archive(report.archive, desk.passphrases[request])
    index = json.loads(archive.read("index.json"))
    named = {(r["module"], r["entry"]) for r in index["not_connected"]}
    assert USAGE in named and set(LOGS) <= named


def test_the_erasure_proof_and_the_reconciliation_do_not_claim_the_usage_rows(install, desk):
    report, _ = _run(install, desk, "erase", FakeCore())
    proof = {(p["module"], p["category"]): p for p in report.proof}
    usage = proof[("model-gateway", "usage_rows")]
    assert usage["state"] == "not_erased"
    assert "LiteLLM_SpendLogs" in usage["reason"]
    text = person.render(report)
    assert "not erased    model-gateway/usage_rows: " in text
    # The reconciliation names every place it did not ask.
    assert "not checked   core:model-gateway (litellm-usage)" in text
    for module, entry in LOGS:
        assert f"not checked   {module} ({entry})" in text
    assert "nothing of the person left in the core services" not in text


def _profiles(install, profiles: str) -> None:
    env = install["config"] / ".env"
    env.write_text(env.read_text().replace(PROFILES, profiles))
    key = install["config"] / model_usage.PSEUDONYM_KEY_FILE
    key.parent.mkdir(parents=True, exist_ok=True)
    key.write_text("0" * 64 + "\n")


class UsageCore(FakeCore):
    """A gateway with the request log of agentgateway, which holds no row of the person."""

    def call(self, service: str, operation: str, request: dict) -> dict:
        doc = super().call(service, operation, request)
        if service == person_core.GATEWAY and operation != "export":
            doc["counts"]["gateway_usage_rows"] = 0
        return doc


@pytest.mark.parametrize("chat,before", [("librechat,", True), ("", True), ("", False)])
def test_without_the_chat_a_count_of_nothing_does_not_claim_the_request_log(
    install, desk, chat, before
):
    _profiles(install, f"{chat}litellm,agentgateway,keycloak,lifecycle,audit")
    if before:
        # `render` while the chat ran beside the request log.
        env = install["config"] / ".env"
        now = env.read_text()
        env.write_text(now.replace(f"{chat}litellm", "librechat,litellm"))
        model_usage.ensure_ledger_dir(install["config"])
        env.write_text(now)
    report, _ = _run(install, desk, "erase", UsageCore())
    gap_named = not chat and before
    rows = {(r.module, r.entry) for r in report.rows if not r.included}
    proof = {(p["module"], p["category"]): p for p in report.proof}
    gap = ("model-gateway", "usage_rows_of_chat_ids")
    assert proof[("model-gateway", "gateway_usage_rows")]["deleted"] == 0
    assert (("core:model-gateway", "agentgateway-chat-ids") in rows) is gap_named
    assert (gap in proof) is gap_named
    if gap_named:
        assert proof[gap]["state"] == "not_erased"
        assert "chat account ids" in proof[gap]["reason"]
        assert "not erased    model-gateway/usage_rows_of_chat_ids: " in person.render(report)


@pytest.mark.parametrize("litellm,erase", [("litellm,", "the erasure notes the pseudonyms"),
                                           ("", "nothing is noted")])
def test_the_request_log_of_a_profile_that_is_off_is_named(install, litellm, erase):
    _profiles(install, f"librechat,{litellm}keycloak,lifecycle,audit")
    _, core = person.collect(install["config"], REPO)
    [(_, _, export_reason, erase_reason, path)] = [
        row for row in core if row[1] == "agentgateway"]
    assert path is None and erase in erase_reason
    assert "notes" not in export_reason


# ─────────────────────────────────────────────────────────────────────────
# order: sessions first, the account last, kept disabled when a step fails
# ─────────────────────────────────────────────────────────────────────────


def test_erase_ends_the_sessions_first_and_deletes_the_account_last(install, desk):
    core = FakeCore(account=True)
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "done", person.render(report)
    order = [(s, o) for s, o, _ in core.calls]
    assert order[0] == (person_core.IDENTITY, "revoke")
    erase_at = order.index((person_core.CHAT, "erase"))
    assert order.index((person_core.GATEWAY, "erase")) > erase_at
    delete_at = order.index((person_core.IDENTITY, "delete"))
    assert delete_at > order.index((person_core.GATEWAY, "erase"))
    assert all(o == "check" for _, o in order[delete_at + 1:])
    assert core.accounts == {}


def test_a_failing_step_keeps_the_account_disabled_not_deleted(install, desk):
    core = FakeCore(account=True)
    core.fail.add((person_core.CHAT, "erase"))
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "partial"
    assert core.accounts[ANNA]["enabled"] is False
    assert (person_core.IDENTITY, "delete") not in [(s, o) for s, o, _ in core.calls]
    held = {(p["module"], p["category"]): p["state"] for p in report.proof}
    assert held[("identity", "account")] == "held"
    assert "disabled, not deleted" in person.render(report)
    # The gateway still ran: a failure of one service does not stop the others.
    assert (person_core.GATEWAY, "erase") in [(s, o) for s, o, _ in core.calls]


def test_a_failed_revoke_erases_nothing(install, desk):
    core = FakeCore(account=True)
    core.fail.add((person_core.IDENTITY, "revoke"))
    modules = Modules(install)
    request = tp._confirmed(install, desk, "erase")
    report = person.run(install["config"], REPO, request=request, gate=_gate(desk),
                        runner=modules, core=core)
    assert report.state == "partial"
    # The account may still be enabled: nothing is erased that she could fill again.
    assert [(s, o) for s, o, _ in core.calls] == [(person_core.IDENTITY, "revoke")]
    assert [s.action for s in modules.steps] == []
    assert len(core.chat["conversations"]) == 3
    # Not "held": the account may still be enabled, and it is not deleted either.
    proof = {(p["module"], p["category"]): p["state"] for p in report.proof}
    assert proof[("identity", "account")] == "failed"
    assert report.modules["identity"] == "failed"
    assert "disabled, not deleted" not in person.render(report)
    assert "the account could not be disabled: nothing was erased" in person.render(report)


def test_without_the_lifecycle_profile_the_erasure_says_the_account_was_not_disabled(
    install, desk
):
    env = install["config"] / ".env"
    env.write_text(env.read_text().replace(PROFILES, "librechat,litellm,keycloak,audit"))
    report, _ = _run(install, desk, "erase", FakeCore(account=True))
    assert "the account was not disabled before the erasure" in person.render(report)


def test_without_an_identity_provider_nothing_is_said_about_disabling(install, desk):
    env = install["config"] / ".env"
    env.write_text(env.read_text().replace(PROFILES, "librechat,litellm,audit"))
    report, _ = _run(install, desk, "erase", FakeCore())
    assert "not disabled" not in person.render(report)


def test_a_failed_transfer_erases_nothing_in_the_core_either(install, desk):
    core = FakeCore(account=True)
    modules = Modules(install)
    modules.fail.add(("tasks", person.TRANSFER))
    request = tp._confirmed(install, desk, "erase", transfer_to=BEN)
    report = person.run(install["config"], REPO, request=request, gate=_gate(desk),
                        runner=modules, core=core)
    assert report.state == "partial"
    assert [(s, o) for s, o, _ in core.calls] == [(person_core.IDENTITY, "revoke")]
    assert core.accounts[ANNA]["enabled"] is False


# ─────────────────────────────────────────────────────────────────────────
# audit: every call one row with the request id, counts only
# ─────────────────────────────────────────────────────────────────────────


def test_every_core_call_is_one_audit_row_with_counts_and_no_content(install, desk):
    core = FakeCore(account=True)
    _, request = _run(install, desk, "erase", core)

    rows = tp._rows(install["config"])
    assert {r["correlation_id"] for r in rows} == {request}
    for row in rows:
        assert list(SUBMISSION.iter_errors(row)) == [], row
    chat = [r for r in rows if r["catalog_id"] == "core.chat" and r["operation"] == "person.erase"]
    # One row per collection of the chat, with its count.
    by_object = {r["detail"]["objects"][0]: r["detail"]["count"] for r in chat}
    assert by_object["chat_conversations"] == 3 and by_object["chat_messages"] == 5
    identity = [r["operation"] for r in rows if r["catalog_id"] == "core.identity"]
    assert identity[0] == "person.identity_revoke" and "person.identity_delete" in identity
    assert any(r["operation"] == "person.reconcile" for r in rows)
    text = rs.audit_path(install["config"]).read_text(encoding="utf-8")
    assert CONTENT not in text and MAIL not in text


def test_a_core_answer_outside_its_shape_is_a_failed_service(install, desk):
    class Odd(FakeCore):
        def call(self, service, operation, request):
            answer = super().call(service, operation, request)
            if service == person_core.CHAT and operation == "erase":
                answer["counts"]["chat_messages"] = -1
            return answer

    report, _ = _run(install, desk, "erase", Odd())
    assert report.state == "partial"
    assert report.modules["core-chat"] == "failed"
    assert _journal(install, "core-chat") == []


def test_without_the_lifecycle_profile_the_identity_provider_is_named_not_included(
    install, desk
):
    env = install["config"] / ".env"
    env.write_text(env.read_text().replace(PROFILES, "librechat,litellm,keycloak,audit"))
    core = FakeCore()
    report, _ = _run(install, desk, "export", core)
    rows = {(r.module, r.entry): r for r in report.rows}
    assert not rows[("core:identity", "keycloak")].included
    assert "lifecycle" in rows[("core:identity", "keycloak")].reason
    assert person_core.IDENTITY not in {s for s, _, _ in core.calls}


# ─────────────────────────────────────────────────────────────────────────
# the real paths: chat database, gateway management API, papaia-lifecycle
# ─────────────────────────────────────────────────────────────────────────


class Docker:
    """`docker` as the core paths call it: one container per service, the answer of
    `exec` from `answers` by program."""

    def __init__(self, answers: dict[str, str], code: int = 0) -> None:
        self.answers, self.code = answers, code
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(self, argv, stdin, timeout):
        self.calls.append((list(argv), stdin))
        if argv[1] == "ps":
            service = next(a.split("=", 1)[1] for a in argv if "compose.service=" in a)
            return subprocess.CompletedProcess(argv, 0, f"itk-{service}-1\n", "")
        program = next(p for p in self.answers if p in argv)
        return subprocess.CompletedProcess(argv, self.code, self.answers[program], "")


def _chat_answer(doc: dict) -> str:
    # mongosh echoes the piped script before the result line.
    return "> const req = …\n" + person_core.CHAT_MARKER + json.dumps(doc) + "\n"


def test_the_chat_path_uses_a_login_of_this_run_only_and_drops_it(install):
    docker = Docker({"mongosh": _chat_answer(
        {"accounts": [CHAT_ID], "mails": [MAIL], "counts": {"chat_messages": 5}})})
    core = person_core.DockerCore(install["config"], REPO, runner=docker)

    answer = core.call(person_core.CHAT, "erase", {"sub": ANNA, "mails": [], "accounts": []})

    assert answer["counts"] == {"chat_messages": 5}
    argv, script = docker.calls[-1]
    assert argv[:3] == ["docker", "exec", "-i"] and "mongosh" in argv
    assert not any(ANNA in a for a in argv)
    request = json.loads(script.splitlines()[0].removeprefix("const req = ").rstrip(";"))
    assert request["operation"] == "erase" and request["sub"] == ANNA
    login = request["login"]
    assert login["user"].startswith("papaia-person-") and len(login["password"]) >= 32
    # The login exists only while the script runs: created, then dropped in `finally`.
    assert "createUser" in script and "dropUser" in script and "dropRole" in script
    assert script.index("finally") < script.index("dropUser")
    # Removal is granted only for an erasure; an export may only read.
    assert request["actions"] == ["find", "remove"]
    docker.answers["mongosh"] = _chat_answer({"accounts": [], "mails": [], "data": {}})
    core.call(person_core.CHAT, "export", {"sub": ANNA, "mails": [], "accounts": []})
    exported = json.loads(docker.calls[-1][1].splitlines()[0].removeprefix(
        "const req = ").rstrip(";"))
    assert exported["actions"] == ["find"]
    assert exported["login"]["password"] != login["password"]


@pytest.mark.parametrize("output", ["", "no marker\n", person_core.CHAT_MARKER + "[]\n",
                                    person_core.CHAT_MARKER + '{"counts": {"x": "1"}}\n'])
def test_a_chat_answer_outside_its_shape_is_refused(install, output):
    core = person_core.DockerCore(install["config"], REPO, runner=Docker({"mongosh": output}))
    with pytest.raises(person_core.CoreError):
        core.call(person_core.CHAT, "erase", {"sub": ANNA, "mails": [], "accounts": []})


def test_the_chat_collections_are_those_of_papaia_replay():
    from tests.test_replay import rp

    assert person_core.CHAT_OBJECTS == tuple(
        (coll, field) for coll, field, _ in rp.CHAT_OBJECTS)


def _litellm(statuses: dict[str, tuple[int, dict | None]]):
    """The management API inside the LiteLLM container: answers by path."""
    seen: list[dict] = []

    def run(argv, stdin, timeout):
        if argv[1] == "ps":
            return subprocess.CompletedProcess(argv, 0, "itk-litellm-1\n", "")
        request = json.loads(stdin)
        seen.append(request)
        status, body = statuses.get(request["path"], (404, None))
        return subprocess.CompletedProcess(
            argv, 0, json.dumps({"status": status, "body": json.dumps(body)}) + "\n", "")

    return run, seen


def test_the_gateway_path_reads_only_usage_sums_and_deletes_found_end_users(install):
    info = f"/customer/info?end_user_id={ANNA}"
    runner, seen = _litellm({
        info: (200, {"user_id": ANNA, "spend": 0.25, "metadata": {"prompt": CONTENT}}),
        "/customer/delete": (200, {}),
    })
    core = person_core.DockerCore(install["config"], REPO, runner=runner)

    exported = core.call(person_core.GATEWAY, "export", {"ids": [ANNA, MAIL]})
    assert exported == {"data": {"end_users": [{"end_user_id": ANNA, "spend": 0.25}]}}
    erased = core.call(person_core.GATEWAY, "erase", {"ids": [ANNA, MAIL]})
    assert erased == {"counts": {"gateway_end_users": 1}}
    assert seen[-1] == {"method": "POST", "path": "/customer/delete",
                        "body": {"user_ids": [ANNA]}}
    assert {r["path"].split("?")[0] for r in seen} == {"/customer/info", "/customer/delete"}


def test_a_gateway_error_is_a_failed_step(install):
    runner, _ = _litellm({f"/customer/info?end_user_id={ANNA}": (500, None)})
    core = person_core.DockerCore(install["config"], REPO, runner=runner)
    with pytest.raises(person_core.CoreError):
        core.call(person_core.GATEWAY, "erase", {"ids": [ANNA]})


def test_only_the_usage_routes_are_added_to_the_gateway_management_calls():
    allowed = set(model_gateway._ADMIN_PATHS)
    assert ("GET", "/customer/info?") in allowed and ("POST", "/customer/delete") in allowed
    admin = model_gateway.Admin("c", lambda *a: None)
    with pytest.raises(model_gateway.ModelGatewayError):
        admin.call("GET", "/spend/logs")


def test_the_identity_path_asks_papaia_lifecycle_and_never_a_malformed_id(install):
    answer = json.dumps({"found": True, "mails": [MAIL], "counts": {"sessions_ended": 1}})
    docker = Docker({"python3": answer + "\n"})
    core = person_core.DockerCore(install["config"], REPO, runner=docker)
    assert core.call(person_core.IDENTITY, "revoke", {"sub": ANNA})["mails"] == [MAIL]
    argv, stdin = docker.calls[-1]
    assert "/opt/papaia-lifecycle/lifecycle.py" in argv and "person" in argv
    assert json.loads(stdin) == {"operation": "revoke", "sub": ANNA}
    # A sub the identity provider cannot have names no account there; nothing is asked.
    calls = len(docker.calls)
    assert core.call(person_core.IDENTITY, "revoke", {"sub": "anna@legacy"}) == {
        "found": False, "mails": [], "counts": {}}
    assert len(docker.calls) == calls


# ─────────────────────────────────────────────────────────────────────────
# papaia-lifecycle `person`: svc-papaia-lifecycle exports, revokes, deletes
# ─────────────────────────────────────────────────────────────────────────


class Keycloak(FakeKeycloak):
    def __init__(self) -> None:
        super().__init__()
        self.user_events.append({"time": 1, "type": "LOGIN", "clientId": "librechat",
                                 "userId": ANNA, "ipAddress": "192.0.2.7",
                                 "details": {"code_id": "x"}})

    def call(self, method, path, body=None):
        base = path.partition("?")[0].strip("/").split("/")
        if base[0] == "users" and len(base) == 2 and method == "DELETE":
            self.calls.append((method, path))
            if base[1] not in self.users:
                raise lc.HttpError(self.missing_status)
            del self.users[base[1]]
            # Admin events are stored (the realm sync turns them on): the deletion is one.
            self.event("DELETE", base[1], 10)
            return None
        if base[0] == "users" and len(base) >= 3 and base[2] in (
            "groups", "role-mappings", "federated-identity"
        ):
            self.calls.append((method, path))
            if base[1] not in self.users:
                raise lc.HttpError(self.missing_status)
            return [{"name": "papaia-user", "path": "/papaia-persons", "id": "r1",
                     "identityProvider": "upstream", "userId": "u", "userName": "anna"}]
        if base == ["events"]:
            self.calls.append((method, path))
            return [e for e in self.user_events if f"user={e['userId']}" in path]
        return super().call(method, path, body)


def test_lifecycle_person_exports_the_account_without_secrets():
    kc = Keycloak()
    kc.add_user(ANNA, consents=("librechat",))
    kc.users[ANNA].update(email=MAIL, firstName="Anna", credentials=[{"value": "x"}])

    answer = lc.person_request(kc, {"operation": "export", "sub": ANNA})

    assert answer["found"] is True and answer["mails"] == [MAIL]
    data = answer["data"]
    assert data["account"]["email"] == MAIL and "credentials" not in data["account"]
    assert data["consents"] == [{"clientId": "librechat", "createdDate": 0,
                                 "lastUpdatedDate": 0, "grantedClientScopes": []}]
    assert data["events"] == [{"time": 1, "type": "LOGIN", "clientId": "librechat",
                               "ipAddress": "192.0.2.7"}]
    assert all(m == "GET" for m, _ in kc.calls)


def test_lifecycle_person_revokes_then_deletes():
    kc = Keycloak()
    kc.add_user(ANNA, consents=("flow-engine", "assist-gate"))
    kc.users[ANNA]["email"] = MAIL

    revoked = lc.person_request(kc, {"operation": "revoke", "sub": ANNA})
    assert revoked["counts"] == {"accounts_disabled": 1, "sessions_ended": 1,
                                 "consents_removed": 2}
    assert kc.users[ANNA]["enabled"] is False and kc.consents[ANNA] == []
    assert lc.person_request(kc, {"operation": "check", "sub": ANNA}) == {
        "counts": {"identity_accounts": 1}}
    assert lc.person_request(kc, {"operation": "delete", "sub": ANNA}) == {
        "counts": {"identity_accounts": 1}}
    assert lc.person_request(kc, {"operation": "delete", "sub": ANNA}) == {
        "counts": {"identity_accounts": 0}}
    assert lc.person_request(kc, {"operation": "revoke", "sub": ANNA}) == {
        "found": False, "mails": [], "counts": {}}


def test_lifecycle_person_tells_a_deleted_account_by_its_deletion_under_fine_grained_rights():
    """With fine-grained admin permissions the realm answers 403 for an account that is
    gone, as for one outside papaia-persons (measured: 403 for an unknown id, 200 for a
    member). Only a stored deletion of that very account makes the 403 a `gone`."""
    kc = Keycloak()
    kc.missing_status = 403
    kc.add_user(ANNA)
    assert lc.person_request(kc, {"operation": "check", "sub": ANNA}) == {
        "counts": {"identity_accounts": 1}}
    assert lc.person_request(kc, {"operation": "delete", "sub": ANNA}) == {
        "counts": {"identity_accounts": 1}}
    assert lc.person_request(kc, {"operation": "check", "sub": ANNA}) == {
        "counts": {"identity_accounts": 0}}
    assert lc.person_request(kc, {"operation": "delete", "sub": ANNA}) == {
        "counts": {"identity_accounts": 0}}
    assert lc.person_request(kc, {"operation": "export", "sub": ANNA}) == {
        "found": False, "mails": [], "data": {"account": None}}
    query = next(p for _, p in kc.calls if p.startswith("/admin-events?"))
    assert f"resourcePath=users%2F{ANNA}" in query


@pytest.mark.parametrize("events", [
    [],
    # The deletion of another account, an update of this one, a deletion below it.
    [("DELETE", BEN, None), ("UPDATE", ANNA, None), ("DELETE", ANNA, f"users/{ANNA}/x")],
])
def test_lifecycle_person_never_reads_a_bare_403_as_deleted(events):
    """An account outside papaia-persons, or one deleted before the stored admin events
    reach back: the 403 is a failure, never `0 accounts`."""
    kc = Keycloak()
    kc.missing_status = 403
    for op, uid, path in events:
        kc.event(op, uid, 5, path=path)
    for operation in ("check", "delete", "export", "revoke"):
        with pytest.raises(lc.HttpError):
            lc.person_request(kc, {"operation": operation, "sub": ANNA})
    assert all(m == "GET" for m, _ in kc.calls)


@pytest.mark.parametrize(("later", "gone"), [
    (None, True),
    ("CREATE", False),   # re-created with the same id after the deletion
    ("ACTION", False),   # imported again
    ("UPDATE", False),
])
def test_lifecycle_person_takes_only_the_newest_event_of_the_account_as_its_state(later, gone):
    """A deletion counts only when nothing happened to exactly that account after it."""
    kc = Keycloak()
    kc.missing_status = 403
    kc.event("UPDATE", ANNA, 3)
    kc.event("DELETE", ANNA, 5)
    if later is not None:
        kc.event(later, ANNA, 7)
    request = {"operation": "check", "sub": ANNA}
    if gone:
        assert lc.person_request(kc, request) == {"counts": {"identity_accounts": 0}}
    else:
        with pytest.raises(lc.HttpError):
            lc.person_request(kc, request)


@pytest.mark.parametrize("when", [5, "x"])
def test_lifecycle_person_does_not_answer_gone_on_an_event_it_cannot_order(when):
    kc = Keycloak()
    kc.missing_status = 403
    kc.event("DELETE", ANNA, 5)
    kc.event("CREATE", ANNA, when)  # the same time as the deletion, or no time
    with pytest.raises(lc.HttpError):
        lc.person_request(kc, {"operation": "check", "sub": ANNA})


def test_lifecycle_person_asks_the_newest_events_of_the_account_first():
    kc = Keycloak()
    kc.missing_status = 403
    kc.event("DELETE", ANNA, 1_765_000_000_000)
    assert lc.person_request(kc, {"operation": "check", "sub": ANNA}) == {
        "counts": {"identity_accounts": 0}}
    query = next(p for _, p in kc.calls if p.startswith("/admin-events?"))
    assert "direction=desc" in query and "operationTypes" not in query


def test_lifecycle_person_does_not_answer_gone_when_the_events_cannot_be_read():
    kc = Keycloak()
    kc.missing_status = 403
    kc.events_error = lc.HttpError(403)
    with pytest.raises(lc.HttpError):
        lc.person_request(kc, {"operation": "check", "sub": ANNA})


@pytest.mark.parametrize("request_doc", [
    {"operation": "drop", "sub": ANNA},
    {"operation": "export", "sub": "../users"},
    {"operation": "export", "sub": ANNA, "extra": 1},
    {"operation": "export"},
    [],
])
def test_lifecycle_person_refuses_anything_else(request_doc):
    kc = Keycloak()
    with pytest.raises(lc.LifecycleError):
        lc.person_request(kc, request_doc)
    assert kc.calls == []


def test_the_purpose_of_svc_papaia_lifecycle_names_information_and_erasure():
    purpose = json.loads(lifecycle_account._ATTRIBUTES["papaia.purpose"])
    assert "Löschung" in purpose["de"] and "erasure" in purpose["en"]
    # No further account and no further right: the same client, the realm role
    # view-events and the two scopes on papaia-persons, no manage-users.
    assert lc.CLIENT_ID == lifecycle_account.CLIENT_ID == "svc-papaia-lifecycle"
    assert lifecycle_account.EVENT_ROLES == ("view-events",)
    assert lifecycle_account.GROUP_SCOPES == ("manage-members", "view-members")


# ─────────────────────────────────────────────────────────────────────────
# doctor model_gateway_content
# ─────────────────────────────────────────────────────────────────────────


def _gateway_install(tmp_path: Path, settings: dict, env: str = "") -> Path:
    config = tmp_path / "config"
    (config / "ai" / "litellm").mkdir(parents=True)
    (config / ".env").write_text("COMPOSE_PROFILES=litellm\n", encoding="utf-8")
    (config / "ai" / "litellm" / "config.yaml").write_text(yaml.safe_dump(settings))
    (config / "ai" / "litellm" / ".env").write_text(env, encoding="utf-8")
    return config


SAFE = {
    "general_settings": {"store_prompts_in_spend_logs": False},
    "litellm_settings": {"turn_off_message_logging": True, "redact_user_api_key_info": True},
}


def test_doctor_passes_a_gateway_that_keeps_no_content(tmp_path):
    assert doctor.check_model_gateway_content_file(_gateway_install(tmp_path, SAFE)).status \
        == doctor.PASS


@pytest.mark.parametrize("settings,env", [
    ({**SAFE, "general_settings": {"store_prompts_in_spend_logs": True}}, ""),
    ({**SAFE, "litellm_settings": {"turn_off_message_logging": False,
                                   "redact_user_api_key_info": True}}, ""),
    ({"general_settings": {}, "litellm_settings": {}}, ""),
    ({**SAFE, "litellm_settings": {**SAFE["litellm_settings"], "success_callback": ["s3"]}}, ""),
    (SAFE, "LITELLM_LOG=DEBUG\n"),
])
def test_doctor_fails_a_gateway_that_keeps_request_content(tmp_path, settings, env):
    result = doctor.check_model_gateway_content_file(_gateway_install(tmp_path, settings, env))
    assert result.status == doctor.FAIL
    assert "content" in result.summary


def test_doctor_skips_the_content_check_without_the_gateway(tmp_path):
    config = _gateway_install(tmp_path, SAFE)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak\n", encoding="utf-8")
    assert doctor.check_model_gateway_content_file(config).status == doctor.SKIP
    assert "model_gateway_content" in doctor.CHECK_NAMES


# What mongosh 2 prints for the piped chat script: without a terminal it does not echo the
# input, but writes its prompt for every line read (`admin> `, `... ` while a statement
# continues) in front of the next output, on the same line.
_PROMPTED = (
    "admin> admin> ... ... ... ... ... ... ... ... ... admin> admin> "
    + person_core.CHAT_MARKER + '{"accounts":["%s"],"mails":[],"counts":{"chat_messages":2}}\n'
    "admin> "
) % CHAT_ID
# The same with an echo of the script (a terminal, an older shell).
_ECHOED = (
    "admin> const req = {\"sub\": \"x PAPAIA_PERSON_CHAT {\\\"counts\\\": {}}\"};\n"
    "admin> print('" + person_core.CHAT_MARKER.strip() + " ' + EJSON.stringify(out, "
    "{relaxed: true}));\n"
    + person_core.CHAT_MARKER + '{"accounts":[],"mails":[],"counts":{"chat_messages":0}}\n'
)


@pytest.mark.parametrize(("output", "messages"), [
    (_PROMPTED, 2),
    (_ECHOED, 0),
    (person_core.CHAT_MARKER + '{"accounts":[],"mails":[],"counts":{"chat_messages":4}}\n', 4),
    ("rs0 [direct: primary] admin> " + person_core.CHAT_MARKER
     + '{"accounts":[],"mails":[],"counts":{"chat_messages":1}}\r\n', 1),
])
def test_the_chat_answer_is_found_behind_the_prompts_of_mongosh(install, output, messages):
    """The marker line carries mongosh's prompt (`admin> `): read with `startswith`, every
    request ended `partial` and the account was never deleted."""
    core = person_core.DockerCore(install["config"], REPO, runner=Docker({"mongosh": output}))
    answer = core.call(person_core.CHAT, "erase", {"sub": ANNA, "mails": [], "accounts": []})
    assert answer["counts"]["chat_messages"] == messages


@pytest.mark.parametrize("output", [
    # Two answer lines: which one holds would be a guess.
    person_core.CHAT_MARKER + '{"counts":{}}\n' + "admin> " + person_core.CHAT_MARKER
    + '{"counts":{}}\n',
    # The marker inside other output, not at the start behind prompts.
    'admin> {"note": "' + person_core.CHAT_MARKER + '{\\"counts\\":{}}"}\n',
    "admin> drop login failed " + person_core.CHAT_MARKER + '{"counts":{}}\n',
    # Not one object to the end of the line.
    "admin> " + person_core.CHAT_MARKER + '{"counts":{}} trailing\n',
])
def test_a_chat_answer_that_is_not_one_clear_line_is_refused(install, output):
    core = person_core.DockerCore(install["config"], REPO, runner=Docker({"mongosh": output}))
    with pytest.raises(person_core.CoreError):
        core.call(person_core.CHAT, "erase", {"sub": ANNA, "mails": [], "accounts": []})


# ─────────────────────────────────────────────────────────────────────────
# the RAG system (Fidonis/papaia#866): the person's own collection and her grants are
# exported and erased; documents of shared collections are named, not reached
# ─────────────────────────────────────────────────────────────────────────


def _with_rag(install) -> None:
    env = install["config"] / ".env"
    env.write_text(env.read_text(encoding="utf-8").replace(
        f"COMPOSE_PROFILES={PROFILES}", f"COMPOSE_PROFILES={PROFILES},rag"), encoding="utf-8")
    assert ",rag" in env.read_text(encoding="utf-8")


def test_the_export_holds_the_persons_own_documents_and_names_the_shared_ones(install, desk):
    _with_rag(install)
    report, request = _run(install, desk, "export", FakeCore())

    assert report.state == "done", person.render(report)
    rows = {(r.module, r.entry): r for r in report.rows}
    assert rows[("core:rag", "qdrant-personal")].included
    shared = rows[("core:rag", "qdrant-shared")]
    assert not shared.included and "acl_users" in shared.reason
    archive = _open_archive(report.archive, desk.passphrases[request])
    part = json.loads(archive.read("knowledge-base.json"))
    assert part["data"]["documents"][0]["text"] == CONTENT
    assert part["data"]["grants"] == [{"collection": "projekte", "access": "read"}]


def test_the_erasure_drops_the_own_collection_before_the_account_and_says_it_is_unjournaled(
    install, desk
):
    _with_rag(install)
    core = FakeCore(account=True)
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "done", person.render(report)
    assert core.documents == [] and core.grants == []
    steps = [(s, o) for s, o, _ in core.calls if o != "check"]
    assert steps.index(("knowledge-base", "erase")) < steps.index(("identity", "delete"))
    assert steps.index(("identity", "revoke")) < steps.index(("knowledge-base", "erase"))
    proof = {(p["module"], p["category"]): p for p in report.proof}
    assert proof[("knowledge-base", "personal_points")]["deleted"] == 1
    assert proof[("knowledge-base", "personal_grants")]["journal"] == "off"
    assert "#866" in person.render(report)
    shared = {(r.module, r.entry): r for r in report.rows}[("core:rag", "qdrant-shared")]
    assert shared.reason.startswith("not erased")
    # Without a journal entry the audit rows name neither a kind nor a seq of one.
    rows = tp._rows(install["config"])
    for row in rows:
        assert list(SUBMISSION.iter_errors(row)) == [], row
    erased = [r["detail"] for r in rows
              if r["catalog_id"] == "core.rag" and r["operation"] == "person.erase"]
    assert erased and not any({"kind", "seq"} & set(d) for d in erased)


def test_the_reconciliation_asks_the_search_server_again(install, desk):
    _with_rag(install)
    core = FakeCore(account=True)
    report, _ = _run(install, desk, "erase", core)
    assert ("knowledge-base", "check") in [(s, o) for s, o, _ in core.calls]
    assert report.findings == []


def test_a_failing_search_server_leaves_the_account_disabled(install, desk):
    _with_rag(install)
    core = FakeCore(account=True)
    core.fail.add(("knowledge-base", "erase"))
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "partial"
    assert ANNA in core.accounts and core.accounts[ANNA]["enabled"] is False


def test_documents_left_in_the_search_server_make_the_erasure_partial(install, desk):
    class Keeps(FakeCore):
        def call(self, service, operation, request):
            answer = super().call(service, operation, request)
            if (service, operation) == ("knowledge-base", "erase"):
                self.documents = [{"document_id": "d2", "title": "neu", "text": CONTENT}]
            return answer

    _with_rag(install)
    core = Keeps(account=True)
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "partial"
    assert {"place": "knowledge-base/personal_points", "count": 1} in report.findings
    assert " knowledge-base/personal_points: 1" in person.render(report)


def test_the_knowledge_base_path_runs_the_script_in_the_search_server(install):
    docker = Docker({"python": '{"counts": {"personal_points": 2, "personal_grants": 1}}\n'})
    core = person_core.DockerCore(install["config"], REPO, runner=docker)

    answer = core.call(person_core.KNOWLEDGE, "check", {"sub": ANNA})

    assert answer["counts"] == {"personal_points": 2, "personal_grants": 1}
    argv, stdin = docker.calls[-1]
    assert argv[:3] == ["docker", "exec", "-i"] and argv[3].endswith("qdrant-mcp-1")
    assert argv[4:7] == ["python", "-I", "-c"]
    # The person is named on stdin only, never on the command line.
    assert not any(ANNA in a for a in argv)
    assert json.loads(stdin) == {"operation": "check", "sub": ANNA}


@pytest.mark.parametrize("output", ["", "nothing\n", '{"error": "http", "code": 500}\n', "[]\n"])
def test_a_knowledge_base_answer_outside_its_shape_is_refused(install, output):
    core = person_core.DockerCore(install["config"], REPO, runner=Docker({"python": output}))
    with pytest.raises(person_core.CoreError):
        core.call(person_core.KNOWLEDGE, "erase", {"sub": ANNA})


def test_without_the_profile_rag_no_row_of_it(install, desk):
    report, _ = _run(install, desk, "export", FakeCore())
    assert not [r for r in report.rows if r.module == "core:rag"]


# ─────────────────────────────────────────────────────────────────────────
# the chat account ids outlive the chat accounts until the gateway has erased
# (lib/person_chat_ids.py): a later request still erases under them
# ─────────────────────────────────────────────────────────────────────────

GATEWAY_DOWN = {(person_core.GATEWAY, "erase"), (person_core.GATEWAY, "check")}


def _kept(install) -> Path:
    return install["config"] / chat_ids.relative(ANNA)


def _asked(core: FakeCore, service: str, operation: str) -> dict:
    return next(r for s, o, r in core.calls if (s, o) == (service, operation))


def test_the_next_request_erases_under_the_chat_ids_and_only_then_is_done(install, desk):
    core = FakeCore(account=True)
    core.fail |= GATEWAY_DOWN
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "partial"
    assert core.chat_accounts == {} and CHAT_ID in core.usage
    assert ANNA in core.accounts  # disabled, not deleted
    kept = chat_ids.load(install["config"], ANNA)
    assert (kept.accounts, kept.mails, kept.litellm) == ((CHAT_ID,), (MAIL,), True)
    assert stat.S_IMODE(_kept(install).stat().st_mode) == 0o600
    assert stat.S_IMODE(_kept(install).parent.stat().st_mode) == 0o700
    assert ANNA not in _kept(install).name and ANNA not in _kept(install).read_text()
    assert chat_ids.relative(ANNA).as_posix() in person.render(report)

    core.fail.clear()
    core.calls.clear()
    report, request = _run(install, desk, "erase", core)

    assert report.state == "done", person.render(report)
    assert set(_asked(core, person_core.GATEWAY, "erase")["ids"]) == {ANNA, CHAT_ID, MAIL}
    assert set(core.usage) == {"someone-else"}
    assert core.accounts == {}
    assert not _kept(install).exists()
    assert chat_ids.relative(ANNA).as_posix() not in person.render(report)
    assert pr.get(_gate(desk), request)["state"] == "done"


def test_the_ids_are_written_down_before_the_chat_deletes_them(install, desk):
    core = FakeCore()
    core.lose.add((person_core.CHAT, "erase"))
    core.fail |= GATEWAY_DOWN
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "partial" and core.chat_accounts == {}
    assert chat_ids.load(install["config"], ANNA).accounts == (CHAT_ID,)

    core.fail.clear()
    core.lose.clear()
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "done", person.render(report)
    assert set(core.usage) == {"someone-else"} and not _kept(install).exists()


def test_without_a_place_for_the_ids_the_chat_deletes_nothing(install, desk, monkeypatch):
    def full(*args, **kwargs):
        raise OSError("no space left on device")

    monkeypatch.setattr(chat_ids, "keep", full)
    core = FakeCore()
    report, _ = _run(install, desk, "erase", core)

    assert report.state == "partial" and report.modules["core-chat"] == "failed"
    assert CHAT_ID in core.chat_accounts and core.chat["messages"]
    assert (person_core.CHAT, "erase") not in [(s, o) for s, o, _ in core.calls]
    errors = [r for r in tp._rows(install["config"]) if r["catalog_id"] == "core.chat"]
    assert [(r["result"], r["error_code"]) for r in errors][0] == ("error", "ids_not_kept")


def test_an_export_between_the_two_runs_holds_the_usage_under_the_chat_ids(install, desk):
    core = FakeCore()
    core.fail |= GATEWAY_DOWN
    _run(install, desk, "erase", core)
    core.fail.clear()

    report, request = _run(install, desk, "export", core)

    archive = _open_archive(report.archive, desk.passphrases[request])
    usage = json.loads(archive.read("model-gateway.json"))
    assert {u["end_user_id"] for u in usage["data"]["end_users"]} == {ANNA, CHAT_ID, MAIL}
    assert usage["kept_for_an_unfinished_erasure"] == {
        "chat_account_ids": [CHAT_ID], "mails": [MAIL]}
    assert _kept(install).exists()  # an export removes nothing


def test_the_ids_stay_while_the_reconciliation_still_finds_the_person(install, desk):
    class Late(FakeCore):
        """A usage record that the gateway writes after the erasure."""

        def _answer(self, service, operation, request):
            if (service, operation) == (person_core.GATEWAY, "check"):
                self.usage[CHAT_ID] = 0.5
            return super()._answer(service, operation, request)

    report, _ = _run(install, desk, "erase", Late())

    assert report.state == "partial" and _kept(install).exists()


class NoLiteLLM(FakeCore):
    """The model gateway while LiteLLM is off: the request log of agentgateway alone."""

    def _answer(self, service, operation, request):
        if service == person_core.GATEWAY and operation != "export":
            return {"counts": {"gateway_usage_rows": 0}}
        return super()._answer(service, operation, request)


@pytest.mark.parametrize("gateway", ["agentgateway,", ""])
def test_a_litellm_switched_off_before_the_next_request_is_not_taken_as_erased(
    install, desk, gateway
):
    core = NoLiteLLM(account=True)
    core.fail |= GATEWAY_DOWN
    _run(install, desk, "erase", core)
    core.fail.clear()
    env = install["config"] / ".env"
    off = f"librechat,{gateway}keycloak,lifecycle,audit"
    env.write_text(env.read_text().replace(PROFILES, off))
    if gateway:
        key = install["config"] / model_usage.PSEUDONYM_KEY_FILE
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_text("0" * 64 + "\n")

    report, _ = _run(install, desk, "erase", core)

    assert report.state == "partial"
    assert "profile litellm is off" in person.render(report)
    assert ANNA in core.accounts and CHAT_ID in core.usage
    assert chat_ids.load(install["config"], ANNA).accounts == (CHAT_ID,)


@pytest.mark.parametrize("content", ["{", "[]", '{"format": "papaia.person-chat-ids/1"}'])
def test_a_damaged_file_of_ids_stops_the_request_before_anything_runs(install, desk, content):
    _kept(install).parent.mkdir(parents=True)
    _kept(install).write_text(content)
    core = FakeCore()

    with pytest.raises(person.PersonError, match=chat_ids.relative(ANNA).as_posix()):
        _run(install, desk, "erase", core)
    assert core.calls == [] and _kept(install).read_text() == content


def test_a_finished_erasure_leaves_no_ids_behind(install, desk):
    report, _ = _run(install, desk, "erase", FakeCore())

    assert report.state == "done"
    assert list((install["config"] / chat_ids.FOLDER).glob("*")) == []


# Two confirmed erasures of one person can run at the same time: the steps of one come
# between those of the other.


def _begun(install, desk, work: Path) -> str:
    """A second erasure of the person, begun and not yet driven."""
    request = tp._confirmed(install, desk, "erase")
    work.mkdir(mode=0o700)
    person.begin(install["config"], REPO, work, request=request, gate=_gate(desk))
    return request


def _finished(install, desk, work: Path, core: FakeCore):
    person._drive(install["config"], REPO, work, Modules(install), core)
    return person.finish(install["config"], REPO, work, gate=_gate(desk))


def test_a_run_begun_before_another_erases_under_the_ids_that_one_wrote(
    install, desk, tmp_path
):
    core = FakeCore(account=True)
    _begun(install, desk, tmp_path / "second")
    core.fail |= GATEWAY_DOWN
    first, _ = _run(install, desk, "erase", core)
    assert first.state == "partial" and core.chat_accounts == {} and CHAT_ID in core.usage
    core.fail.clear()
    core.calls.clear()

    second = _finished(install, desk, tmp_path / "second", core)

    assert second.state == "done", person.render(second)
    assert set(_asked(core, person_core.GATEWAY, "erase")["ids"]) == {ANNA, CHAT_ID, MAIL}
    assert set(core.usage) == {"someone-else"} and core.accounts == {}
    assert not _kept(install).exists()


@pytest.mark.parametrize("left", [True, False])
def test_ids_written_after_the_gateway_erased_stay(install, desk, tmp_path, left):
    other = "b" * 24

    class Overtaken(FakeCore):
        """Another run writes a further account down once this one has erased."""

        def _answer(self, service, operation, request):
            answer = super()._answer(service, operation, request)
            if (service, operation) == (person_core.GATEWAY, "erase"):
                chat_ids.keep(install["config"], ANNA, [other], [], litellm=True)
                if left:
                    self.usage[other] = 0.5
            return answer

    core = Overtaken()

    report, _ = _run(install, desk, "erase", core)

    assert other in _asked(core, person_core.GATEWAY, "check")["ids"]
    assert report.state == ("partial" if left else "done"), person.render(report)
    assert other in chat_ids.load(install["config"], ANNA).accounts
    assert chat_ids.relative(ANNA).as_posix() in person.render(report)


def test_a_file_damaged_while_the_run_goes_leaves_it_partial(install, desk):
    class Damaged(FakeCore):
        def _answer(self, service, operation, request):
            answer = super()._answer(service, operation, request)
            if (service, operation) == (person_core.CHAT, "erase"):
                _kept(install).write_text("{")
            return answer

    core = Damaged(account=True)

    report, _ = _run(install, desk, "erase", core)

    assert report.state == "partial" and report.modules["model-gateway"] == "failed"
    assert (person_core.GATEWAY, "erase") not in [(s, o) for s, o, _ in core.calls]
    assert ANNA in core.accounts and _kept(install).read_text() == "{"


def test_the_chat_lookup_reads_only_and_answers_ids_and_mails(install):
    docker = Docker({"mongosh": _chat_answer({"accounts": [CHAT_ID], "mails": [MAIL]})})
    core = person_core.DockerCore(install["config"], REPO, runner=docker)

    answer = core.call(person_core.CHAT, "lookup", {"sub": ANNA, "mails": [], "accounts": []})

    assert answer == {"accounts": [CHAT_ID], "mails": [MAIL]}
    script = docker.calls[-1][1]
    request = json.loads(script.splitlines()[0].removeprefix("const req = ").rstrip(";"))
    assert request["operation"] == "lookup" and request["actions"] == ["find"]
    assert "if (req.operation === 'lookup')" in script


# ─────────────────────────────────────────────────────────────────────────
# add-ons that declare no stored personal data (#1135)
# ─────────────────────────────────────────────────────────────────────────

_SETTINGS = {"api": 2, "module": "notes", "data": {"categories": [{"id": "runs"}]}}
_ERASE_ACTION = {"person-erase": {"service": "notes-mcp", "args": ["person-erase"]}}


def _undeclare(install, *, storage: bool | None = None, exposes: bool = True, **more) -> None:
    """`notes` without `storage` (or with this value for `personal_data`), plus `more`."""
    manifest = install["tmp"] / "addons" / "notes" / "papaia-app.yaml"
    doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    entries = [{k: v for k, v in e.items() if k != "storage"} for e in doc.pop("exposes")]
    if storage is not None:
        entries = [{**e, "storage": {"personal_data": storage}} for e in entries]
    if exposes:
        doc["exposes"] = entries
    manifest.write_text(yaml.safe_dump({**doc, **more}, allow_unicode=True), encoding="utf-8")


def _not_asked(install) -> list[dict]:
    return [r for r in tp._rows(install["config"]) if r["error_code"] == "not_asked"]


@pytest.mark.parametrize("operation", ["export", "erase"])
@pytest.mark.parametrize(("more", "sign"), [
    ({"actions": _ERASE_ACTION}, "person-erase"),
    ({"personal_settings": _SETTINGS}, "personal area"),
    ({"personal_settings": _SETTINGS, "exposes": False}, "personal area"),
    ({"personal_settings": _SETTINGS, "storage": False}, "personal area"),
])
def test_an_add_on_with_signs_of_personal_data_it_does_not_declare_leaves_the_request_partial(
    install, desk, operation, more, sign
):
    _undeclare(install, **more)
    core = FakeCore(account=True)
    report, request = _run(install, desk, operation, core)

    assert report.state == "partial", person.render(report)
    assert pr.get(_gate(desk), request)["state"] == "partial"
    # The others ran, the account waits.
    assert report.modules["tasks"] == ("done" if operation == "erase" else "ok")
    assert core.accounts != {}
    (row,) = [r for r in report.rows if r.module == "notes"]
    assert not row.included and sign in row.reason
    text = person.render(report)
    assert f"  not included  notes (add-on): {row.reason}" in text
    (note,) = [n for n in report.notes if n.startswith("notes was not asked")]
    assert ("account stays" in note) is (operation == "erase")
    # What stays of the run on the host names it as well.
    (audit,) = _not_asked(install)
    assert audit["catalog_id"] == "notes" and audit["operation"] == f"person.{operation}"
    assert audit["correlation_id"] == request and audit["result"] == "error"
    assert list(SUBMISSION.iter_errors(audit)) == []


def _by_hand(install, desk, core, names=("notes",), **kw) -> tuple[person.Report, str]:
    """A request that states `names`, confirmed as the manager does it, and its run."""
    view = pr.create(_gate(desk), operation="erase", sub=ANNA, requested_by=tp.DANA,
                     confirmed_by=tp.EMIL, erased_by_hand=list(names))
    status, answer = desk.call(
        "POST", f"/v1/person-requests/{view['id']}/confirm", tp.EMIL, roles=tp.CONFIRM,
        query="erased_by_hand=" + ",".join(view["erased_by_hand"]))
    assert status == 200, answer
    report = person.run(install["config"], REPO, request=view["id"], gate=_gate(desk),
                        runner=kw.get("runner") or Modules(install), core=core)
    return report, view["id"]


def _statements(install) -> list[dict]:
    return [r for r in tp._rows(install["config"]) if r["operation"] == "person.erased_by_hand"]


def test_a_statement_lets_the_erasure_end_done_and_the_account_go(install, desk):
    _undeclare(install, personal_settings=_SETTINGS)
    core = FakeCore(account=True)
    first, _ = _run(install, desk, "erase", core)
    assert first.state == "partial" and core.accounts != {}

    report, request = _by_hand(install, desk, core)
    text = person.render(report)
    assert report.state == "done", text
    assert core.accounts == {}
    assert pr.get(_gate(desk), request)["state"] == "done"
    # Said as what it is: a statement, not a check, and what a restore does to it.
    assert "  by hand       notes: erased by hand, as the request states" in text
    assert "papaia-ctl did not check it" in text and "  not checked   notes (add-on)" in text
    (note,) = [n for n in report.notes if n.startswith("notes: ")]
    assert "After a restore" in note and "erase it there again" in note
    (row,) = _statements(install)
    assert row["catalog_id"] == "notes" and row["correlation_id"] == request
    assert row["object_ref"] == {"type": "person", "id": ANNA} and row["detail"] is None
    assert list(SUBMISSION.iter_errors(row)) == []
    assert [r["correlation_id"] for r in _not_asked(install)] == [next(iter(desk.store.requests))]


def test_the_statement_of_an_earlier_request_does_not_count_again(install, desk):
    _undeclare(install, personal_settings=_SETTINGS)
    _by_hand(install, desk, FakeCore(account=True))
    # After a restore: the account and the data of the add-on are back.
    core = FakeCore(account=True)
    report, _ = _run(install, desk, "erase", core)
    assert report.state == "partial" and core.accounts != {}
    assert report.by_hand == [] and len(_statements(install)) == 1


def test_a_statement_for_one_add_on_leaves_the_other_open(install, desk):
    _undeclare(install, personal_settings=_SETTINGS)
    other = install["tmp"] / "addons" / "other"
    shutil.copytree(install["tmp"] / "addons" / "notes", other)
    manifest = other / "papaia-app.yaml"
    doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    doc.pop("exposes")
    manifest.write_text(yaml.safe_dump({**doc, "name": "other"}), encoding="utf-8")
    path = install["config"] / "deployment.yaml"
    deployed = yaml.safe_load(path.read_text(encoding="utf-8"))
    deployed["addons"].append({"name": "other", "path": str(other), "active": True})
    path.write_text(yaml.safe_dump(deployed), encoding="utf-8")
    core = FakeCore(account=True)
    report, _ = _by_hand(install, desk, core)
    assert report.state == "partial" and core.accounts != {}
    assert [n for n in report.notes if n.startswith("other was not asked")]
    assert [r["catalog_id"] for r in _not_asked(install)] == ["other"]


def test_a_failed_step_keeps_the_account_whatever_was_stated(install, desk):
    _undeclare(install, personal_settings=_SETTINGS)
    modules = Modules(install)
    modules.fail.add(("tasks", person.ERASE))
    core = FakeCore(account=True)
    report, _ = _by_hand(install, desk, core, runner=modules)
    assert report.state == "partial" and core.accounts != {}


@pytest.mark.parametrize(("name", "says"), [
    ("tasks", "declares its personal data"),
    ("all", "is not an active add-on"),
    ("papaia-flow", "is not an active add-on"),
    ("papaia-memory", "is not an active add-on"),
    ("core:chat", None),
])
def test_only_an_add_on_that_could_not_be_asked_is_taken(install, desk, name, says):
    _undeclare(install, personal_settings=_SETTINGS)
    modules, core = person.collect(install["config"], REPO)
    person.check_by_hand(modules, core, ["notes"])
    with pytest.raises(person.PersonError, match=says or "is not an active add-on"):
        person.check_by_hand(modules, core, ["notes", name])


def test_a_withheld_add_on_and_one_without_a_sign_are_refused(install, monkeypatch):
    _undeclare(install)
    with pytest.raises(person.PersonError, match="no sign of personal data"):
        person.check_by_hand(*person.collect(install["config"], REPO), ["notes"])
    _undeclare(install, exposes=False, personal_settings=_SETTINGS)
    _withhold(monkeypatch, "notes", "tasks")
    for name in ("notes", "tasks"):
        with pytest.raises(person.PersonError, match="is withheld"):
            person.check_by_hand(*person.collect(install["config"], REPO), [name])


def test_the_run_checks_again_and_nothing_runs_when_the_add_on_can_be_asked_by_now(
    install, desk
):
    _undeclare(install, personal_settings=_SETTINGS)
    view = pr.create(_gate(desk), operation="erase", sub=ANNA, requested_by=tp.DANA,
                     confirmed_by=tp.EMIL, erased_by_hand=["notes"])
    desk.call("POST", f"/v1/person-requests/{view['id']}/confirm", tp.EMIL, roles=tp.CONFIRM,
              query="erased_by_hand=notes")
    _undeclare(install, personal_settings=None)
    core, modules = FakeCore(account=True), Modules(install)
    with pytest.raises(person.PersonError, match="--erased-by-hand=notes"):
        person.run(install["config"], REPO, request=view["id"], gate=_gate(desk),
                   runner=modules, core=core)
    assert modules.steps == [] and core.accounts != {}
    assert not rs.audit_path(install["config"]).exists()  # no row of a statement either
    assert pr.get(_gate(desk), view["id"])["state"] == "confirmed"


def test_an_older_papaia_audit_is_named_and_a_lost_statement_is_refused(desk):
    persons = {"operation": "erase", "sub": ANNA, "requested_by": tp.DANA,
               "confirmed_by": tp.EMIL, "erased_by_hand": ["notes"]}
    with pytest.raises(pr.RequestError, match="older than this papaia-ctl"):
        pr.create(lambda path, body: (400, {"code": "AUDIT-READ-400"}), **persons)

    def forgets(path, body):
        body.pop("erased_by_hand")
        return desk.host(path, body)

    with pytest.raises(pr.RequestError, match="did not keep"):
        pr.create(forgets, **persons)


@pytest.mark.parametrize(("image", "refused"), [
    ("ghcr.io/fidonis/papaia-manager:1.14.1@sha256:00", True),
    ("mirror.example.org/ghcr.io/fidonis/papaia-manager:1.9.0", True),
    ("ghcr.io/fidonis/papaia-manager:1.15.0@sha256:00", False),
    ("ghcr.io/fidonis/papaia-manager:2.0.0", False),
    ("papaia-manager-dev", False), ("", False),
])
def test_a_manager_that_cannot_show_the_statement_is_refused(tmp_path, image, refused):
    def run(argv):
        assert "label=com.docker.compose.service=papaia-manager" in argv
        return subprocess.CompletedProcess(argv, 0, image + "\n", "")

    if refused:
        with pytest.raises(pr.RequestError, match="1.15.0 or later"):
            pr.check_manager(tmp_path, run=run)
    else:
        pr.check_manager(tmp_path, run=run)


def test_the_command_takes_the_option_per_add_on_and_refuses_before_it_files(install, desk):
    _undeclare(install, personal_settings=_SETTINGS)
    persons = [f"--sub={ANNA}", f"--requested-by={tp.DANA}", f"--confirmed-by={tp.EMIL}"]
    for operation, extra, says in (
        ("export", ["--erased-by-hand=notes"], "Unknown option for person export"),
        ("erase", ["--now", "--erased-by-hand=all"], "is not an active add-on"),
        ("erase", ["--now", "--erased-by-hand=notes", "--erased-by-hand=notes"], "once"),
    ):
        done = tp._bash(install, operation, *persons, *extra)
        assert done.returncode == 2 and says in done.stderr, done.stderr
    done = tp._bash(install, "erase", *persons, "--now", "--erased-by-hand=notes")
    assert done.returncode == 0, done.stderr
    assert "by hand       notes: the request states" in done.stdout


@pytest.mark.parametrize("operation", ["export", "erase"])
@pytest.mark.parametrize(("more", "says"), [
    ({}, "declares no stored data"),
    ({"exposes": False}, "declares no stored data"),
    ({"storage": False}, "declares that it stores no personal data"),
])
def test_an_add_on_without_a_sign_of_personal_data_is_named_and_the_request_is_done(
    install, desk, operation, more, says
):
    _undeclare(install, **more)
    core = FakeCore(account=True)
    report, _ = _run(install, desk, operation, core)

    assert report.state == "done", person.render(report)
    (row,) = [r for r in report.rows if r.module == "notes"]
    assert not row.included and says in row.reason
    if operation == "erase":
        assert core.accounts == {}
        # Not asked, so never counted as clean.
        assert "  not checked   notes (add-on)" in person.render(report)
    assert _not_asked(install) == []


def test_the_archive_names_the_add_on_that_was_not_asked(install, desk):
    _undeclare(install, personal_settings=_SETTINGS)
    report, request = _run(install, desk, "export", FakeCore(account=True))
    archive = _open_archive(report.archive, desk.passphrases[request])
    index = json.loads(archive.read("index.json"))
    (entry,) = [e for e in index["not_connected"] if e["module"] == "notes"]
    assert "personal area" in entry["reason"]


def test_the_install_warns_about_personal_data_without_a_declaration():
    actions = {"actions": _ERASE_ACTION}
    entry = {"id": "notes.store"}
    assert "person-erase" in person.undeclared_warning({"exposes": [entry], **actions})
    assert "personal area" in person.undeclared_warning({"personal_settings": _SETTINGS})
    declared = {**entry, "storage": {"personal_data": True}}
    assert person.undeclared_warning({"exposes": [declared, entry], **actions}) is None
    assert person.undeclared_warning({"exposes": [entry]}) is None


# ─────────────────────────────────────────────────────────────────────────
# add-ons that are withheld from the platform (lib/provenance.py)
# ─────────────────────────────────────────────────────────────────────────


def _withhold(monkeypatch, *names: str, core_fault: bool = False) -> None:
    from lib import provenance

    real = provenance.verdict
    monkeypatch.setattr(provenance, "suite_addons", lambda: frozenset(names))
    monkeypatch.setattr(
        provenance, "verdict",
        lambda name, *a: provenance.Verdict(
            name, True, False, "other files", core_fault=core_fault)
        if name in names else real(name, *a))


def test_a_withheld_add_on_erases_and_the_request_stays_partial_with_the_account(
    install, desk, monkeypatch
):
    _withhold(monkeypatch, "tasks")
    core = FakeCore(account=True)
    report, request = _run(install, desk, "erase", core)
    assert report.modules["tasks"] == "done"
    assert report.state == "partial", person.render(report)
    assert pr.get(_gate(desk), request)["state"] == "partial"
    assert core.accounts != {}
    (note,) = [n for n in report.notes if n.startswith("tasks is withheld")]
    assert "other files" in note and "It was asked to erase" in note
    assert "account stays" in note and "file a new request" in note


def test_an_information_request_is_complete_with_the_answer_of_a_withheld_add_on(
    install, desk, monkeypatch
):
    _withhold(monkeypatch, "tasks")
    report, _ = _run(install, desk, "export", FakeCore(account=True))
    assert report.state == "done", person.render(report)
    (note,) = [n for n in report.notes if n.startswith("tasks is withheld")]
    assert "its answer is that of these files" in note


@pytest.mark.parametrize("operation", ["export", "erase"])
@pytest.mark.parametrize("core_fault", [False, True])
def test_the_note_on_an_answer_names_what_to_do(
    install, desk, monkeypatch, operation, core_fault
):
    _withhold(monkeypatch, "tasks", core_fault=core_fault)
    report, _ = _run(install, desk, operation, FakeCore(account=True))
    (note,) = [n for n in report.notes if n.startswith("tasks is withheld")]
    assert ("put the files back" in note) is not core_fault
    assert ("leave the files of tasks as they are" in note) is core_fault


@pytest.mark.parametrize(("declares", "says"), [
    (False, "does not say which personal data it holds"),
    (True, "says that it holds no personal data"),
])
def test_a_withheld_add_on_without_personal_data_is_named_with_what_it_says(
    install, desk, monkeypatch, declares, says
):
    """The archive of the person says what the add-on states; the files are for the operator."""
    manifest = install["tmp"] / "addons" / "notes" / "papaia-app.yaml"
    doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    entries = doc.pop("exposes")
    if declares:
        doc["exposes"] = [{**e, "storage": {"personal_data": False}} for e in entries]
    manifest.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
    _withhold(monkeypatch, "notes")
    report, _ = _run(install, desk, "export", FakeCore(account=True))
    assert report.state == "partial"
    (row,) = [r for r in report.rows if r.module == "notes"]
    assert says in row.reason and "other files" not in row.reason
    (note,) = [n for n in report.notes if n.startswith("notes is withheld")]
    assert "other files" in note and "put the files back as the release has them" in note


@pytest.mark.parametrize("operation", ["export", "erase"])
def test_a_withheld_add_on_that_cannot_be_asked_leaves_the_request_partial(
    install, desk, monkeypatch, operation
):
    # `notes` holds personal data and declares no person action.
    _withhold(monkeypatch, "notes")
    core = FakeCore(account=True)
    report, request = _run(install, desk, operation, core)
    assert report.state == "partial"
    assert pr.get(_gate(desk), request)["state"] == "partial"
    # The others ran, the account waits.
    assert report.modules["tasks"] == ("done" if operation == "erase" else "ok")
    assert core.accounts != {}
    (note,) = [n for n in report.notes if n.startswith("notes is withheld")]
    assert "could not be asked" in note and "papaia-ctl doctor addon_files" in note
    (row,) = [r for r in report.rows if r.module == "notes"]
    assert not row.included and "no release of the suite vouches" in row.reason


def test_the_account_goes_with_the_next_request_once_the_add_on_is_no_longer_withheld(
    install, desk, monkeypatch
):
    with monkeypatch.context() as held:
        _withhold(held, "notes")
        core = FakeCore(account=True)
        _run(install, desk, "erase", core)
        assert core.accounts != {}
    report, _ = _run(install, desk, "erase", core)
    assert report.state == "done", person.render(report)
    assert core.accounts == {}

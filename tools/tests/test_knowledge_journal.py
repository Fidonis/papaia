"""The erasure journal `knowledge-base` of the search server (lib/knowledge_journal.py,
Fidonis/papaia#1090): the script as a container of the search server runs it, against the
Qdrant double of test_person_knowledge_script, and the host side that matches the subjects
it names with the journal."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import subprocess
import sys
import uuid

import pytest

from lib import cli, module_actions, person_core
from lib import knowledge_journal as kj
from tests import test_person_knowledge_script as double
from tests.test_person import REPO, make_install
from tests.test_person_knowledge_script import ANNA, BEN, KEY, Qdrant, personal

qdrant = double.qdrant  # the fixture

# After the `added_at` of the double's pieces (2026-12-01T10:00:00Z).
ERASED_AT = "2026-12-02T08:00:00.000Z"
CARA = "3f2b9c1e-0000-4000-8000-000000000003"
DORA = "3f2b9c1e-0000-4000-8000-000000000004"


def _container(qdrant: Qdrant, script: str, request: str) -> str:
    """What `script` prints in a container of the search server, `request` on its input."""
    done = subprocess.run(
        [sys.executable, "-I", "-c", script], input=request,
        capture_output=True, text=True, timeout=60,
        env={"QDRANT_URL": qdrant.url, "QDRANT_JWT_SECRET": KEY, "PATH": "/usr/bin:/bin"},
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


def _run(qdrant: Qdrant, request: dict) -> dict:
    return kj.answer(_container(qdrant, kj.SCRIPT, json.dumps(request)))


def _replay(qdrant: Qdrant, *subs: str, operation: str = "replay") -> dict:
    erased = [{"sub": sub, "before": ERASED_AT} for sub in subs]
    return _run(qdrant, {"operation": operation, "erased": erased})["counts"]


def _grants(qdrant: Qdrant) -> list[str]:
    return [g["role"] for g in qdrant.collections["_rbac_acl"]]


def _metas(qdrant: Qdrant) -> set[str]:
    return {m["collection"] for m in qdrant.collections["_collection_meta"]}


# ── in the container ────────────────────────────────────────────────────────


def test_the_server_names_the_subjects_it_holds_data_of(qdrant):
    qdrant.collections[personal(CARA)] = [{"owner_sub": CARA, "document_id": "c1"}]
    qdrant.collections["_rbac_acl"].append(
        {"role": f"user:{DORA}", "collection": "projekte", "access": "read"})

    assert _run(qdrant, {"operation": "holders"}) == {"subs": sorted([ANNA, BEN, CARA, DORA])}


def test_what_a_restore_brought_back_is_removed_again(qdrant):
    before = len(qdrant.collections[personal(ANNA)])

    counts = _replay(qdrant, ANNA)

    assert counts == {"persons": 1, "points": before, "collections": 1, "grants": 1,
                      "empty": 0}
    assert personal(ANNA) not in qdrant.collections
    assert _metas(qdrant) == {personal(BEN), "projekte"}
    assert _grants(qdrant) == ["finance", f"user:{BEN}"]
    assert personal(BEN) in qdrant.collections
    assert qdrant.collections["projekte"] == [{"text": "geteilt", "acl_users": ["anna"]}]


def test_what_was_added_after_the_erasure_stays_with_the_grants(qdrant):
    old = len(qdrant.collections[personal(ANNA)])
    later = {"owner_sub": ANNA, "document_id": "d3", "added_at": "2026-12-05T09:00:00Z"}
    qdrant.collections[personal(ANNA)].append(later)

    counts = _replay(qdrant, ANNA)

    assert counts == {"persons": 1, "points": old, "collections": 0, "grants": 0, "empty": 0}
    assert qdrant.collections[personal(ANNA)] == [later]
    assert personal(ANNA) in _metas(qdrant)
    assert f"user:{ANNA}" in _grants(qdrant)


def test_a_document_without_a_time_is_taken_for_an_old_one(qdrant):
    qdrant.collections[personal(ANNA)] = [{"owner_sub": ANNA, "document_id": "d1"},
                                          {"owner_sub": ANNA, "added_at": "gestern"}]

    assert _replay(qdrant, ANNA)["points"] == 2
    assert personal(ANNA) not in qdrant.collections


def test_a_second_run_finds_nothing_left_to_remove(qdrant):
    _replay(qdrant, ANNA)

    assert _replay(qdrant, ANNA) == {"persons": 0, "points": 0, "collections": 0,
                                     "grants": 0, "empty": 0}


def test_the_residue_check_counts_and_changes_nothing(qdrant):
    qdrant.collections[personal(CARA)] = []
    held = {name: list(points) for name, points in qdrant.collections.items()}

    counts = _replay(qdrant, ANNA, operation="residue")

    assert counts["persons"] == 1 and counts["empty"] == 0
    assert qdrant.collections == held


def test_an_empty_collection_nobody_can_be_told_of_is_dropped(qdrant):
    """A restore of Qdrant brings back a collection the erasure dropped also where it held
    no document: nothing in it says whose it was."""
    qdrant.collections[personal(CARA)] = []
    qdrant.collections["_collection_meta"].append({"collection": personal(CARA)})

    counts = _replay(qdrant)

    assert counts["empty"] == 1 and counts["persons"] == 0
    assert personal(CARA) not in qdrant.collections
    assert personal(CARA) not in _metas(qdrant)
    assert personal(ANNA) in qdrant.collections


def test_a_collection_that_stays_fails_the_run(qdrant):
    qdrant.kept.add(personal(ANNA))

    with pytest.raises(kj.KnowledgeJournalError):
        _replay(qdrant, ANNA)


@pytest.mark.parametrize("request_doc", [
    {}, {"operation": "erase"}, {"operation": "replay", "erased": [{"sub": "  "}]},
    {"operation": "replay", "erased": [{"sub": ANNA, "before": "bald"}]},
])  # fmt: skip
def test_a_request_that_cannot_be_read_changes_nothing(qdrant, request_doc):
    held = {name: list(points) for name, points in qdrant.collections.items()}

    with pytest.raises(kj.KnowledgeJournalError):
        _run(qdrant, request_doc)

    assert qdrant.collections == held


# ── on the host ─────────────────────────────────────────────────────────────


@pytest.fixture()
def install(tmp_path):
    return make_install(tmp_path, "lifecycle,audit,rag")


def _entry(install, sub: str, at: str, seq: int) -> None:
    path = install["backup"] / "erasure-journal" / "knowledge-base.jsonl"
    line = {"id": str(uuid.uuid4()), "module": "knowledge-base", "seq": seq,
            "kind": "erase_subject", "object_ref": "person_request:r",
            "subject_ref": hmac.new(install["key"], sub.encode(), hashlib.sha256).hexdigest(),
            "at": at, "reason": "person_erase"}  # fmt: skip
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(line) + "\n")
    path.chmod(0o600)


def test_without_an_entry_the_search_server_is_not_asked(install):
    def run(script, request):
        raise AssertionError("asked")

    assert kj.holders_request(install["config"]) is None
    assert kj.left_behind(install["config"], REPO, run) == 0


def test_the_host_names_the_persons_of_the_journal_with_their_latest_erasure(install):
    _entry(install, ANNA, "2026-11-20T08:00:00.000Z", 1)
    _entry(install, ANNA, ERASED_AT, 2)

    assert kj.holders_request(install["config"]) == {"operation": "holders"}
    request = kj.matched(install["config"], REPO, {"subs": [BEN, ANNA]})

    (only,) = request["erased"]
    assert only["sub"] == ANNA and request["operation"] == "replay"
    assert kj._time(only["before"]) == kj._time(ERASED_AT)


def test_a_journal_that_is_gone_is_not_read_as_empty(install):
    (install["backup"] / "erasure-journal" / "epoch").write_text(
        json.dumps({"format": "papaia.erasure-epoch/1", "generation": 1,
                    "seq": {"knowledge-base": 1}}) + "\n", encoding="utf-8")  # fmt: skip

    with pytest.raises(kj.KnowledgeJournalError):
        kj.holders_request(install["config"])


def test_the_residue_is_counted_in_the_running_server(install, qdrant):
    _entry(install, ANNA, ERASED_AT, 1)
    asked = []

    def run(script, request):
        asked.append(request["operation"])
        assert script == kj.SCRIPT
        return _run(qdrant, request)

    assert kj.left_behind(install["config"], REPO, run) == 1
    assert asked == ["holders", "residue"]
    assert personal(ANNA) in qdrant.collections


def test_the_running_server_is_asked_through_docker(install, qdrant):
    """The path of `verify-erasures`: the answers of this script pass the reader of the
    search server's answers."""
    _entry(install, ANNA, ERASED_AT, 1)

    def docker(argv, stdin, timeout):
        if argv[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(argv, 0, "c0ffee\n", "")
        assert argv[:7] == ["docker", "exec", "-i", "c0ffee", "python", "-I", "-c"]
        return subprocess.CompletedProcess(argv, 0, _container(qdrant, argv[7], stdin), "")

    core = person_core.DockerCore(install["config"], REPO, runner=docker)

    assert kj.left_behind(install["config"], REPO, core.in_search_server) == 1


def _step(install, monkeypatch, capsys, *argv: str, stdin: str = "") -> str:
    """One `py_cli` call of lib/sh/lifecycle.sh, its standard output without the end."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    assert cli.main(["--config-dir", str(install["config"]), "--repo-root", str(REPO),
                     *argv]) == 0, capsys.readouterr().err
    return capsys.readouterr().out.rstrip("\n")


def test_the_steps_of_start_remove_the_data_and_settle_the_step(install, qdrant, tmp_path,
                                                                monkeypatch, capsys):
    _entry(install, ANNA, ERASED_AT, 1)
    cid = str(uuid.uuid4())
    module_actions.mark_module(install["config"], "knowledge-base", correlation_id=cid)

    request = _step(install, monkeypatch, capsys, "knowledge-journal", "begin")
    script = _step(install, monkeypatch, capsys, "knowledge-journal", "script")
    holders = _container(qdrant, script, request)
    request = _step(install, monkeypatch, capsys, "knowledge-journal", "match", stdin=holders)
    answered = _container(qdrant, script, request)
    row = _step(install, monkeypatch, capsys, "knowledge-journal", "row", f"--cid={cid}",
                stdin=answered)
    output = tmp_path / "replay.out"
    output.write_text(row + "\n", encoding="utf-8")
    recorded = _step(install, monkeypatch, capsys, "module-actions-done",
                     "--name=knowledge-base", "--action=erasure-replay", "--exit-code=0",
                     f"--output={output}")

    assert personal(ANNA) not in qdrant.collections and personal(BEN) in qdrant.collections
    assert module_actions.load(install["config"]) is None
    assert recorded.startswith("COUNT\t") and "1" in recorded


def test_the_first_step_prints_nothing_for_an_empty_journal(install, monkeypatch, capsys):
    assert _step(install, monkeypatch, capsys, "knowledge-journal", "begin") == ""


def test_the_row_of_a_replay_is_the_one_the_recording_reads():
    answered = json.dumps({"counts": {"persons": 2, "points": 7, "collections": 1,
                                      "grants": 3, "empty": 1}})

    row = kj.replayed_row(answered, "cid-1")

    assert module_actions.replayed_counts(row, "cid-1") == {"erase_subject": 2}
    assert module_actions.replayed_counts(kj.replayed_row("", "cid-1"), "cid-1") == {
        "erase_subject": 0}


@pytest.mark.parametrize("stdout", ["not json", '{"error": "left"}', '{"counts": {}}'])
def test_an_answer_without_counts_fails_the_run(stdout):
    with pytest.raises(kj.KnowledgeJournalError):
        kj.replayed_row(stdout, "cid-1")

"""The workplace in `papaia-ctl person export|erase` (Fidonis/papaia#521): the core service
of the profile `work` answers the person actions of the module contract. Without its erasure
journal (an older pinned papaia-work) an erasure there counts without a journal entry and is
named as one a restore can bring back; the workplace with its journal is in
test_core_journal.py."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import replace

import pytest

from lib import core_journal, person
from lib import person_request as pr
from tests.test_audit_person_requests import CONFIRM
from tests.test_audit_read import DANA, EMIL
from tests.test_audit_read import signer as signer  # noqa: F401 - the shared fixture
from tests.test_person import (
    _BASH,
    ANNA,
    CORE_PROFILES,
    REPO,
    SUBMISSION,
    Modules,
    _bash,
    _erase,
    _export,
    _open_archive,
    _request_id,
    _rows,
    make_desk,
    make_install,
)

# The categories of the receipt of papaia-work-bff (work_bff/erasure/person.py): a receipt
# with another set counts as failed. `projects` is named from 0.7.0 on.
_BEFORE_PROJECTS = (
    "conversations", "analyses", "mail_accounts", "tool_sign_ins", "tool_choices",
    "tool_access", "presets", "settings", "sessions", "audit_outbox", "me_requests",
    "deletion_receipts",
)
# What the pinned release names.
WORK_CATEGORIES = _BEFORE_PROJECTS + (
    ("projects",)
    if core_journal.pinned_at_least(REPO, core_journal.WORKPLACE, (0, 7, 0))
    else ()
)
WORK_ROW = ("papaia-work", "work")


def _receipt(deleted: int, names: tuple[str, ...] = WORK_CATEGORIES) -> dict:
    categories = [
        {"id": c, "state": "kept", "until": "2026-12-19", "reason": "legal_obligation"}
        if c == "audit_outbox" else {"id": c, "state": "done", "deleted": deleted}
        for c in names
    ]
    return {"categories": categories, "journal": []}


@pytest.fixture()
def install(tmp_path):
    return make_install(tmp_path, f"{CORE_PROFILES},work")


@pytest.fixture()
def desk(install, signer):  # noqa: F811
    return make_desk(install, signer)


@pytest.fixture()
def without_journal(monkeypatch):
    """The workplace as a release runs it that pins a papaia-work without the journal,
    whatever this one pins."""
    workplace = replace(core_journal.WORKPLACE, since=(999, 0, 0))
    monkeypatch.setattr(core_journal, "WORKPLACE", workplace)
    monkeypatch.setattr(core_journal, "MODULES", (workplace,))


@pytest.mark.usefixtures("without_journal")
def test_export_holds_the_part_of_the_workplace(install, desk):
    modules = Modules(install)
    report, passphrase = _export(install, desk, modules)

    step = next(s for s in modules.steps if s.addon == "core:work")
    assert (step.service, step.args) == ("papaia-work-bff", ("person-export",))
    assert step.env[person.ENV_SUB] == ANNA
    assert report.state == "done"
    included = {(r.module, r.entry) for r in report.rows if r.included}
    assert {WORK_ROW, ("papaia-work", "work.me")} <= included
    assert not [r for r in report.rows if r.module == "core:work"]
    with _open_archive(report.archive, passphrase) as archive:
        assert json.loads(archive.read("papaia-work.json"))["module"] == "core:work"
        index = json.loads(archive.read("index.json"))
    part = next(m for m in index["modules"] if m["module"] == "papaia-work")
    assert (part["title"], part["status"]) == ("Arbeitsplatz", "ok")


@pytest.mark.usefixtures("without_journal")
def test_the_erasure_of_the_workplace_is_named_as_not_journaled(install, desk):
    modules = Modules(install)
    modules.receipts["core:work"] = _receipt(3)
    report = _erase(install, desk, modules)

    step = next(s for s in modules.steps if s.addon == "core:work")
    assert (step.service, step.args) == ("papaia-work-bff", ("person-erase",))
    assert report.state == "done"
    proof = {p["category"]: p for p in report.proof if p["module"] == "papaia-work"}
    assert set(proof) == set(WORK_CATEGORIES)
    assert (proof["conversations"]["deleted"], proof["conversations"]["journal"]) == (3, "off")
    assert proof["audit_outbox"]["state"] == "kept"
    assert any("core:work" in note and "restore" in note for note in report.notes)
    text = person.render(report)
    assert "papaia-work/conversations: 3 (not journaled: a restore can bring it back)" in text
    row = next(r for r in _rows(install["config"]) if r["catalog_id"] == "work.me")
    assert row["result"] == "allowed"
    assert row["detail"] == {"count": 3 * (len(WORK_CATEGORIES) - 1)}  # audit_outbox is kept
    assert list(SUBMISSION.iter_errors(row)) == []


@pytest.mark.usefixtures("without_journal")
@pytest.mark.parametrize(("tag", "names", "state"), [
    ("0.6.0", _BEFORE_PROJECTS, "done"),
    ("0.6.0", (*_BEFORE_PROJECTS, "projects"), "partial"),
    ("0.7.0", (*_BEFORE_PROJECTS, "projects"), "done"),
    ("0.7.0-rc.1", (*_BEFORE_PROJECTS, "projects"), "done"),
    ("0.7.0", _BEFORE_PROJECTS, "partial"),
])
def test_the_receipt_names_the_categories_of_the_pinned_workplace(
    install, desk, monkeypatch, tag, names, state
):
    image = core_journal._image

    def pinned(repo_root, compose, service):
        if service == core_journal.WORKPLACE.backend:
            return f"ghcr.io/fidonis/{service}:{tag}"
        return image(repo_root, compose, service)

    monkeypatch.setattr(core_journal, "_image", pinned)
    modules = Modules(install)
    modules.receipts["core:work"] = _receipt(1, names)
    report = _erase(install, desk, modules)

    assert report.state == state


@pytest.mark.usefixtures("without_journal")
def test_a_repeated_erasure_still_says_that_nothing_is_journaled(install, desk):
    modules = Modules(install)
    modules.receipts["core:work"] = _receipt(0)
    report = _erase(install, desk, modules)

    proof = [p for p in report.proof if p["module"] == "papaia-work" and p["state"] == "done"]
    assert {p["journal"] for p in proof} == {"none"}
    assert any("core:work" in note for note in report.notes)


@pytest.mark.usefixtures("without_journal")
def test_another_module_still_needs_its_journal_entry(install, desk):
    modules = Modules(install)
    modules.receipts["core:work"] = _receipt(3)
    modules.journal = False
    report = _erase(install, desk, modules)

    assert report.state == "partial"
    assert report.modules["tasks"] == "failed" and report.modules["papaia-work"] == "done"


@pytest.mark.usefixtures("without_journal")
@pytest.mark.parametrize("answer", ["fails", "other categories"])
def test_a_workplace_that_cannot_erase_leaves_the_run_partial(install, desk, answer):
    modules = Modules(install)
    if answer == "fails":
        modules.fail.add(("core:work", person.ERASE))
    else:
        modules.receipts["core:work"] = {
            "categories": _receipt(1)["categories"][:-1], "journal": []}
    report = _erase(install, desk, modules)

    assert report.state == "partial" and report.modules["papaia-work"] == "failed"
    states = {p["state"] for p in report.proof if p["module"] == "papaia-work"}
    assert states == {"failed"}


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash missing")
@pytest.mark.parametrize("owner, volume, warned", [
    ("core", "papaia_work-pgdata", True),
    ("core", "papaia_memory-pgdata", True),
    ("addon:flow", "flow_memory-pgdata", False),
    ("core", "papaia_keycloak-postgresql", False),
    ("addon:flow", "flow_work-pgdata", False),
])
def test_restoring_the_workplace_database_says_what_comes_back(
    tmp_path, owner: str, volume: str, warned: bool
):
    (tmp_path / "volume.tar").write_bytes(b"")
    script = tmp_path / "harness.sh"
    script.write_text(
        "set -euo pipefail\n"
        'info() { :; }\nwarn() { echo "$*" >&2; }\n'
        "docker() { :; }\n"
        "py_cli() { return 1; }  # no erasure journal applies\n"
        f'source "{(REPO / "tools" / "lib" / "sh" / "backup.sh").as_posix()}"\n'
        '_docker_hostpath() { echo "$1"; }\n'
        f'_restore_artifact "{tmp_path.as_posix()}" volume volume.tar {volume} {owner}\n',
        encoding="utf-8", newline="\n",
    )
    done = subprocess.run([shutil.which("bash"), script.as_posix()], capture_output=True,
                          text=True, check=False)
    assert done.returncode == 0, done.stderr
    assert ("keeps no erasure journal" in done.stderr) is warned


def test_the_memory_answers_through_its_one_shot_service(tmp_path, signer):  # noqa: F811
    install = make_install(tmp_path, f"{CORE_PROFILES},memory")
    desk, modules = make_desk(install, signer), Modules(install)
    modules.receipts["core:memory"] = {
        "categories": [{"id": "memory", "state": "done", "deleted": 4}],
        "journal": [modules._journal("papaia-memory", ANNA, "memory")]}
    report = _erase(install, desk, modules)

    step = next(s for s in modules.steps if s.addon == "core:memory")
    assert (step.service, step.args) == ("papaia-memory-schema", ("person-erase",))
    assert report.state == "done"
    [proof] = [p for p in report.proof if p["module"] == "papaia-memory"]
    assert (proof["category"], proof["deleted"], proof["journal"]) == ("memory", 4, "at_target")
    assert not [n for n in report.notes if "core:memory" in n]

    modules.receipts["core:memory"]["journal"] = []
    assert _erase(install, desk, modules).modules["papaia-memory"] == "failed"


def test_without_the_profile_there_is_no_step_and_no_note(tmp_path, signer):  # noqa: F811
    install = make_install(tmp_path, CORE_PROFILES)
    modules = Modules(install)
    report = _erase(install, make_desk(install, signer), modules)

    assert not [s for s in modules.steps if s.addon == "core:work"]
    assert not [n for n in report.notes if "core:work" in n]


@pytest.mark.parametrize("was_on", [True, False])
def test_a_memory_that_was_switched_off_is_named(tmp_path, signer, was_on):  # noqa: F811
    install = make_install(tmp_path, CORE_PROFILES)
    if was_on:
        (install["config"] / "infra/memory/secrets").mkdir(parents=True)
    modules = Modules(install)
    report = _erase(install, make_desk(install, signer), modules)

    assert not [s for s in modules.steps if s.addon == "core:memory"]
    named = [r for r in report.rows if r.module == "core:memory"]
    assert [(r.entry, r.included) for r in named] == ([("papaia-memory", False)] if was_on else [])
    assert all("turn the profile on" in r.reason for r in named)


# The shell runs the workplace with the core's compose files. `docker compose` is stood in
# for; every other docker call keeps going to the fake of the person tests.
_CORE_STUB = """source "@LIFECYCLE@"
_core_compose_args() { CORE_COMPOSE_ARGS=(-f core.yml --env-file core.env); }
docker() {
    [ "$1" = compose ] || { command docker "$@"; return; }
    echo "docker $*" >> "@LOG@"
    printf '{"contract": 2, "module": "workplace"}'
}
"""


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash missing")
def test_the_shell_runs_the_workplace_with_the_core_compose_files(
    install, desk, monkeypatch
):
    import tests.test_person as harness

    # As `start` renders it where the pinned papaia-work keeps the journal.
    core_journal.generate_override(install["config"], REPO)
    monkeypatch.setattr(harness, "_BASH",
                        _BASH.replace('source "@LIFECYCLE@"\n', _CORE_STUB))
    filed = _bash(install, "export", f"--sub={ANNA}", f"--requested-by={DANA}",
                  f"--confirmed-by={EMIL}")
    request = _request_id(filed.stdout)
    desk.store = harness.FileRequestStore(install["tmp"] / "audit-requests.json")
    desk.api.store = desk.store
    status, answer = desk.call("POST", f"/v1/person-requests/{request}/confirm", EMIL,
                               roles=CONFIRM)
    assert status == 200, answer

    done = _bash(install, "run", request)
    assert done.returncode == 0, done.stderr
    log = (install["tmp"] / "compose.log").read_text().splitlines()
    core = next(line for line in log if line.startswith("docker "))
    assert core.startswith("docker compose -f core.yml --env-file core.env "
                           "run --rm -T --no-deps -e PAPAIA_CORRELATION_ID=")
    assert f"-e {person.ENV_SUB}={ANNA}" in core
    assert core.endswith("papaia-work-bff person-export")
    out = install["config"] / "state" / "person-export" / f"{request}{pr.ARCHIVE_SUFFIX}"
    with _open_archive(out, answer["passphrase"]) as archive:
        assert json.loads(archive.read("papaia-work.json"))["module"] == "workplace"

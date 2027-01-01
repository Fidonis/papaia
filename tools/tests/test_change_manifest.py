"""Change manifests (ADR 0039, lib/change_manifest.py, lib/cli_changes.py): the format and
its schema, the manifests this repository ships, collecting over a jump, the walk-through
and its answer file, recording after R0, the verify of a required action and
`doctor upgrade_changes`."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from lib import change_manifest as cm
from lib import cli, doctor, images

TOOLS = Path(__file__).resolve().parents[1]
REPO = TOOLS.parent
SCHEMA = json.loads((TOOLS / "schemas" / "change-manifest.v1.json").read_text("utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
CORRELATION = "0b6f5a2e-3c4d-4e5f-8a9b-0c1d2e3f4a5b"


# ── the manifests of this repository (the CI check) ─────────────────────────


def test_every_shipped_manifest_holds():
    """Every changes/<x.y.z>.yaml validates against the schema and the loader, its version
    equals its file name, and an id is used once per component, never again."""
    files = sorted((REPO / "changes").glob("*.yaml"))
    assert files, "the core ships change manifests"
    for path in files:
        doc = yaml.safe_load(path.read_text("utf-8"))
        errors = [e.message for e in VALIDATOR.iter_errors(doc)]
        assert not errors, f"{path.name}: {errors}"
        cm.load_manifest(path, cm.CORE)
    entries = cm.load_dir(REPO / "changes", cm.CORE)
    assert len({e.id for e in entries}) == len(entries)


def test_the_first_known_gap_ends_with_the_release_that_fixes_it():
    entries = {e.id: e for e in cm.load_dir(REPO / "changes", cm.CORE)}
    gap = entries["core.restore-erasure-gap"]
    assert gap.kind == cm.GAP and gap.until == "1.13.0"
    assert gap.check == {"ctl": ["person", "verify-erasures"], "timeout": 300}


# ── the format ──────────────────────────────────────────────────────────────


def _entry(**extra) -> dict:
    return {"id": "core.thing", "kind": "info", "title": "A thing",
            "explanation": "What changed.", **extra}


def _write(folder: Path, version: str, entries: list[dict], component: str = "core") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{version}.yaml"
    path.write_text(yaml.safe_dump({"format": cm.FORMAT, "component": component,
                                    "version": version, "entries": entries}), "utf-8")
    return path


_FEATURE = {"id": "core.feature", "kind": "optional_feature", "title": "A feature",
            "explanation": "Off by default.", "sets": {"env": {"FEATURE": "on"}}}
_MANUAL = {"id": "core.step", "kind": "required_action", "title": "A step",
           "explanation": "Needs the stack.", "automatic": False,
           "steps": ["Do it."], "verify": {"ctl": ["doctor", "lifecycle"]}}
_GAP = {"id": "core.gap", "kind": "known_gap", "title": "A gap",
        "explanation": "Not fixed yet.", "check": {"ctl": ["person", "verify-erasures"]}}


@pytest.mark.parametrize("entry", [_entry(), _FEATURE, _MANUAL, _GAP,
                                   {**_FEATURE, "answer": {"key": "feature", "default": "no"}},
                                   {**_GAP, "since": "1.0.0", "until": "2.0.0"},
                                   {**_MANUAL, "automatic": True, "migration": "0042-x",
                                    "after_lock": True}])
def test_valid_entries_pass_schema_and_loader(tmp_path, entry):
    path = _write(tmp_path / "changes", "1.5.0", [entry])
    assert not list(VALIDATOR.iter_errors(yaml.safe_load(path.read_text("utf-8"))))
    assert cm.load_manifest(path, "core")[0].id == entry["id"]


@pytest.mark.parametrize(("entry", "message"), [
    (_entry(kind="note"), "kind"),
    (_entry(id="Core Thing"), ".id"),
    (_entry(colour="red"), "unknown key"),
    ({**_FEATURE, "sets": {}}, "sets"),
    ({**_FEATURE, "sets": {"run": "rm -rf /"}}, "only env and profiles"),
    ({**_FEATURE, "answer": {"key": "feature", "default": "yes"}}, "stays off"),
    (_entry(sets={"env": {"A": "b"}}), "does not belong to kind info"),
    ({**_MANUAL, "steps": None}, "needs steps and verify"),
    ({k: v for k, v in _MANUAL.items() if k != "verify"}, "needs steps and verify"),
    ({**_MANUAL, "verify": {"action": "events-check"}}, "the core declares no actions"),
    ({**_MANUAL, "verify": {"ctl": ["doctor;", "rm"]}}, "no shell"),
    ({**_MANUAL, "automatic": True}, "names the migration"),
    ({**_GAP, "check": {"ctl": ["doctor"], "action": "x"}}, "exactly one"),
    ({k: v for k, v in _GAP.items() if k != "check"}, "names the check"),
    (_entry(check={"ctl": ["doctor"]}), "does not belong"),
    (_entry(since="1.6.0"), "later than the file"),
    (_entry(since="1.0.0"), "only a known_gap"),
    ({**_GAP, "since": "1.0.0", "until": "0.9.0"}, "later than since"),
    (_entry(applies_to={"profiles": "lifecycle"}), "non-empty list"),
    (_entry(applies_to={"topology": ["cloud"]}), "not one of"),
    ({**_FEATURE, "sets": {"env": {"lower": "x"}}}, "upper-case"),
])
def test_the_loader_names_file_and_position_of_what_breaks(tmp_path, entry, message):
    entry = {k: v for k, v in entry.items() if v is not None}
    path = _write(tmp_path / "changes", "1.5.0", [_entry(id="core.ok"), entry])
    with pytest.raises(cm.ManifestError) as caught:
        cm.load_manifest(path, "core")
    text = str(caught.value)
    assert str(path) in text and "entries[1]" in text and message in text, text


def test_the_schema_refuses_what_the_loader_refuses_for_the_kinds(tmp_path):
    for entry in ({**_FEATURE, "sets": {"run": "x"}}, _entry(sets={"env": {"A": "b"}}),
                  {k: v for k, v in _MANUAL.items() if k != "verify"},
                  {k: v for k, v in _GAP.items() if k != "check"},
                  _entry(check={"ctl": ["doctor"]}),
                  {**_FEATURE, "answer": {"key": "feature", "default": "yes"}}):
        doc = {"format": cm.FORMAT, "component": "core", "version": "1.5.0",
               "entries": [entry]}
        assert list(VALIDATOR.iter_errors(doc)), entry


def test_file_name_component_and_reuse_are_checked(tmp_path):
    folder = tmp_path / "changes"
    path = _write(folder, "1.5.0", [_entry()])
    path.rename(folder / "1.6.0.yaml")
    with pytest.raises(cm.ManifestError, match="does not match the file name"):
        cm.load_manifest(folder / "1.6.0.yaml")
    (folder / "1.6.0.yaml").unlink()
    with pytest.raises(cm.ManifestError, match="component: wiki expected"):
        cm.load_manifest(_write(folder, "1.5.0", [_entry()]), "wiki")
    _write(folder, "1.7.0", [_entry()])
    with pytest.raises(cm.ManifestError, match="never reused"):
        cm.load_dir(folder, "core")
    (folder / "1.7.0.yaml").unlink()
    (folder / "next.yaml").write_text("x: 1\n", "utf-8")
    with pytest.raises(cm.ManifestError, match="<x.y.z>.yaml"):
        cm.load_dir(folder, "core")


def test_an_id_twice_in_one_file_is_refused(tmp_path):
    with pytest.raises(cm.ManifestError, match="appears twice"):
        cm.load_manifest(_write(tmp_path, "1.5.0", [_entry(), _entry()]))


# ── collecting ──────────────────────────────────────────────────────────────


def _jump(tmp_path: Path) -> list[cm.Entry]:
    folder = tmp_path / "changes"
    _write(folder, "1.12.0", [_entry(id="core.old")])
    _write(folder, "1.13.0", [_entry(id="core.a"), {**_GAP, "id": "core.closed",
                                                    "until": "1.14.0"}])
    _write(folder, "1.14.0", [_entry(id="core.b"), {**_FEATURE, "id": "core.c"}])
    _write(folder, "1.15.0", [_entry(id="core.later")])
    return cm.load_dir(folder, "core")


def test_a_jump_over_two_releases_collects_both_in_order(tmp_path):
    entries = _jump(tmp_path)
    got = cm.collect([cm.Source("core", tuple(entries), "1.12.0", "1.14.0")], cm.Context())
    # 1.12.0 came with the installed version, 1.15.0 is past the target, and the gap is
    # closed by the target itself.
    assert [e.id for e in got] == ["core.a", "core.b", "core.c"]


def test_recorded_answers_are_not_asked_again(tmp_path):
    entries = _jump(tmp_path)
    recorded = {"components": {"core": {"core.a": {"answer": "ack"},
                                        "core.c": {"answer": "open"}}}}
    got = cm.collect([cm.Source("core", tuple(entries), "1.12.0", "1.14.0")], cm.Context(),
                     recorded)
    assert [e.id for e in got] == ["core.b", "core.c"]


@pytest.mark.parametrize(("applies", "ctx", "expected"), [
    ({"profiles": ["lifecycle", "audit"]}, cm.Context(profiles=frozenset({"audit"})), True),
    ({"profiles": ["lifecycle"]}, cm.Context(), False),
    ({"addons": ["paperless"]}, cm.Context(addons=frozenset({"paperless"})), True),
    ({"security_profile": ["kritis"]}, cm.Context(), False),
    ({"topology": ["distributed"]}, cm.Context(topology="distributed"), True),
    ({"profiles": ["lifecycle"], "topology": ["single"]},
     cm.Context(profiles=frozenset({"lifecycle"}), topology="distributed"), False),
])
def test_applies_to_ands_keys_and_ors_items(tmp_path, applies, ctx, expected):
    path = _write(tmp_path, "1.5.0", [_entry(applies_to=applies)])
    entries = cm.load_manifest(path)
    got = cm.collect([cm.Source("core", tuple(entries), "1.4.0", "1.5.0")], ctx)
    assert bool(got) is expected


# ── the walk-through ────────────────────────────────────────────────────────


def _walk(entries, provided=None, *, interactive=False, assume_yes=False, replies=(),
          ctx=None):
    replies = list(replies)
    said: list[str] = []
    decisions = cm.walk(entries, ctx or cm.Context(), provided, interactive=interactive,
                        assume_yes=assume_yes,
                        ask=lambda _e: replies.pop(0) if replies else None, say=said.append)
    return {d.entry.key: d.answer for d in decisions}, said


def _three(tmp_path) -> list[cm.Entry]:
    return cm.load_manifest(_write(tmp_path, "1.5.0", [_entry(), _FEATURE, _MANUAL, _GAP]))


def test_without_a_terminal_features_stay_off_and_acks_need_the_file_or_y(tmp_path):
    entries = _three(tmp_path)
    with pytest.raises(cm.ManifestError) as caught:
        _walk(entries)
    assert "core/core.thing" in str(caught.value) and "core/core.gap" in str(caught.value)
    answers, _ = _walk(entries, assume_yes=True)
    assert answers == {"core/core.thing": "ack", "core/core.feature": "no",
                       "core/core.step": "open", "core/core.gap": "ack"}


def test_the_answer_file_answers_and_y_never_answers_a_required_action(tmp_path):
    entries = _three(tmp_path)
    answers, _ = _walk(entries, {"core/core.thing": "ack", "core/core.feature": "yes",
                                 "core/core.gap": "ack"})
    assert answers["core/core.feature"] == "yes" and answers["core/core.step"] == "open"
    with pytest.raises(cm.ManifestError, match="a required action is not answered"):
        _walk(entries, {"core/core.step": "done"}, assume_yes=True)


def test_every_invalid_value_is_named_at_once_without_a_terminal(tmp_path):
    entries = _three(tmp_path)
    with pytest.raises(cm.ManifestError) as caught:
        _walk(entries, {"core/core.thing": "sure", "core/core.feature": "maybe"},
              assume_yes=True)
    text = str(caught.value)
    assert "core/core.thing: 'sure'" in text and "core/core.feature: 'maybe'" in text


def test_on_a_terminal_only_the_invalid_entry_is_asked_again(tmp_path):
    entries = _three(tmp_path)
    answers, said = _walk(entries, {"core/core.feature": "maybe"}, interactive=True,
                          replies=["ack", "nope", "yes", "ack"])
    assert answers["core/core.feature"] == "yes"
    assert any("asked again" in s for s in said)
    assert any("Please answer" in s for s in said)


def test_an_empty_reply_is_the_default_no_and_end_of_input_changes_nothing(tmp_path):
    entries = cm.load_manifest(_write(tmp_path, "1.5.0", [_FEATURE]))
    answers, _ = _walk(entries, interactive=True, replies=[""])
    assert answers == {"core/core.feature": "no"}
    with pytest.raises(cm.ManifestError, match="Nothing has been changed"):
        _walk(entries, interactive=True, replies=[])


def test_an_env_condition_sees_a_yes_of_the_same_run(tmp_path):
    feature = {**_FEATURE, "id": "core.events", "sets": {"env": {"EVENTS": "on"}}}
    setup = {**_MANUAL, "id": "core.events-setup", "applies_to": {"env": {"EVENTS": "on"}}}
    entries = cm.load_manifest(_write(tmp_path, "1.5.0", [feature, setup]))
    assert _walk(entries)[0] == {"core/core.events": "no"}
    assert _walk(entries, {"core/core.events": "yes"})[0] == {
        "core/core.events": "yes", "core/core.events-setup": "open"}
    on = cm.Context(env={"core": {"EVENTS": "on"}})
    assert "core/core.events-setup" in _walk(entries, ctx=on)[0]


def test_the_answer_file_follows_the_setup_rules(tmp_path):
    good = tmp_path / "answers.yaml"
    good.write_text(f"format: {cm.ANSWERS_FORMAT}\ncore/core.feature: yes\n", "utf-8")
    assert cm.load_answers(good, {"core/core.feature"}) == {"core/core.feature": "yes"}
    with pytest.raises(cm.ManifestError, match="unknown key"):
        cm.load_answers(good, {"core/core.other"})
    good.write_text("core/core.feature: yes\n", "utf-8")
    with pytest.raises(cm.ManifestError, match="format"):
        cm.load_answers(good, {"core/core.feature"})
    good.write_text(f"format: {cm.ANSWERS_FORMAT}\n#" + "x" * cm.MAX_ANSWERS_BYTES, "utf-8")
    with pytest.raises(cm.ManifestError, match="larger than 64 KiB"):
        cm.load_answers(good, set())


# ── recording ───────────────────────────────────────────────────────────────


def _config(tmp_path: Path) -> Path:
    config = tmp_path / "config"
    (config / "addons" / "wiki").mkdir(parents=True)
    (config / ".env").write_text("COMPOSE_PROJECT_NAME=papaia\nCOMPOSE_PROFILES=core\n",
                                 "utf-8")
    (config / "addons" / "wiki" / ".env").write_text("WIKI_MODE=plain\n", "utf-8")
    (config / "deployment.yaml").write_text("platform_version: 1.12.0\n", "utf-8")
    return config


def _audit(config: Path) -> list[dict]:
    path = config / images.AUDIT_LOG
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()] \
        if path.is_file() else []


def test_record_applies_a_yes_and_writes_one_row_per_answer(tmp_path):
    config = _config(tmp_path)
    feature = {**_FEATURE, "sets": {"env": {"FEATURE": "on"}, "profiles": ["lifecycle"]}}
    entries = cm.load_manifest(_write(tmp_path / "c", "1.5.0", [feature, _MANUAL]))
    wiki = cm.load_manifest(_write(tmp_path / "w", "2.0.0", [
        {**_FEATURE, "id": "wiki.mode", "sets": {"env": {"WIKI_MODE": "rich"}}}], "wiki"),
        "wiki")
    decisions, _ = _walk(entries + wiki, {"core/core.feature": "yes", "wiki/wiki.mode": "yes"})
    pending = tmp_path / "pending.json"
    cm.write_pending(pending, [cm.Decision(e, decisions[e.key]) for e in entries + wiki],
                     {"core": "1.5.0", "wiki": "2.0.0"})
    assert oct(pending.stat().st_mode & 0o777) == "0o600" or os.name == "nt"
    open_keys = cm.record(config, cm.read_pending(pending), upgrade_id="u1",
                          correlation=CORRELATION)
    assert open_keys == ["core/core.step"]
    env = (config / ".env").read_text("utf-8")
    assert "FEATURE=on" in env and "COMPOSE_PROFILES=core,lifecycle" in env
    assert "WIKI_MODE=rich" in (config / "addons" / "wiki" / ".env").read_text("utf-8")
    record = json.loads((config / cm.RECORD_PATH).read_text("utf-8"))
    assert record["format"] == cm.RECORD_FORMAT
    assert record["components"]["core"]["core.feature"]["answer"] == "yes"
    assert record["components"]["core"]["core.step"]["answer"] == "open"
    rows = _audit(config)
    assert [r["event"] for r in rows] == ["upgrade_change"] * 3
    assert rows[0]["operation"] == "upgrade.change.optional_feature"
    assert rows[0]["correlation_id"] == CORRELATION
    assert rows[0]["detail"] == {"upgrade_id": "u1", "component": "core",
                                 "entry": "core.feature", "version": "1.5.0",
                                 "answer": "yes", "verify": None}
    # A second run asks nothing that has a final answer.
    left = cm.collect([cm.Source("core", tuple(entries), "1.4.0", "1.5.0")], cm.Context(),
                      cm.load_record(config))
    assert [e.id for e in left] == ["core.step"]


def test_a_no_changes_nothing(tmp_path):
    config = _config(tmp_path)
    entries = cm.load_manifest(_write(tmp_path / "c", "1.5.0", [_FEATURE]))
    pending = tmp_path / "pending.json"
    cm.write_pending(pending, [cm.Decision(entries[0], "no")], {"core": "1.5.0"})
    before = (config / ".env").read_bytes()
    cm.record(config, cm.read_pending(pending), upgrade_id=None, correlation=None)
    assert (config / ".env").read_bytes() == before


# ── verify ──────────────────────────────────────────────────────────────────


def _ctl(tmp_path: Path, code: int) -> Path:
    script = tmp_path / "papaia-ctl"
    script.write_text(f"#!/bin/sh\necho 'person a@example.org'\nexit {code}\n", "utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


@pytest.mark.skipif(os.name == "nt", reason="runs a shell script as papaia-ctl")
@pytest.mark.parametrize(("code", "answer", "result"), [(0, "done", "passed"),
                                                         (1, "open", "failed"),
                                                         (2, "open", "error")])
def test_verify_records_only_the_result(tmp_path, code, answer, result):
    config = _config(tmp_path)
    entries = cm.load_manifest(_write(tmp_path / "c", "1.5.0", [_MANUAL]))
    pending = tmp_path / "pending.json"
    cm.write_pending(pending, [cm.Decision(entries[0], "open")], {"core": "1.5.0"})
    cm.record(config, cm.read_pending(pending), upgrade_id=None, correlation=None)
    got = cm.verify_open(config, {e.key: e for e in entries}, _ctl(tmp_path, code),
                         correlation=CORRELATION)
    assert got == [("core/core.step", result)]
    item = cm.load_record(config)["components"]["core"]["core.step"]
    assert item["answer"] == answer and item["verify"] == result
    assert "example.org" not in (config / images.AUDIT_LOG).read_text("utf-8")
    assert (cm.open_actions(config) == []) is (code == 0)


# ── the verbs ───────────────────────────────────────────────────────────────


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    _write(root / "changes", "1.13.0", [_entry(id="core.a"), {**_FEATURE, "id": "core.f"}])
    return root


def _main(tmp_path, root, config, *argv):
    return cli.main(["--repo-root", str(root), "--config-dir", str(config), *argv])


def test_change_walk_dry_run_lists_and_records_nothing(tmp_path, capsys):
    config, root = _config(tmp_path), _tree(tmp_path)
    out = tmp_path / "pending.json"
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0", "--to=1.13.0",
                 "--dry-run", "--yes", f"--out={out}") == 0
    text = capsys.readouterr().out
    assert "[core/core.a] info" in text and "A yes sets FEATURE=on. Default: no." in text
    assert "asks nothing" in text and not out.exists()
    assert not (config / cm.RECORD_PATH).exists()


def test_change_walk_dry_run_names_what_the_run_would_stop_at(tmp_path, capsys):
    config, root = _config(tmp_path), _tree(tmp_path)
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0", "--to=1.13.0",
                 "--dry-run") == 2
    assert "core/core.a: needs 'ack'" in capsys.readouterr().err


def test_change_walk_json_lists_the_entries_with_defaults_and_commands(tmp_path, capsys):
    config, root = _config(tmp_path), _tree(tmp_path)
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0", "--to=1.13.0",
                 "--dry-run", "--json", "--yes") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["format"] == cm.LISTING_FORMAT and doc["would_stop"] is None
    assert doc["targets"] == {"core": "1.13.0"}
    by_key = {e["key"]: e for e in doc["entries"]}
    assert by_key["core/core.a"]["kind"] == "info" and by_key["core/core.a"]["default"] is None
    assert by_key["core/core.f"]["default"] == "no"
    assert "FEATURE" in by_key["core/core.f"]["sets"]["env"]
    assert not (config / cm.RECORD_PATH).exists()


def test_change_walk_json_names_what_the_run_would_stop_at(tmp_path, capsys):
    config, root = _config(tmp_path), _tree(tmp_path)
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0", "--to=1.13.0",
                 "--dry-run", "--json") == 2
    captured = capsys.readouterr()
    assert "core/core.a" in json.loads(captured.out)["would_stop"]
    assert "The run would stop here" in captured.err


def test_change_walk_json_needs_a_dry_run(tmp_path, capsys):
    config, root = _config(tmp_path), _tree(tmp_path)
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0", "--to=1.13.0",
                 "--json", "--yes") == 2
    assert "dry run only" in capsys.readouterr().err


def test_change_walk_hands_over_and_change_record_records(tmp_path, capsys):
    config, root = _config(tmp_path), _tree(tmp_path)
    answers = tmp_path / "answers.yaml"
    answers.write_text(f"format: {cm.ANSWERS_FORMAT}\ncore/core.a: ack\ncore/core.f: 'yes'\n",
                       "utf-8")
    out = tmp_path / "pending.json"
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0", "--to=1.13.0",
                 f"--answers={answers}", f"--out={out}") == 0
    assert not (config / cm.RECORD_PATH).exists()  # only after R0
    assert _main(tmp_path, root, config, "change-record", f"--pending-file={out}",
                 f"--correlation-id={CORRELATION}") == 0
    assert "FEATURE=on" in (config / ".env").read_text("utf-8")
    assert len(_audit(config)) == 2
    capsys.readouterr()
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0", "--to=1.13.0",
                 f"--out={out}") == 0
    assert "nothing between" in capsys.readouterr().out


def test_change_walk_refuses_an_unknown_answer_key(tmp_path, capsys):
    config, root = _config(tmp_path), _tree(tmp_path)
    answers = tmp_path / "answers.yaml"
    answers.write_text(f"format: {cm.ANSWERS_FORMAT}\ncore/core.zzz: ack\n", "utf-8")
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0", "--to=1.13.0",
                 f"--answers={answers}") == 2
    assert "unknown key(s) core/core.zzz" in capsys.readouterr().err


def test_change_walk_stops_on_a_broken_manifest(tmp_path, capsys):
    config, root = _config(tmp_path), _tree(tmp_path)
    (root / "changes" / "1.13.0.yaml").write_text("format: x\n", "utf-8")
    assert _main(tmp_path, root, config, "change-walk", "--from=1.12.0",
                 "--to=1.13.0") == 2
    assert "1.13.0.yaml" in capsys.readouterr().err


# ── doctor upgrade_changes ──────────────────────────────────────────────────


def _doctor(config: Path, root: Path) -> doctor.CheckResult:
    return doctor.check_upgrade_changes(doctor.Context(config, root, run=None, probes=None,
                                                       now=None))


def test_doctor_skips_without_manifests(tmp_path):
    config = _config(tmp_path)
    assert _doctor(config, tmp_path / "empty").status == doctor.SKIP


def test_doctor_fails_for_an_open_action_and_warns_for_a_known_gap(tmp_path):
    config = _config(tmp_path)
    root = tmp_path / "installed"
    entries = cm.load_manifest(_write(root / "changes", "1.12.0", [
        _MANUAL, {**_GAP, "applies_to": {"profiles": ["core"]}}]))
    pending = tmp_path / "pending.json"
    cm.write_pending(pending, [cm.Decision(entries[0], "open")], {"core": "1.12.0"})
    cm.record(config, cm.read_pending(pending), upgrade_id=None, correlation=None)
    result = _doctor(config, root)
    assert result.status == doctor.FAIL and "core/core.step" in result.summary
    record = cm.load_record(config)
    record["components"]["core"]["core.step"]["answer"] = "done"
    (config / cm.RECORD_PATH).write_text(json.dumps(record), "utf-8")
    result = _doctor(config, root)
    assert result.status == doctor.WARN
    assert "papaia-ctl person verify-erasures" in result.summary


def test_doctor_passes_once_the_gap_is_closed(tmp_path):
    config = _config(tmp_path)
    (config / "deployment.yaml").write_text("platform_version: 1.13.0\n", "utf-8")
    root = tmp_path / "installed"
    _write(root / "changes", "1.12.0", [{**_GAP, "until": "1.13.0"}])
    assert _doctor(config, root).status == doctor.PASS


# ── upgrade.sh: asked in stage 0, recorded after R0 ─────────────────────────

_WALK = """
eval "$(declare -f _py_cli_at | sed '1s/^_py_cli_at/_harness_py_cli_at/')"
_py_cli_at() {
    if [ "$2" = change-walk ]; then
        echo "py_cli_at $*"
        local a
        for a in "$@"; do case "$a" in --out=*) echo '{}' > "${a#*=}" ;; esac; done
        return @WALK@
    fi
    _harness_py_cli_at "$@"
}
eval "$(declare -f py_cli | sed '1s/^py_cli/_harness_py_cli/')"
py_cli() {
    if [ "$1" = change-record ] || [ "$1" = change-verify ]; then
        echo "py_cli $*"
        return @RECORD@
    fi
    _harness_py_cli "$@"
}
"""


def _upgrade(tmp_path, call: str, *, walk: int = 0, record: int = 0):
    from test_images_scope import _upgrade_addons

    body = _WALK.replace("@WALK@", str(walk)).replace("@RECORD@", str(record)) + call
    done = _upgrade_addons(tmp_path, body)
    return done, done.stdout.splitlines()


def _at(calls: list[str], prefix: str) -> int:
    return next(i for i, c in enumerate(calls) if c.startswith(prefix))


def test_upgrade_asks_in_stage_0_and_records_after_r0(tmp_path):
    done, calls = _upgrade(tmp_path, "cmd_upgrade -y")
    assert done.returncode == 0, done.stderr
    walk = next(i for i, c in enumerate(calls) if " change-walk " in c)
    for flag in ("--from=1.9.0", "--to=1.10.0", "--topology=single", "--yes",
                 f"--installed-root={(tmp_path / 'repo').as_posix()}", "--out="):
        assert flag in calls[walk], flag
    assert "--dry-run" not in calls[walk] and "--interactive" not in calls[walk]
    record = _at(calls, "py_cli change-record")
    assert "--pending-file=" in calls[record] and "--correlation-id=" in calls[record]
    verify = next(i for i, c in enumerate(calls) if "image-verify" in c)
    begin = _at(calls, "py_cli upgrade-stage begin")
    assert verify < walk < calls.index("backup") < begin < record < _at(calls, "stop")


def test_a_dry_run_lists_and_records_nothing(tmp_path):
    done, calls = _upgrade(tmp_path, "cmd_upgrade --dry-run")
    assert done.returncode == 0, done.stderr
    assert any(" change-walk " in c and "--dry-run" in c for c in calls)
    assert not any(c.startswith("py_cli change-record") for c in calls)


def test_a_json_dry_run_puts_only_the_listing_on_standard_output(tmp_path):
    done, calls = _upgrade(tmp_path, "cmd_upgrade --dry-run --json")
    assert done.returncode == 0, done.stderr
    assert len(calls) == 1 and " change-walk " in calls[0], calls
    assert "--json" in calls[0] and "--dry-run" in calls[0]
    # What else the dry run says (here the calls of the other stage-0 checks) is on stderr.
    assert "upgrade-preflight" in done.stderr


def test_json_needs_a_dry_run(tmp_path):
    done, calls = _upgrade(tmp_path, "cmd_upgrade --json -y")
    assert done.returncode == 2
    assert "add --dry-run" in done.stderr
    assert not any(" change-walk " in c for c in calls)


def test_a_missing_answer_stops_before_anything_is_changed(tmp_path):
    done, calls = _upgrade(tmp_path, "cmd_upgrade -y", walk=2)
    assert done.returncode == 2
    assert "backup" not in calls
    assert not any(c.startswith(("stop", "phase2", "py_cli change-record")) for c in calls)


def test_the_answer_file_is_handed_to_the_walk(tmp_path):
    answers = tmp_path / "answers.yaml"
    answers.write_text(f"format: {cm.ANSWERS_FORMAT}\n", "utf-8")
    done, calls = _upgrade(tmp_path, f"cmd_upgrade -y --answers={answers.as_posix()}")
    assert done.returncode == 0, done.stderr
    assert any(f"--answers={answers.as_posix()}" in c for c in calls if " change-walk " in c)
    done, calls = _upgrade(tmp_path, f"cmd_upgrade -y --answers={tmp_path.as_posix()}/no")
    assert done.returncode == 2 and "no such file" in done.stderr
    assert not any("image-verify" in c for c in calls)


def test_a_failed_record_stops_before_the_stack_is_stopped(tmp_path):
    done, calls = _upgrade(tmp_path, "cmd_upgrade -y", record=2)
    assert done.returncode == 3
    assert not any(c.startswith(("stop", "phase2", "cmd_start")) for c in calls)
    assert any(c.startswith("log 1.9.0 1.10.0 failed") and "stage=record-changes" in c
               for c in calls)
    assert "--release-lock" in done.stderr


def test_verify_changes_runs_only_the_verify(tmp_path):
    done, calls = _upgrade(tmp_path, "cmd_upgrade --verify-changes")
    assert done.returncode == 0, done.stderr
    assert "py_cli change-verify" in calls
    assert not any("image-verify" in c or " change-walk " in c for c in calls)


# ── required actions: awaiting_action, resume, finalize ─────────────────────

_AFTER = {**_MANUAL, "id": "core.relay-setup", "after_lock": True}
_AUTO = {"id": "core.auto", "kind": "required_action", "title": "Done by a migration",
         "explanation": "Reshapes a file.", "automatic": True, "migration": "0042-reshape"}


def _recorded(tmp_path: Path, config: Path, entries_raw: list[dict], answers: dict) -> dict:
    root = tmp_path / "repo"
    entries = cm.load_manifest(_write(root / "changes", "1.12.0", entries_raw))
    pending = tmp_path / "pending.json"
    cm.write_pending(pending, [cm.Decision(e, answers[e.id]) for e in entries],
                     {"core": "1.12.0"})
    cm.record(config, cm.read_pending(pending), upgrade_id=None, correlation=None)
    return {e.key: e for e in entries}


def _ledger(config: Path, ids: list[str]) -> None:
    path = config / "migrations" / "applied.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"applied": [{"id": i} for i in ids]}), "utf-8")


def test_an_automatic_action_is_done_once_its_migration_ran(tmp_path):
    config = _config(tmp_path)
    entries = _recorded(tmp_path, config, [_AUTO], {"core.auto": "automatic"})
    got = cm.settle(config, entries, tmp_path / "none", correlation=None, applied=set())
    assert got == [("core/core.auto", "failed")]
    assert cm.open_actions(config) == ["core/core.auto"]
    got = cm.settle(config, entries, tmp_path / "none", correlation=None,
                    applied={"0042-reshape"})
    assert got == [("core/core.auto", "passed")]
    assert cm.open_actions(config) == []
    assert cm.load_record(config)["components"]["core"]["core.auto"]["answer"] == "done"


def test_after_lock_actions_do_not_hold_the_lock(tmp_path):
    config = _config(tmp_path)
    entries = _recorded(tmp_path, config, [_MANUAL, _AFTER],
                        {"core.step": "open", "core.relay-setup": "open"})
    assert cm.blocking(config, entries) == ["core/core.step"]
    assert cm.open_actions(config) == ["core/core.relay-setup", "core/core.step"]


def _stage_state(config: Path, finished: bool) -> None:
    from lib import upgrade_stages as us

    us.begin(config, source="1.12.0", target="1.13.0", restore_point="R0", steps=[])
    if finished:
        state = us.load_state(config)
        for stage in us.STAGES[:-1]:
            state["stages"][stage] = {"status": "ok", "seconds": 0}
        us._save(config, state)
        us.finish(config)


def test_resume_goes_on_as_before_while_a_run_is_unfinished(tmp_path):
    config = _config(tmp_path)
    root = tmp_path / "repo"
    _recorded(tmp_path, config, [_AFTER], {"core.relay-setup": "open"})
    _stage_state(config, finished=False)
    assert _main(tmp_path, root, config, "change-verify", "--if-finished") == 10


def test_resume_without_anything_open_goes_on_as_before(tmp_path):
    config = _config(tmp_path)
    assert _main(tmp_path, tmp_path / "repo", config, "change-verify", "--if-finished") == 10


def test_before_finish_waits_for_a_manual_action_and_shows_its_steps(tmp_path, capsys):
    config = _config(tmp_path)
    root = tmp_path / "repo"
    _recorded(tmp_path, config, [_MANUAL], {"core.step": "open"})
    # No papaia-ctl in this tree: the verify errs, the action stays open.
    assert _main(tmp_path, root, config, "change-verify", "--before-stage=finish") == 1
    captured = capsys.readouterr()
    assert "awaiting_action" in captured.err and "1. Do it." in captured.out
    assert cm.open_actions(config) == ["core/core.step"]


def test_before_finish_leaves_after_lock_actions_and_after_finish_shows_them(tmp_path,
                                                                             capsys):
    config = _config(tmp_path)
    root = tmp_path / "repo"
    _recorded(tmp_path, config, [_AFTER], {"core.relay-setup": "open"})
    assert _main(tmp_path, root, config, "change-verify", "--before-stage=finish") == 0
    assert cm.load_record(config)["components"]["core"]["core.relay-setup"]["verify"] is None
    capsys.readouterr()
    assert _main(tmp_path, root, config, "change-verify", "--after-finish") == 0
    out = capsys.readouterr().out
    assert "The write lock is off" in out and "core/core.relay-setup" in out


@pytest.mark.skipif(os.name == "nt", reason="runs a shell script as papaia-ctl")
def test_resume_after_the_lock_runs_only_the_verify(tmp_path):
    config = _config(tmp_path)
    root = tmp_path / "repo"
    _recorded(tmp_path, config, [_AFTER], {"core.relay-setup": "open"})
    _stage_state(config, finished=True)
    (root / "tools").mkdir(parents=True)
    _ctl(root / "tools", 0)
    assert _main(tmp_path, root, config, "change-verify", "--if-finished") == 0
    assert cm.open_actions(config) == []


def test_an_action_is_due_once_the_stage_with_its_new_code_is_over():
    assert cm.due_before("core", "me")
    assert not cm.due_before("papaia-data", "me")
    assert not cm.due_before("papaia-data", "data")
    assert cm.due_before("papaia-data", "studio")
    assert not cm.due_before("wiki", "assist")
    assert all(cm.due_before(c, "finish") for c in ("core", "papaia-assist", "wiki"))


def test_a_core_action_holds_the_first_module_stage(tmp_path, capsys):
    config = _config(tmp_path)
    root = tmp_path / "repo"
    entries = _recorded(tmp_path, config, [_MANUAL], {"core.step": "open"})
    assert cm.blocking(config, entries, "me") == ["core/core.step"]
    assert _main(tmp_path, root, config, "change-verify", "--before-stage=me") == 1
    assert "1. Do it." in capsys.readouterr().out
    assert _main(tmp_path, root, config, "change-verify", "--before-stage=core") == 2


def test_finalize_refuses_while_an_action_is_open(tmp_path):
    from lib import upgrade_stages as us

    config = _config(tmp_path)
    _recorded(tmp_path, config, [_AFTER], {"core.relay-setup": "open"})
    with pytest.raises(us.StageError, match="core/core.relay-setup"):
        us.finalize(config)


_PHASE2 = """
eval "$(declare -f py_cli | sed '1s/^py_cli/_harness_py_cli/')"
py_cli() {
    case "$1 ${2:-}" in
        "upgrade-stage steps")
            printf 'STAGE\\tdata\\tpapaia-data\\tkeep\\t-\\n'
            printf 'STAGE\\tfinish\\t-\\t-\\t-\\n'
            return 0 ;;
        "upgrade-stage record"|"upgrade-stage finish") echo "py_cli $*"; return 0 ;;
        "change-verify --before-stage=data") echo "py_cli $*"; return @DATA@ ;;
        "change-verify --before-stage=finish") echo "py_cli $*"; return @FINISH@ ;;
        "change-verify --after-finish") echo "py_cli $*"; return 0 ;;
    esac
    _harness_py_cli "$@"
}
_upgrade_move_gateway() { echo "move-gateway $1"; }
_upgrade_module_stages 1.9.0 1.10.0 R0 "" 0 0
"""


@pytest.mark.parametrize(("data", "finish"), [(0, 0), (1, 0), (0, 1)])
def test_the_stages_wait_for_open_actions(tmp_path, data, finish):
    from test_images_scope import _upgrade_addons

    body = _PHASE2.replace("@DATA@", str(data)).replace("@FINISH@", str(finish))
    done = _upgrade_addons(tmp_path, body)
    assert done.returncode == 0, done.stderr
    calls = done.stdout.splitlines()
    assert "py_cli change-verify --before-stage=data" in calls
    recorded = any(c.startswith("py_cli upgrade-stage record") for c in calls)
    if data:
        assert not recorded and "py_cli upgrade-stage finish" not in calls
        assert "before stage data" in done.stderr
    elif finish:
        assert recorded and "py_cli upgrade-stage finish" not in calls
        assert "before stage finish" in done.stderr
    else:
        assert calls.index("py_cli change-verify --before-stage=finish") \
            < calls.index("py_cli upgrade-stage finish") \
            < calls.index("py_cli change-verify --after-finish")
        # The gateway moves once the upgrade is complete (ADR 0057).
        assert calls.index("py_cli upgrade-stage finish") < calls.index("move-gateway 1.9.0")
    if data or finish:
        assert "awaiting the required action" in done.stderr
        assert "move-gateway 1.9.0" not in calls
        assert "papaia-ctl upgrade --resume" in done.stderr


def test_resume_of_a_finished_run_only_verifies(tmp_path):
    from test_images_scope import _upgrade_addons

    body = ('eval "$(declare -f py_cli | sed \'1s/^py_cli/_harness_py_cli/\')"\n'
            'py_cli() { case "$1 ${2:-}" in "change-verify --if-finished") '
            'echo "py_cli $*"; return 0 ;; esac; _harness_py_cli "$@"; }\n'
            "cmd_upgrade --resume\n")
    done = _upgrade_addons(tmp_path, body)
    assert done.returncode == 0, done.stderr
    calls = done.stdout.splitlines()
    assert "py_cli change-verify --if-finished" in calls
    assert not any("resume-check" in c for c in calls)

"""The drift check where it is used: the baseline, `overlay archive`, stage 0 of the upgrade
and `doctor overlay_drift` (lib/overlay_drift.py, lib/overlay_archive.py,
lib/overlay_upgrade.py, ADR 0039, Fidonis/papaia#647)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
import yaml
from test_render_core import _setup_minimal

from lib import change_manifest as cm
from lib import cli, common, doctor, images, overlay_archive, overlay_upgrade
from lib import overlay_drift as od

LITELLM = "ai/litellm/config.yaml"
OVERLAY = f"overlay/{LITELLM}"
COMPOSE = "overrides/docker-compose.mine.override.yml"
POSIX = os.name != "nt"


@pytest.fixture
def home(repo_root: Path, config_dir: Path) -> tuple[Path, Path]:
    _setup_minimal(repo_root, config_dir)
    (repo_root / "src" / "docker-compose.yml").write_text(
        "include:\n  - path: ./ai/librechat/docker-compose.yml\n", encoding="utf-8")
    (repo_root / "src/ai/librechat/docker-compose.yml").write_text(
        "services:\n  librechat:\n    image: stub\n    environment:\n      A: '1'\n"
        "    ports: ['3080:3080']\n", encoding="utf-8")
    # A value of the standard that the model gateway does not pin, so that a release may
    # change it.
    litellm = repo_root / "src" / LITELLM
    litellm.write_text(litellm.read_text("utf-8").replace(
        "litellm_settings:\n", "litellm_settings:\n  custom_timeout: 60\n"), encoding="utf-8")
    return repo_root, config_dir


def _write(config_dir: Path, rel: str, text: str) -> Path:
    path = config_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _standard(repo_root: Path, old: str, new: str) -> None:
    """The release changes a line of the LiteLLM configuration."""
    path = repo_root / "src" / LITELLM
    text = path.read_text("utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def _classes(report: od.Report, rel: str) -> dict[str, str]:
    return {u.path: u.cls for f in report.files if f.file == rel for u in f.units}


# -- the baseline -----------------------------------------------------------------------------


def test_the_baseline_keeps_digests_of_the_standard_and_never_a_value(home):
    repo_root, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings:\n  custom_timeout: 30\n")
    path = od.write_baseline(config_dir, repo_root)
    assert path == config_dir / od.BASELINE_PATH
    doc = json.loads(path.read_text("utf-8"))
    assert doc["format"] == od.BASELINE_FORMAT
    assert doc["version"] == (repo_root / "VERSION").read_text("utf-8").strip()
    assert doc["files"][OVERLAY]["units"] == {
        "litellm_settings.custom_timeout": od.digest(60)}
    assert "message_logging: true" not in path.read_text("utf-8")


def test_a_key_the_standard_changed_since_the_baseline_conflicts(home):
    repo_root, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings:\n  custom_timeout: 30\n")
    assert _classes(od.build(config_dir, repo_root), OVERLAY) == {
        "litellm_settings.custom_timeout": od.OVERRIDING}
    od.write_baseline(config_dir, repo_root)
    _standard(repo_root, "custom_timeout: 60", "custom_timeout: 90")
    assert _classes(od.build(config_dir, repo_root), OVERLAY) == {
        "litellm_settings.custom_timeout": od.CONFLICTING}
    # The run that moves the baseline makes it the operator's override again.
    od.write_baseline(config_dir, repo_root)
    assert _classes(od.build(config_dir, repo_root), OVERLAY) == {
        "litellm_settings.custom_timeout": od.OVERRIDING}


def test_a_key_the_standard_lost_since_the_baseline_is_orphaned(home):
    repo_root, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings:\n  custom_timeout: 30\n")
    od.write_baseline(config_dir, repo_root)
    _standard(repo_root, "custom_timeout: 60", "other_key: 1")
    report = od.build(config_dir, repo_root)
    assert _classes(report, OVERLAY) == {"litellm_settings.custom_timeout": od.ORPHANED}
    assert report.files[0].cls == od.ORPHANED


def test_a_file_that_cannot_be_compared_keeps_its_baseline_and_a_removed_file_drops_out(home):
    repo_root, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings:\n  custom_timeout: 30\n")
    _write(config_dir, COMPOSE, "services:\n  librechat:\n    environment: {A: '1'}\n")
    od.write_baseline(config_dir, repo_root)
    held = json.loads((config_dir / od.BASELINE_PATH).read_text("utf-8"))["files"]
    assert set(held) == {OVERLAY, COMPOSE}
    (config_dir / OVERLAY).write_text("litellm_settings: [broken\n", encoding="utf-8")
    (config_dir / COMPOSE).unlink()
    od.write_baseline(config_dir, repo_root)
    after = json.loads((config_dir / od.BASELINE_PATH).read_text("utf-8"))["files"]
    assert after == {OVERLAY: held[OVERLAY]}


def test_a_baseline_that_does_not_read_is_replaced_by_the_next_one(home):
    repo_root, config_dir = home
    target = config_dir / od.BASELINE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{ not json", encoding="utf-8")
    od.write_baseline(config_dir, repo_root)
    assert json.loads(target.read_text("utf-8"))["format"] == od.BASELINE_FORMAT


def test_the_baseline_verb_writes_it_and_reports_a_failure(home, capsys, monkeypatch):
    repo_root, config_dir = home
    argv = ["--repo-root", str(repo_root), "--config-dir", str(config_dir), "overlay-baseline"]
    assert cli.main(argv) == 0
    assert (config_dir / od.BASELINE_PATH).is_file()

    def refuse(*_a, **_k):
        raise OSError("read-only")

    monkeypatch.setattr(od.common, "atomic_write", refuse)
    assert cli.main(argv) == 3
    assert "not written: read-only" in capsys.readouterr().err


# -- trimming a file --------------------------------------------------------------------------


def test_a_structured_overlay_loses_its_redundant_keys_and_the_parents_that_stay_empty():
    text = (
        "# my notes\n"
        "litellm_settings:\n  turn_off_message_logging: true\n  mine: 1\n"
        "general_settings:\n  master_key: x\n"
    )
    out = overlay_archive.trimmed_text(
        OVERLAY, text, ["litellm_settings.turn_off_message_logging", "general_settings.master_key"])
    assert yaml.safe_load(out) == {"litellm_settings": {"mine": 1}}


def test_a_file_with_nothing_left_is_none():
    assert overlay_archive.trimmed_text(
        OVERLAY, "litellm_settings:\n  a: 1\n", ["litellm_settings.a"]) is None


def test_the_items_of_a_list_are_taken_out_by_their_position_not_their_index_in_the_report():
    items = ["a", "b", "c", "d"]
    text = yaml.safe_dump({"keys": items})
    drop = [f"keys[{od._short(item)}]" for item in ("a", "c")]
    assert yaml.safe_load(overlay_archive.trimmed_text(OVERLAY, text, drop)) == {
        "keys": ["b", "d"]}


def test_entries_of_model_list_are_trimmed_by_name():
    text = yaml.safe_dump({"model_list": [
        {"model_name": "a", "litellm_params": {"model": "x", "api_base": "y"}},
        {"model_name": "b", "litellm_params": {"model": "z"}},
    ]})
    out = overlay_archive.trimmed_text(
        OVERLAY, text,
        ["model_list[a].litellm_params.model", "model_list[a].litellm_params.api_base",
         "model_list[a].model_name"])
    assert yaml.safe_load(out) == {"model_list": [
        {"model_name": "b", "litellm_params": {"model": "z"}}]}


def test_a_json_overlay_is_written_back_as_json():
    out = overlay_archive.trimmed_text(
        "overlay/x/y.json", json.dumps({"a": 1, "b": {"c": 2}}), ["a"])
    assert json.loads(out) == {"b": {"c": 2}}


def test_compose_environment_in_both_forms_ports_and_tags_are_written_back():
    text = (
        "services:\n  librechat:\n    environment:\n      - A=1\n      - B=2\n"
        "    ports: ['3080:3080', '9000:9000']\n    cap_add: !reset []\n"
        "  other:\n    environment: {X: '1'}\n"
    )
    doc = overlay_archive._load(COMPOSE, text)
    flat = od.flatten_compose(doc)
    paths = ["services.librechat.environment.A", "services.other.environment.X",
             "services.librechat.ports[:3080:3080/tcp]"]
    assert all(p in flat.leaves for p in paths)
    out = overlay_archive.trimmed_text(COMPOSE, text, paths)
    assert "cap_add: !reset []" in out
    back = yaml.load(out, Loader=od._Loader)  # noqa: S506 - SafeLoader subclass
    assert back["services"]["librechat"]["environment"] == ["B=2"]
    assert back["services"]["librechat"]["ports"] == ["9000:9000"]
    assert "other" not in back["services"]


def test_a_unit_that_is_not_in_the_file_is_refused():
    with pytest.raises(overlay_archive.ArchiveError, match="not in the file"):
        overlay_archive.trimmed_text(OVERLAY, "a: 1\n", ["b"])


# -- archiving --------------------------------------------------------------------------------


def test_only_a_path_below_overlay_or_overrides_is_a_file_to_archive(tmp_path):
    for bad in ("../x", "overlay/../.env", ".env", "overlay", "overlay/", "certs/a.pem"):
        with pytest.raises(overlay_archive.ArchiveError):
            overlay_archive.relative(tmp_path, bad)
    assert overlay_archive.relative(tmp_path, f"overlay/{LITELLM}") == OVERLAY
    assert overlay_archive.relative(tmp_path, str(tmp_path / OVERLAY)) == OVERLAY


def _audit(config_dir: Path) -> list[dict]:
    path = config_dir / images.AUDIT_LOG
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()] \
        if path.is_file() else []


@pytest.mark.skipif(not POSIX, reason="file modes")
def test_a_whole_file_is_moved_with_its_mode_and_nothing_is_deleted(home):
    _, config_dir = home
    path = _write(config_dir, COMPOSE, "services:\n  a: {image: x}\n")
    path.chmod(0o640)
    result = overlay_archive.archive_file(config_dir, COMPOSE, correlation=None)
    assert result.moved and not path.exists()
    moved = config_dir / result.archive
    assert moved.read_text("utf-8") == "services:\n  a: {image: x}\n"
    assert stat.S_IMODE(moved.stat().st_mode) == 0o640
    for folder in (config_dir / overlay_archive.ARCHIVE_DIR, moved.parent):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    (row,) = _audit(config_dir)
    assert row["event"] == "overlay_archive" and row["operation"] == "overlay.archive"
    assert row["detail"]["file"] == COMPOSE and row["detail"]["moved"] is True


@pytest.mark.skipif(not POSIX, reason="file modes")
def test_a_file_without_its_redundant_keys_keeps_the_original_and_its_mode(home):
    _, config_dir = home
    text = "# mine\nlitellm_settings:\n  turn_off_message_logging: true\n  mine: 1\n"
    path = _write(config_dir, OVERLAY, text)
    path.chmod(0o600)
    result = overlay_archive.archive_file(
        config_dir, OVERLAY, paths=["litellm_settings.turn_off_message_logging"])
    assert not result.moved and result.units == 1
    assert (config_dir / result.archive).read_text("utf-8") == text
    assert yaml.safe_load(path.read_text("utf-8")) == {"litellm_settings": {"mine": 1}}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert _audit(config_dir)[0]["detail"]["units"] == 1


def test_an_override_without_the_marker_is_written_back_without_one(home):
    _, config_dir = home
    _write(config_dir, COMPOSE, "services:\n  librechat:\n    environment: {A: '1', B: '2'}\n")
    overlay_archive.archive_file(config_dir, COMPOSE, paths=["services.librechat.environment.A"])
    text = (config_dir / COMPOSE).read_text("utf-8")
    assert not common.is_generated_override(text)
    assert yaml.safe_load(text)["services"]["librechat"]["environment"] == {"B": "2"}


def test_a_file_that_changed_since_it_was_checked_is_not_touched(home):
    _, config_dir = home
    path = _write(config_dir, OVERLAY, "litellm_settings:\n  a: 1\n")
    digest = overlay_archive.digest_of(config_dir, OVERLAY)
    path.write_text("litellm_settings:\n  a: 2\n", encoding="utf-8")
    with pytest.raises(overlay_archive.ArchiveError, match="changed since"):
        overlay_archive.archive_file(config_dir, OVERLAY, paths=["litellm_settings.a"],
                                     expect_digest=digest)
    assert path.read_text("utf-8") == "litellm_settings:\n  a: 2\n"
    assert not (config_dir / overlay_archive.ARCHIVE_DIR).exists() and not _audit(config_dir)


def test_two_archives_of_one_file_in_a_second_do_not_overwrite_each_other(home):
    _, config_dir = home
    seen = set()
    for number in range(2):
        _write(config_dir, COMPOSE, f"services:\n  a: {{image: x{number}}}\n")
        seen.add(overlay_archive.archive_file(config_dir, COMPOSE).archive)
    assert len(seen) == 2
    assert sorted(p.read_text("utf-8") for p in
                  (config_dir / overlay_archive.ARCHIVE_DIR).rglob("*.yml")) == [
        "services:\n  a: {image: x0}\n", "services:\n  a: {image: x1}\n"]


@pytest.mark.skipif(not POSIX, reason="symbolic links")
def test_a_link_is_not_archived(home, tmp_path):
    _, config_dir = home
    target = tmp_path / "elsewhere.yml"
    target.write_text("a: 1\n", encoding="utf-8")
    link = config_dir / COMPOSE
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(target)
    with pytest.raises(overlay_archive.ArchiveError, match="not a file of its own"):
        overlay_archive.archive_file(config_dir, COMPOSE)


@pytest.mark.skipif(not POSIX, reason="owners")
def test_a_run_as_root_hands_the_archive_to_the_owner_of_the_configuration_directory(
        home, monkeypatch):
    _, config_dir = home
    _write(config_dir, COMPOSE, "services:\n  a: {image: x}\n")
    _write(config_dir, OVERLAY, "litellm_settings:\n  turn_off_message_logging: true\n")
    owner = config_dir.stat()
    chowned: list[tuple[Path, int, int]] = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", lambda path, uid, gid, **_kw: chowned.append(
        (Path(path), uid, gid)))
    moved = overlay_archive.archive_file(config_dir, COMPOSE)
    copied = overlay_archive.archive_file(
        config_dir, OVERLAY, paths=["litellm_settings.turn_off_message_logging"])
    archive = config_dir / overlay_archive.ARCHIVE_DIR
    handed = {path for path, uid, gid in chowned if (uid, gid) == (owner.st_uid, owner.st_gid)}
    # Every folder it made, and the archived file, belong to the owner of the directory.
    for result in (moved, copied):
        dest = config_dir / result.archive
        assert dest in handed
        for folder in dest.parents:
            assert folder in handed
            if folder == archive:
                break


@pytest.mark.skipif(not POSIX, reason="owners")
def test_a_run_not_as_root_changes_no_owner(home, monkeypatch):
    _, config_dir = home
    _write(config_dir, COMPOSE, "services:\n  a: {image: x}\n")
    chowned: list[Path] = []
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(os, "chown", lambda path, *_a, **_kw: chowned.append(Path(path)))
    overlay_archive.archive_file(config_dir, COMPOSE)
    assert chowned == []


def _journal_refuses(monkeypatch) -> None:
    def refuse(config_dir, row):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(images, "append_audit", refuse)


def test_a_journal_that_fails_after_the_move_is_a_note_not_an_error(home, monkeypatch):
    _, config_dir = home
    text = "services:\n  a: {image: x}\n"
    path = _write(config_dir, COMPOSE, text)
    _journal_refuses(monkeypatch)
    result = overlay_archive.archive_file(config_dir, COMPOSE)
    assert result.moved and not path.exists()
    assert (config_dir / result.archive).read_text("utf-8") == text
    assert result.audit_error == "Permission denied"


def test_a_journal_that_fails_after_the_rewrite_leaves_both_files_and_a_note(home, monkeypatch):
    _, config_dir = home
    text = "litellm_settings:\n  turn_off_message_logging: true\n  mine: 1\n"
    path = _write(config_dir, OVERLAY, text)
    _journal_refuses(monkeypatch)
    result = overlay_archive.archive_file(
        config_dir, OVERLAY, paths=["litellm_settings.turn_off_message_logging"])
    assert not result.moved and result.audit_error == "Permission denied"
    assert (config_dir / result.archive).read_text("utf-8") == text
    assert yaml.safe_load(path.read_text("utf-8")) == {"litellm_settings": {"mine": 1}}


def test_the_upgrade_names_the_missing_row_of_an_archived_file(home, monkeypatch):
    _, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings:\n  turn_off_message_logging: true\n  mine: 1\n")
    _journal_refuses(monkeypatch)
    doc = {"target": "1.15.0", "acks": [], "archive": overlay_upgrade.ARCHIVE_REDUNDANT,
           "files": {OVERLAY: {"paths": ["litellm_settings.turn_off_message_logging"],
                               "sha256": overlay_archive.digest_of(config_dir, OVERLAY)}}}
    messages = overlay_upgrade.apply(config_dir, doc, upgrade_id="u1", correlation=None)
    assert len(messages) == 1
    assert "1 redundant key(s) taken out; the original is in overlay-archive/" in messages[0]
    assert "(the audit row was not written: Permission denied)" in messages[0]
    assert "not archived" not in messages[0]


# -- the command ------------------------------------------------------------------------------


def _archive(home, *argv: str) -> int:
    repo_root, config_dir = home
    return cli.main(["--repo-root", str(repo_root), "--config-dir", str(config_dir),
                     "overlay-archive", *argv])


@pytest.fixture
def no_terminal(monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)


def test_nothing_is_archived_without_a_yes(home, capsys, no_terminal):
    _, config_dir = home
    _write(config_dir, COMPOSE, "services:\n  librechat:\n    environment: {A: '1'}\n")
    assert _archive(home, COMPOSE) == 2
    assert "without a yes" in capsys.readouterr().err
    assert (config_dir / COMPOSE).is_file() and not (config_dir / "overlay-archive").exists()


def test_the_command_succeeds_with_a_warning_when_only_the_journal_fails(
        home, capsys, no_terminal, monkeypatch):
    _, config_dir = home
    _write(config_dir, COMPOSE, "services:\n  librechat:\n    environment: {A: '1'}\n")
    _journal_refuses(monkeypatch)
    assert _archive(home, COMPOSE, "-y") == 0
    captured = capsys.readouterr()
    assert "moved to overlay-archive/" in captured.out
    assert "WARNING: the audit row could not be written (Permission denied)" in captured.err
    assert "ERROR" not in captured.err
    assert not (config_dir / COMPOSE).exists()


def test_a_yes_on_a_terminal_archives(home, capsys, monkeypatch):
    _, config_dir = home
    _write(config_dir, COMPOSE, "services:\n  librechat:\n    environment: {A: '1'}\n")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
    assert _archive(home, COMPOSE) == 0
    assert not (config_dir / COMPOSE).exists()
    monkeypatch.setattr("builtins.input", lambda _prompt="": "")
    _write(config_dir, COMPOSE, "services:\n  librechat:\n    environment: {A: '1'}\n")
    assert _archive(home, COMPOSE) == 2 and (config_dir / COMPOSE).exists()


def test_the_redundant_keys_only(home, capsys, no_terminal):
    _, config_dir = home
    _write(config_dir, COMPOSE,
           "services:\n  librechat:\n    environment: {A: '1', MINE: x}\n"
           "    ports: ['3080:3080']\n")
    assert _archive(home, COMPOSE, "--redundant-only", "-y") == 0
    out = capsys.readouterr().out
    assert "2 redundant key(s)" in out
    assert yaml.safe_load((config_dir / COMPOSE).read_text("utf-8")) == {
        "services": {"librechat": {"environment": {"MINE": "x"}}}}
    assert _archive(home, COMPOSE, "--redundant-only", "-y") == 0
    assert "no redundant key" in capsys.readouterr().out


def test_a_file_without_a_redundant_key_with_the_flag_and_a_file_that_is_all_redundant(
        home, capsys, no_terminal):
    _, config_dir = home
    _write(config_dir, COMPOSE, "services:\n  librechat:\n    environment: {A: '1'}\n")
    assert _archive(home, COMPOSE, "--redundant-only", "-y") == 0
    assert not (config_dir / COMPOSE).exists()
    assert "moved to overlay-archive/" in capsys.readouterr().out


def test_a_generated_a_missing_and_an_unknown_file_are_refused(home, capsys, no_terminal):
    _, config_dir = home
    _write(config_dir, "overrides/docker-compose.direct-ports.override.yml",
           f"{common.GENERATED_MARKER}\nservices: {{}}\n")
    for name, word in (("overrides/docker-compose.direct-ports.override.yml", "operator"),
                       ("overrides/docker-compose.gone.override.yml", "no such file"),
                       (".env", "expected a path below")):
        assert _archive(home, name, "-y") == 2
        assert word in capsys.readouterr().err
    assert (config_dir / "overrides/docker-compose.direct-ports.override.yml").is_file()


def test_the_unit_that_cannot_be_compared_is_archived_whole_only(home, capsys, no_terminal):
    _, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings: [broken\n")
    assert _archive(home, OVERLAY, "--redundant-only", "-y") == 2
    assert "cannot be told apart" in capsys.readouterr().err
    assert _archive(home, OVERLAY, "-y") == 0
    assert not (config_dir / OVERLAY).exists()


# -- stage 0 of the upgrade -------------------------------------------------------------------


def _conflict(home) -> str:
    """An overlay with a conflicting key and a redundant one; the key to acknowledge."""
    repo_root, config_dir = home
    _write(config_dir, OVERLAY,
           "litellm_settings:\n  custom_timeout: 30\n"
           "general_settings:\n  store_prompts_in_spend_logs: false\n")
    text = (repo_root / "src" / LITELLM).read_text("utf-8")
    assert "store_prompts_in_spend_logs: false" in text
    od.write_baseline(config_dir, repo_root)
    _standard(repo_root, "custom_timeout: 60", "custom_timeout: 90")
    return f"drift/{OVERLAY}#litellm_settings.custom_timeout"


def _walk(home, tmp_path, *argv: str) -> int:
    repo_root, config_dir = home
    return cli.main(["--repo-root", str(repo_root), "--config-dir", str(config_dir),
                     "change-walk", "--from=1.14.0", "--to=1.15.0",
                     f"--installed-root={repo_root}", *argv])


def test_a_standard_that_changed_needs_an_ack_in_stage_0(home, tmp_path, capsys):
    key = _conflict(home)
    assert _walk(home, tmp_path, "--dry-run") == 2
    captured = capsys.readouterr()
    assert "compared with the standard of 1.15.0" in captured.out
    assert f"[{key}] info" in captured.out and "1 conflicting" in captured.out
    assert f"{key}: needs 'ack'" in captured.err
    assert _walk(home, tmp_path, "--dry-run", "--yes") == 0


def test_an_answer_file_acknowledges_a_unit_by_its_key(home, tmp_path, capsys):
    key = _conflict(home)
    answers = tmp_path / "answers.yaml"
    answers.write_text(yaml.safe_dump({"format": cm.ANSWERS_FORMAT, key: "ack"}), encoding="utf-8")
    assert _walk(home, tmp_path, "--dry-run", f"--answers={answers}") == 0
    assert "A dry run asks nothing" in capsys.readouterr().out
    answers.write_text(yaml.safe_dump({"format": cm.ANSWERS_FORMAT, "drift/nothing#x": "ack"}),
                       encoding="utf-8")
    assert _walk(home, tmp_path, "--dry-run", f"--answers={answers}") == 2
    assert "unknown key" in capsys.readouterr().err


def test_the_listing_json_is_left_as_it_was(home, tmp_path, capsys):
    key = _conflict(home)
    assert _walk(home, tmp_path, "--dry-run", "--json") == 2
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["format"] == cm.LISTING_FORMAT and document["entries"] == []
    assert key in document["would_stop"]
    assert _walk(home, tmp_path, "--dry-run", "--json", "--yes") == 0
    assert json.loads(capsys.readouterr().out)["would_stop"] is None


def test_without_a_baseline_nothing_conflicts_and_the_run_says_so(home, tmp_path, capsys):
    repo_root, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings:\n  custom_timeout: 30\n")
    _standard(repo_root, "custom_timeout: 60", "custom_timeout: 90")
    assert _walk(home, tmp_path, "--dry-run") == 0
    assert "no baseline yet" in capsys.readouterr().out


def test_a_baseline_that_does_not_read_stops_stage_0_with_the_way_out(home, tmp_path, capsys):
    _, config_dir = home
    target = config_dir / od.BASELINE_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{", encoding="utf-8")
    assert _walk(home, tmp_path, "--dry-run", "--yes") == 2
    assert "remove changes/drift-baseline.json" in capsys.readouterr().err


def test_yes_acknowledges_but_never_archives(home, tmp_path, capsys):
    _conflict(home)
    out = tmp_path / "pending.json"
    assert _walk(home, tmp_path, "--yes", f"--out={out}") == 0
    pending = json.loads(out.read_text("utf-8"))
    assert pending["decisions"] == []
    assert pending["drift"]["archive"] == "no" and pending["drift"]["files"] == {}
    assert len(pending["drift"]["acks"]) == 1
    assert "redundant key(s)" in capsys.readouterr().out


def test_the_answer_file_says_yes_to_the_archive(home, tmp_path):
    key = _conflict(home)
    answers = tmp_path / "answers.yaml"
    answers.write_text(yaml.safe_dump({"format": cm.ANSWERS_FORMAT, key: "ack",
                                       "drift/archive": "redundant"}), encoding="utf-8")
    out = tmp_path / "pending.json"
    assert _walk(home, tmp_path, f"--answers={answers}", f"--out={out}") == 0
    drift = json.loads(out.read_text("utf-8"))["drift"]
    assert drift["archive"] == "redundant"
    assert drift["files"][OVERLAY]["paths"] == ["general_settings.store_prompts_in_spend_logs"]
    answers.write_text(yaml.safe_dump({"format": cm.ANSWERS_FORMAT, key: "ack",
                                       "drift/archive": "all"}), encoding="utf-8")
    assert _walk(home, tmp_path, f"--answers={answers}", f"--out={out}") == 2


def test_on_a_terminal_the_group_is_acknowledged_once_and_the_archive_asked(
        home, tmp_path, monkeypatch):
    _conflict(home)
    replies = iter(["ack", "y"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(replies))
    out = tmp_path / "pending.json"
    assert _walk(home, tmp_path, "--interactive", f"--out={out}") == 0
    drift = json.loads(out.read_text("utf-8"))["drift"]
    assert drift["archive"] == "redundant" and len(drift["acks"]) == 1
    assert next(replies, None) is None  # one question for the group, one for the archive


def test_a_run_without_a_terminal_and_without_an_answer_stops_at_the_acknowledgment(
        home, tmp_path, capsys):
    key = _conflict(home)
    out = tmp_path / "pending.json"
    assert _walk(home, tmp_path, f"--out={out}") == 2
    assert f"{key}: needs 'ack'" in capsys.readouterr().err and not out.exists()


def test_with_no_drift_and_no_manifest_the_walk_has_nothing_to_say(home, tmp_path, capsys):
    out = tmp_path / "pending.json"
    assert _walk(home, tmp_path, f"--out={out}") == 0
    assert "nothing between the installed and the target version" in capsys.readouterr().out
    assert json.loads(out.read_text("utf-8"))["decisions"] == []


# -- change-record ----------------------------------------------------------------------------


def _record(home, pending: Path) -> int:
    repo_root, config_dir = home
    return cli.main(["--repo-root", str(repo_root), "--config-dir", str(config_dir),
                     "change-record", f"--pending-file={pending}", "--upgrade-id=up-1"])


def test_the_record_audits_each_ack_and_archives_what_was_said_yes_to(home, tmp_path, capsys):
    key = _conflict(home)
    _, config_dir = home
    answers = tmp_path / "answers.yaml"
    answers.write_text(yaml.safe_dump({"format": cm.ANSWERS_FORMAT, key: "ack",
                                       "drift/archive": "redundant"}), encoding="utf-8")
    out = tmp_path / "pending.json"
    assert _walk(home, tmp_path, f"--answers={answers}", f"--out={out}") == 0
    assert _record(home, out) == 0
    rows = _audit(config_dir)
    assert [r["event"] for r in rows] == ["upgrade_change", "overlay_archive"]
    assert rows[0]["detail"]["component"] == "drift" and rows[0]["detail"]["answer"] == "ack"
    assert rows[0]["detail"]["entry"] == f"{OVERLAY}#litellm_settings.custom_timeout"
    assert yaml.safe_load((config_dir / OVERLAY).read_text("utf-8")) == {
        "litellm_settings": {"custom_timeout": 30}}
    assert "Overlay drift: overlay/" in capsys.readouterr().out
    assert not (config_dir / cm.RECORD_PATH).exists()  # drift is audited, not recorded


def test_a_file_that_changed_after_stage_0_is_left_alone_and_the_upgrade_goes_on(
        home, tmp_path, capsys):
    key = _conflict(home)
    _, config_dir = home
    answers = tmp_path / "answers.yaml"
    answers.write_text(yaml.safe_dump({"format": cm.ANSWERS_FORMAT, key: "ack",
                                       "drift/archive": "redundant"}), encoding="utf-8")
    out = tmp_path / "pending.json"
    assert _walk(home, tmp_path, f"--answers={answers}", f"--out={out}") == 0
    changed = (config_dir / OVERLAY).read_text("utf-8") + "extra: 1\n"
    (config_dir / OVERLAY).write_text(changed, encoding="utf-8")
    assert _record(home, out) == 0
    assert (config_dir / OVERLAY).read_text("utf-8") == changed
    assert "not archived: " in capsys.readouterr().out
    assert [r["event"] for r in _audit(config_dir)] == ["upgrade_change"]


def test_a_pending_file_of_an_earlier_walk_has_no_drift_part(home, tmp_path):
    pending = tmp_path / "pending.json"
    cm.write_pending(pending, [], {"core": "1.15.0"})
    assert "drift" not in json.loads(pending.read_text("utf-8"))
    assert _record(home, pending) == 0


# -- the plan ---------------------------------------------------------------------------------


def test_the_plan_keys_a_unit_by_its_file_and_path_and_never_asks_about_an_error(home):
    repo_root, config_dir = home
    key = _conflict(home)
    _write(config_dir, "overlay/ai/librechat/librechat.yaml", "a: [broken\n")
    plan = overlay_upgrade.plan(config_dir, repo_root, "1.15.0")
    assert {e.key for e in plan.entries} == {key}
    assert plan.keys == {key, overlay_upgrade.ARCHIVE_KEY}
    assert plan.redundant == {OVERLAY: ["general_settings.store_prompts_in_spend_logs"]}
    assert plan.redundant_count == 1
    assert any("not compared" in line for line in plan.lines())
    assert all(e.kind == cm.INFO and e.component == overlay_upgrade.DRIFT for e in plan.entries)


def test_a_service_the_standard_lost_is_one_orphan_entry(home):
    repo_root, config_dir = home
    _write(config_dir, COMPOSE, "services:\n  librechat:\n    image: mine\n    restart: always\n")
    od.write_baseline(config_dir, repo_root)
    (repo_root / "src/ai/librechat/docker-compose.yml").write_text(
        "services:\n  other:\n    image: stub\n", encoding="utf-8")
    plan = overlay_upgrade.plan(config_dir, repo_root, "1.15.0")
    assert [e.key for e in plan.entries] == [f"drift/{COMPOSE}#services.librechat"]
    assert "not in the standard of 1.15.0 any more" in plan.entries[0].title


def test_an_add_on_the_upgrade_moves_is_compared_at_its_target_for_overlay_files_too(
    home, tmp_path
):
    repo_root, config_dir = home
    old, new = tmp_path / "demo-1", tmp_path / "demo-2"
    for root, value in ((old, 1), (new, 2)):
        folder = root / "integration" / "ai" / "litellm"
        folder.mkdir(parents=True)
        (folder / "config.yaml").write_text(
            f"litellm_settings:\n  demo_flag: {value}\n", encoding="utf-8")
    path = config_dir / "deployment.yaml"
    doc = yaml.safe_load(path.read_text("utf-8")) or {}
    doc["addons"] = [{"name": "demo", "path": str(old), "version": "1.0.0", "active": True}]
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    _write(config_dir, OVERLAY, "litellm_settings:\n  demo_flag: 2\n")
    here = od.build(config_dir, repo_root, baseline=None)
    assert _classes(here, OVERLAY) == {"litellm_settings.demo_flag": od.OVERRIDING}
    moved = od.build(config_dir, repo_root, baseline=None, addon_paths={"demo": new})
    assert _classes(moved, OVERLAY) == {"litellm_settings.demo_flag": od.REDUNDANT}


# -- doctor -----------------------------------------------------------------------------------


def _doctor(home, profile: str | None = None):
    repo_root, config_dir = home
    if profile:
        env = config_dir / ".env"
        env.write_text(env.read_text("utf-8") + f"\nPAPAIA_SECURITY_PROFILE={profile}\n",
                       encoding="utf-8")
    return doctor.check_overlay_drift(
        doctor.Context(config_dir, repo_root, run=None, probes=None, now=None))


def test_doctor_passes_without_files_and_with_customising_only(home):
    _, config_dir = home
    assert _doctor(home).status == doctor.PASS
    _write(config_dir, OVERLAY, "litellm_settings:\n  custom_timeout: 30\n  mine: 1\n")
    result = _doctor(home)
    assert result.status == doctor.PASS and "distance: 1 file, 2 keys" in result.summary


def test_doctor_warns_for_redundant_keys(home):
    _, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings:\n  custom_timeout: 60\n")
    result = _doctor(home)
    assert result.status == doctor.WARN
    assert "1 redundant key(s) do nothing" in result.summary
    assert "overlay archive FILE --redundant-only" in result.summary


def test_doctor_warns_for_a_conflict_and_fails_under_kritis(home):
    repo_root, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings:\n  custom_timeout: 30\n")
    od.write_baseline(config_dir, repo_root)
    _standard(repo_root, "custom_timeout: 60", "custom_timeout: 90")
    warned = _doctor(home)
    assert warned.status == doctor.WARN
    assert "conflict with the standard or name what it lost" in warned.summary
    assert OVERLAY in warned.summary
    failed = _doctor(home, "kritis")
    assert failed.status == doctor.FAIL and failed.details["security_profile"] == "kritis"
    assert failed.details["conflicting_or_orphaned"] == [
        f"{OVERLAY}#litellm_settings.custom_timeout"]


def test_doctor_warns_for_a_file_it_cannot_compare_and_for_a_broken_baseline(home):
    _, config_dir = home
    _write(config_dir, OVERLAY, "litellm_settings: [broken\n")
    result = _doctor(home)
    assert result.status == doctor.WARN and "not compared" in result.summary
    (config_dir / "changes").mkdir(exist_ok=True)
    (config_dir / od.BASELINE_PATH).write_text("{", encoding="utf-8")
    assert "remove changes/drift-baseline.json" in _doctor(home).summary


def test_doctor_skips_without_the_standard(home):
    repo_root, _ = home
    (repo_root / "src" / "docker-compose.yml").unlink()
    assert _doctor(home).status == doctor.SKIP

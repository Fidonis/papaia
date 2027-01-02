"""The audit outboxes on the host: `doctor audit_outbox` and `papaia-ctl audit quarantine`
(lib/audit_outbox.py, docs/audit.md "Rows papaia-audit refuses").

The quarantine entries here are the ones the gateway's delivery writes
(test_model_gateway_audit.py makes them with the hook itself); the host only reads them,
warns about them and files those whose marker papaia-audit took.
"""

from __future__ import annotations

import calendar
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from lib import audit_outbox, cli, doctor, realm_sync, status

NOW = calendar.timegm((2026, 12, 10, 12, 0, 0, 0, 0, 0))


def _stamp(seconds: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(seconds))


def _outbox(config: Path, rows: list[dict], source: str = "litellm") -> Path:
    path = audit_outbox.outbox_path(config, source)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    audit_outbox.quarantine_path(config, source).touch()
    return path


def _row(seq: int, at: float = NOW) -> dict:
    return {"format": "papaia.audit/1", "source_seq": seq, "time": _stamp(at)}


def _entry(seq: int) -> dict:
    return {
        "format": audit_outbox.QUARANTINE_FORMAT, "time": _stamp(NOW), "source_seq": seq,
        "reason": "audit.invalid_submission", "sha256": "a" * 64, "line": "{}",
        "marker": {"source_seq": seq},
    }


def _quarantine(config: Path, entries: list[dict], tail: bytes = b"") -> Path:
    path = audit_outbox.quarantine_path(config, "litellm")
    path.write_bytes(b"".join(json.dumps(e).encode() + b"\n" for e in entries) + tail)
    return path


# ── state and doctor ──────────────────────────────────────────────────────────


def test_an_installation_without_outbox_has_nothing_to_report(tmp_path):
    assert audit_outbox.findings(tmp_path, now=NOW) == ([], {})


def test_an_outbox_that_shrinks_is_fine(tmp_path):
    _outbox(tmp_path, [_row(1, NOW - 120), _row(2, NOW - 60)])

    problems, details = audit_outbox.findings(tmp_path, now=NOW, minutes=60)

    assert problems == []
    assert details == {"litellm": {"rows": 2, "quarantined": 0}}


def test_an_outbox_whose_oldest_row_waits_too_long_is_reported(tmp_path):
    _outbox(tmp_path, [_row(1, NOW - 3 * 3600), _row(2, NOW)])

    problems, _ = audit_outbox.findings(tmp_path, now=NOW, minutes=60)

    assert len(problems) == 1
    assert "litellm: 2 rows wait" in problems[0] and "180 minutes" in problems[0]
    # The threshold is the operator's.
    assert audit_outbox.findings(tmp_path, now=NOW, minutes=240)[0] == []


@pytest.mark.parametrize(("value", "minutes"), [("15", 15), ("", 60), ("10080", 10080)])
def test_the_threshold_comes_from_the_root_env(tmp_path, monkeypatch, value, minutes):
    # The root .env, as every PAPAIA_* setting; the environment of papaia-ctl does not count.
    monkeypatch.setenv(audit_outbox.WARN_MINUTES_ENV, "5")
    (tmp_path / ".env").write_text(f"{audit_outbox.WARN_MINUTES_ENV}={value}\n",
                                   encoding="utf-8")  # fmt: skip
    assert audit_outbox.warn_minutes(tmp_path) == minutes


def test_without_the_setting_the_threshold_is_the_default(tmp_path):
    assert audit_outbox.warn_minutes(tmp_path) == audit_outbox.WARN_MINUTES_DEFAULT


@pytest.mark.parametrize("value", ["0", "x", "10081", "-5"])
def test_a_threshold_that_is_no_number_of_minutes_is_reported(tmp_path, value):
    _outbox(tmp_path, [_row(1)])
    ctx = _ctx(tmp_path, f"{audit_outbox.WARN_MINUTES_ENV}={value}\n")

    result = doctor.check_audit_outbox(ctx)

    assert result.status == doctor.WARN
    assert audit_outbox.WARN_MINUTES_ENV in result.summary


def test_a_quarantine_with_an_entry_is_reported_and_a_line_cut_short_is_not(tmp_path):
    _outbox(tmp_path, [])
    _quarantine(tmp_path, [_entry(4)], tail=b'{"format": "papaia.audit-quar')

    problems, details = audit_outbox.findings(tmp_path, now=NOW)

    assert details == {"litellm": {"rows": 0, "quarantined": 1}}
    assert problems == [
        "litellm: 1 rows papaia-audit refused are in quarantine; see "
        "'papaia-ctl audit quarantine --source=litellm'"
    ]


def test_a_last_outbox_line_without_its_newline_is_not_counted(tmp_path):
    path = _outbox(tmp_path, [_row(1)])
    with path.open("a", encoding="utf-8") as fh:
        fh.write('{"source_seq": 2')

    assert audit_outbox.state(tmp_path, "litellm").rows == 1


def test_an_outbox_that_is_a_link_is_refused(tmp_path):
    real = _outbox(tmp_path, [_row(1)])
    link = audit_outbox.outbox_path(tmp_path, "litellm")
    moved = real.with_name("elsewhere.jsonl")
    real.rename(moved)
    link.symlink_to(moved)

    with pytest.raises(audit_outbox.OutboxError):
        audit_outbox.state(tmp_path, "litellm")


def _ctx(config: Path, extra: str = "") -> doctor.Context:
    (config / ".env").write_text("COMPOSE_PROFILES=litellm\n" + extra, encoding="utf-8")
    (config / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    return doctor.Context(config, config, run=status.run_command, probes=doctor.Probes(),
                          now=datetime.now(timezone.utc))  # fmt: skip


def test_doctor_warns_on_the_quarantine_and_passes_otherwise(tmp_path, monkeypatch):
    _outbox(tmp_path, [_row(1, time.time())])
    ctx = _ctx(tmp_path)

    result = doctor.check_audit_outbox(ctx)
    assert result.status == doctor.PASS, result.summary

    _quarantine(tmp_path, [_entry(1)])
    result = doctor.check_audit_outbox(ctx)
    assert result.status == doctor.WARN
    assert "quarantine" in result.summary
    assert result.details == {"litellm": {"rows": 1, "quarantined": 1}}


@pytest.mark.parametrize("rows, status_", [(1, doctor.PASS), (0, doctor.SKIP)])
def test_doctor_says_that_it_does_not_see_the_rows_an_add_on_keeps(tmp_path, rows, status_):
    """The outbox of an add-on is in its own database (#1137)."""
    if rows:
        _outbox(tmp_path, [_row(1, time.time())])
    ctx = _ctx(tmp_path)
    (tmp_path / "deployment.yaml").write_text(
        "addons:\n- {name: tasks, path: /nowhere, active: true}\n"
        "- {name: notes, path: /nowhere, active: true}\n"
        "- {name: gone, path: /nowhere, active: false}\n", encoding="utf-8")

    result = doctor.check_audit_outbox(ctx)

    assert result.status == status_
    assert "of the core" in result.summary
    assert "cannot see" in result.summary and "notes, tasks" in result.summary
    assert "gone" not in result.summary


def test_doctor_fails_on_a_full_quarantine(tmp_path, monkeypatch):
    # No entry fits any more: the next refused row would hold the source for good.
    monkeypatch.setattr(audit_outbox, "_MAX_BYTES", audit_outbox.ENTRY_RESERVE + 100)
    _outbox(tmp_path, [_row(1, time.time())])
    _quarantine(tmp_path, [_entry(1)])

    result = doctor.check_audit_outbox(_ctx(tmp_path))

    assert result.status == doctor.FAIL
    assert "the quarantine is full" in result.summary
    assert result.details["litellm"]["quarantine_full"] is True


def test_a_bad_threshold_never_hides_a_full_quarantine(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_outbox, "_MAX_BYTES", audit_outbox.ENTRY_RESERVE + 100)
    _outbox(tmp_path, [_row(1, time.time())])
    _quarantine(tmp_path, [_entry(1)])

    result = doctor.check_audit_outbox(
        _ctx(tmp_path, f"{audit_outbox.WARN_MINUTES_ENV}=soon\n"))

    assert result.status == doctor.FAIL
    assert "the quarantine is full" in result.summary
    assert audit_outbox.WARN_MINUTES_ENV in result.summary


def test_doctor_names_the_circuit_breaker(tmp_path):
    _outbox(tmp_path, [])
    _quarantine(tmp_path, [_entry(seq) for seq in range(1, audit_outbox.QUARANTINE_LIMIT + 1)])

    problems, _ = audit_outbox.findings(tmp_path, now=NOW + 60)
    assert any("within the hour" in text for text in problems)
    problems, _ = audit_outbox.findings(tmp_path, now=NOW + 3601)
    assert not any("within the hour" in text for text in problems)


def test_the_breaker_counts_entries_dated_ahead_only_within_the_skew(tmp_path):
    ahead = [{**_entry(seq), "time": _stamp(NOW + 3600 * 24)} for seq in range(1, 4)]
    near = [{**_entry(seq), "time": _stamp(NOW + 60)} for seq in range(1, 4)]

    assert audit_outbox.recent(ahead, NOW) == 0
    assert audit_outbox.recent(near, NOW) == 3
    _outbox(tmp_path, [])
    _quarantine(tmp_path, ahead)
    assert audit_outbox.hold_reason(tmp_path, "litellm", now=NOW) is None


def test_resume_resets_the_breaker_with_one_audit_row_and_archive_keeps_it(
    tmp_path, capsys
):
    _outbox(tmp_path, [])
    now = time.time()
    _quarantine(tmp_path, [{**_entry(seq), "time": _stamp(now - 60)} for seq in (1, 2, 3)])
    assert audit_outbox.hold_reason(tmp_path, "litellm") == "quarantine_limit"
    base = ["--repo-root", str(tmp_path), "--config-dir", str(tmp_path), "audit-quarantine"]

    # It names the source it resumes.
    assert cli.main([*base, "--resume"]) == 2
    time.sleep(1.1)  # the entries' second is before the resume's
    assert cli.main([*base, "--source=litellm", "--resume"]) == 0

    assert "circuit breaker is reset" in capsys.readouterr().out
    assert audit_outbox.hold_reason(tmp_path, "litellm") is None
    problems, _ = audit_outbox.findings(tmp_path)
    assert not any("within the hour" in text for text in problems)
    rows = [json.loads(line) for line in
            realm_sync.audit_path(tmp_path).read_text().splitlines()]  # fmt: skip
    assert [r["operation"] for r in rows] == ["audit_quarantine.resume"]
    # An archive moves the entries and keeps the resume line.
    assert audit_outbox.archive(tmp_path, "litellm")[1:] == (3, 0)
    rest = audit_outbox.quarantine_path(tmp_path, "litellm").read_text().splitlines()
    assert [json.loads(line)["format"] for line in rest] == [audit_outbox.RESUME_FORMAT]


def _held(tmp_path) -> list[str]:
    _outbox(tmp_path, [])
    now = time.time()
    _quarantine(tmp_path, [{**_entry(seq), "time": _stamp(now - 60)} for seq in (1, 2, 3)])
    time.sleep(1.1)  # the entries' second is before a resume's
    return ["--repo-root", str(tmp_path), "--config-dir", str(tmp_path), "audit-quarantine",
            "--source=litellm", "--resume"]  # fmt: skip


def _ctl_rows(config: Path) -> list[dict]:
    path = realm_sync.audit_path(config)
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_an_audit_row_that_cannot_be_written_leaves_no_resume_line(tmp_path, monkeypatch,
                                                                    capsys):  # fmt: skip
    args = _held(tmp_path)
    before = audit_outbox.quarantine_path(tmp_path, "litellm").read_bytes()

    def broken(self, *a, **kw):
        raise realm_sync.RealmSyncError("the outbox is full")

    monkeypatch.setattr(realm_sync.AuditLog, "write", broken)

    assert cli.main(args) == 2
    assert "was not reset: the outbox is full" in capsys.readouterr().err
    assert audit_outbox.quarantine_path(tmp_path, "litellm").read_bytes() == before
    assert audit_outbox.hold_reason(tmp_path, "litellm") == "quarantine_limit"


def test_a_resume_line_that_cannot_be_written_is_recorded_as_an_error(tmp_path, monkeypatch):
    args = _held(tmp_path)

    def broken(*a, **kw):
        raise audit_outbox.OutboxError("no room")

    monkeypatch.setattr(audit_outbox, "resume", broken)

    assert cli.main(args) == 2
    assert [(r["operation"], r["result"]) for r in _ctl_rows(tmp_path)] == [
        ("audit_quarantine.resume", "allowed"), ("audit_quarantine.resume", "error")]
    assert audit_outbox.hold_reason(tmp_path, "litellm") == "quarantine_limit"


def test_doctor_warns_on_a_resume_line_no_audit_row_backs(tmp_path):
    args = _held(tmp_path)
    assert cli.main(args) == 0
    # Written by --resume: backed while the row waits in the outbox ...
    assert audit_outbox.unmatched_resumes(tmp_path, "litellm") == []
    # ... and after its delivery (outbox emptied, counter kept).
    realm_sync.audit_path(tmp_path).write_bytes(b"")
    assert audit_outbox.unmatched_resumes(tmp_path, "litellm") == []

    # One appended by hand, without the row or naming one that was never written.
    path = audit_outbox.quarantine_path(tmp_path, "litellm")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"format": audit_outbox.RESUME_FORMAT,
                             "time": "2026-12-10T12:00:00.000Z"}) + "\n")
        fh.write(json.dumps({"format": audit_outbox.RESUME_FORMAT,
                             "time": "2026-12-10T12:01:00.000Z", "correlation_id": "x",
                             "audit_seq": 99}) + "\n")  # fmt: skip

    assert audit_outbox.unmatched_resumes(tmp_path, "litellm") == [
        "2026-12-10T12:00:00.000Z", "2026-12-10T12:01:00.000Z"]
    problems, _ = audit_outbox.findings(tmp_path)
    assert sum("no audit_quarantine.resume row" in text for text in problems) == 2


def test_a_resume_line_naming_another_row_in_the_outbox_is_not_backed(tmp_path):
    args = _held(tmp_path)
    assert cli.main(args) == 0
    path = audit_outbox.quarantine_path(tmp_path, "litellm")
    line = json.loads(path.read_text().splitlines()[-1])
    line["correlation_id"] = "someone-else"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line) + "\n")

    assert len(audit_outbox.unmatched_resumes(tmp_path, "litellm")) == 1


def test_resume_as_root_writes_as_the_owner_of_the_configuration_directory(
    tmp_path, monkeypatch
):
    # A second host account with sudo: the files belong to the directory's owner, 0600,
    # and nothing is followed through a link.
    config = tmp_path / "config"
    config.mkdir(mode=0o700)
    args = _held(config)
    audit_outbox.quarantine_path(config, "litellm").chmod(0o600)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    assert cli.main(args) == 0

    owner = (config.stat().st_uid, config.stat().st_gid)
    for path in (audit_outbox.quarantine_path(config, "litellm"),
                 realm_sync.audit_path(config)):  # fmt: skip
        info = path.stat()
        assert (info.st_uid, info.st_gid) == owner and oct(info.st_mode)[-3:] == "600"
    assert audit_outbox.hold_reason(config, "litellm") is None


def test_resume_as_root_follows_no_link(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config"
    config.mkdir(mode=0o700)
    args = _held(config)
    path = audit_outbox.quarantine_path(config, "litellm")
    elsewhere = tmp_path / "elsewhere.jsonl"
    elsewhere.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(elsewhere)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    assert cli.main(args) == 2

    assert "was not reset" in capsys.readouterr().err
    assert audit_outbox.RESUME_FORMAT not in elsewhere.read_text()


def test_the_resume_format_is_the_one_of_the_gateway(monkeypatch):
    from test_model_gateway_class_guard import load_hooks

    assert load_hooks(monkeypatch).RESUME_FORMAT == audit_outbox.RESUME_FORMAT


def test_doctor_skips_without_an_outbox(tmp_path):
    assert doctor.check_audit_outbox(_ctx(tmp_path)).status == doctor.SKIP


# ── papaia-ctl audit quarantine ──────────────────────────────────────────────


def _cli(config: Path, *extra: str) -> int:
    return cli.main(["--repo-root", str(config), "--config-dir", str(config),
                     "audit-quarantine", *extra])  # fmt: skip


def test_the_list_names_seq_code_and_hash_never_the_row(tmp_path, capsys):
    _outbox(tmp_path, [])
    entry = _entry(3)
    entry["line"] = '{"secret-looking": "content"}'
    _quarantine(tmp_path, [entry])

    assert _cli(tmp_path) == 0

    out = capsys.readouterr().out
    assert "litellm: 1 rows in quarantine" in out
    assert "source_seq 3  audit.invalid_submission  sha256:" + "a" * 64 in out
    assert "secret-looking" not in out
    # Listing changes nothing.
    assert len(audit_outbox.quarantined(tmp_path, "litellm")) == 1


def test_archive_files_the_entries_whose_row_has_left_the_outbox(tmp_path, capsys):
    # Row 5 still waits in the outbox: the delivery sends its marker from the quarantine.
    _outbox(tmp_path, [_row(5), _row(6)])
    path = _quarantine(tmp_path, [_entry(2), _entry(5)])
    before = path.stat().st_ino

    assert _cli(tmp_path, "--archive") == 0

    out = capsys.readouterr().out
    assert "archived 1 entries to" in out and "kept 1 entries" in out
    assert [e["source_seq"] for e in audit_outbox.quarantined(tmp_path, "litellm")] == [5]
    # Rewritten in place: the gateway's single-file mount keeps the same file.
    assert path.stat().st_ino == before
    (archived,) = (tmp_path / audit_outbox.ARCHIVE_DIR).iterdir()
    assert archived.name.startswith("litellm-") and oct(archived.stat().st_mode)[-3:] == "600"
    assert [json.loads(line)["source_seq"] for line in archived.read_text().splitlines()] == [2]
    rows = [json.loads(line) for line in
            realm_sync.audit_path(tmp_path).read_text().splitlines()]  # fmt: skip
    (row,) = [r for r in rows if r["writer"] == audit_outbox.WRITER]
    assert row["operation"] == "audit_quarantine.archive"
    assert row["object_ref"] == {"type": "audit_quarantine", "id": "litellm"}

    # The doctor no longer warns about the archived entry, only about the waiting one.
    problems, _ = audit_outbox.findings(tmp_path, now=NOW)
    assert "1 rows papaia-audit refused" in problems[0]


def test_archive_with_nothing_to_move_writes_nothing(tmp_path):
    _outbox(tmp_path, [_row(5)])
    _quarantine(tmp_path, [_entry(5)])

    assert _cli(tmp_path, "--archive") == 0

    assert not (tmp_path / audit_outbox.ARCHIVE_DIR).exists()
    assert not realm_sync.audit_path(tmp_path).exists()


def test_archive_waits_for_the_lock_of_the_delivery(tmp_path):
    import fcntl
    import threading

    _outbox(tmp_path, [])
    path = _quarantine(tmp_path, [_entry(1)])
    fd = os.open(path, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    done = threading.Event()
    worker = threading.Thread(
        target=lambda: (audit_outbox.archive(tmp_path, "litellm"), done.set())
    )
    worker.start()
    assert not done.wait(0.3)
    os.close(fd)
    worker.join(5)
    assert done.is_set()
    assert audit_outbox.quarantined(tmp_path, "litellm") == []


def test_archive_as_root_files_as_the_owner_of_the_configuration_directory(
    tmp_path, monkeypatch, capsys
):
    # A second host account with sudo, as for --resume: the archive folder, the archive
    # and papaia-ctl's row belong to the directory's owner, so a later --archive of that
    # owner can add to the folder.
    config = tmp_path / "config"
    config.mkdir(mode=0o700)
    _outbox(config, [])
    _quarantine(config, [_entry(1)]).chmod(0o600)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    assert _cli(config, "--archive") == 0

    assert "archived 1 entries to" in capsys.readouterr().out
    owner = (config.stat().st_uid, config.stat().st_gid)
    folder = config / audit_outbox.ARCHIVE_DIR
    (archived,) = folder.iterdir()
    assert archived.name.startswith("litellm-") and archived.name.endswith(".jsonl")
    for path, mode in ((folder, "700"), (archived, "600"),
                       (realm_sync.audit_path(config), "600")):  # fmt: skip
        info = path.stat()
        assert (info.st_uid, info.st_gid) == owner and oct(info.st_mode)[-3:] == mode
    assert [json.loads(line)["source_seq"] for line in archived.read_text().splitlines()] == [1]
    assert audit_outbox.quarantined(config, "litellm") == []


def test_archive_as_root_follows_no_link(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config"
    config.mkdir(mode=0o700)
    _outbox(config, [])
    _quarantine(config, [_entry(1)]).chmod(0o600)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (config / audit_outbox.ARCHIVE_DIR).symlink_to(elsewhere)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    assert _cli(config, "--archive") == 2

    assert "symbolic link" in capsys.readouterr().err
    assert list(elsewhere.iterdir()) == []
    assert len(audit_outbox.quarantined(config, "litellm")) == 1


def test_an_unknown_source_is_refused(tmp_path, capsys):
    assert _cli(tmp_path, "--source=papaia-flow") == 2
    assert "has no outbox here" in capsys.readouterr().err

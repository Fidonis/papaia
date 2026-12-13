"""The host's audit journal `audit/papaia-ctl.jsonl` has one format: papaia.host-journal/1.

The journal stays on the host and is never delivered to papaia-audit, so its rows are not
papaia.audit/1 rows (#633). Every writer of the journal writes images.JOURNAL_FORMAT and
a row tools/schemas/host-journal.v1.schema.json describes; conftest.py holds every line a
test leaves in a journal to the same schema (audit_row_check.journal_lines_off_format).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import audit_row_check
import pytest

from lib import (
    backup_crypt,
    breakglass,
    connect_profile,
    erasure_mirror,
    idp_console,
    images,
    model_gateway,
    module_actions,
    paperless_gate,
    prerelease_anchor,
    recover_snapshot,
)

LIB = Path(__file__).resolve().parents[1] / "lib"
SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "host-journal.v1.schema.json"
CID = "5b0f3c1e-7d2a-4e8b-9c41-2f6a8d0e1b37"


def _journal(config: Path) -> list[dict]:
    return [json.loads(line) for line in
            (config / images.AUDIT_LOG).read_text(encoding="utf-8").splitlines()]  # fmt: skip


def _assert_journal(row: dict) -> None:
    assert row["format"] == images.JOURNAL_FORMAT
    assert audit_row_check.journal_problems(row) == [], row


def test_the_schema_names_the_format_the_writers_write():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["properties"]["format"] == {"const": images.JOURNAL_FORMAT}
    assert images.JOURNAL_FORMAT == "papaia.host-journal/1"
    assert images.AUDIT_LOG == Path("audit") / "papaia-ctl.jsonl"


@pytest.mark.parametrize("row", [
    images.audit_row("start", 3, CID),
    images.acceptance_row("paperless", ["ghcr.io/example/app@sha256:" + "a" * 64], CID),
    images.forget_row("paperless", ["ghcr.io/example/app@sha256:" + "a" * 64], CID),
    breakglass.test_path_row("create", "1.13.0-rc.1", CID),
    prerelease_anchor.audit_row("start", prerelease_anchor.Anchor(Path("key.pem"), "ab" * 32,
                                                                  "1.13.0-rc.1"),
                                "cd" * 32, CID),
    prerelease_anchor.audit_row("start", prerelease_anchor.Anchor(Path("key.pem"), "ab" * 32,
                                                                  "1.13.0-rc.1"),
                                None, CID, result="denied"),
    idp_console.audit_row("open", by="anna", until=1_800_000_000, reason="ticket 7",
                          correlation=CID),
    idp_console.audit_row("open", by="anna", result="denied", note="not allowed",
                          correlation=CID),
    idp_console.audit_row("close", by="anna", result="failed", note="proxy host",
                          correlation=CID),
    idp_console.audit_row("removed", by=None, note="expired", correlation=CID),
    module_actions._row("restore", "module_action_run", "delete", "allowed", None,
                        {"addon": "flow", "action": "erasure-replay", "exit_code": 0}, CID),
    module_actions._row("restore", "erasure_probe", "check", "error", "erasure_probe_failed",
                        {"modules": {}}, CID),
], ids=lambda row: f"{row['operation']}-{row['event']}-{row['result']}")
def test_every_row_builder_of_the_journal_writes_its_format(row):
    _assert_journal(row)


def test_every_writer_of_the_journal_appends_its_format(tmp_path, monkeypatch):
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setenv("PAPAIA_CORRELATION_ID", CID)
    backup_crypt.audit(config, "backup-key-check", "backup_key_checked", {"id": "P1"})
    erasure_mirror._audit(config, "erasure-mirror", "erasure_mirror_written", "write",
                          {"added": 2})
    erasure_mirror._audit(config, "erasure-mirror", "erasure_mirror_written", "write",
                          {"added": 0}, error="journal_unavailable")
    recover_snapshot.record(config, result="ok", rollback_keys=1, mirror_added=0,
                            duration_s=3, correlation_id=CID)
    recover_snapshot.record(config, result="failed", rollback_keys=0, mirror_added=0,
                            duration_s=1, correlation_id=CID)
    connect_profile._audit(config, CID, failed=False)
    connect_profile._audit(config, CID, failed=True)
    paperless_gate._audit(config, "paperless-gate", "paperless_gate_secret_created", CID)
    model_gateway._audit(config, "model_key_created", {"module": "flow"}, CID)

    rows = _journal(config)
    assert len(rows) == 9
    for row in rows:
        _assert_journal(row)
    assert {(r["result"], r["error_code"] is None) for r in rows} == {
        ("allowed", True), ("error", False), ("failed", False),
    }


def test_a_row_of_papaia_audit_is_not_a_journal_row():
    row = images.audit_row("start", 1, CID)
    row["format"] = "papaia.audit/1"
    assert audit_row_check.journal_problems(row)
    for key, value in (("source_seq", 1), ("role", "caller"), ("effect", "send"),
                       ("error_code", "refused")):
        bad = {**images.audit_row("start", 1, CID), key: value}
        assert audit_row_check.journal_problems(bad), key
    # A step of a named person names that person; one of papaia-ctl names nobody.
    anonymous = {**idp_console.audit_row("open", by="anna", correlation=CID), "sub": None}
    assert audit_row_check.journal_problems(anonymous)


@pytest.mark.old_journal_lines
@pytest.mark.refused_audit_rows
def test_the_check_reports_a_line_of_an_earlier_core(tmp_path):
    config = tmp_path / "config"
    images.append_audit(config, images.audit_row("start", 1, CID))
    old = images.audit_row("start", 1, CID)
    old["format"] = "papaia.audit/1"
    with open(config / images.AUDIT_LOG, "ab") as handle:
        handle.write(images.audit_line(old))
    # The outbox of the same name is papaia.audit/1 and not the journal.
    (config / "audit" / "outbox").mkdir()
    (config / "audit" / "outbox" / "papaia-ctl.jsonl").write_bytes(images.audit_line(old))

    found = audit_row_check.journal_lines_off_format(tmp_path)

    assert len(found) == 1
    assert found[0].startswith(f"{Path('config') / images.AUDIT_LOG}:2: format:"), found


_LITERAL = re.compile(r"""["']format["']\s*:\s*["']papaia\.audit/1["']""")


def test_no_writer_of_the_journal_spells_the_delivered_format():
    # A module that appends to the journal builds its rows with images.JOURNAL_FORMAT; a
    # literal papaia.audit/1 there is a row of the journal in the wrong format.
    writers = []
    for path in sorted(LIB.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "append_audit(" in text or "audit_line(" in text:
            writers.append(path.name)
            assert not _LITERAL.search(text), path.name
    assert {"images.py", "backup_crypt.py", "erasure_mirror.py", "module_actions.py",
            "recover_snapshot.py", "idp_console.py", "pairing_approval.py"} <= set(writers)

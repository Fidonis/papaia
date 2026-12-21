"""The verbs a node answers for the delivery of its audit rows by the controller
(lib/node_audit_outbox.py, lib/node_shell.py; docs/audit.md, "Rows of other nodes")."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from test_node_shell import remote_node, run

from lib import node_audit_outbox, node_shell, realm_sync

REPO = Path(__file__).resolve().parents[2]


def _write(config: Path, count: int = 1, *, writer: str = "papaia-ctl/realm-sync") -> None:
    with realm_sync.AuditLog(realm_sync.audit_path(config), "corr-1", writer=writer) as log:
        for i in range(count):
            log.write(
                realm_sync.Change("client", f"c{i}", "created", "create"), "allowed", host=True
            )


def _lines(config: Path) -> list[bytes]:
    return realm_sync.audit_path(config).read_bytes().splitlines(keepends=True)


def _digest(lines: list[bytes]) -> str:
    return hashlib.sha256(b"".join(lines)).hexdigest()


def test_the_paths_are_the_ones_the_writer_uses(tmp_path):
    outbox = realm_sync.audit_path(tmp_path)
    assert tmp_path / node_audit_outbox.OUTBOX == outbox
    assert tmp_path / node_audit_outbox.COUNTER == realm_sync.seq_path(outbox)


def test_the_node_side_needs_no_papaia_kit():
    """A node's Python has PyYAML only (lib/cli.py skips the delivery there too)."""
    code = (
        "import sys; sys.modules['papaia_kit'] = None; "
        "import lib.node_shell, lib.node_audit_outbox"
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO / "tools",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr


# ── reading ────────────────────────────────────────────────────────────────


def test_the_rows_are_read_as_they_are_without_changing_anything(tmp_path):
    _write(tmp_path, 3)
    before = realm_sync.audit_path(tmp_path).read_bytes()

    answer = node_audit_outbox.read_rows(tmp_path)

    assert answer["corrupt"] is False and answer["more"] is False
    assert [json.loads(line)["source_seq"] for line in answer["rows"]] == [1, 2, 3]
    assert "\n".join(answer["rows"]).encode() + b"\n" == before
    assert realm_sync.audit_path(tmp_path).read_bytes() == before


def test_a_node_without_an_outbox_has_no_rows(tmp_path):
    assert node_audit_outbox.read_rows(tmp_path) == {"rows": [], "corrupt": False, "more": False}


def test_a_row_that_is_still_being_written_waits(tmp_path):
    _write(tmp_path, 2)
    with realm_sync.audit_path(tmp_path).open("ab") as fh:
        fh.write(b'{"format": "papaia.audit/1", "source_seq": 3')
    assert len(node_audit_outbox.read_rows(tmp_path)["rows"]) == 2


@pytest.mark.parametrize("garbage", [b"not json\n", b"{}\n", b'{"source_seq": 0}\n', b"\n"])
def test_a_line_that_is_no_row_ends_the_list(tmp_path, garbage):
    _write(tmp_path, 2)
    later = json.loads(_lines(tmp_path)[0])
    later["source_seq"] = 3
    with realm_sync.audit_path(tmp_path).open("ab") as fh:
        fh.write(garbage + json.dumps(later).encode() + b"\n")
    answer = node_audit_outbox.read_rows(tmp_path)
    assert len(answer["rows"]) == 2 and answer["corrupt"] is True


def test_a_source_seq_that_does_not_rise_ends_the_list(tmp_path):
    _write(tmp_path, 2)
    line = _lines(tmp_path)[0]
    with realm_sync.audit_path(tmp_path).open("ab") as fh:
        fh.write(line)
    answer = node_audit_outbox.read_rows(tmp_path)
    assert len(answer["rows"]) == 2 and answer["corrupt"] is True


def test_no_more_than_500_rows_come_at_once(tmp_path):
    _write(tmp_path, 503)
    answer = node_audit_outbox.read_rows(tmp_path)
    assert len(answer["rows"]) == 500 and answer["more"] is True


def test_the_answer_is_bounded_in_bytes(tmp_path, monkeypatch):
    _write(tmp_path, 10)
    size = len(_lines(tmp_path)[0])
    monkeypatch.setattr(node_audit_outbox, "MAX_READ_BYTES", size * 3 + 1)
    answer = node_audit_outbox.read_rows(tmp_path)
    assert len(answer["rows"]) == 3 and answer["more"] is True


def test_a_link_is_not_followed(tmp_path):
    realm_sync.audit_path(tmp_path).parent.mkdir(parents=True)
    other = tmp_path / "other"
    other.write_text("{}\n")
    realm_sync.audit_path(tmp_path).symlink_to(other)
    with pytest.raises(node_audit_outbox.OutboxError):
        node_audit_outbox.read_rows(tmp_path)


# ── dropping ───────────────────────────────────────────────────────────────


def test_the_first_rows_leave_and_the_rest_stays(tmp_path):
    _write(tmp_path, 5)
    lines = _lines(tmp_path)

    left = node_audit_outbox.drop_rows(tmp_path, 3, _digest(lines[:3]))

    assert left == 2
    assert _lines(tmp_path) == lines[3:]
    assert stat.S_IMODE(realm_sync.audit_path(tmp_path).stat().st_mode) == 0o600
    # The numbering goes on where it was, also when everything leaves.
    node_audit_outbox.drop_rows(tmp_path, 2, _digest(lines[3:]))
    assert realm_sync.audit_path(tmp_path).read_bytes() == b""
    assert realm_sync.seq_path(realm_sync.audit_path(tmp_path)).read_text().strip() == "5"
    _write(tmp_path, 1)
    assert json.loads(_lines(tmp_path)[0])["source_seq"] == 6


def test_a_row_being_written_stays_with_the_rest(tmp_path):
    _write(tmp_path, 2)
    lines = _lines(tmp_path)
    with realm_sync.audit_path(tmp_path).open("ab") as fh:
        fh.write(b'{"source_seq": 3')
    assert node_audit_outbox.drop_rows(tmp_path, 2, _digest(lines)) == 0
    assert realm_sync.audit_path(tmp_path).read_bytes() == b'{"source_seq": 3'


def test_rows_that_are_not_what_was_read_stay(tmp_path):
    _write(tmp_path, 3)
    lines = _lines(tmp_path)
    before = realm_sync.audit_path(tmp_path).read_bytes()
    with pytest.raises(node_audit_outbox.RequestError, match="nothing was removed"):
        node_audit_outbox.drop_rows(tmp_path, 3, _digest([lines[1], lines[0], lines[2]]))
    with pytest.raises(node_audit_outbox.RequestError, match="nothing was removed"):
        node_audit_outbox.drop_rows(tmp_path, 4, _digest(lines))
    assert realm_sync.audit_path(tmp_path).read_bytes() == before


@pytest.mark.parametrize(
    ("count", "digest"),
    [(0, "a" * 64), (501, "a" * 64), (1, "A" * 64), (1, "a" * 63), (1, "../x")],
)
def test_a_request_that_does_not_fit_is_refused(tmp_path, count, digest):
    _write(tmp_path, 1)
    with pytest.raises(node_audit_outbox.RequestError):
        node_audit_outbox.drop_rows(tmp_path, count, digest)


def test_a_run_that_writes_rows_keeps_the_drop_waiting(tmp_path, monkeypatch):
    _write(tmp_path, 2)
    lines = _lines(tmp_path)
    monkeypatch.setattr(node_audit_outbox, "LOCK_SECONDS", 0.2)
    with realm_sync.AuditLog(realm_sync.audit_path(tmp_path), "corr-2"):
        with pytest.raises(node_audit_outbox.OutboxError, match="another papaia-ctl run"):
            node_audit_outbox.drop_rows(tmp_path, 2, _digest(lines))
    assert _lines(tmp_path) == lines


def test_a_failed_rewrite_leaves_the_outbox_and_no_temp_file(tmp_path, monkeypatch):
    _write(tmp_path, 2)
    lines = _lines(tmp_path)

    def broken(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(OSError):
        node_audit_outbox.drop_rows(tmp_path, 1, _digest(lines[:1]))
    assert _lines(tmp_path) == lines
    assert sorted(p.name for p in realm_sync.audit_path(tmp_path).parent.iterdir()) == [
        "papaia-ctl.jsonl",
        "papaia-ctl.seq",
    ]


# ── the verbs ──────────────────────────────────────────────────────────────


def test_the_verbs_answer_a_remote_node(tmp_path, capsys):
    ctx = remote_node(tmp_path)
    _write(ctx.config_dir, 3)
    lines = _lines(ctx.config_dir)

    assert run(ctx, "audit-outbox-read") == 0
    answer = json.loads(capsys.readouterr().out)
    assert len(answer["rows"]) == 3

    assert run(ctx, f"audit-outbox-drop 2 {_digest(lines[:2])}") == 0
    assert json.loads(capsys.readouterr().out) == {"dropped": 2, "left": 1}
    assert _lines(ctx.config_dir) == lines[2:]


def test_the_verbs_refuse_what_does_not_fit(tmp_path, capsys):
    ctx = remote_node(tmp_path)
    _write(ctx.config_dir, 2)
    before = realm_sync.audit_path(ctx.config_dir).read_bytes()

    assert run(ctx, "audit-outbox-read now") == 2
    assert run(ctx, "audit-outbox-drop") == 2
    assert run(ctx, "audit-outbox-drop 1") == 2
    assert run(ctx, "audit-outbox-drop x " + "a" * 64) == 2
    assert run(ctx, "audit-outbox-drop 1 " + "a" * 64) == 2
    assert "nothing was removed" in capsys.readouterr().err
    assert realm_sync.audit_path(ctx.config_dir).read_bytes() == before


def test_the_controller_keeps_its_own_outbox(tmp_path, capsys):
    ctx = remote_node(tmp_path)
    ctx.remote = False
    assert run(ctx, "audit-outbox-read") == 2
    assert run(ctx, "audit-outbox-drop 1 " + "a" * 64) == 2
    assert "is for remote nodes" in capsys.readouterr().err


def test_an_unreadable_outbox_fails_the_verb(tmp_path, capsys):
    ctx = remote_node(tmp_path)
    folder = realm_sync.audit_path(ctx.config_dir).parent
    folder.mkdir(parents=True)
    realm_sync.audit_path(ctx.config_dir).mkdir()
    assert run(ctx, "audit-outbox-read") == 3
    assert "is not a file" in capsys.readouterr().err


def test_a_call_leaves_one_audit_line_without_the_rows(tmp_path):
    ctx = remote_node(tmp_path)
    ctx.audit_log = tmp_path / "audit.log"
    ctx.stdin = io.BytesIO(b"")
    _write(ctx.config_dir, 1)
    assert node_shell.execute(ctx, "audit-outbox-read") == 0
    text = ctx.audit_log.read_text()
    assert "verb=audit-outbox-read" in text and "papaia.audit" not in text

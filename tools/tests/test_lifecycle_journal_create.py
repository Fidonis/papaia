"""papaia-lifecycle creates the empty journal of an add-on where papaia-ctl cannot
(papaia-manager mounts the journal folder read-only): `lifecycle.py journal-create`."""

from __future__ import annotations

import io
import json
import os
import stat
from pathlib import Path

import pytest

from tests.test_lifecycle import lc


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    path = tmp_path / "erasure-journal"
    path.mkdir(mode=0o700)
    return path


def _epoch(folder: Path, seq: dict) -> None:
    lc.write_epoch(folder, 1, seq)


def test_it_creates_an_empty_private_journal_once(folder):
    _epoch(folder, {"identity": 3})
    assert lc.create_module_journal(folder, {"module": "flow"}) is True
    path = folder / "flow.jsonl"
    assert path.read_bytes() == b""
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    # There already: nothing is changed.
    path.write_bytes(b"{}\n")
    assert lc.create_module_journal(folder, {"module": "flow"}) is False
    assert path.read_bytes() == b"{}\n"


def test_a_fresh_target_without_epoch_gets_the_journal(folder):
    assert lc.create_module_journal(folder, {"module": "flow"}) is True


@pytest.mark.parametrize(
    "request_doc",
    [
        {"module": "identity"},
        {"module": "core-chat"},
        {"module": "../epoch"},
        {"module": "Flow"},
        {"module": 7},
        {"module": "flow", "extra": 1},
        ["flow"],
    ],
)
def test_core_journals_and_malformed_requests_are_refused(folder, request_doc):
    with pytest.raises(lc.LifecycleError):
        lc.create_module_journal(folder, request_doc)
    assert sorted(p.name for p in folder.iterdir()) == []


def test_a_lost_journal_the_epoch_counts_is_not_made_again(folder):
    """An empty file in place of a lost journal would let the replay finish with
    nothing to do (the render's `journal_missing`)."""
    _epoch(folder, {"flow": 4})
    with pytest.raises(lc.LifecycleError, match="journal_missing"):
        lc.create_module_journal(folder, {"module": "flow"})
    assert not (folder / "flow.jsonl").exists()


def test_an_unreadable_epoch_or_a_missing_folder_creates_nothing(folder, tmp_path):
    (folder / "epoch").write_text("not json", "utf-8")
    with pytest.raises(lc.EpochError):
        lc.create_module_journal(folder, {"module": "flow"})
    assert not (folder / "flow.jsonl").exists()
    with pytest.raises(lc.EpochError):
        lc.create_module_journal(tmp_path / "unmounted", {"module": "flow"})


def test_the_cli_reads_the_name_from_stdin(folder, tmp_path, monkeypatch, capsys):
    def run(text: str) -> int:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(text.encode())))
        return lc.main(["journal-create", f"--key-dir={tmp_path}",
                        f"--journal-dir={folder}"])

    assert run('{"module": "flow"}') == 0
    assert json.loads(capsys.readouterr().out) == {"created": True}
    assert run('{"module": "flow"}') == 0
    assert json.loads(capsys.readouterr().out) == {"created": False}
    assert run('{"module": "identity"}') == 2
    assert run("flow") == 2
    assert sorted(p.name for p in folder.iterdir()) == ["flow.jsonl"]

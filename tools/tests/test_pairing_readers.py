"""Every reader of the pairings counts them as the realm sync does (ADR 0042).

`security/pairings.yaml` may hold a write pairing its requester approved alone. It counts
only while approvals.four_eyes is off and its audience serves no data class from
`confidential` up, which `realm_sync.counted_pairings` decides. Only the writers of the
file read it as recorded (`realm_sync.load_pairings`), since they write the whole list
back: a reader that skipped the rule would treat such a pairing as confirmed.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
import yaml

from lib import realm_sync as rs
from lib import reporting
from tests.realm_fake import FakeRealm

LIB = Path(__file__).resolve().parents[1] / "lib"
REPO = Path(__file__).resolve().parents[2]
REGISTER = rs.load_register()

# (module, enclosing function) -> why it may read the file as recorded.
RECORDED_READERS = {
    ("realm_sync", "counted_pairings"): "applies the rule for every reader",
    ("pairing_approval", "_load"): "the writer of the file, under its lock",
    ("chat_optin", "_load"): "writes the relay's opt-ins back, under the lock of the file",
}
RULE = {("realm_sync", "counted_pairings")}


def _calls(name: str) -> set[tuple[str, str]]:
    found = set()
    for path in sorted(LIB.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(func):
                if not isinstance(node, ast.Call):
                    continue
                called = node.func
                label = called.attr if isinstance(called, ast.Attribute) else getattr(
                    called, "id", None
                )
                if label == name:
                    found.add((path.stem, func.name))
    return found


def test_only_the_writers_read_the_pairings_as_recorded():
    assert _calls("load_pairings") == set(RECORDED_READERS)


def test_the_rule_is_applied_in_one_place():
    assert _calls("honour_four_eyes") == RULE


# ─────────────────────────────────────────────────────────────────────────
# the readers: a self-approval counts only while four eyes is off, everywhere
# ─────────────────────────────────────────────────────────────────────────

ALONE = {"client": "papaia-manager", "audience": "papaia-prefs", "effects": ["r", "w"],
         "state": "confirmed", "requested_by": "host:anna", "confirmed_by": "host:anna"}


@pytest.fixture
def config(tmp_path):
    """Four eyes off (the default) and a self-approved write pairing to prefs; whether
    self-approval counts is what each test sets."""
    config = tmp_path / "config"
    (config / "security").mkdir(parents=True, mode=0o700)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,audit,me\n", encoding="utf-8")
    path = rs.pairings_path(config)
    path.write_text(yaml.safe_dump({"format": rs.PAIRINGS_FORMAT, "pairings": [ALONE]}),
                    encoding="utf-8")
    path.chmod(0o600)
    return config


def _allowed(monkeypatch, counts):
    monkeypatch.setattr(rs, "self_approval_allowed", lambda _config_dir: counts)


@pytest.mark.parametrize("counts", [True, False])
def test_the_checklist_of_an_external_provider_counts_as_the_realm_sync(
    config, monkeypatch, counts
):
    _allowed(monkeypatch, counts)

    (line,) = reporting._prefs_pairing_lines(config, REPO)

    assert line.startswith("token exchange") is counts
    assert ("waits for its confirmation" in line) is not counts


@pytest.mark.parametrize("counts", [True, False])
def test_the_permission_report_lists_a_self_approval_only_where_it_counts(
    config, monkeypatch, counts
):
    _allowed(monkeypatch, counts)
    tree = {"": {"COMPOSE_PROFILES": "keycloak,audit"}}

    path = rs.write_report_inputs(FakeRealm().call, tree, config, REPO)

    rows = json.loads(path.read_text(encoding="utf-8"))["pairings"]
    assert any(r["client"] == "papaia-manager" and r["audience"] == "papaia-prefs"
               and "w" in r["effects"] for r in rows) is counts


def test_with_four_eyes_off_a_self_approval_to_prefs_counts(config):
    (pairing,), notes = rs.counted_pairings(config, REGISTER)

    assert pairing.confirmed and notes == []

"""Mein Bereich and the person's own documents in the search server (Fidonis/papaia-me#100).

Me lists, searches, exports, adds and deletes a person's own documents through the
personal operations of `qdrant.collections` (qdrant-mcp-rbac 0.7.0). The pair
`papaia-me` -> `mcp-qdrant` holds exactly the effects r, w and d: the server does not limit
the operations of a client, so a narrower pairing would grant the same token while skipping
the second person a writing pairing needs.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import pairing_approval as pa
from lib import realm_sync as rs
from tests.test_suite import _bom

REGISTER = rs.load_register()

REPO = Path(__file__).resolve().parents[2]
PAIRING = {"client": "papaia-me", "audience": "mcp-qdrant", "effects": ["r", "w", "d"]}
PERSONAL = {
    "add_personal_document": "write",
    "list_personal_documents": "read",
    "search_personal_documents": "read",
    "export_personal_documents": "read",
    "delete_personal_document": "delete",
}


def _parse(effects: list[str]) -> list[rs.Pairing]:
    return rs.parse_pairings({
        "format": rs.PAIRINGS_FORMAT,
        "pairings": [{**PAIRING, "effects": effects, "state": "pending"}],
    }, REGISTER)  # fmt: skip


@pytest.mark.parametrize("effects", [["r", "w", "d"], ["d", "r", "w"]])
def test_reading_writing_and_deleting_are_the_effects_me_holds(effects):
    (pairing,) = _parse(effects)
    assert (pairing.client, pairing.audience) == ("papaia-me", "mcp-qdrant")
    assert pairing.writes


@pytest.mark.parametrize("effects", [["r"], ["r", "w"], ["r", "d"], ["r", "w", "d", "x"]])
def test_the_pairing_holds_exactly_r_w_and_d(effects):
    with pytest.raises(rs.RealmSyncError, match="effects rwd only"):
        _parse(effects)


def test_a_bill_of_materials_may_ship_it_as_a_write_pairing():
    doc = _bom()
    doc["pairings"] = [PAIRING]
    (entry,) = pa.bom_pairings(doc, REGISTER)
    assert entry.effects == ("r", "w", "d") and entry.writes
    doc["pairings"] = [{**PAIRING, "effects": ["r"]}]
    with pytest.raises(pa.PairingError, match="effects rwd only"):
        pa.bom_pairings(doc, REGISTER)


def test_the_personal_operations_serve_persons_up_to_the_class_personal():
    doc = yaml.safe_load((REPO / "src/ai/rag/exposes.yaml").read_text(encoding="utf-8"))
    (entry,) = [e for e in doc["exposes"] if e["id"] == "qdrant.collections"]
    assert entry["identity"] == ["person"] and entry["audience"] == "mcp-qdrant"
    operations = {op["name"]: op for op in entry["operations"]}
    for name, effect in PERSONAL.items():
        assert operations[name]["effect"] == effect
        assert operations[name]["data_class_max"] == "personal"

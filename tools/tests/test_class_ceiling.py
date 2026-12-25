"""Operator ceilings for the data class of a catalog entry (lib/class_ceiling.py).

A ceiling only ever lowers a declared class; it is requested by one host account and
confirmed by another, and the catalog render shows the effective class with a notice.
"""

from __future__ import annotations

import json

import pytest
import yaml

from lib import catalog, cli, schema_check
from lib import class_ceiling as cc
from lib import realm_sync as rs
from tests.test_catalog import NOW, REPO, _install, _schema, _services
from tests.test_pairing_approval import SUBMISSION

QDRANT = "qdrant.collections"


def _row(**extra) -> dict:
    row = {"entry": QDRANT, "class": "internal",
           "justification": "Collections hold product manuals only.",
           "state": "pending", "requested_by": "host:anna"}
    row.update(extra)
    return row


def _doc(*rows) -> dict:
    return {"format": cc.FORMAT, "ceilings": list(rows)}


def _write(config_dir, *rows) -> None:
    path = cc.path(config_dir)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(_doc(*rows)), encoding="utf-8")
    path.chmod(0o600)


def _operations(config_dir, entry_id: str = QDRANT) -> dict[str, str]:
    entry = next(e for e in _services(config_dir)["services"] if e["id"] == entry_id)
    return {op["name"]: op["data_class_max"] for op in entry["operations"]}


def _rows(config_dir) -> list[dict]:
    path = rs.audit_path(config_dir)
    if not path.is_file():
        return []
    return [r for r in (json.loads(line) for line in path.read_text().splitlines())
            if r["writer"] == cc.WRITER]


def _rendered(tmp_path):
    config_dir = _install(tmp_path, "rag", [])
    assert catalog.render(config_dir, REPO, now=NOW) is True
    return config_dir


# ─────────────────────────────────────────────────────────────────────────
# the file
# ─────────────────────────────────────────────────────────────────────────


def test_a_ceiling_for_an_entry_or_one_operation_parses():
    entry, operation = cc.parse(_doc(
        _row(),
        _row(operation="search_collection", **{"class": "confidential"}, state="confirmed",
             confirmed_by="host:bert"),
    ))

    assert (entry.operation, entry.data_class, entry.confirmed) == (None, "internal", False)
    assert (operation.operation, operation.confirmed_by) == ("search_collection", "host:bert")


@pytest.mark.parametrize(
    ("row", "message"),
    [
        (_row(owner="x"), "unknown field"),
        ({"entry": QDRANT}, "missing field"),
        (_row(**{"class": "secret"}), "class must be one of"),
        (_row(entry="Qdrant Collections"), "catalog id"),
        (_row(operation="search collection"), "operation name"),
        (_row(justification="short"), "justification"),
        (_row(justification="two\nlines of text"), "one line"),
        (_row(state="confirmed"), "confirmed_by"),
        (_row(confirmed_by="host:bert"), "names no confirmed_by"),
        (_row(requested_by="anna"), "host:<login>"),
    ],
)
def test_malformed_ceilings_are_refused(row, message):
    with pytest.raises(cc.CeilingError, match=message):
        cc.parse(_doc(row))


def test_a_ceiling_listed_twice_or_for_too_many_entries_is_refused():
    with pytest.raises(cc.CeilingError, match="twice"):
        cc.parse(_doc(_row(), _row()))
    many = [_row(entry=f"entry-{n}") for n in range(cc.MAX_ENTRIES + 1)]
    with pytest.raises(cc.CeilingError, match="at most"):
        cc.parse(_doc(*many))


# ─────────────────────────────────────────────────────────────────────────
# effective classes
# ─────────────────────────────────────────────────────────────────────────


def _entry() -> dict:
    return {
        "id": "paperless.documents",
        "operations": [
            {"name": "search_documents", "data_class_max": "professional_secret"},
            {"name": "list_tags", "data_class_max": "internal"},
        ],
        "events": [{"name": "document.added", "data_class_max": "professional_secret"}],
    }


def _ceiling(data_class: str, operation: str | None = None, confirmed: bool = True):
    return cc.Ceiling("paperless.documents", operation, data_class,
                      "Archive holds business letters only.", confirmed, "host:anna",
                      "host:bert" if confirmed else None)


def test_an_entry_ceiling_lowers_every_operation_and_event_but_never_raises():
    entries = {"paperless.documents": _entry()}

    assert cc.apply(entries, [_ceiling("confidential")]) == ["paperless.documents"]

    entry = entries["paperless.documents"]
    assert [op["data_class_max"] for op in entry["operations"]] == ["confidential", "internal"]
    assert entry["events"][0]["data_class_max"] == "confidential"


def test_an_operation_ceiling_lowers_only_that_operation():
    entries = {"paperless.documents": _entry()}

    cc.apply(entries, [_ceiling("personal", "search_documents")])

    entry = entries["paperless.documents"]
    assert [op["data_class_max"] for op in entry["operations"]] == ["personal", "internal"]
    assert entry["events"][0]["data_class_max"] == "professional_secret"


def test_the_lower_of_an_entry_and_an_operation_ceiling_wins():
    entries = {"paperless.documents": _entry()}

    cc.apply(entries, [_ceiling("confidential"), _ceiling("public", "search_documents")])

    assert entries["paperless.documents"]["operations"][0]["data_class_max"] == "public"


def test_a_ceiling_above_the_declaration_or_unconfirmed_or_elsewhere_changes_nothing():
    entries = {"paperless.documents": _entry()}
    before = json.loads(json.dumps(entries))

    changed = cc.apply(entries, [
        _ceiling("professional_secret"),
        _ceiling("public", "list_tags", confirmed=False),
        cc.Ceiling("other.entry", None, "public", "Not installed here at all.", True,
                   "host:anna", "host:bert"),
    ])

    assert changed == []
    assert entries == before


def test_only_what_is_lowered_names_the_declared_class_and_only_when_asked():
    entries = {"paperless.documents": _entry()}
    cc.apply(entries, [_ceiling("confidential")])

    entry = entries["paperless.documents"]
    items = [*entry["operations"], *entry["events"]]
    assert [item.get("data_class_declared") for item in items] == [
        "professional_secret", None, "professional_secret"]

    unmarked = {"paperless.documents": _entry()}
    assert cc.apply(unmarked, [_ceiling("confidential")], mark=False) == ["paperless.documents"]
    assert "data_class_declared" not in json.dumps(unmarked)


# ─────────────────────────────────────────────────────────────────────────
# the catalog render
# ─────────────────────────────────────────────────────────────────────────


def test_without_ceilings_the_catalog_shows_the_declared_classes(tmp_path):
    config_dir = _rendered(tmp_path)

    assert _operations(config_dir)["search_collection"] == "confidential"
    assert not [n for n in _services(config_dir)["platform_notices"]
                if n["id"].startswith(cc.NOTICE_PREFIX)]


def test_a_confirmed_ceiling_lowers_the_catalog_with_a_notice(tmp_path):
    config_dir = _rendered(tmp_path)
    _write(config_dir, _row(state="confirmed", confirmed_by="host:bert"))

    assert catalog.render(config_dir, REPO, now=NOW) is True

    doc = _services(config_dir)
    assert set(_operations(config_dir).values()) == {"internal"}
    assert {"id": "class-ceiling.qdrant.collections", "level": "info",
            "text": cc.notice(QDRANT)["text"]} in doc["platform_notices"]
    schema_check.validate(doc, _schema("platform-services.v1.schema.json"))
    for entry in doc["services"]:
        assert entry["content_hash"] == catalog.content_hash(entry)


def test_a_waiting_ceiling_has_no_effect(tmp_path):
    config_dir = _rendered(tmp_path)
    first = (config_dir / "platform" / "services.json").read_bytes()
    _write(config_dir, _row())

    assert catalog.render(config_dir, REPO, now=NOW) is False
    assert (config_dir / "platform" / "services.json").read_bytes() == first


def test_a_malformed_ceiling_file_stops_the_render_and_keeps_the_catalog(tmp_path):
    config_dir = _rendered(tmp_path)
    first = (config_dir / "platform" / "services.json").read_bytes()
    _write(config_dir, _row(state="confirmed"))

    with pytest.raises(catalog.CatalogError, match="data class ceilings"):
        catalog.render(config_dir, REPO, now=NOW)
    assert (config_dir / "platform" / "services.json").read_bytes() == first


# ─────────────────────────────────────────────────────────────────────────
# decisions: four eyes and audit
# ─────────────────────────────────────────────────────────────────────────


def _four_eyes(config_dir, value: str) -> None:
    path = config_dir / catalog.APPROVALS_OVERLAY
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'four_eyes: "{value}"\n', encoding="utf-8")


def test_with_four_eyes_off_the_requester_approves_and_it_counts_only_while_off(tmp_path):
    config_dir = _rendered(tmp_path)

    waiting = cc.request(config_dir, QDRANT, "search_collection", "internal",
                         "Collections hold product manuals only.", person="host:anna")
    confirmed = cc.approve(config_dir, QDRANT, "search_collection", person="host:anna")

    assert confirmed.self_approved and confirmed.confirmed_by == "host:anna"
    catalog.render(config_dir, REPO, now=NOW)
    assert _operations(config_dir)["search_collection"] == "internal"
    row = _rows(config_dir)[-1]
    assert (row["operation"], row["result"], row["detail"]) == (
        "class_ceiling.approve", "allowed",
        {"statement_hash": waiting.statement_hash(), "selbstfreigabe": True},
    )
    assert list(SUBMISSION.iter_errors(row)) == []

    # Four eyes on: the self-approval waits for a second person again.
    _four_eyes(config_dir, "on")
    catalog.render(config_dir, REPO, now=NOW)
    assert _operations(config_dir)["search_collection"] == "confidential"
    with pytest.raises(cc.CeilingError, match="second person"):
        cc.approve(config_dir, QDRANT, "search_collection", person="host:anna")
    assert cc.approve(config_dir, QDRANT, "search_collection",
                      person="host:bert").confirmed_by == "host:bert"
    catalog.render(config_dir, REPO, now=NOW)
    assert _operations(config_dir)["search_collection"] == "internal"


def test_request_then_approval_by_a_second_account_lowers_the_class(tmp_path):
    config_dir = _rendered(tmp_path)
    _four_eyes(config_dir, "on")

    waiting = cc.request(config_dir, QDRANT, "search_collection", "internal",
                         "Collections hold product manuals only.", person="host:anna")
    assert not waiting.confirmed
    catalog.render(config_dir, REPO, now=NOW)
    assert _operations(config_dir)["search_collection"] == "confidential"

    with pytest.raises(cc.CeilingError, match="second person"):
        cc.approve(config_dir, QDRANT, "search_collection", person="host:anna")
    confirmed = cc.approve(config_dir, QDRANT, "search_collection", person="host:bert")
    assert confirmed.confirmed_by == "host:bert"
    catalog.render(config_dir, REPO, now=NOW)
    assert _operations(config_dir)["search_collection"] == "internal"
    assert _operations(config_dir)["scroll_collection"] == "confidential"

    cc.revoke(config_dir, QDRANT, "search_collection", person="host:anna")
    catalog.render(config_dir, REPO, now=NOW)
    assert _operations(config_dir)["search_collection"] == "confidential"

    rows = _rows(config_dir)
    assert [(r["operation"], r["result"], r["error_code"], r["sub"]) for r in rows] == [
        ("class_ceiling.request", "allowed", None, "host:anna"),
        ("class_ceiling.approve", "denied", "same_person", "host:anna"),
        ("class_ceiling.approve", "allowed", None, "host:bert"),
        ("class_ceiling.revoke", "allowed", None, "host:anna"),
    ]
    for row in rows:
        assert list(SUBMISSION.iter_errors(row)) == []
        assert row["object_ref"] == {"type": "class_ceiling", "id": QDRANT}
        assert row["data_class"] == "internal"
        assert row["detail"] == {"statement_hash": waiting.statement_hash()}
        assert row["event"] == "config_changed"


def test_the_statement_hash_binds_the_justification():
    one = _ceiling("confidential")
    other = cc.Ceiling(one.entry, one.operation, one.data_class, "Another reason given here.",
                       True, one.requested_by, one.confirmed_by)

    assert one.statement_hash() != other.statement_hash()


@pytest.mark.parametrize(
    ("entry", "operation", "message"),
    [
        ("nothing.here", None, "no entry"),
        (QDRANT, "drop_everything", "no operation"),
    ],
)
def test_a_ceiling_for_something_the_catalog_does_not_offer_is_refused(
    tmp_path, entry, operation, message
):
    config_dir = _rendered(tmp_path)

    with pytest.raises(cc.CeilingError, match=message):
        cc.request(config_dir, entry, operation, "internal",
                   "Collections hold product manuals only.", person="host:anna")
    assert not cc.path(config_dir).exists()


def test_a_second_request_for_the_same_target_is_refused(tmp_path):
    config_dir = _rendered(tmp_path)
    cc.request(config_dir, QDRANT, None, "internal", "Collections hold product manuals only.",
               person="host:anna")

    with pytest.raises(cc.CeilingError, match="revoke it first"):
        cc.request(config_dir, QDRANT, None, "public", "Even lower than before, please.",
                   person="host:bert")


def test_an_unnamed_account_cannot_request(tmp_path):
    config_dir = _rendered(tmp_path)

    with pytest.raises(cc.CeilingError, match="cannot be named"):
        cc.request(config_dir, QDRANT, None, "internal",
                   "Collections hold product manuals only.", person="unknown")


def test_the_list_shows_the_ceilings(tmp_path, capsys):
    config_dir = _rendered(tmp_path)
    cc.request(config_dir, QDRANT, None, "internal", "Collections hold product manuals only.",
               person="host:anna")
    capsys.readouterr()

    base = ["--repo-root", str(REPO), "--config-dir", str(config_dir)]
    assert cli.main([*base, "catalog-ceiling-list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ceilings"] == [{
        "entry": QDRANT, "operation": None, "class": "internal",
        "state": "waiting for approval", "requested_by": "host:anna", "confirmed_by": None,
        "justification": "Collections hold product manuals only.",
    }]
    assert cli.main([*base, "catalog-ceiling-list"]) == 0
    assert "qdrant.collections: at most internal  [waiting for approval]" in (
        capsys.readouterr().out
    )

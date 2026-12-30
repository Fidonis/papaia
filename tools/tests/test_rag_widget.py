"""The start page widget of the profile `rag` (Fidonis/papaia#869): `my-documents` on the
entry `qdrant.collections` counts the person's own documents, shown to the role `rag-user`.

The profile has no module of its own. The realm sync creates its role and puts it into the
token scope like a module's role (CORE_PROFILE_ROLE_OWNERS), and plans nothing else of it:
the clients of its servers stay the realm template's.
"""

from __future__ import annotations

import copy
import dataclasses
from pathlib import Path

import yaml
from test_catalog import NOW, _install, _schema, _services

from lib import catalog, exposes, schema_check
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm

REPO = Path(__file__).resolve().parents[2]
REGISTER = rs.load_register()
ROLE = "rag-user"
ENTRY = "qdrant.collections"


def _section() -> list[dict]:
    doc = yaml.safe_load((REPO / "src/ai/rag/exposes.yaml").read_text(encoding="utf-8"))
    return doc["exposes"]


def _rendered(config_dir: Path) -> dict:
    assert catalog.render(config_dir, REPO, now=NOW) is True
    document = _services(config_dir)
    schema_check.validate(document, _schema("platform-services.v1.schema.json"))
    (entry,) = [e for e in document["services"] if e["id"] == ENTRY]
    return entry


def _config(tmp_path: Path, profiles: str) -> Path:
    config = tmp_path / "papaia-config"
    config.mkdir()
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    return config


def _work() -> rs.Module:
    doc = yaml.safe_load((REPO / "src/infra/work/exposes.yaml").read_text(encoding="utf-8"))
    return rs.Module("papaia-work", doc["exposes"], {})


def _plan(config: Path) -> rs.Plan:
    return rs.build_plan(
        REGISTER,
        [_work()],
        [],
        profile_audiences=rs.core_profile_audiences(config, REPO, REGISTER),
        profile_roles=rs.core_profile_roles(config, REPO),
    )


# ─────────────────────────────────────────────────────────────────────────
# the declaration and the catalog
# ─────────────────────────────────────────────────────────────────────────


def test_the_widget_is_a_view_of_a_reading_operation_with_a_valid_input():
    section = _section()
    exposes.check(section, "core:rag")
    assert exposes.widget_faults(section) == {}
    entry = next(e for e in section if e["id"] == ENTRY)
    (widget,) = entry["widgets"]
    operation = next(o for o in entry["operations"] if o["name"] == widget["operation"])
    assert operation["name"] == "list_personal_documents" and operation["effect"] == "read"
    # The kit's manifest check validates `input` against the operation's input_schema.
    schema_check.validate(widget["input"], operation["input_schema"])
    assert widget["visible_for_roles"] == [ROLE]
    assert [r["name"] for r in entry["roles"]] == [ROLE]


def test_the_widget_is_in_the_catalog_while_the_profile_is_on(tmp_path):
    entry = _rendered(_install(tmp_path, "rag", []))

    assert entry["provider"] == "core:rag"
    assert entry["widgets"] == [
        {
            "id": "my-documents",
            "title": {"de": "Meine Dokumente", "en": "My documents"},
            "operation": "list_personal_documents",
            "input": {"limit": 1000},
            "content_type": "count",
            "refresh": 300,
            "visible_for_roles": [ROLE],
        }
    ]
    assert [r["name"] for r in entry["roles"]] == [ROLE]


def test_the_widget_is_left_out_while_a_core_profile_has_an_old_reader(
    tmp_path, caplog, monkeypatch
):
    monkeypatch.setitem(catalog.NO_WIDGETS_PROFILES, "knowledge-map", "papaia-knowledge-map 0.3.1")
    entry = _rendered(_install(tmp_path, "rag,knowledge-map", []))

    assert "widgets" not in entry
    assert f"widgets left out of the catalog ({ENTRY})" in caplog.text


# ─────────────────────────────────────────────────────────────────────────
# the realm sync
# ─────────────────────────────────────────────────────────────────────────


def test_the_role_is_registered_for_the_module_of_the_profile():
    assert REGISTER.roles[ROLE].owner == "papaia-rag"
    assert "papaia-rag" in rs.CORE_PROFILE_NAMES
    assert "rag" not in rs.CORE_PROFILE_MODULES


def test_the_sync_plans_the_role_while_the_profile_is_on(tmp_path):
    plan = _plan(_config(tmp_path, "litellm,rag,work"))

    assert plan.roles[ROLE] == "papaia-rag"
    # A widget's role reaches the workplace's token, like a page's role.
    assert ROLE in plan.clients["papaia-work"].role_scope
    # No admin role: it joins no composite.
    assert ROLE not in plan.admin_members


def test_without_the_profile_the_role_is_not_planned(tmp_path):
    config = _config(tmp_path, "litellm,work")
    assert rs.core_profile_roles(config, REPO) == []
    plan = _plan(config)
    assert ROLE not in plan.roles
    assert ROLE not in plan.clients["papaia-work"].role_scope


def test_nothing_but_the_role_changes_in_the_plan(tmp_path):
    config = _config(tmp_path, "litellm,rag,work")
    served = rs.core_profile_audiences(config, REPO, REGISTER)
    with_role = _plan(config)
    without = rs.build_plan(REGISTER, [_work()], [], profile_audiences=served)

    assert with_role.roles == {**without.roles, ROLE: "papaia-rag"}
    # The clients of the profile's servers stay the realm template's.
    assert {"mcp-qdrant", "mcp-qdrant-ingest"}.isdisjoint(with_role.clients)
    assert with_role.clients.keys() == without.clients.keys()
    for client_id, spec in with_role.clients.items():
        bare = copy.deepcopy(spec)
        bare.role_scope = set(spec.role_scope) - {ROLE}
        assert bare == without.clients[client_id], client_id
        if spec.role_scope:
            assert spec.role_scope - without.clients[client_id].role_scope == {ROLE}
    for field in dataclasses.fields(rs.Plan):
        if field.name in ("roles", "clients"):
            continue
        assert getattr(with_role, field.name) == getattr(without, field.name), field.name


def test_the_sync_creates_the_role_outside_the_admin_and_default_composites(tmp_path):
    realm = FakeRealm()
    rs.reconcile(realm.call, _plan(_config(tmp_path, "litellm,rag,work")), apply=True)

    role = realm.roles[ROLE]
    assert role["attributes"][rs.OWNER] == [rs._owner_value("papaia-rag")]
    assert not role.get("composite")
    assert ROLE not in realm.roles.get(rs.ADMIN_ROLE, {}).get("_composites", set())
    assert ROLE not in realm.roles["default-roles-papaia"]["_composites"]

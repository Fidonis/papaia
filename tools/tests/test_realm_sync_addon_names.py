"""The names papaia-kit 0.4.0 registers for add-ons, against the register the core ships
(add-on contract generation 24, Fidonis/papaia#708).

`paperless` and `paperless-connect` may declare the roles `paperless-user` and
`paperless-admin`, the add-on `espocrm` its two roles and the audience `mcp-espocrm`. A
role the register keeps for the kit's test profile is never created by the realm sync.
The sync runs against the in-memory Admin API (tests/realm_fake.py).
"""

from __future__ import annotations

import pytest

from lib import audit, compat
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_events import _core
from tests.test_realm_sync import _pairings, _run, _studio

REGISTER = rs.load_register()


def _module(name: str, audience: str, roles: tuple[str, ...]) -> rs.Module:
    entry = {
        "id": f"{name}.mcp",
        "kind": "mcp",
        "audience": audience,
        "identity": ["person"],
        "roles": [{"name": role} for role in roles],
    }
    return rs.Module(name, [entry], {})


ESPOCRM = _module("espocrm", "mcp-espocrm", ("espocrm-user", "espocrm-admin"))
PAPERLESS = [
    _module(name, "mcp-paperless", ("paperless-user", "paperless-admin"))
    for name in ("paperless", "paperless-connect")
]


@pytest.mark.parametrize("module", [ESPOCRM, *PAPERLESS], ids=lambda m: m.name)
def test_the_sync_creates_the_roles_of_the_add_on_and_then_changes_nothing(module):
    roles = {role["name"] for role in module.exposes[0]["roles"]}
    audience = module.exposes[0]["audience"]
    pairing = _pairings(("papaia-studio-gateway", audience, ["r"], "confirmed"))
    plan = rs.build_plan(REGISTER, [_studio(), module], pairing)
    realm = FakeRealm()

    _run(realm, plan)

    assert {name: plan.roles[name] for name in roles} == dict.fromkeys(roles, module.name)
    assert roles <= set(realm.roles)
    assert plan.admin_members & roles == {r for r in roles if r.endswith("-admin")}
    assert plan.clients[audience].kind == "bearer"
    assert plan.exchange_scopes[rs.exchange_scope(audience)] == audience
    assert _run(realm, plan) == []


def test_another_module_may_not_declare_them():
    for name in ("espocrm-user", "paperless-user"):
        with pytest.raises(rs.RealmSyncError, match=f"role {name} belongs to "):
            rs.build_plan(REGISTER, [_module("papaia-flow", "flow", (name,))], [])


def test_a_role_of_the_test_profile_is_never_created():
    assert REGISTER.roles["probe-user"].test_profile_only
    with pytest.raises(rs.RealmSyncError, match="probe-user exists only in the test profile"):
        rs.build_plan(REGISTER, [_module("probe", "mcp-wiki", ("probe-user",))], [])


def test_the_tool_server_of_espocrm_is_an_audit_source():
    assert "mcp-espocrm" in audit.AUDIENCE_SOURCES


def test_a_core_below_24_refuses_an_add_on_that_asks_for_the_names():
    manifest = {"name": "espocrm", "requires": {"addon_api": [24]}}

    older = compat.evaluate_addon("espocrm", manifest, _core((1, 23)))
    assert older.status == compat.STATUS_INCOMPATIBLE
    assert "24" in older.reason
    assert compat.evaluate_addon("espocrm", manifest, _core((1, 24))).status == compat.STATUS_OK

"""Which module may declare a register entry (Fidonis/papaia#618, Fidonis/papaia-kit#75).

The owner of a register entry is the accountable repository. For names of a component
repository (`paperless-mcp-rbac`) that is not the add-on module that declares them
(`paperless`, `paperless-connect`), so an entry may name the modules allowed to declare
it (`modules`). An entry without the field is declared only by the module named like its
owner, as before. The rule holds for roles, service accounts, the clients of the
register a module gets managed, `client_keys` and `client_addresses`.
"""

from __future__ import annotations

import json
import types

import pytest

import kit_snapshot
from lib import client_addresses as ca
from lib import name_layers
from lib import realm_sync as rs

BASE = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
PAPERLESS_MODULES = ["paperless", "paperless-connect"]


def _register(*extra: dict) -> rs.Register:
    """The shipped register plus synthetic entries."""
    return rs.Register({**BASE, "entries": [*BASE["entries"], *extra]})


def _role(name: str, owner: str, modules: list[str] | None = None) -> dict:
    row = {"name": name, "kind": "role", "owner": owner}
    if modules is not None:
        row["modules"] = modules
    return row


REGISTER = _register(
    _role("paperless-user", "paperless-mcp-rbac", PAPERLESS_MODULES),
    _role("paperless-admin", "paperless-mcp-rbac", PAPERLESS_MODULES),
    {
        "name": "svc-paperless-ingest",
        "kind": "service-account",
        "owner": "paperless-mcp-rbac",
        "modules": ["paperless"],
    },
    {
        "name": "paperless-console",
        "kind": "client",
        "owner": "paperless-mcp-rbac",
        "modules": ["paperless"],
    },
)


def _paperless(name: str = "paperless", *, roles=("paperless-user",), **extra) -> rs.Module:
    entry = {
        "id": "paperless.mcp",
        "kind": "mcp",
        "audience": "mcp-paperless",
        "identity": ["person", "service"],
        "roles": [{"name": r} for r in roles],
    }
    entry.update(extra)
    return rs.Module(name, [entry], {})


def _flow(**extra) -> rs.Module:
    entry = {
        "id": "flow.runs",
        "kind": "rest",
        "audience": "flow",
        "identity": ["person"],
        "roles": [{"name": "flow-member"}],
    }
    entry.update(extra)
    return rs.Module("papaia-flow", [entry], {})


def _plan(*modules: rs.Module, register: rs.Register = REGISTER) -> rs.Plan:
    return rs.build_plan(register, list(modules), [])


def _account(**changes) -> dict:
    account = {
        "id": "svc-paperless-ingest",
        "purpose": {"de": "Posteingang", "en": "Incoming mail"},
        "owner_sub": "dora",
        "deputy_sub": "anna",
        "roles": [],
        "audiences": ["mcp-paperless"],
        "effects": ["read"],
        "realm_management_roles": [],
        "credential": "private_key_jwt",
    }
    account.update(changes)
    return account


# ─── the register ────────────────────────────────────────────────────────


def test_an_entry_without_modules_is_declared_by_the_module_named_like_its_owner():
    entry = REGISTER.roles["flow-member"]
    assert entry.modules == ()
    assert entry.declarers == ("papaia-flow",)
    assert entry.declared_by("papaia-flow")
    assert not entry.declared_by("paperless")
    assert entry.refusal() == "belongs to papaia-flow"


def test_an_entry_with_modules_is_declared_by_those_modules_only():
    entry = REGISTER.roles["paperless-user"]
    assert entry.declarers == ("paperless", "paperless-connect")
    assert entry.declared_by("paperless")
    assert entry.declared_by("paperless-connect")
    # The owner itself is a repository, not a module that may declare it.
    assert not entry.declared_by("paperless-mcp-rbac")
    assert entry.refusal() == (
        "belongs to paperless-mcp-rbac and may be declared only by paperless, "
        "paperless-connect"
    )


@pytest.mark.parametrize("modules", ["paperless", [""], ["Paperless"], [1], {"a": 1}])
def test_a_malformed_modules_field_is_refused(modules):
    with pytest.raises(rs.RealmSyncError, match="modules must be a list of module names"):
        _register(_role("paperless-user", "paperless-mcp-rbac", modules))


def test_the_shipped_register_still_loads():
    register = rs.load_register()
    assert register.declarers >= register.owners


# ─── roles ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("module", PAPERLESS_MODULES)
def test_an_allowed_module_declares_a_role_owned_by_a_component(module):
    plan = _plan(_paperless(module, roles=("paperless-user", "paperless-admin")))
    assert plan.roles["paperless-user"] == module
    assert plan.paperless_roles == frozenset({"paperless-user", "paperless-admin"})
    assert "paperless-admin" in plan.admin_members


def test_two_allowed_modules_installed_together_are_refused():
    # Mutually exclusive add-ons: both may declare the names, but not at the same time.
    with pytest.raises(rs.RealmSyncError, match="claimed by"):
        _plan(_paperless("paperless"), _paperless("paperless-connect"))


def test_a_module_the_register_does_not_allow_is_refused():
    module = _flow(roles=[{"name": "flow-member"}, {"name": "paperless-user"}])
    with pytest.raises(
        rs.RealmSyncError,
        match="role paperless-user belongs to paperless-mcp-rbac and may be declared only "
        "by paperless, paperless-connect",
    ):
        _plan(module)


def test_a_module_named_like_the_component_is_refused_when_the_entry_names_modules():
    with pytest.raises(rs.RealmSyncError, match="may be declared only by"):
        _plan(_paperless("paperless-mcp-rbac"))


def test_a_legacy_entry_keeps_the_owner_rule():
    plan = _plan(_flow())
    assert plan.roles["flow-member"] == "papaia-flow"
    with pytest.raises(rs.RealmSyncError, match="role studio-member belongs to papaia-studio$"):
        _plan(_flow(roles=[{"name": "studio-member"}]))


def test_without_the_field_a_component_role_is_refused_as_before():
    # The register before Fidonis/papaia-kit#75: the owner is the repository.
    register = _register(_role("paperless-user", "paperless-mcp-rbac"))
    with pytest.raises(rs.RealmSyncError, match="belongs to paperless-mcp-rbac$"):
        _plan(_paperless(), register=register)


# ─── service accounts ────────────────────────────────────────────────────


def test_an_allowed_module_declares_a_service_account_owned_by_a_component():
    plan = _plan(_paperless(service_accounts=[_account()]))
    assert plan.clients["svc-paperless-ingest"].owner == "paperless"


def test_a_service_account_of_a_module_the_register_does_not_allow_is_refused():
    module = _paperless("paperless-connect", service_accounts=[_account()])
    with pytest.raises(
        rs.RealmSyncError,
        match="service account svc-paperless-ingest: belongs to paperless-mcp-rbac and may be "
        "declared only by paperless$",
    ):
        _plan(module)


def test_a_service_account_holds_the_roles_its_module_may_declare():
    plan = _plan(_paperless(service_accounts=[_account(roles=["paperless-user"])]))
    assert plan.clients["svc-paperless-ingest"].owner == "paperless"


def test_a_service_account_may_hold_the_shared_roles():
    assert name_layers.SHARED_SERVICE_ACCOUNT_ROLES == frozenset({"prefs-read"})
    plan = _plan(_paperless(service_accounts=[_account(roles=["prefs-read"])]))
    assert "svc-paperless-ingest" in plan.clients


@pytest.mark.parametrize("role", ["flow-member", "work-user", "studio-member"])
def test_a_service_account_never_holds_a_role_of_another_module(role):
    module = _paperless(service_accounts=[_account(roles=[role])])
    with pytest.raises(
        rs.RealmSyncError,
        match=rf"service account svc-paperless-ingest: role {role} belongs to papaia-\w+; "
        "a service account holds only roles of module paperless or prefs-read$",
    ):
        _plan(module)


def test_a_service_account_never_holds_a_component_role_of_another_module():
    register = _register(
        _role("paperless-user", "paperless-mcp-rbac", ["paperless-connect"]),
        {
            "name": "svc-paperless-ingest",
            "kind": "service-account",
            "owner": "paperless-mcp-rbac",
            "modules": ["paperless"],
        },
    )
    module = _paperless(roles=(), service_accounts=[_account(roles=["paperless-user"])])
    with pytest.raises(rs.RealmSyncError, match="may be declared only by paperless-connect; "):
        _plan(module, register=register)


def test_a_legacy_service_account_keeps_the_owner_rule():
    module = _paperless(service_accounts=[_account(id="svc-studio-notify")])
    with pytest.raises(rs.RealmSyncError, match="belongs to papaia-studio$"):
        _plan(module)


# ─── clients of the register ─────────────────────────────────────────────


def test_an_allowed_module_gets_the_clients_the_register_names_it_for():
    plan = _plan(_paperless())
    assert plan.clients["paperless-console"].owner == "paperless"
    assert "paperless-console" not in _plan(_paperless("paperless-connect")).clients


def test_client_keys_of_a_client_of_another_module_are_refused():
    module = _paperless("paperless-connect")
    module.client_keys = [{"client": "paperless-console", "jwks_file": "keys/console.jwks.json"}]
    with pytest.raises(
        rs.RealmSyncError,
        match="client_keys: paperless-console belongs to paperless-mcp-rbac and may be "
        "declared only by paperless$",
    ):
        _plan(module)


def test_client_addresses_follow_the_modules_of_the_entry():
    declarations = [types.SimpleNamespace(client="paperless-console", label="client_addresses[0]")]
    ca.check_owner(declarations, "paperless", REGISTER)
    with pytest.raises(
        ca.ClientAddressError,
        match="paperless-console belongs to paperless-mcp-rbac and may be declared only by "
        "paperless, not paperless-connect",
    ):
        ca.check_owner(declarations, "paperless-connect", REGISTER)


# ─── the snapshot ────────────────────────────────────────────────────────


def _kit_entry(name: str, kind: str, owner: str, **extra) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        name=name,
        kind=types.SimpleNamespace(value=kind),
        owner=owner,
        token_exchange=extra.get("token_exchange", False),
        test_profile_only=False,
        **({"modules": extra["modules"]} if "modules" in extra else {}),
    )


def test_the_snapshot_carries_the_modules_once_the_kit_names_them():
    names = types.SimpleNamespace(
        REGISTER=[
            _kit_entry("mcp-paperless", "audience", "paperless-mcp-rbac"),
            _kit_entry(
                "paperless-user",
                "role",
                "paperless-mcp-rbac",
                modules=frozenset({"paperless-connect", "paperless"}),
            ),
            _kit_entry("flow-member", "role", "papaia-flow", modules=()),
        ],
        BUILTIN=[],
        REMOVED=[],
        exchange_scope=lambda audience: f"aud-{audience}",
    )
    text = kit_snapshot._register_text({"package": "papaia-kit", "version": "9.9.9"}, names)
    entries = {e["name"]: e for e in json.loads(text)["entries"]}
    assert entries["paperless-user"]["modules"] == ["paperless", "paperless-connect"]
    assert "modules" not in entries["flow-member"]
    assert "modules" not in entries["mcp-paperless"]
    register = rs.Register({**json.loads(text), "removed": []})
    assert register.roles["paperless-user"].declared_by("paperless-connect")

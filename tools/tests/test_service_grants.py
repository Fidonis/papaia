"""Service grants (lib/service_grants.py, ADR 0060): the operator confirms that a service
account reaches an audience another module serves for services.

Two cases run through one mechanism: the service account of an installed add-on asks for an
audience of the core (`papaia-connect`), and a module's registered service account reaches
the audience of an installed add-on that its own manifest cannot name. Nothing is granted
without a confirmation: the tests pin the plan, the allow list and the override as they were
before grants existed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import addon_azp, cli_addon, me_connect, service_grants
from lib import name_layers as nl
from lib import pairing_approval as pa
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_addon_names import (  # noqa: F401
    REAL_REPO,
    _acme,
    _args,
    _confirmed_upgrade,
    _hash,
    _records,
    world,
)
from tests.test_service_accounts import _account, _flow, _keys
from tests.test_service_accounts import _run as _sync

REGISTER = rs.load_register()
DIGEST = "sha256:" + "0" * 64
CONNECT = "papaia-connect"


def _registered(*names: tuple[str, str, str]) -> rs.Register:
    """The platform register with the confirmed names of installed add-ons: (name, kind,
    module)."""
    rows = [
        nl.InstalledName(name, kind, module, module, "addon", "path", "1.0.0", DIGEST, DIGEST)
        for name, kind, module in names
    ]
    return REGISTER.with_installation(nl.InstallationRegister(tuple(rows)))


ACME = (
    ("mcp-acme", "audience", "acme"),
    ("svc-acme-sync", "service-account", "acme"),
)
OPERATIONS = [
    {"name": "get", "effect": "read"},
    {"name": "put", "effect": "write"},
]


def _acme_module(audiences=("mcp-acme",), *, identity=("service",), effects=("read",)):
    entry = {
        "id": "acme.mcp",
        "kind": "mcp",
        "audience": "mcp-acme",
        "identity": list(identity),
        "operations": OPERATIONS,
        "service_accounts": [
            _account(id="svc-acme-sync", roles=[], audiences=list(audiences),
                     effects=list(effects))
        ],
    }
    return rs.Module("acme", [entry], {})


def _connect_module(identity=("person", "service")):
    entry = {
        "id": "connect",
        "kind": "rest",
        "audience": CONNECT,
        "identity": list(identity),
        "operations": [{"name": "list_services", "effect": "read"}],
    }
    return rs.Module(CONNECT, [entry], {})


def _grants(register, *rows) -> list[rs.ServiceGrant]:
    """(account, audience, effects, state[, persons]) as a service-grants.yaml holds them."""
    doc = {
        "format": rs.SERVICE_GRANTS_FORMAT,
        "grants": [
            {"account": a, "audience": u, "effects": list(e), "state": s,
             **(extra[0] if extra else {})}
            for a, u, e, s, *extra in rows
        ],
    }
    return rs.parse_service_grants(doc, register)


def _plan(register, modules, grants=()):
    return rs.build_plan(register, modules, [], service_grants=list(grants))


def _scopes(plan: rs.Plan, client: str) -> set[str]:
    return set(plan.clients[client].optional_scopes)


SCOPE_CONNECT = rs.exchange_scope(CONNECT)
SCOPE_ACME = _registered(*ACME).exchange_scope("mcp-acme")


# ── the plan: an add-on's account asks for an audience of the core ──────────


def test_without_a_grant_an_add_on_account_reaches_no_foreign_audience():
    register = _registered(*ACME)
    plan = _plan(register, [_acme_module(("mcp-acme", CONNECT)), _connect_module()])
    assert _scopes(plan, "svc-acme-sync") == {SCOPE_ACME}
    assert plan.service_grants == {}
    assert any("audience 'papaia-connect' is not assigned" in n for n in plan.notes)


def test_the_plan_is_the_same_with_no_grants_and_with_an_empty_list():
    register = _registered(*ACME)
    modules = [_acme_module(("mcp-acme", CONNECT)), _connect_module()]
    before = rs.build_plan(register, modules, [])
    after = _plan(register, modules, [])
    assert after.notes == before.notes
    assert {k: v.optional_scopes for k, v in after.clients.items()} == {
        k: v.optional_scopes for k, v in before.clients.items()
    }
    assert after.exchange_scopes == before.exchange_scopes


def test_a_confirmed_grant_lets_the_audience_through_and_lists_the_account():
    register = _registered(*ACME)
    grants = _grants(register, ("svc-acme-sync", CONNECT, "r", "confirmed"))
    plan = _plan(register, [_acme_module(("mcp-acme", CONNECT)), _connect_module()], grants)
    assert SCOPE_CONNECT in _scopes(plan, "svc-acme-sync")
    assert plan.exchange_scopes[SCOPE_CONNECT] == CONNECT
    assert plan.service_grants == {CONNECT: {"svc-acme-sync": ("r",)}}
    assert addon_azp.released(plan, [], CONNECT) == {"svc-acme-sync": ["read"]}


def test_a_grant_waiting_for_approval_assigns_nothing():
    register = _registered(*ACME)
    grants = _grants(register, ("svc-acme-sync", CONNECT, "r", "pending"))
    plan = _plan(register, [_acme_module(("mcp-acme", CONNECT)), _connect_module()], grants)
    assert SCOPE_CONNECT not in _scopes(plan, "svc-acme-sync")
    assert plan.service_grants == {}
    assert addon_azp.released(plan, [], CONNECT) == {}
    assert any("waiting for approval" in n for n in plan.notes)


def test_a_grant_covers_only_the_audience_it_names():
    register = _registered(*ACME)
    grants = _grants(register, ("svc-acme-sync", CONNECT, "r", "confirmed"))
    modules = [_acme_module(("mcp-acme", CONNECT, "mcp-paperless")), _connect_module()]
    plan = _plan(register, modules, grants)
    assert "aud-mcp-paperless" not in _scopes(plan, "svc-acme-sync")


def test_a_request_the_add_on_dropped_takes_the_grant_with_it():
    register = _registered(*ACME)
    grants = _grants(register, ("svc-acme-sync", CONNECT, "r", "confirmed"))
    plan = _plan(register, [_acme_module(("mcp-acme",)), _connect_module()], grants)
    assert SCOPE_CONNECT not in _scopes(plan, "svc-acme-sync")
    assert plan.service_grants == {}
    assert any("no longer asks" in n for n in plan.notes)


# ── the plan: a module's account reaches the audience of an add-on ──────────


def _events_grant(register, effects="r", state="confirmed"):
    return _grants(register, ("svc-flow-events", "mcp-acme", effects, state))


def _flow_module():
    return _flow(_account(audiences=[]))


def test_a_module_account_reaches_an_add_on_audience_it_does_not_name():
    register = _registered(*ACME)
    modules = [_flow_module(), _acme_module(())]
    assert _scopes(_plan(register, modules), "svc-flow-events") == set()
    plan = _plan(register, modules, _events_grant(register))
    assert _scopes(plan, "svc-flow-events") == {SCOPE_ACME}
    assert addon_azp.released(plan, [], "mcp-acme") == {"svc-flow-events": ["read"]}


def test_a_grant_is_inactive_until_the_add_on_is_installed():
    register = _registered(*ACME)
    plan = _plan(register, [_flow_module()], _events_grant(register))
    assert _scopes(plan, "svc-flow-events") == set()
    assert any("inactive until the audience is installed" in n for n in plan.notes)


def test_a_grant_is_inactive_until_the_account_is_installed():
    register = _registered(*ACME)
    plan = _plan(register, [_acme_module()], _events_grant(register))
    assert plan.service_grants == {}
    assert any("inactive until the account is installed" in n for n in plan.notes)


def test_revoking_takes_the_scope_from_the_client_on_the_next_sync(tmp_path):
    register = _registered(*ACME)
    modules = [_flow_module(), _acme_module()]
    realm, keys = FakeRealm(), _keys(tmp_path)
    assert _scopes(_plan(register, modules), "svc-flow-events") == set()
    _sync(realm, _plan(register, modules, _events_grant(register)), keys)
    assert realm.scope_names("svc-flow-events", "optional") == {SCOPE_ACME}
    _sync(realm, _plan(register, modules), keys)
    assert realm.scope_names("svc-flow-events", "optional") == set()


# ── what a grant may name ───────────────────────────────────────────────────


def test_an_audience_of_persons_only_is_not_assigned():
    register = _registered(*ACME)
    grants = _grants(register, ("svc-flow-events", "mcp-acme", "r", "confirmed"))
    modules = [_flow_module(), _acme_module((), identity=("person",))]
    plan = _plan(register, modules, grants)
    assert _scopes(plan, "svc-flow-events") == set()
    assert any("offers no service identity" in n for n in plan.notes)


def test_effects_the_audience_does_not_declare_are_not_assigned():
    register = _registered(*ACME)
    persons = {"requested_by": "host:anna", "confirmed_by": "host:bert"}
    grants = _grants(register, ("svc-flow-events", "mcp-acme", "rd", "confirmed", persons))
    plan = _plan(register, [_flow_module(), _acme_module(())], grants)
    assert plan.service_grants == {}
    assert any("not all declared by the exposing entry" in n for n in plan.notes)


@pytest.mark.parametrize(
    ("audience", "message"),
    [
        ("papaia-data", "exchanges tokens"),
        ("mcp-qdrant", "own path"),
        ("papaia-people", "addon members allow"),
        ("papaia-audit", "own path"),
        ("mcp-knowledge-map", "persons only"),
        ("papaia-manager-api", "control plane"),
        ("mcp-paperless", "paperless-gate approve"),
    ],
)
def test_a_row_for_an_audience_that_may_not_be_granted_loads_and_assigns_nothing(
    audience, message
):
    register = _registered(*ACME)
    assert message in rs.grantable_audience_refusal(register, audience)
    grants = _grants(register, ("svc-acme-sync", audience, "r", "confirmed"))
    plan = _plan(register, [_acme_module(("mcp-acme", audience)), _connect_module()], grants)
    assert plan.service_grants == {}
    assert _scopes(plan, "svc-acme-sync") == {SCOPE_ACME}


def test_the_file_refuses_an_unknown_account_or_audience():
    register = _registered(*ACME)
    # An account that is not registered keeps an inactive row; a name that is none is refused.
    assert _grants(register, ("svc-nobody-here", "mcp-acme", "r", "confirmed"))[0].confirmed
    with pytest.raises(rs.RealmSyncError, match="not a name of a service account"):
        _grants(register, ("Not A Name", "mcp-acme", "r", "confirmed"))
    with pytest.raises(rs.RealmSyncError, match="audience"):
        _grants(register, ("svc-acme-sync", "papaia-nothing", "r", "confirmed"))
    # The name of an add-on's audience stays recorded while the add-on is gone (dormant).
    assert _grants(register, ("svc-acme-sync", "mcp-gone", "r", "confirmed"))[0].confirmed


def test_a_confirmed_write_grant_names_who_asked_and_who_confirmed():
    register = _registered(*ACME)
    with pytest.raises(rs.RealmSyncError, match="who asked and who confirmed"):
        _grants(register, ("svc-acme-sync", "mcp-acme", "w", "confirmed"))
    _grants(register, ("svc-acme-sync", "mcp-acme", "w", "confirmed",
                       {"requested_by": "host:anna", "confirmed_by": "host:bert"}))


def test_a_write_grant_its_requester_confirmed_alone_waits_while_four_eyes_is_on(
    tmp_path, monkeypatch
):
    register = _registered(*ACME)
    alone = {"requested_by": "host:anna", "confirmed_by": "host:anna"}
    grants = _grants(register, ("svc-acme-sync", "mcp-acme", "w", "confirmed", alone))
    monkeypatch.setattr(rs, "self_approval_allowed", lambda _dir: False)
    counted, notes = rs.counted_service_grants(tmp_path, register, recorded=grants)
    assert not counted[0].confirmed and "waits for a second person" in notes[0]
    monkeypatch.setattr(rs, "self_approval_allowed", lambda _dir: True)
    counted, notes = rs.counted_service_grants(tmp_path, register, recorded=grants)
    assert counted[0].confirmed and notes == []


# ── the state and its commands ──────────────────────────────────────────────


def _host(tmp_path: Path, *manifests: dict) -> tuple[Path, Path]:
    """A configuration directory with the registry on and the add-ons of `manifests`."""
    from tests.test_addon_azp import _install

    config_dir, _ = _install(tmp_path, *manifests)
    (config_dir / ".env").write_text("AUTH_PROVIDER=internal_keycloak\nCOMPOSE_PROFILES=connect\n")
    return config_dir, REAL_REPO


MSSQL = "mcp-mssql"
SERVED = {
    "name": "mssql",
    "exposes": [{
        "id": "mssql.mcp", "kind": "mcp", "audience": MSSQL,
        "identity": ["person", "service"], "operations": OPERATIONS,
    }],
}


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(pa, "refresh_catalog", lambda *_a: None)
    config_dir, repo_root = _host(tmp_path, SERVED)
    register = rs.reading_register(config_dir)
    return {"config": config_dir, "repo": repo_root, "register": register,
            "offers": service_grants.offers(config_dir, repo_root, register)}


def _audit(config_dir: Path) -> list[dict]:
    path = rs.audit_path(config_dir)
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _decide(host, account, audience, effects, person="host:anna"):
    return service_grants.decide(
        host["config"], host["register"], host["offers"], account, audience, effects,
        person=person,
    )


def test_the_registry_offers_services_and_an_add_on_audience_its_declared_effects(host):
    offered = host["offers"]
    assert offered[CONNECT].module == CONNECT and "service" in offered[CONNECT].identity
    assert offered[CONNECT].effects == frozenset({"r", "w", "d"})
    assert offered[MSSQL].effects == frozenset({"r", "w"})


def test_a_read_grant_is_confirmed_and_audited(host):
    assert _decide(host, "svc-flow-events", MSSQL, ("r",)) == "confirmed"
    path = rs.service_grants_path(host["config"])
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    doc = yaml.safe_load(path.read_text())
    assert doc["format"] == rs.SERVICE_GRANTS_FORMAT
    assert doc["grants"] == [{
        "account": "svc-flow-events", "audience": MSSQL, "effects": ["r"],
        "state": "confirmed", "confirmed_by": "host:anna", "served_by": "mssql",
    }]
    rows = [r for r in _audit(host["config"]) if r.get("event") == "exchange_right_changed"]
    assert len(rows) == 1 and rows[0]["result"] == "allowed"
    assert "svc-flow-events/mcp-mssql" in json.dumps(rows[0])


def test_a_write_grant_waits_for_a_second_person_while_four_eyes_is_on(host, monkeypatch):
    monkeypatch.setattr(rs, "self_approval_allowed", lambda _dir: False)
    assert _decide(host, "svc-flow-events", MSSQL, ("r", "w")) == "waiting"
    counted, _ = rs.counted_service_grants(host["config"], host["register"])
    assert not counted[0].confirmed
    with pytest.raises(service_grants.GrantError, match="second person"):
        _decide(host, "svc-flow-events", MSSQL, None)
    assert _audit(host["config"])[-1]["result"] == "denied"
    assert _decide(host, "svc-flow-events", MSSQL, None, person="host:bert") == "confirmed"
    counted, _ = rs.counted_service_grants(host["config"], host["register"])
    assert counted[0].confirmed and counted[0].requested_by == "host:anna"
    assert counted[0].confirmed_by == "host:bert"


def test_a_write_grant_is_confirmed_by_its_requester_while_four_eyes_is_off(host, monkeypatch):
    monkeypatch.setattr(rs, "self_approval_allowed", lambda _dir: True)
    assert _decide(host, "svc-flow-events", MSSQL, ("w",)) == "confirmed"
    rows = [r for r in _audit(host["config"]) if r.get("event") == "exchange_right_changed"]
    assert "selbstfreigabe" in json.dumps(rows[-1])


def test_a_grant_can_be_narrowed_but_not_widened(host):
    _decide(host, "svc-flow-events", MSSQL, ("r", "w"))
    _decide(host, "svc-flow-events", MSSQL, ("r",))
    with pytest.raises(service_grants.GrantError, match="revoke it first"):
        _decide(host, "svc-flow-events", MSSQL, ("r", "w"))


@pytest.mark.parametrize(
    ("account", "audience", "effects", "message"),
    [
        ("svc-flow-events", "papaia-data", ("r",), "exchanges tokens"),
        ("svc-flow-events", "mcp-wiki", ("r",), "no installed module serves"),
        ("svc-flow-events", MSSQL, ("d",), "does not declare the effect d"),
        ("svc-nobody-here", MSSQL, ("r",), "not a registered service account"),
        ("svc-flow-events", "mcp-nothing", ("r",), "not a registered audience"),
        ("svc-flow-events", "papaia-people", ("r",), "addon members allow"),
    ],
)
def test_a_grant_the_rules_refuse_is_not_recorded_and_the_refusal_is_audited(
    host, account, audience, effects, message
):
    with pytest.raises(service_grants.GrantError, match=message):
        _decide(host, account, audience, effects)
    assert not rs.service_grants_path(host["config"]).exists()


def test_an_audience_of_persons_only_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(pa, "refresh_catalog", lambda *_a: None)
    manifest = {
        "name": "mssql",
        "exposes": [{"id": "mssql.mcp", "kind": "mcp", "audience": MSSQL,
                     "identity": ["person"], "operations": OPERATIONS}],
    }
    config_dir, repo_root = _host(tmp_path, manifest)
    register = rs.reading_register(config_dir)
    offered = service_grants.offers(config_dir, repo_root, register)
    with pytest.raises(service_grants.GrantError, match="admits persons only"):
        service_grants.decide(config_dir, register, offered, "svc-flow-events", MSSQL,
                              ("r",), person="host:anna")


def test_revoking_removes_the_grant_and_is_audited(host):
    _decide(host, "svc-flow-events", MSSQL, ("r",))
    service_grants.revoke(host["config"], host["register"], "svc-flow-events", MSSQL,
                          person="host:anna")
    rows = yaml.safe_load(rs.service_grants_path(host["config"]).read_text())["grants"]
    assert [r["state"] for r in rows] == ["revoked"]
    counted, notes = rs.counted_service_grants(host["config"], host["register"])
    assert counted == [] and notes == []
    assert "revoke" in json.dumps(_audit(host["config"])[-1])
    with pytest.raises(service_grants.GrantError, match="is revoked"):
        service_grants.revoke(host["config"], host["register"], "svc-flow-events", MSSQL,
                              person="host:anna")
    # Only an explicit approval grants it again.
    assert _decide(host, "svc-flow-events", MSSQL, ("r",)) == "confirmed"
    counted, _ = rs.counted_service_grants(host["config"], host["register"])
    assert [(g.account, g.audience) for g in counted] == [("svc-flow-events", MSSQL)]


def test_forget_removes_the_grants_of_an_uninstalled_add_on(host):
    _decide(host, "svc-flow-events", MSSQL, ("r",))
    assert service_grants.forget(host["config"], {"svc-acme-sync"}, {"mcp-other"}) == []
    assert len(service_grants.forget(host["config"], set(), {MSSQL})) == 1
    assert yaml.safe_load(rs.service_grants_path(host["config"]).read_text())["grants"] == []


# ── the command: the operator confirms what is shown ────────────────────────


def _command(host, **fields) -> argparse.Namespace:
    base = {"config_dir": str(host["config"]), "repo_root": str(host["repo"]),
            "account": "svc-flow-events", "audience": MSSQL, "effects": "r",
            "accept_grant": None, "json": False}
    return argparse.Namespace(**{**base, **fields})


def test_the_command_stops_with_4_until_its_hash_is_confirmed(host, capsys):
    assert service_grants.cmd_approve(_command(host)) == 4
    err = capsys.readouterr().err
    digest = next(w for w in err.split() if w.startswith("sha256:"))
    assert f"--accept-grant={digest}" in err
    assert not rs.service_grants_path(host["config"]).exists()
    assert service_grants.cmd_approve(_command(host, accept_grant="sha256:" + "f" * 64)) == 4
    assert not rs.service_grants_path(host["config"]).exists()
    assert service_grants.cmd_approve(_command(host, accept_grant=digest)) == 0
    assert rs.service_grants_path(host["config"]).exists()
    assert service_grants.cmd_list(_command(host, json=True)) == 0
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["grants"][0]["state"] == (
        "confirmed"
    )


def test_the_hash_covers_the_effects_and_what_serves_the_audience(host):
    offer = host["offers"][MSSQL]
    read = rs.ServiceGrant("svc-flow-events", MSSQL, ("r",), False)
    write = rs.ServiceGrant("svc-flow-events", MSSQL, ("w",), False)
    assert service_grants.statement_hash(read, offer) != service_grants.statement_hash(write, offer)
    other = service_grants.Offer(MSSQL, "other", offer.identity, offer.effects)
    assert service_grants.statement_hash(read, offer) != service_grants.statement_hash(read, other)


def test_the_command_refuses_what_cannot_be_granted_before_any_question(host, capsys):
    assert service_grants.cmd_approve(_command(host, audience="papaia-data")) == 2
    assert "exchanges tokens" in capsys.readouterr().err


# ── the registry's list of service clients ──────────────────────────────────


def test_the_registry_override_is_unchanged_without_a_grant():
    root = {"COMPOSE_PROFILES": "connect"}
    assert me_connect.override(root, {}, rag_registered=False) == me_connect.override(
        root, {}, rag_registered=False, granted=[]
    )
    assert "CONNECT_SERVICE_CLIENTS" not in me_connect.override(root, {}, rag_registered=False)[
        "services"]["connect"]["environment"]


def _planned(monkeypatch, plan, register):
    """The installation as `plan` and `register` describe it, for the registry's override."""
    from lib import envtree

    monkeypatch.setattr(envtree, "load_config_dir_tree", lambda *_a, **_k: {})
    monkeypatch.setattr(rs, "installation_plan", lambda *_a, **_k: (plan, []))
    monkeypatch.setattr(rs, "reading_register", lambda _dir: register)


def _some_grants_file(config_dir: Path) -> None:
    """The override is planned for only where a grant was ever recorded."""
    (config_dir / "security").mkdir(parents=True, exist_ok=True)
    rs.service_grants_path(config_dir).touch()


def test_the_registry_override_lists_the_service_clients_of_a_grant():
    doc = me_connect.override({"COMPOSE_PROFILES": "connect"}, {"CONNECT_SERVICE_CLIENTS": "a=b"},
                              rag_registered=False, granted=["svc-flow-events=flow"])
    assert doc["services"]["connect"]["environment"]["CONNECT_SERVICE_CLIENTS"] == (
        "a=b,svc-flow-events=flow"
    )


# ── one source of truth: a grant is either active everywhere or nowhere ─────

PERSONS = {"requested_by": "host:anna", "confirmed_by": "host:bert"}


def _outputs(monkeypatch, tmp_path, effects: str, state: str = "confirmed"):
    """The four outputs of a grant of `effects` on the registry to the add-on's account:
    (scope on the client, allow-list entry, catalog callers, registry service clients)."""
    from lib import catalog

    register = _registered(*ACME)
    modules = [_acme_module(("mcp-acme", CONNECT)), _connect_module()]
    extra = (PERSONS,) if set(effects) & set("wd") else ()
    grants = _grants(register, ("svc-acme-sync", CONNECT, effects, state, *extra))
    plan = _plan(register, modules, grants)
    _planned(monkeypatch, plan, register)
    _some_grants_file(tmp_path)
    return (
        SCOPE_CONNECT in _scopes(plan, "svc-acme-sync"),
        addon_azp.released(plan, [], CONNECT),
        catalog.approved_callers(tmp_path, tmp_path),
        me_connect.granted_clients(tmp_path, tmp_path),
    )


def test_a_grant_the_declarations_allow_gives_all_four_outputs(monkeypatch, tmp_path):
    scope, allowed, callers, registry = _outputs(monkeypatch, tmp_path, "r")
    assert scope is True
    assert allowed == {"svc-acme-sync": ["read"]}
    assert callers == {CONNECT: ["svc-acme-sync"]}
    assert registry == ["svc-acme-sync=acme"]


@pytest.mark.parametrize(
    ("effects", "state"),
    [
        ("rw", "confirmed"),  # the entry declares read only
        ("r", "pending"),
        ("r", "revoked"),
    ],
)
def test_a_grant_that_is_not_active_gives_none_of_the_four_outputs(
    monkeypatch, tmp_path, effects, state
):
    from lib import catalog

    register = _registered(*ACME)
    modules = [_acme_module(("mcp-acme", CONNECT)), _connect_module()]
    extra = (PERSONS,) if set(effects) & set("wd") else ()
    grants = _grants(register, ("svc-acme-sync", CONNECT, effects, state, *extra))
    if state == "revoked":
        grants, _ = rs.counted_service_grants(tmp_path, register, recorded=grants)
    plan = _plan(register, modules, grants)
    _planned(monkeypatch, plan, register)
    _some_grants_file(tmp_path)
    assert SCOPE_CONNECT not in _scopes(plan, "svc-acme-sync")
    assert addon_azp.released(plan, [], CONNECT) == {}
    assert catalog.approved_callers(tmp_path, tmp_path) == {}
    assert me_connect.granted_clients(tmp_path, tmp_path) == []


def test_the_registry_service_is_the_module_that_owns_the_account(monkeypatch, tmp_path):
    """The registry accepts an account only for the service of its own module: an add-on's
    name for an installed account, the owner without `papaia-` for a platform account."""
    register = _registered(*ACME)
    modules = [_flow_module(), _acme_module(("mcp-acme", CONNECT)), _connect_module()]
    grants = _grants(
        register,
        ("svc-acme-sync", CONNECT, "r", "confirmed"),
        ("svc-flow-events", CONNECT, "r", "confirmed"),
    )
    _planned(monkeypatch, _plan(register, modules, grants), register)
    assert me_connect.granted_clients(tmp_path, tmp_path) == []  # no grant was ever recorded
    _some_grants_file(tmp_path)
    assert me_connect.granted_clients(tmp_path, tmp_path) == [
        "svc-acme-sync=acme",
        "svc-flow-events=flow",
    ]
    assert me_connect.granted_clients(tmp_path, None) == []


# ── the install: a request is shown, confirmed with the names and recorded ──


@pytest.fixture
def asking(world, monkeypatch):  # noqa: F811
    """`world` whose add-on `acme` asks for the registry's audience."""
    monkeypatch.setattr(pa, "refresh_catalog", lambda *_a: None)
    connect = world["repo"] / "src" / "infra" / "connect"
    connect.mkdir(parents=True, exist_ok=True)
    shutil.copy(REAL_REPO / "src" / "infra" / "connect" / "exposes.yaml", connect)
    env = world["config"] / ".env"
    lines = [ln for ln in env.read_text().splitlines() if not ln.startswith("COMPOSE_PROFILES=")]
    env.write_text("\n".join([*lines, "COMPOSE_PROFILES=connect", ""]))
    return world


def _ask(where: dict, audience: str) -> None:
    manifest_path = where["acme"] / "papaia-app.yaml"
    manifest = yaml.safe_load(manifest_path.read_text())
    account = manifest["exposes"][0]["service_accounts"][0]
    account["audiences"] = [*account["audiences"], audience]
    manifest_path.write_text(yaml.safe_dump(manifest))


def test_a_foreign_audience_nobody_offers_is_refused_at_install(world, capsys):  # noqa: F811
    _ask(world, "mcp-paperless")
    assert cli_addon.cmd_addon_install(_args(world)) == 2
    err = capsys.readouterr().err
    assert "audience 'mcp-paperless' is not assigned" in err
    assert "own namespace" in err


def test_a_foreign_audience_is_refused_at_install_unless_it_offers_services(
    asking, capsys, monkeypatch
):
    _ask(asking, CONNECT)
    # A registry whose entry admits persons only offers nothing to grant.
    path = asking["repo"] / "src" / "infra" / "connect" / "exposes.yaml"
    path.write_text(path.read_text().replace("identity: [person, service]", "identity: [person]"))
    assert cli_addon.cmd_addon_install(_args(asking)) == 2
    assert "audience 'papaia-connect' is not assigned" in capsys.readouterr().err


def test_a_request_is_shown_with_the_names_and_recorded_once_they_are_confirmed(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking)) == 4
    err = capsys.readouterr().err
    assert "service grants asked for" in err and "svc-acme-sync -> papaia-connect (r)" in err
    assert not rs.service_grants_path(asking["config"]).exists()

    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    doc = yaml.safe_load(rs.service_grants_path(asking["config"]).read_text())
    assert [(g["account"], g["audience"], g["effects"], g["state"]) for g in doc["grants"]] == [
        ("svc-acme-sync", CONNECT, ["r"], "confirmed")
    ]
    register = rs.layered_register(asking["config"])
    grants, _ = rs.counted_service_grants(asking["config"], register)
    assert [(g.account, g.audience) for g in grants] == [("svc-acme-sync", CONNECT)]
    assert _records(asking).provenance["acme"].confirmation.startswith("sha256:")


def test_a_grant_the_operator_revoked_is_not_recorded_again_by_the_same_names(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    register = rs.reading_register(asking["config"])
    service_grants.revoke(asking["config"], register, "svc-acme-sync", CONNECT,
                          person="host:anna")
    assert cli_addon.cmd_addon_install(_args(asking)) == 0
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, False)]


def test_an_add_on_without_a_request_records_no_grant(world, capsys):  # noqa: F811
    assert cli_addon.cmd_addon_install(_args(world, accept_names=_hash(world, capsys))) == 0
    assert not rs.service_grants_path(world["config"]).exists()


def test_the_summary_of_the_names_lists_the_requests(asking, capsys):
    _ask(asking, CONNECT)
    capsys.readouterr()
    assert cli_addon.cmd_addon_install(_args(asking, dry_run=True, json=True)) == 0
    names = json.loads(capsys.readouterr().out)["names"]
    assert names["service_grants"] == [
        {"account": "svc-acme-sync", "audience": CONNECT, "effects": "r",
         "served_by": CONNECT, "declared": "rwd"}
    ]


def test_the_catalog_names_the_account_a_grant_assigns(monkeypatch):
    from lib import catalog, envtree

    register = _registered(*ACME)
    modules = [_acme_module(("mcp-acme", CONNECT)), _connect_module()]
    grants = _grants(register, ("svc-acme-sync", CONNECT, "r", "confirmed"))
    monkeypatch.setattr(envtree, "load_config_dir_tree", lambda *_a, **_k: {})
    for given, expected in (([], {}), (grants, {CONNECT: ["svc-acme-sync"]})):
        plan = _plan(register, modules, given)
        monkeypatch.setattr(rs, "installation_plan", lambda *_a, _plan=plan, **_k: (_plan, []))
        assert catalog.approved_callers(Path("config"), Path("repo")) == expected


# ── upgrade, rollback and uninstall of the add-on that asked ────────────────


def _grants_recorded(where: dict) -> list[tuple[str, str, bool]]:
    path = rs.service_grants_path(where["config"])
    if not path.exists():
        return []
    doc = yaml.safe_load(path.read_text())
    return [(g["account"], g["audience"], g["state"] == "confirmed") for g in doc["grants"]]


def _states(where: dict) -> list[tuple[str, str, str]]:
    path = rs.service_grants_path(where["config"])
    doc = yaml.safe_load(path.read_text()) if path.exists() else {"grants": []}
    return [(g["account"], g["audience"], g["state"]) for g in doc["grants"]]


def _rename_account(folder: Path, old: str, new: str) -> None:
    path = folder / "papaia-app.yaml"
    path.write_text(path.read_text().replace(old, new))


def _revoke(where: dict) -> None:
    service_grants.revoke(where["config"], rs.reading_register(where["config"]),
                          "svc-acme-sync", CONNECT, person="host:anna")


def test_an_upgrade_that_asks_is_recorded_once_its_names_are_confirmed(asking, capsys):
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    assert _grants_recorded(asking) == []
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _ask({"acme": asking["v2"]}, CONNECT)
    _confirmed_upgrade(asking, capsys)
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, True)]


def test_a_rollback_to_a_version_that_asks_is_recorded_once_it_is_confirmed(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _rename_account(asking["v2"], "svc-acme-sync", "svc-acme-other")
    _confirmed_upgrade(asking, capsys)
    assert _states(asking) == []  # the new version has no such account: the grant went
    capsys.readouterr()
    assert cli_addon.cmd_addon_rollback_plan(_args(asking)) == 4
    accepted = capsys.readouterr().err.split("--accept-names=")[1].split()[0]
    assert cli_addon.cmd_addon_rollback_apply(_args(asking, accept_names=accepted)) == 0
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, True)]


def test_uninstalling_the_add_on_removes_its_grants(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, True)]
    assert cli_addon.cmd_addon_uninstall(_args(asking, purge_data=False)) == 0
    assert _grants_recorded(asking) == []
    rows = [json.loads(line) for line in rs.audit_path(asking["config"]).read_text().splitlines()]
    assert any("svc-acme-sync/papaia-connect" in json.dumps(r) and "revoke" in json.dumps(r)
               for r in rows)


# ── an account that is gone leaves an inactive row, never a stopped command ─


def test_a_grant_of_an_account_that_is_gone_is_inactive_and_can_be_revoked(host):
    path = rs.service_grants_path(host["config"])
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(yaml.safe_dump({"format": rs.SERVICE_GRANTS_FORMAT, "grants": [
        {"account": "svc-gone-away", "audience": CONNECT, "effects": ["r"],
         "state": "confirmed", "confirmed_by": "host:anna"},
    ]}))
    path.chmod(0o600)
    grants, _ = rs.counted_service_grants(host["config"], host["register"])
    assert [g.account for g in grants] == ["svc-gone-away"]
    plan = _plan(host["register"], [_connect_module()], grants)
    assert plan.service_grants == {}
    assert any("inactive until the account is installed" in n for n in plan.notes)
    service_grants.revoke(host["config"], host["register"], "svc-gone-away", CONNECT,
                          person="host:anna")
    assert _states_of(host["config"]) == [("svc-gone-away", CONNECT, "revoked")]
    assert service_grants.forget(host["config"], {"svc-gone-away"}, set())


def _states_of(config_dir: Path) -> list[tuple[str, str, str]]:
    doc = yaml.safe_load(rs.service_grants_path(config_dir).read_text())
    return [(g["account"], g["audience"], g["state"]) for g in doc["grants"]]


def test_an_upgrade_without_the_account_leaves_no_stuck_grant(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _rename_account(asking["v2"], "svc-acme-sync", "svc-acme-other")
    _confirmed_upgrade(asking, capsys)
    # The realm sync's view of the grants and the operator's commands work as before.
    register = rs.layered_register(asking["config"])
    assert rs.counted_service_grants(asking["config"], register) == ([], [])
    assert _states(asking) == []


def test_an_account_gone_from_the_register_does_not_stop_sync_revoke_or_uninstall(
    asking, capsys
):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    path = rs.service_grants_path(asking["config"])
    doc = yaml.safe_load(path.read_text())
    doc["grants"].append({"account": "svc-renamed-away", "audience": CONNECT, "effects": ["r"],
                          "state": "confirmed", "confirmed_by": "host:anna"})
    path.write_text(yaml.safe_dump(doc))
    register = rs.layered_register(asking["config"])
    grants, _ = rs.counted_service_grants(asking["config"], register)
    assert {g.account for g in grants} == {"svc-acme-sync", "svc-renamed-away"}
    service_grants.revoke(asking["config"], register, "svc-renamed-away", CONNECT,
                          person="host:anna")
    assert cli_addon.cmd_addon_uninstall(_args(asking, purge_data=False)) == 0
    assert [s for s in _states(asking) if s[0] == "svc-acme-sync"] == []


# ── an upgrade with wider effects, a revoked grant, the control plane ───────


def _ask_effects(where: dict, effects: list[str]) -> None:
    path = where["acme"] / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text())
    manifest["exposes"][0]["service_accounts"][0]["effects"] = effects
    path.write_text(yaml.safe_dump(manifest))


def test_an_upgrade_that_asks_for_more_leaves_the_old_names_and_asks_again(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    before = _records(asking).provenance["acme"].content
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _ask({"acme": asking["v2"]}, CONNECT)
    _ask_effects({"acme": asking["v2"]}, ["read", "write"])
    capsys.readouterr()
    assert cli_addon.cmd_addon_upgrade_plan(_args(asking, path=str(asking["v2"]), json=True)) == 0
    accepted = json.loads(capsys.readouterr().out)["names"]["hash"]
    apply = {"path": str(asking["v2"]), "accept_names": accepted}
    assert cli_addon.cmd_addon_upgrade_apply(_args(asking, **apply)) == 2
    assert "revoke the grant first" in capsys.readouterr().err
    # The names of the new version are not recorded; the grant stays as it was.
    assert _records(asking).provenance["acme"].content == before
    assert _states(asking) == [("svc-acme-sync", CONNECT, "confirmed")]
    # Once the grant is revoked, the same command goes through and the grant stays revoked
    # until it is approved with the wider effects.
    _revoke(asking)
    assert cli_addon.cmd_addon_upgrade_apply(_args(asking, **apply)) == 0
    assert _states(asking) == [("svc-acme-sync", CONNECT, "revoked")]


def test_a_revoked_grant_is_not_brought_back_by_a_new_version(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    _revoke(asking)
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _ask({"acme": asking["v2"]}, CONNECT)
    capsys.readouterr()
    _confirmed_upgrade(asking, capsys)
    assert "was revoked and is not granted again" in capsys.readouterr().out
    assert _states(asking) == [("svc-acme-sync", CONNECT, "revoked")]
    register = rs.reading_register(asking["config"])
    offered = service_grants.offers(asking["config"], asking["repo"], register)
    assert service_grants.decide(asking["config"], register, offered, "svc-acme-sync", CONNECT,
                                 None, person="host:anna") == "confirmed"
    assert _states(asking) == [("svc-acme-sync", CONNECT, "confirmed")]


def test_the_control_plane_is_never_granted(host):
    with pytest.raises(service_grants.GrantError, match="control plane"):
        _decide(host, "svc-flow-events", "papaia-manager-api", ("w",))


def test_the_names_show_what_serves_the_audience_and_what_it_declares(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking)) == 4
    err = capsys.readouterr().err
    assert "svc-acme-sync -> papaia-connect (r); papaia-connect is served by papaia-connect" in err
    assert "which declares rwd" in err
    assert "does not cover" not in err and "The confirmation covers the account's" in err


# ── a revocation binds to the add-on and the audience, not to the account's name ─


def test_a_revoked_grant_is_not_brought_back_by_the_same_add_on_under_another_account(
    asking, capsys
):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    _revoke(asking)
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _ask({"acme": asking["v2"]}, CONNECT)
    _rename_account(asking["v2"], "svc-acme-sync", "svc-acme-other")
    capsys.readouterr()
    _confirmed_upgrade(asking, capsys)
    assert "was revoked and is not granted again" in capsys.readouterr().out
    # The revoked row stays through the upgrade; nothing is recorded for the new name.
    assert _states(asking) == [("svc-acme-sync", CONNECT, "revoked")]
    counted, _ = rs.counted_service_grants(asking["config"], rs.layered_register(asking["config"]))
    assert counted == []
    # An uninstall forgets it; installing again shows the request anew.
    assert cli_addon.cmd_addon_uninstall(_args(asking, purge_data=False)) == 0
    assert _states(asking) == []


# ── approving a revoked grant is a new decision ─────────────────────────────


def test_approving_after_a_revocation_needs_the_hash_confirmation(host, capsys, monkeypatch):
    _decide(host, "svc-flow-events", MSSQL, ("r",))
    service_grants.revoke(host["config"], host["register"], "svc-flow-events", MSSQL,
                          person="host:anna")
    assert service_grants.cmd_approve(_command(host)) == 4
    digest = next(w for w in capsys.readouterr().err.split() if w.startswith("sha256:"))
    assert _states_of(host["config"]) == [("svc-flow-events", MSSQL, "revoked")]
    assert service_grants.cmd_approve(_command(host, accept_grant=digest)) == 0
    assert _states_of(host["config"]) == [("svc-flow-events", MSSQL, "confirmed")]


def test_approving_a_revoked_write_grant_needs_a_second_person(host, monkeypatch):
    monkeypatch.setattr(rs, "self_approval_allowed", lambda _dir: False)
    _decide(host, "svc-flow-events", MSSQL, ("r", "w"))
    _decide(host, "svc-flow-events", MSSQL, None, person="host:bert")
    service_grants.revoke(host["config"], host["register"], "svc-flow-events", MSSQL,
                          person="host:bert")
    assert _decide(host, "svc-flow-events", MSSQL, None, person="host:anna") == "waiting"
    assert _states_of(host["config"]) == [("svc-flow-events", MSSQL, "pending")]
    with pytest.raises(service_grants.GrantError, match="second person"):
        _decide(host, "svc-flow-events", MSSQL, None, person="host:anna")
    assert _decide(host, "svc-flow-events", MSSQL, None, person="host:bert") == "confirmed"


# ── the core's audiences are granted by a list, not by what they offer ──────


def test_an_audience_of_the_core_that_is_not_on_the_list_is_refused():
    register = REGISTER
    assert "papaia-memory" in register.audiences
    offered = {
        "papaia-memory": service_grants.Offer(
            "papaia-memory", "papaia-memory", frozenset({"person", "service"}), frozenset({"r"})
        ),
        CONNECT: service_grants.Offer(
            CONNECT, CONNECT, frozenset({"person", "service"}), frozenset({"r"})
        ),
    }
    why = service_grants.refusal(register, offered, "svc-flow-events", "papaia-memory", ("r",))
    assert why and "not on the list of grantable ones" in why
    assert service_grants.refusal(register, offered, "svc-flow-events", CONNECT, ("r",)) is None
    # The realm sync refuses it as well, for a row a hand wrote.
    memory = rs.Module("papaia-memory", [{
        "id": "memory.api", "kind": "rest", "audience": "papaia-memory",
        "identity": ["person", "service"],
        "operations": [{"name": "get", "effect": "read"}],
    }], {})
    grants = _grants(register, ("svc-flow-events", "papaia-memory", "r", "confirmed"))
    plan = _plan(register, [_flow_module(), memory], grants)
    assert plan.service_grants == {}
    assert _scopes(plan, "svc-flow-events") == set()
    assert any("not on the list of grantable ones" in n for n in plan.notes)


# ── the module is known when the row is recorded ────────────────────────────


def test_a_grant_recorded_by_the_operator_names_the_add_on_of_the_account(asking, capsys):
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    register = rs.reading_register(asking["config"])
    offered = service_grants.offers(asking["config"], asking["repo"], register)
    service_grants.decide(asking["config"], register, offered, "svc-acme-sync", CONNECT,
                          ("r",), person="host:anna")
    doc = yaml.safe_load(rs.service_grants_path(asking["config"]).read_text())
    assert doc["grants"][0]["module"] == "acme"


def test_a_revocation_holds_when_the_account_was_gone_before_it_was_revoked(
    asking, capsys, monkeypatch
):
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    register = rs.reading_register(asking["config"])
    offered = service_grants.offers(asking["config"], asking["repo"], register)
    service_grants.decide(asking["config"], register, offered, "svc-acme-sync", CONNECT,
                          ("r",), person="host:anna")
    # The next version has no such account and the row is not dropped with it.
    monkeypatch.setattr(service_grants, "forget", lambda *_a, **_k: [])
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _rename_account(asking["v2"], "svc-acme-sync", "svc-acme-other")
    _confirmed_upgrade(asking, capsys)
    assert _states(asking) == [("svc-acme-sync", CONNECT, "confirmed")]
    service_grants.revoke(asking["config"], rs.reading_register(asking["config"]),
                          "svc-acme-sync", CONNECT, person="host:anna")
    # A later version asks under a third name: it is not granted.
    asking["v2"] = _acme(asking["tmp"] / "v3" / "acme", "1.2.0")
    _ask({"acme": asking["v2"]}, CONNECT)
    _rename_account(asking["v2"], "svc-acme-sync", "svc-acme-third")
    capsys.readouterr()
    _confirmed_upgrade(asking, capsys)
    assert "service-grant approve --account=svc-acme-third" in capsys.readouterr().out
    assert _states(asking) == [("svc-acme-sync", CONNECT, "revoked")]


# ── one declaration counts for an audience ──────────────────────────────────


def test_an_audience_two_modules_serve_is_not_granted():
    """The plan already refuses two modules for one client; the lookup the command uses
    names the same fault instead of taking one of them."""
    offer = service_grants.Offer(MSSQL, "mssql", frozenset({"person", "service"}),
                                 frozenset({"r"}), True)
    why = service_grants.refusal(REGISTER, {MSSQL: offer}, "svc-flow-events", MSSQL, ("r",))
    assert why and "more than one module" in why


def test_offers_marks_an_audience_two_installed_modules_serve(tmp_path):
    other = {**SERVED, "name": "mssql-connect"}
    other["exposes"] = [{**SERVED["exposes"][0], "id": "mssql-connect.mcp"}]
    config_dir, repo_root = _host(tmp_path, SERVED, other)
    register = rs.reading_register(config_dir)
    offer = service_grants.offers(config_dir, repo_root, register)[MSSQL]
    assert offer.ambiguous and offer.module == "mssql"
    why = service_grants.refusal(register, {MSSQL: offer}, "svc-flow-events", MSSQL,
                                 ("r",))
    assert why and "more than one module" in why


# ── a grant stays with what it was confirmed for ────────────────────────────


BETA = (
    ("mcp-beta", "audience", "beta"),
    ("svc-beta-sync", "service-account", "beta"),
)
BOTH = [{"name": "get", "effect": "read"}, {"name": "put", "effect": "write"}]


def _serving(name: str, audience: str, *accounts: dict) -> rs.Module:
    entry = {"id": f"{name}.mcp", "kind": "mcp", "audience": audience,
             "identity": ["service"], "operations": BOTH}
    if accounts:
        entry["service_accounts"] = list(accounts)
    return rs.Module(name, [entry], {})


def _beta(*audiences: str, effects=("read",)) -> rs.Module:
    return _serving("beta", "mcp-beta", _account(
        id="svc-beta-sync", roles=[], audiences=["mcp-beta", *audiences], effects=list(effects)
    ))


def test_a_grant_to_an_audience_the_serving_add_on_dropped_does_not_stop_the_plan():
    before = _registered(*BETA, ("mcp-acme", "audience", "acme"))
    after = _registered(*BETA, ("mcp-acme-next", "audience", "acme"))
    row = ("svc-beta-sync", "mcp-acme", "r", "confirmed")
    plan = _plan(before, [_serving("acme", "mcp-acme"), _beta("mcp-acme")], _grants(before, row))
    assert plan.service_grants == {"mcp-acme": {"svc-beta-sync": ("r",)}}
    plan = _plan(after, [_serving("acme", "mcp-acme-next"), _beta("mcp-acme")],
                 _grants(after, row))
    assert plan.service_grants == {}
    assert _scopes(plan, "svc-beta-sync") == {after.exchange_scope("mcp-beta")}
    assert any("inactive until the audience is installed" in n for n in plan.notes)


def test_a_grant_counts_only_while_the_module_it_was_confirmed_for_serves_the_audience():
    register = _registered(*ACME)
    modules = [_flow_module(), _acme_module(())]
    for served_by, assigned in (("acme", True), ("other", False)):
        grants = _grants(register, ("svc-flow-events", "mcp-acme", "r", "confirmed",
                                    {"served_by": served_by}))
        plan = _plan(register, modules, grants)
        assert bool(plan.service_grants) is assigned
    assert any("confirmed while other served the audience" in n for n in plan.notes)


def test_approving_an_audience_another_module_serves_now_is_a_new_decision(host, monkeypatch):
    monkeypatch.setattr(rs, "self_approval_allowed", lambda _dir: False)
    assert _decide(host, "svc-flow-events", MSSQL, ("r", "w")) == "waiting"
    assert _decide(host, "svc-flow-events", MSSQL, None, person="host:bert") == "confirmed"
    offered = {MSSQL: service_grants.Offer(
        MSSQL, "other", host["offers"][MSSQL].identity, host["offers"][MSSQL].effects
    )}
    moved = {**host, "offers": offered}
    # The confirmation of the former module does not carry over: a write waits again.
    assert _decide(moved, "svc-flow-events", MSSQL, None) == "waiting"
    rows = yaml.safe_load(rs.service_grants_path(host["config"]).read_text())["grants"]
    assert [(r["state"], r["served_by"]) for r in rows] == [("pending", "other")]


def test_an_add_on_account_is_released_for_no_more_than_it_declares_now():
    register = _registered(*BETA, *ACME)
    persons = {"requested_by": "host:anna", "confirmed_by": "host:bert"}
    grants = _grants(register, ("svc-beta-sync", "mcp-acme", "rw", "confirmed", persons))
    modules = [_acme_module(()), _beta("mcp-acme")]
    modules[0] = _serving("acme", "mcp-acme", _account(
        id="svc-acme-sync", roles=[], audiences=["mcp-acme"], effects=["read"]
    ))
    plan = _plan(register, modules, grants)
    assert plan.service_grants == {"mcp-acme": {"svc-beta-sync": ("r",)}}
    assert addon_azp.released(plan, [], "mcp-acme") == {"svc-beta-sync": ["read"]}
    assert any("released with r only" in n for n in plan.notes)


def test_the_serving_add_on_takes_its_grants_but_not_the_revocations_of_others(host):
    _decide(host, "svc-flow-events", MSSQL, ("r",))
    service_grants.revoke(host["config"], host["register"], "svc-flow-events", MSSQL,
                          person="host:anna")
    assert service_grants.forget(host["config"], set(), {MSSQL}, {"mssql"},
                                 serving="mssql") == []
    assert _states_of(host["config"]) == [("svc-flow-events", MSSQL, "revoked")]
    assert service_grants.forget(host["config"], {"svc-flow-events"}, set())
    assert _states_of(host["config"]) == []
    # Not revoked, a grant goes with the module that served it, its audience named or not.
    _decide(host, "svc-flow-events", MSSQL, ("r",))
    assert service_grants.forget(host["config"], set(), {MSSQL}, serving="other") == []
    assert len(service_grants.forget(host["config"], set(), set(), {"mssql"})) == 1


def test_the_uninstall_counts_the_accounts_of_the_platform_register_as_the_add_ons_own():
    accounts = cli_addon._grant_accounts(REGISTER, "papaia-flow")
    assert {"svc-flow-events", "flow-control"} <= accounts
    assert "svc-studio-notify" not in accounts


def test_uninstalling_the_serving_add_on_removes_a_grant_its_manifest_no_longer_names(
    asking, capsys
):
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    register = rs.reading_register(asking["config"])
    offered = service_grants.offers(asking["config"], asking["repo"], register)
    service_grants.decide(asking["config"], register, offered, "svc-flow-events", "mcp-acme",
                          ("r",), person="host:anna")
    manifest_path = asking["acme"] / "papaia-app.yaml"
    manifest = yaml.safe_load(manifest_path.read_text())
    manifest.pop("exposes")
    manifest_path.write_text(yaml.safe_dump(manifest))
    capsys.readouterr()
    assert cli_addon.cmd_addon_uninstall(_args(asking, purge_data=False)) == 0
    assert "service grant removed: svc-flow-events -> mcp-acme (r)" in capsys.readouterr().out
    assert _states(asking) == []


# ── the names and the grants of a version are recorded together ─────────────


def _asking_v2(asking: dict, capsys) -> str:
    """`asking` installed, with a version 2 that asks for the registry; returns the hash."""
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _ask({"acme": asking["v2"]}, CONNECT)
    capsys.readouterr()
    assert cli_addon.cmd_addon_upgrade_plan(_args(asking, path=str(asking["v2"]), json=True)) == 0
    return json.loads(capsys.readouterr().out)["names"]["hash"]


def test_names_are_not_recorded_where_the_grants_cannot_be(asking, capsys, monkeypatch):
    accepted = _asking_v2(asking, capsys)
    before = _records(asking).provenance["acme"].content
    apply = _args(asking, path=str(asking["v2"]), accept_names=accepted)

    def fail(*_a, **_k):
        raise service_grants.GrantError("no room left")

    with monkeypatch.context() as patched:
        patched.setattr(service_grants, "record_requests", fail)
        assert cli_addon.cmd_addon_upgrade_apply(apply) == 2
    assert "service grants cannot be recorded: no room left" in capsys.readouterr().err
    assert _records(asking).provenance["acme"].content == before
    # So the next run asks again and records what was asked for.
    assert cli_addon.cmd_addon_upgrade_apply(apply) == 0
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, True)]


def test_a_host_account_without_a_name_stops_before_the_names_are_recorded(
    asking, capsys, monkeypatch
):
    _ask(asking, CONNECT)
    accepted = _hash(asking, capsys)
    monkeypatch.setattr(pa, "acting_person", lambda: pa.UNKNOWN)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=accepted)) == 2
    assert "cannot be named" in capsys.readouterr().err
    assert "acme" not in _records(asking).provenance
    assert not rs.service_grants_path(asking["config"]).exists()


def test_the_automatic_way_back_puts_back_the_grants_the_upgrade_removed(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    asking["v2"] = _acme(asking["tmp"] / "v2" / "acme", "1.1.0")
    _rename_account(asking["v2"], "svc-acme-sync", "svc-acme-other")
    capsys.readouterr()
    _confirmed_upgrade(asking, capsys)
    assert "service grant removed: svc-acme-sync -> papaia-connect (r)" in capsys.readouterr().out
    assert _states(asking) == []
    assert cli_addon.cmd_addon_rollback_apply(_args(asking, automatic=True)) == 0
    assert "service grant put back: svc-acme-sync -> papaia-connect (r)" in capsys.readouterr().out
    assert _states(asking) == [("svc-acme-sync", CONNECT, "confirmed")]


def test_the_way_back_leaves_a_decision_taken_since(host):
    _decide(host, "svc-flow-events", MSSQL, ("r",))
    before = service_grants.rows(host["config"])
    service_grants.forget(host["config"], set(), {MSSQL}, keep_revoked=True)
    made = service_grants.changes(before, service_grants.rows(host["config"]))
    _decide(host, "svc-flow-events", MSSQL, ("r",))
    service_grants.revoke(host["config"], host["register"], "svc-flow-events", MSSQL,
                          person="host:anna")
    assert service_grants.undo(host["config"], made) == []
    assert _states_of(host["config"]) == [("svc-flow-events", MSSQL, "revoked")]


ACME_AUD = "mcp-acme"


def _version_two(where: dict, *edits) -> None:
    where["v2"] = _acme(where["tmp"] / "v2" / "acme", "1.1.0")
    for edit in edits:
        edit(where["v2"])


def _grant_to_acme(where: dict) -> None:
    """The operator lets a platform account reach the audience the add-on serves."""
    register = rs.reading_register(where["config"])
    offered = service_grants.offers(where["config"], where["repo"], register)
    service_grants.decide(where["config"], register, offered, "svc-flow-events", ACME_AUD,
                          ("r",), person="host:anna")


def test_a_revoke_by_another_operator_during_the_step_is_not_put_back(
    asking, capsys, monkeypatch
):
    """The rows a step changed were taken from a comparison of the file before and after,
    read outside the lock: a revoke another operator made while the step ran counted as the
    step's own change, and the way back made the revoked grant active again."""
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    _grant_to_acme(asking)
    _version_two(asking, lambda f: _rename_account(f, "svc-acme-sync", "svc-acme-other"))
    original = service_grants.forget

    def racing(*args, **kwargs):
        service_grants.revoke(asking["config"], rs.reading_register(asking["config"]),
                              "svc-flow-events", ACME_AUD, person="host:berta")
        return original(*args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(service_grants, "forget", racing)
        _confirmed_upgrade(asking, capsys)
    assert ("svc-flow-events", ACME_AUD, "revoked") in _states(asking)
    assert cli_addon.cmd_addon_rollback_apply(_args(asking, automatic=True)) == 0
    assert ("svc-flow-events", ACME_AUD, "revoked") in _states(asking)


def test_a_revoke_of_the_row_the_step_wrote_is_not_deleted_by_the_way_back(
    asking, capsys, monkeypatch
):
    """The row the step wrote was revoked before the step read the file again, so the way back
    found it "as the step left it" and deleted it; the next upgrade then recorded the request
    again as confirmed."""
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    accepted = _asking_v2(asking, capsys)
    apply = _args(asking, path=str(asking["v2"]), accept_names=accepted)
    original = service_grants.record_requests

    def then_revoked(*args, **kwargs):
        lines = original(*args, **kwargs)
        _revoke(asking)  # another operator, after the row was written
        return lines

    with monkeypatch.context() as patched:
        patched.setattr(service_grants, "record_requests", then_revoked)
        assert cli_addon.cmd_addon_upgrade_apply(apply) == 0
    assert _states(asking) == [("svc-acme-sync", CONNECT, "revoked")]
    assert cli_addon.cmd_addon_rollback_apply(_args(asking, automatic=True)) == 0
    assert _states(asking) == [("svc-acme-sync", CONNECT, "revoked")]


def test_an_interrupt_between_the_names_and_the_grants_puts_both_back(
    asking, capsys, monkeypatch
):
    """Only errors were caught: an interrupt left the names confirmed and the row recorded,
    and the next run found nothing to ask for."""
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    before = _records(asking).provenance["acme"].content
    accepted = _asking_v2(asking, capsys)
    apply = _args(asking, path=str(asking["v2"]), accept_names=accepted)
    original = service_grants.record_requests

    def then_interrupted(*args, **kwargs):
        original(*args, **kwargs)
        raise KeyboardInterrupt

    with monkeypatch.context() as patched:
        patched.setattr(service_grants, "record_requests", then_interrupted)
        with pytest.raises(KeyboardInterrupt):
            cli_addon.cmd_addon_upgrade_apply(apply)
    assert _records(asking).provenance["acme"].content == before
    assert _grants_recorded(asking) == []
    assert cli_addon.cmd_addon_upgrade_apply(apply) == 0
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, True)]


def _registry_override(where: dict) -> str:
    path = where["config"] / "overrides" / me_connect.OVERRIDE
    return path.read_text() if path.exists() else ""


def _break_plan(monkeypatch) -> None:
    def broken(*_a, **_k):
        raise rs.RealmSyncError("a declaration is refused")

    monkeypatch.setattr(rs, "installation_plan", broken)


def test_a_plan_that_cannot_be_built_does_not_empty_the_registry_override(
    asking, capsys, monkeypatch
):
    """The override was written again without any client where the plan failed, and the
    registry recreated from it refused every service that was let in."""
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    path = me_connect.generate_override(asking["config"], asking["repo"])
    before = _registry_override(asking)
    assert path is not None and "svc-acme-sync=acme" in before
    with monkeypatch.context() as patched:
        _break_plan(patched)
        capsys.readouterr()
        assert me_connect.generate_override(asking["config"], asking["repo"]) == path
    assert _registry_override(asking) == before
    assert "ERROR: the registry's service clients cannot be planned" in capsys.readouterr().err


def test_a_revoke_takes_the_client_out_of_the_override_while_the_plan_fails(
    asking, capsys, monkeypatch
):
    """With the override kept on a plan error, a revoked client would stay in it for as long
    as the error lasts: the revoke takes it out itself, from the grants alone."""
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    me_connect.generate_override(asking["config"], asking["repo"])
    assert "svc-acme-sync=acme" in _registry_override(asking)
    with monkeypatch.context() as patched:
        _break_plan(patched)
        patched.setattr(pa, "acting_person", lambda: "host:anna")
        capsys.readouterr()
        namespace = argparse.Namespace(config_dir=str(asking["config"]),
                                       repo_root=str(asking["repo"]), account="svc-acme-sync",
                                       audience=CONNECT)
        assert service_grants.cmd_revoke(namespace) == 0
    assert "taken out of the registry's list of service clients" in capsys.readouterr().out
    assert "svc-acme-sync" not in _registry_override(asking)
    folder = asking["config"] / "overrides"
    assert not [p for p in folder.iterdir() if p.name.endswith(".tmp")]  # written atomically
    assert any("override.write" in json.dumps(row) for row in _audit(asking["config"]))
    # The plan fails later still: the override is kept as it is, without the client.
    with monkeypatch.context() as patched:
        _break_plan(patched)
        me_connect.generate_override(asking["config"], asking["repo"])
    assert "svc-acme-sync" not in _registry_override(asking)


def _listed(where: dict, capsys) -> None:
    """`acme` installed with its grant of the registry's audience, and in the override."""
    _ask(where, CONNECT)
    assert cli_addon.cmd_addon_install(_args(where, accept_names=_hash(where, capsys))) == 0
    me_connect.generate_override(where["config"], where["repo"])
    assert "svc-acme-sync=acme" in _registry_override(where)
    capsys.readouterr()


def _revoke_command(where: dict) -> argparse.Namespace:
    return argparse.Namespace(config_dir=str(where["config"]), repo_root=str(where["repo"]),
                              account="svc-acme-sync", audience=CONNECT)


def _as_root(monkeypatch) -> list[tuple[int, int, int]]:
    """From here the run takes the way of a run as root; returns (inode, uid, gid) of every
    file it hands over. Nothing may change its owner by path."""
    handed: list[tuple[int, int, int]] = []
    fchown = os.fchown

    def recorded(fd, uid, gid):
        handed.append((os.fstat(fd).st_ino, uid, gid))
        fchown(fd, uid, gid)

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", recorded)
    monkeypatch.setattr(os, "chown", lambda *_a, **_k: pytest.fail("chown by path"))
    return handed


@pytest.mark.parametrize("sudo_user", ["", "berta"], ids=["root-run", "second-operator"])
def test_a_revoke_run_as_root_takes_the_client_out_and_keeps_the_owner_of_the_override(
    asking, capsys, monkeypatch, sudo_user
):
    """A run as root left the override alone, so a revoked client stayed listed for as long
    as the installation could not be planned: in a configuration directory that root owns as
    much as for a second host account that runs `sudo`."""
    _listed(asking, capsys)
    monkeypatch.setenv("SUDO_USER", sudo_user)
    _break_plan(monkeypatch)
    handed = _as_root(monkeypatch)
    assert service_grants.cmd_revoke(_revoke_command(asking)) == 0
    assert "taken out of the registry's list of service clients" in capsys.readouterr().out
    assert "svc-acme-sync" not in _registry_override(asking)
    path = asking["config"] / "overrides" / me_connect.OVERRIDE
    directory = asking["config"].stat()
    assert path.stat().st_mode & 0o777 == 0o644
    assert path.stat().st_ino in [inode for inode, *_ in handed]
    assert {(uid, gid) for _, uid, gid in handed} == {(directory.st_uid, directory.st_gid)}
    assert not [p for p in path.parent.iterdir() if p.name.endswith(".tmp")]


@pytest.mark.parametrize("linked", ["folder", "file"])
def test_a_run_as_root_does_not_write_the_override_through_a_link(
    asking, capsys, monkeypatch, linked
):
    _listed(asking, capsys)
    folder, elsewhere = asking["config"] / "overrides", asking["tmp"] / "elsewhere"
    if linked == "folder":
        folder.rename(elsewhere)
        folder.symlink_to(elsewhere)
        target = elsewhere / me_connect.OVERRIDE
    else:
        (folder / me_connect.OVERRIDE).rename(elsewhere)
        (folder / me_connect.OVERRIDE).symlink_to(elsewhere)
        target = elsewhere
    before = target.read_bytes()
    _break_plan(monkeypatch)
    _as_root(monkeypatch)
    assert service_grants.cmd_revoke(_revoke_command(asking)) == 0
    assert "could not be taken out of the registry's list" in capsys.readouterr().err
    assert target.read_bytes() == before
    assert _states(asking) == [("svc-acme-sync", CONNECT, "revoked")]


def test_an_uninstall_takes_the_client_out_of_the_override_while_the_plan_fails(
    asking, capsys, monkeypatch
):
    """Only `revoke` did: an add-on uninstalled while the installation could not be planned
    stayed listed, and the registry does not start with a client whose names are gone."""
    _listed(asking, capsys)
    _break_plan(monkeypatch)
    assert cli_addon.cmd_addon_uninstall(_args(asking, purge_data=False)) == 0
    assert "taken out of the registry's list of service clients" in capsys.readouterr().out
    assert "svc-acme-sync" not in _registry_override(asking)


def test_an_upgrade_that_drops_the_grant_takes_the_client_out_while_the_plan_fails(
    asking, capsys, monkeypatch
):
    _listed(asking, capsys)
    _version_two(asking, lambda f: _rename_account(f, "svc-acme-sync", "svc-acme-other"))
    _break_plan(monkeypatch)
    _confirmed_upgrade(asking, capsys)
    assert _states(asking) == []
    assert "svc-acme-sync" not in _registry_override(asking)


def test_a_way_back_lists_the_client_again_with_the_grant_it_restores(
    asking, capsys, monkeypatch
):
    """Without a plan nothing else would list it: the grant was back and the registry,
    recreated from the override, would have refused the service."""
    _listed(asking, capsys)
    _version_two(asking, lambda f: _rename_account(f, "svc-acme-sync", "svc-acme-other"))
    _break_plan(monkeypatch)
    _confirmed_upgrade(asking, capsys)
    assert "svc-acme-sync" not in _registry_override(asking)
    assert cli_addon.cmd_addon_rollback_apply(_args(asking, automatic=True)) == 0
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, True)]
    assert "svc-acme-sync=acme" in _registry_override(asking)


def test_a_step_interrupted_after_a_removal_leaves_the_client_listed(
    asking, capsys, monkeypatch
):
    _listed(asking, capsys)
    _version_two(asking, lambda f: _rename_account(f, "svc-acme-sync", "svc-acme-other"))
    _break_plan(monkeypatch)
    original = service_grants.forget

    def then_interrupted(*args, **kwargs):
        original(*args, **kwargs)
        assert "svc-acme-sync" not in _registry_override(asking)
        raise KeyboardInterrupt

    monkeypatch.setattr(service_grants, "forget", then_interrupted)
    with pytest.raises(KeyboardInterrupt):
        _confirmed_upgrade(asking, capsys)
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, True)]
    assert "svc-acme-sync=acme" in _registry_override(asking)


def test_a_way_back_takes_the_client_out_with_the_row_it_takes_back(asking, capsys, monkeypatch):
    accepted = _asking_v2(asking, capsys)
    apply = _args(asking, path=str(asking["v2"]), accept_names=accepted)
    assert cli_addon.cmd_addon_upgrade_apply(apply) == 0
    me_connect.generate_override(asking["config"], asking["repo"])
    assert "svc-acme-sync=acme" in _registry_override(asking)
    _break_plan(monkeypatch)
    assert cli_addon.cmd_addon_rollback_apply(_args(asking, automatic=True)) == 0
    assert _states(asking) == []
    assert "svc-acme-sync" not in _registry_override(asking)


def _fail_one_audit_row(monkeypatch, error: BaseException) -> None:
    """The audit row of the next grant decision cannot be written."""
    write = rs.AuditLog.write
    failed: list = []

    def once(self, change, outcome, *args, **kwargs):
        if not failed and change.kind == service_grants.KIND and outcome == "allowed":
            failed.append(change)
            raise error
        return write(self, change, outcome, *args, **kwargs)

    monkeypatch.setattr(rs.AuditLog, "write", once)


@pytest.mark.parametrize(
    "error", [OSError("no space left on device"), KeyboardInterrupt()],
    ids=["error", "interrupt"],
)
def test_a_grant_stored_without_its_audit_row_is_taken_back(asking, capsys, monkeypatch, error):
    """The way back learnt of a row only after its audit row: the names went back and the
    confirmed grant stayed."""
    accepted = _asking_v2(asking, capsys)
    before = _records(asking).provenance["acme"].content
    apply = _args(asking, path=str(asking["v2"]), accept_names=accepted)
    with monkeypatch.context() as patched:
        _fail_one_audit_row(patched, error)
        if isinstance(error, OSError):
            assert cli_addon.cmd_addon_upgrade_apply(apply) == 2
        else:
            with pytest.raises(KeyboardInterrupt):
                cli_addon.cmd_addon_upgrade_apply(apply)
    assert _records(asking).provenance["acme"].content == before
    assert _grants_recorded(asking) == []


def test_a_removal_stored_without_its_audit_row_is_put_back(asking, capsys, monkeypatch):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    _version_two(asking, lambda f: _rename_account(f, "svc-acme-sync", "svc-acme-other"))
    capsys.readouterr()
    assert cli_addon.cmd_addon_upgrade_plan(_args(asking, path=str(asking["v2"]), json=True)) == 0
    accepted = json.loads(capsys.readouterr().out)["names"]["hash"]
    before = _records(asking).provenance["acme"].content
    _fail_one_audit_row(monkeypatch, OSError("no space left on device"))
    apply = _args(asking, path=str(asking["v2"]), accept_names=accepted)
    assert cli_addon.cmd_addon_upgrade_apply(apply) == 2
    assert _records(asking).provenance["acme"].content == before
    assert _grants_recorded(asking) == [("svc-acme-sync", CONNECT, True)]


def test_approving_for_a_platform_account_says_that_the_grant_is_capped(host, capsys):
    assert service_grants.cmd_approve(_command(host)) == 4
    digest = next(w for w in capsys.readouterr().err.split() if w.startswith("sha256:"))
    assert service_grants.cmd_approve(_command(host, accept_grant=digest)) == 0
    assert "releases no more than the effects svc-flow-events declares" in capsys.readouterr().out


def test_an_account_of_a_module_is_released_for_no_more_than_it_declares():
    """A platform account declares `read`; a grant of `rw` released it for `rw` at an
    audience that offers both, and one of `w` alone for `w`."""
    register = _registered(*ACME)
    persons = {"requested_by": "host:anna", "confirmed_by": "host:bert"}
    grants = _grants(register, ("svc-flow-events", "mcp-acme", "rw", "confirmed", persons))
    plan = _plan(register, [_flow_module(), _acme_module(())], grants)
    assert plan.service_grants == {"mcp-acme": {"svc-flow-events": ("r",)}}
    assert any("released with r only" in n for n in plan.notes)


def test_a_grant_the_account_declares_none_of_is_inactive_not_a_scope_that_releases_nothing():
    register = _registered(*ACME)
    persons = {"requested_by": "host:anna", "confirmed_by": "host:bert"}
    grants = _grants(register, ("svc-flow-events", "mcp-acme", "w", "confirmed", persons))
    plan = _plan(register, [_flow_module(), _acme_module(())], grants)
    assert plan.service_grants == {}
    assert SCOPE_ACME not in _scopes(plan, "svc-flow-events")
    assert any("inactive: the account declares none of these effects" in n for n in plan.notes)
    assert addon_azp.released(plan, [], "mcp-acme") == {}


def test_the_list_shows_what_the_plan_releases_next_to_what_is_recorded(asking, capsys):
    _ask(asking, CONNECT)
    path = asking["acme"] / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text())
    manifest["exposes"][0]["service_accounts"][0]["effects"] = ["read", "write"]
    path.write_text(yaml.safe_dump(manifest))
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    namespace = argparse.Namespace(config_dir=str(asking["config"]),
                                   repo_root=str(asking["repo"]), json=False)
    capsys.readouterr()
    assert service_grants.cmd_list(namespace) == 0
    assert "svc-acme-sync -> papaia-connect (rw)  [confirmed]" in capsys.readouterr().out

    def declares(effects):
        def edit(folder):
            document = yaml.safe_load((folder / "papaia-app.yaml").read_text())
            document["exposes"][0]["service_accounts"][0]["effects"] = effects
            (folder / "papaia-app.yaml").write_text(yaml.safe_dump(document))
        return edit

    _version_two(asking, lambda f: _ask({"acme": f}, CONNECT), declares(["read"]))
    _confirmed_upgrade(asking, capsys)
    capsys.readouterr()
    assert service_grants.cmd_list(namespace) == 0
    assert "svc-acme-sync -> papaia-connect (rw)  [confirmed; effective r]" in \
        capsys.readouterr().out
    namespace.json = True
    assert service_grants.cmd_list(namespace) == 0
    row = json.loads(capsys.readouterr().out)["grants"][0]
    assert (row["effects"], row["effective_effects"]) == ("rw", "r")
    # An account that declares none of the recorded effects releases nothing: inactive.
    declares(["delete"])(asking["v2"])  # the directory the add-on is registered at now
    namespace.json = False
    capsys.readouterr()
    assert service_grants.cmd_list(namespace) == 0
    assert "effective none, inactive" in capsys.readouterr().out


# ── what is shown, and what a refusal leaves behind ─────────────────────────


def test_a_grant_of_the_registry_says_that_it_hands_over_credentials(asking, capsys):
    _ask(asking, CONNECT)
    assert cli_addon.cmd_addon_install(_args(asking)) == 4
    assert "hands the account stored credentials" in capsys.readouterr().err
    register = rs.load_register()
    offer = service_grants.Offer(CONNECT, CONNECT, frozenset({"service"}), frozenset({"r"}))
    grant = rs.ServiceGrant("svc-flow-events", CONNECT, ("r",), False)
    assert service_grants.REGISTRY_NOTE in service_grants.statement(grant, offer)
    args = argparse.Namespace(accept_grant=None)
    assert service_grants._confirmed(args, grant, offer) is False
    assert "hands the account stored credentials" in capsys.readouterr().err
    assert "svc-flow-events" in register.service_accounts


def test_a_refusal_before_the_question_is_audited(host):
    assert service_grants.cmd_approve(_command(host, audience="papaia-data")) == 2
    row = _audit(host["config"])[-1]
    assert row["result"] == "denied" and "svc-flow-events/papaia-data" in json.dumps(row)


def test_a_grant_that_changes_while_it_is_shown_is_not_recorded(host, monkeypatch, capsys):
    monkeypatch.setattr(rs, "self_approval_allowed", lambda _dir: False)
    assert _decide(host, "svc-flow-events", MSSQL, ("w",)) == "waiting"

    def answered_after_a_change(*_a):
        # The requester replaces the request while the second person reads the question.
        service_grants.revoke(host["config"], host["register"], "svc-flow-events", MSSQL,
                              person="host:anna")
        assert _decide(host, "svc-flow-events", MSSQL, ("r", "w")) == "waiting"
        return True

    monkeypatch.setattr(service_grants, "_confirmed", answered_after_a_change)
    monkeypatch.setattr(pa, "acting_person", lambda: "host:bert")
    assert service_grants.cmd_approve(_command(host, effects=None)) == 2
    assert "changed while it was shown" in capsys.readouterr().err
    assert _states_of(host["config"]) == [("svc-flow-events", MSSQL, "pending")]


def test_approving_for_an_add_on_account_says_when_the_grant_counts(asking, capsys):
    assert cli_addon.cmd_addon_install(_args(asking, accept_names=_hash(asking, capsys))) == 0
    command = argparse.Namespace(
        config_dir=str(asking["config"]), repo_root=str(asking["repo"]), account="svc-acme-sync",
        audience=CONNECT, effects="r", accept_grant=None, json=False,
    )
    capsys.readouterr()
    assert service_grants.cmd_approve(command) == 4
    command.accept_grant = next(
        w for w in capsys.readouterr().err.split() if w.startswith("sha256:")
    )
    assert service_grants.cmd_approve(command) == 0
    assert "counts only while its manifest names papaia-connect" in capsys.readouterr().out


# ── the running registry follows what was removed ───────────────────────────


_FOLLOW = r"""
set -euo pipefail
source "@ADDON_SH@"
CONFIG_DIR="@CONFIG@"; REPO_ROOT="@CONFIG@"; CORE_COMPOSE_ARGS=(-f core.yml)
_topology_mode() { echo "@MODE@"; }
_core_compose_args() { :; }
_verify_images() { return @VERIFY_RC@; }
warn() { echo "WARN $*"; }
docker() {
    echo "docker $*" >> "@CONFIG@/calls.log"
    case "$*" in
        *" ps "*) if [ "@RUNNING@" = 1 ]; then echo abc123; fi ;;
        "inspect "*) echo "@RUNS@" ;;
        *" config --images "*) echo image:1 ;;
        *" up "*) return @UP_RC@ ;;
    esac
    return 0
}
_core_follow_registry
"""


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is not available")
@pytest.mark.parametrize(
    ("recorded", "mode", "running", "runs", "verify_rc", "up_rc", "recreated", "warned"),
    [
        (True, "single", 1, "image:1", 0, 0, True, False),
        (False, "single", 1, "image:1", 0, 0, False, False),  # never a grant
        (True, "single", 0, "image:1", 0, 0, False, False),  # the registry does not run
        (True, "single", 1, "image:0", 0, 0, False, True),  # a newer image waits for start
        (True, "single", 1, "image:1", 1, 0, False, True),  # the image check refuses
        (True, "single", 1, "image:1", 0, 1, True, True),  # compose fails
        (True, "distributed", 1, "image:1", 0, 0, False, True),
    ],
)
def test_a_running_registry_is_recreated_after_a_removal(
    tmp_path, recorded, mode, running, runs, verify_rc, up_rc, recreated, warned
):
    if recorded:
        _some_grants_file(tmp_path)
    addon_sh = Path(__file__).resolve().parents[1] / "lib" / "sh" / "addon.sh"
    script = (
        _FOLLOW.replace("@ADDON_SH@", addon_sh.as_posix())
        .replace("@CONFIG@", tmp_path.as_posix())
        .replace("@MODE@", mode)
        .replace("@RUNNING@", str(running))
        .replace("@RUNS@", runs)
        .replace("@VERIFY_RC@", str(verify_rc))
        .replace("@UP_RC@", str(up_rc))
    )
    done = subprocess.run(
        [shutil.which("bash"), "-c", script], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
    log = tmp_path / "calls.log"
    calls = log.read_text() if log.exists() else ""
    assert ("up -d --no-deps connect" in calls) is recreated
    assert ("'papaia-ctl start' before it restarts" in done.stdout) is warned

"""Pairing roles (ADR 0040): realm roles of the person in a token a client exchanges.

A pairing may name `roles`; the realm sync maps into an `aud-*` scope the roles every
client holding the scope declares, and Keycloak then lets those roles, where the person
holds them, into a token issued with the scope. The realm runs in memory
(tests/realm_fake.py); `_exchanged_roles` computes the realm roles of an exchanged token
the way Keycloak does with `fullScopeAllowed: false`.
"""

from __future__ import annotations

import argparse
import json

import pytest

from lib import pairing_approval as pa
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_catalog import REPO, _install
from tests.test_pairing_approval import SUBMISSION, _cli, _config, _modules
from tests.test_pairing_approval import _rows as _outbox_rows
from tests.test_service_accounts import _account, _flow

REGISTER = rs.load_register()
TWO_PERSONS = {"requested_by": "host:anna", "confirmed_by": "host:bert"}


def _pairings(*rows) -> list[rs.Pairing]:
    doc = {
        "format": rs.PAIRINGS_FORMAT,
        "pairings": [
            {"client": c, "audience": a, "effects": e, "state": "confirmed", **extra}
            for c, a, e, extra in rows
        ],
    }
    return rs.parse_pairings(doc, REGISTER)


def _plan(*rows) -> rs.Plan:
    return rs.build_plan(REGISTER, _modules(), _pairings(*rows))


def _run(realm: FakeRealm, plan: rs.Plan, *, apply=True, audit=None) -> list[rs.Change]:
    return rs.reconcile(realm.call, plan, apply=apply, audit=audit)


def _mapped(realm: FakeRealm, scope: str) -> set[str]:
    return set(realm.scope_by_name(scope)["_role_scope"])


def _expand(realm: FakeRealm, names: set[str]) -> set[str]:
    todo, seen = list(names), set()
    while todo:
        name = todo.pop()
        if name in seen or name not in realm.roles:
            continue
        seen.add(name)
        todo += realm.roles[name]["_composites"]
    return seen


def _exchanged_roles(realm: FakeRealm, client_id: str, scope: str, held: set[str]) -> set[str]:
    """Keycloak's realm roles of a token the client exchanges for `scope`, with
    `fullScopeAllowed: false`: the person's effective roles within the client's own role
    scope and the role scope mappings of its default scopes and of the requested scope."""
    client = realm.by_client_id(client_id)
    assert client["fullScopeAllowed"] is False
    allowed = set(client["_role_scope"])
    for sid in client["_default"]:
        allowed |= realm.scopes[sid]["_role_scope"]
    assert scope in realm.scope_names(client_id, "optional")
    allowed |= realm.scope_by_name(scope)["_role_scope"]
    return _expand(realm, held) & _expand(realm, allowed)


def _flat_roles(realm: FakeRealm, client_id: str, scope: str, held: set[str]) -> set[str] | None:
    """The flat claim `roles` of that token: Keycloak's realm role mapper writing `roles`,
    in the client's default scopes or in the requested scope, shows the realm roles of the
    token (`_exchanged_roles`) and adds none. None when no such mapper applies."""
    client = realm.by_client_id(client_id)
    scopes = [realm.scopes[sid] for sid in client["_default"]] + [realm.scope_by_name(scope)]
    for mapper in (m for s in scopes for m in s.get("protocolMappers") or []):
        config = mapper.get("config") or {}
        if (mapper.get("protocolMapper") == "oidc-usermodel-realm-role-mapper"
                and config.get("claim.name") == "roles"):
            return _exchanged_roles(realm, client_id, scope, held)
    return None


STUDIO_READ = ("papaia-studio-gateway", "mcp-paperless", ["r"])
ENGINE_WRITE = ("flow-engine", "mcp-paperless", ["r", "w", "d"])


# ─────────────────────────────────────────────────────────────────────────
# the declaration in pairings.yaml
# ─────────────────────────────────────────────────────────────────────────


def test_a_pairing_names_its_roles_sorted_and_without_them_names_none():
    with_roles, without = _pairings(
        (*STUDIO_READ, {"roles": ["paperless-team", "acl-readers"]}),
        ("papaia-studio-gateway", "flow", ["x"], {}),
    )

    assert with_roles.roles == ("acl-readers", "paperless-team")
    assert without.roles == ()


@pytest.mark.parametrize(
    ("roles", "message"),
    [
        ("acl-readers", "list"),
        (["acl-readers", "acl-readers"], "distinct"),
        (["Paperless Team"], "realm role names"),
        (["realm-management:view-users"], "realm role names"),
        ([f"role-{n}" for n in range(rs.MAX_PAIRING_ROLES + 1)], "at most"),
        (["papaia-admin"], "never reaches"),
        (["offline_access"], "never reaches"),
        (["uma_authorization"], "never reaches"),
        (["default-roles-papaia"], "never reaches"),
    ],
)
def test_malformed_or_forbidden_pairing_roles_are_refused(roles, message):
    with pytest.raises(rs.RealmSyncError, match=message):
        _pairings((*STUDIO_READ, {"roles": roles}))


def test_the_written_row_carries_the_roles_and_reads_back_the_same():
    (pairing,) = _pairings((*STUDIO_READ, {"roles": ["acl-readers"]}))
    row = pa._row(pairing)

    assert row["roles"] == ["acl-readers"]
    assert "roles" not in pa._row(rs.Pairing("flow-engine", "mcp-paperless", ("r",), True))
    (again,) = rs.parse_pairings({"format": rs.PAIRINGS_FORMAT, "pairings": [row]}, REGISTER)
    assert again == pairing
    assert pa.describe(pairing).endswith("(r) roles acl-readers")


def test_roles_do_not_change_the_digest_of_the_bill_of_materials():
    plain = rs.Pairing("papaia-studio-gateway", "mcp-paperless", ("r",), False)
    with_roles = rs.Pairing("papaia-studio-gateway", "mcp-paperless", ("r",), False,
                            roles=("acl-readers",))

    assert pa.list_digest([plain]) == pa.list_digest([with_roles])


# ─────────────────────────────────────────────────────────────────────────
# the plan: the roles every holder of the scope declares
# ─────────────────────────────────────────────────────────────────────────


def test_the_plan_maps_the_roles_of_the_only_holder_of_the_scope():
    plan = _plan((*STUDIO_READ, {"roles": ["acl-readers", "paperless-team"]}))

    assert plan.scope_roles == {"aud-mcp-paperless": frozenset({"acl-readers", "paperless-team"})}


def test_without_declared_roles_the_plan_maps_none():
    plan = _plan((*STUDIO_READ, {}), (*ENGINE_WRITE, TWO_PERSONS))

    assert plan.scope_roles == {}


def test_a_scope_held_by_two_clients_maps_only_the_roles_both_declare():
    plan = _plan(
        (*STUDIO_READ, {"roles": ["acl-readers", "paperless-team"]}),
        (*ENGINE_WRITE, {**TWO_PERSONS, "roles": ["paperless-team"]}),
    )

    assert plan.scope_roles == {"aud-mcp-paperless": frozenset({"paperless-team"})}
    assert any(
        "papaia-studio-gateway -> mcp-paperless: roles acl-readers are not mapped" in n
        and "flow-engine" in n
        for n in plan.notes
    )


def test_a_holder_without_roles_withholds_every_role_of_the_scope():
    plan = _plan(
        (*STUDIO_READ, {"roles": ["acl-readers"]}),
        (*ENGINE_WRITE, TWO_PERSONS),
    )

    assert plan.scope_roles == {}
    assert any("roles acl-readers are not mapped; aud-mcp-paperless is also held without "
               "them by flow-engine" in n for n in plan.notes)


def test_a_pending_pairing_maps_no_role():
    doc = {
        "format": rs.PAIRINGS_FORMAT,
        "pairings": [{"client": "papaia-studio-gateway", "audience": "mcp-paperless",
                      "effects": ["r"], "state": "pending", "roles": ["acl-readers"]}],
    }
    plan = rs.build_plan(REGISTER, _modules(), rs.parse_pairings(doc, REGISTER))

    assert plan.scope_roles == {}
    assert "aud-mcp-paperless" not in plan.exchange_scopes


# ─────────────────────────────────────────────────────────────────────────
# the realm: scope mappings and the exchanged token
# ─────────────────────────────────────────────────────────────────────────


def _realm(*roles: str) -> FakeRealm:
    realm = FakeRealm()
    for role in roles:
        realm.add_realm_role(role)
    return realm


def test_declared_roles_are_mapped_into_the_scope_with_one_audit_row_each(tmp_path):
    realm = _realm("acl-readers", "paperless-team")
    plan = _plan((*STUDIO_READ, {"roles": ["acl-readers", "paperless-team"]}))

    with rs.AuditLog(tmp_path / "audit.jsonl", "run-1") as audit:
        _run(realm, plan, audit=audit)

    assert _mapped(realm, "aud-mcp-paperless") == {"acl-readers", "paperless-team"}
    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    added = [r for r in rows if r["operation"] == "realm_sync.add_scope_role"]
    assert sorted(r["object_ref"]["id"] for r in added) == [
        "aud-mcp-paperless/acl-readers", "aud-mcp-paperless/paperless-team"
    ]
    assert {r["event"] for r in added} == {"exchange_right_changed"}
    assert _run(realm, plan) == []
    assert _run(realm, plan, apply=False) == []


def test_the_exchanged_token_carries_a_declared_role_only_where_the_person_holds_it():
    realm = _realm("acl-readers", "paperless-team", "acl-writers")
    realm.call("POST", "/roles", {"name": "papaia-admin"})
    plan = _plan((*STUDIO_READ, {"roles": ["acl-readers", "paperless-team"]}))
    _run(realm, plan)

    roles = _exchanged_roles(realm, "papaia-studio-gateway", "aud-mcp-paperless",
                             {"acl-readers", "acl-writers", "papaia-admin"})

    assert "acl-readers" in roles
    assert "paperless-team" not in roles  # declared, but the person does not hold it
    assert "acl-writers" not in roles  # held, but not declared
    assert "papaia-admin" not in roles


def test_the_flat_roles_claim_of_an_exchanged_token_names_exactly_its_realm_roles():
    # A kit-based server reads module roles only from `roles` (issue: exchanged tokens for
    # an add-on audience carried `realm_access.roles` but no `roles`).
    realm = _realm("acl-readers", "paperless-team", "acl-writers")
    realm.call("POST", "/roles", {"name": "papaia-admin"})
    plan = _plan((*STUDIO_READ, {"roles": ["acl-readers", "paperless-team"]}))
    _run(realm, plan)
    held = {"acl-readers", "acl-writers", "papaia-admin"}

    flat = _flat_roles(realm, "papaia-studio-gateway", "aud-mcp-paperless", held)

    assert flat == _exchanged_roles(realm, "papaia-studio-gateway", "aud-mcp-paperless", held)
    assert "acl-readers" in flat
    assert not flat & {"paperless-team", "acl-writers", "papaia-admin"}
    # the mapper maps no role: the scope's role mappings are still the pairing roles only
    assert _mapped(realm, "aud-mcp-paperless") == {"acl-readers", "paperless-team"}


def test_without_declared_roles_the_exchanged_token_carries_none_of_them():
    realm = _realm("acl-readers")
    _run(realm, _plan((*STUDIO_READ, {})))

    roles = _exchanged_roles(realm, "papaia-studio-gateway", "aud-mcp-paperless",
                             {"acl-readers"})

    assert "acl-readers" not in roles
    assert _mapped(realm, "aud-mcp-paperless") == set()


def test_roles_taken_out_of_the_pairing_leave_the_scope_with_a_named_row(tmp_path):
    realm = _realm("acl-readers", "paperless-team")
    _run(realm, _plan((*STUDIO_READ, {"roles": ["acl-readers", "paperless-team"]})))
    plan = _plan((*STUDIO_READ, {"roles": ["paperless-team"]}))

    drift = _run(realm, plan, apply=False)
    assert [c.name for c in drift] == ["aud-mcp-paperless/acl-readers"]
    with rs.AuditLog(tmp_path / "audit.jsonl", "run-2") as audit:
        _run(realm, plan, audit=audit)

    assert _mapped(realm, "aud-mcp-paperless") == {"paperless-team"}
    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [(r["operation"], r["object_ref"]["id"], r["effect"]) for r in rows] == [
        ("realm_sync.remove_scope_role", "aud-mcp-paperless/acl-readers", "delete")
    ]


def test_a_second_holder_without_roles_takes_them_out_of_the_scope():
    realm = _realm("acl-readers")
    _run(realm, _plan((*STUDIO_READ, {"roles": ["acl-readers"]})))

    _run(realm, _plan((*STUDIO_READ, {"roles": ["acl-readers"]}), (*ENGINE_WRITE, TWO_PERSONS)))

    assert _mapped(realm, "aud-mcp-paperless") == set()


def test_a_role_missing_from_the_realm_is_mapped_once_it_exists(capsys):
    realm = _realm()
    plan = _plan((*STUDIO_READ, {"roles": ["acl-readers"]}))

    _run(realm, plan)
    assert _mapped(realm, "aud-mcp-paperless") == set()
    assert "acl-readers is mapped into aud-mcp-paperless once it exists" in capsys.readouterr().out

    realm.add_realm_role("acl-readers")
    _run(realm, plan)
    assert _mapped(realm, "aud-mcp-paperless") == {"acl-readers"}


def test_a_composite_reaching_beyond_the_declared_roles_is_never_mapped(capsys):
    realm = _realm("acl-readers", "acl-writers")
    realm.call("POST", "/roles", {"name": "papaia-admin"})
    realm.add_realm_role("acl-all", {"acl-readers", "acl-writers"})
    realm.add_realm_role("acl-break-glass", {"papaia-admin"})
    realm.add_realm_role("acl-console")
    realm.add_client_composite("acl-console", "realm-management", "view-users")
    plan = _plan(
        (*STUDIO_READ, {"roles": ["acl-all", "acl-readers", "acl-break-glass", "acl-console"]})
    )

    _run(realm, plan)

    assert _mapped(realm, "aud-mcp-paperless") == {"acl-readers"}
    out = capsys.readouterr().out
    assert "acl-all is not mapped into aud-mcp-paperless: its composite reaches acl-writers" in out
    assert "acl-break-glass is not mapped" in out and "papaia-admin" in out
    assert "acl-console is not mapped" in out and "view-users" in out
    roles = _exchanged_roles(realm, "papaia-studio-gateway", "aud-mcp-paperless",
                             {"acl-all", "acl-break-glass"})
    assert "papaia-admin" not in roles and "acl-writers" not in roles


def test_a_composite_inside_the_declared_roles_is_mapped():
    realm = _realm("acl-readers", "acl-writers")
    realm.add_realm_role("acl-all", {"acl-readers", "acl-writers"})
    plan = _plan((*STUDIO_READ, {"roles": ["acl-all", "acl-readers", "acl-writers"]}))

    _run(realm, plan)

    assert _mapped(realm, "aud-mcp-paperless") == {"acl-all", "acl-readers", "acl-writers"}


def test_a_role_mapped_by_hand_outside_the_declaration_is_removed():
    realm = _realm("acl-readers", "acl-writers")
    plan = _plan((*STUDIO_READ, {"roles": ["acl-readers"]}))
    _run(realm, plan)
    sid = realm.scope_by_name("aud-mcp-paperless")["id"]
    realm.call("POST", f"/client-scopes/{sid}/scope-mappings/realm", [{"name": "acl-writers"}])

    drift = _run(realm, plan, apply=False)
    assert [c.name for c in drift] == ["aud-mcp-paperless/acl-writers"]
    _run(realm, plan)
    assert _mapped(realm, "aud-mcp-paperless") == {"acl-readers"}


# ─────────────────────────────────────────────────────────────────────────
# approval: the roles are approved with the pairing
# ─────────────────────────────────────────────────────────────────────────


def _recorded(config) -> dict[tuple[str, str], rs.Pairing]:
    return {(p.client, p.audience): p
            for p in rs.load_pairings(rs.pairings_path(config), REGISTER)}


def test_a_read_pairing_with_roles_is_confirmed_with_them_and_audited_per_role(tmp_path):
    config = _config(tmp_path)

    outcome = pa.approve(config, REGISTER, "papaia-studio-gateway", "mcp-paperless", ["r"],
                         person="host:anna", roles=["paperless-team", "acl-readers"])

    assert outcome == "confirmed"
    pairing = _recorded(config)[("papaia-studio-gateway", "mcp-paperless")]
    assert pairing.roles == ("acl-readers", "paperless-team")
    rows = _outbox_rows(config)
    assert [(r["object_ref"]["type"], r["object_ref"]["id"]) for r in rows] == [
        ("pairing", "papaia-studio-gateway/mcp-paperless"),
        ("pairing_role", "papaia-studio-gateway/mcp-paperless/acl-readers"),
        ("pairing_role", "papaia-studio-gateway/mcp-paperless/paperless-team"),
    ]
    for row in rows:
        assert list(SUBMISSION.iter_errors(row)) == []


def test_a_write_pairing_with_roles_waits_for_a_second_person_who_keeps_them(tmp_path):
    config = _config(tmp_path)

    assert pa.approve(config, REGISTER, "flow-engine", "mcp-paperless", ["r", "w", "d"],
                      person="host:anna", roles=["acl-writers"]) == "waiting"
    assert _recorded(config)[("flow-engine", "mcp-paperless")].roles == ("acl-writers",)
    with pytest.raises(pa.PairingError, match="second person"):
        pa.approve(config, REGISTER, "flow-engine", "mcp-paperless", None, person="host:anna")

    assert pa.approve(config, REGISTER, "flow-engine", "mcp-paperless", None,
                      person="host:bert") == "confirmed"
    pairing = _recorded(config)[("flow-engine", "mcp-paperless")]
    assert (pairing.confirmed, pairing.requested_by, pairing.confirmed_by, pairing.roles) == (
        True, "host:anna", "host:bert", ("acl-writers",)
    )


def test_other_roles_for_a_recorded_pairing_are_refused(tmp_path):
    config = _config(tmp_path)
    pa.approve(config, REGISTER, "flow-engine", "mcp-paperless", ["r", "w", "d"],
               person="host:anna", roles=["acl-writers"])

    with pytest.raises(pa.PairingError, match="other roles; revoke it first"):
        pa.approve(config, REGISTER, "flow-engine", "mcp-paperless", None,
                   person="host:bert", roles=["acl-writers", "acl-readers"])
    with pytest.raises(pa.PairingError, match="other roles"):
        pa.approve(config, REGISTER, "flow-engine", "mcp-paperless", None,
                   person="host:bert", roles=[])
    assert not _recorded(config)[("flow-engine", "mcp-paperless")].confirmed


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("papaia-admin", "never reaches"),
        ("acl-readers,papaia-admin", "never reaches"),
        ("realm-management:view-users", "realm role names"),
        ("acl-readers,papaia-work:work-user", "realm role names"),
    ],
)
def test_papaia_admin_and_client_roles_in_the_roles_option_are_refused(
    tmp_path, value, message
):
    config = _config(tmp_path)

    with pytest.raises(pa.PairingError, match=message):
        pa.approve(config, REGISTER, "papaia-studio-gateway", "mcp-paperless", ["r"],
                   person="host:anna", roles=pa._roles_arg(value))
    assert not rs.pairings_path(config).exists()
    assert _outbox_rows(config) == []


def test_the_roles_option_splits_on_commas_and_an_empty_value_names_none():
    assert pa._roles_arg(None) is None
    assert pa._roles_arg("") == []
    assert pa._roles_arg("acl-readers, paperless-team") == ["acl-readers", "paperless-team"]


def test_the_list_shows_recorded_pairings_with_their_roles(tmp_path, capsys):
    root = tmp_path / "papaia"
    root.mkdir()
    (root / "VERSION").write_text("1.10.0\n", encoding="utf-8")
    config = _config(tmp_path)
    pa.approve(config, REGISTER, "papaia-studio-gateway", "mcp-paperless", ["r"],
               person="host:anna", roles=["acl-readers"])
    capsys.readouterr()

    assert _cli(root, config, "pairing-list", "--json") == 0
    listing = json.loads(capsys.readouterr().out)
    assert listing["recorded"] == [
        {"client": "papaia-studio-gateway", "audience": "mcp-paperless", "effects": "r",
         "kind": "read", "state": "confirmed", "roles": ["acl-readers"]}
    ]
    assert _cli(root, config, "pairing-list") == 0
    assert "papaia-studio-gateway -> mcp-paperless (r)  [confirmed]  roles: acl-readers" in (
        capsys.readouterr().out
    )


# ─────────────────────────────────────────────────────────────────────────
# the warning for a service account of the same audience (Fidonis/papaia#1131)
# ─────────────────────────────────────────────────────────────────────────

ACCOUNT = "svc-flow-events"


def _with_accounts(*accounts: dict) -> list[rs.Module]:
    """Studio, the server and Flow, which declares `accounts`."""
    paperless = rs.Module(
        "paperless",
        [{"id": "paperless.mcp", "kind": "mcp", "audience": "mcp-paperless",
          "identity": ["person", "service"]}],
        {},
    )
    studio = next(m for m in _modules() if m.name == "papaia-studio")
    flow = _flow(*accounts)
    if not accounts:
        del flow.exposes[0]["service_accounts"]
    return [flow, studio, paperless]


def _warnings(accounts: list[dict], roles: list[str]) -> list[str]:
    pairings = _pairings((*STUDIO_READ, {"roles": roles} if roles else {}))
    plan = rs.build_plan(REGISTER, _with_accounts(*accounts), pairings)
    # A warning only: the pairing's roles stay on the scope.
    assert plan.scope_roles == ({"aud-mcp-paperless": frozenset(roles)} if roles else {})
    return rs.lost_audience_warnings(plan)


def test_the_sync_warns_once_per_audience_and_names_every_account():
    (warning,) = _warnings([_account(), _account(id="svc-flow-notify")],
                           ["acl-readers", "acl-writers"])

    assert "svc-flow-events, svc-flow-notify lose the audience mcp-paperless" in warning
    assert "acl-readers, acl-writers" in warning and "401" in warning
    assert "pairing revoke" in warning and "realm sync" in warning


@pytest.mark.parametrize(
    ("accounts", "roles"),
    [
        ([], ["acl-readers"]),
        ([_account()], []),
        ([_account(audiences=["mcp-qdrant"])], ["acl-readers"]),
        ([_account(roles=["flow-member"])], ["acl-readers", "flow-member"]),
    ],
    ids=["no account", "no roles", "another audience", "the account holds a role"],
)
def test_the_sync_does_not_warn_where_no_account_loses_the_audience(accounts, roles):
    assert _warnings(accounts, roles) == []


def _installed(tmp_path, monkeypatch, *accounts: dict):
    config = _install(tmp_path, "rag", [])
    monkeypatch.setattr(rs, "load_modules", lambda *a, **k: _with_accounts(*accounts))
    monkeypatch.setattr(pa, "acting_person", lambda: "host:anna")
    return config


def _approve(config, roles: str | None) -> int:
    return pa.cmd_approve(argparse.Namespace(
        config_dir=str(config), repo_root=str(REPO), client="papaia-studio-gateway",
        audience="mcp-paperless", effects="r", roles=roles,
    ))


def test_approve_warns_and_still_approves(tmp_path, monkeypatch, capsys):
    config = _installed(tmp_path, monkeypatch, _account())

    assert _approve(config, "acl-readers") == 0

    out, err = capsys.readouterr()
    assert "confirmed: papaia-studio-gateway -> mcp-paperless" in out
    (line,) = [x for x in err.splitlines() if "lose the audience" in x]
    assert line.startswith("WARNING: ") and ACCOUNT in line and "401" in line
    assert ("'papaia-ctl pairing revoke --client=papaia-studio-gateway "
            "--audience=mcp-paperless'") in line
    pairing = _recorded(config)[("papaia-studio-gateway", "mcp-paperless")]
    assert (pairing.confirmed, pairing.roles) == (True, ("acl-readers",))
    # The decision and its role are audited, the warning is not.
    types = [r["object_ref"]["type"] for r in _outbox_rows(config)]
    assert [t for t in types if t.startswith("pairing")] == ["pairing", "pairing_role"]
    assert not [r for r in _outbox_rows(config) if ACCOUNT in json.dumps(r)]


@pytest.mark.parametrize(
    ("accounts", "roles"), [([], "acl-readers"), ([_account()], None)],
    ids=["no account", "no roles"],
)
def test_approve_does_not_warn_without_an_account_or_without_roles(
    tmp_path, monkeypatch, capsys, accounts, roles
):
    config = _installed(tmp_path, monkeypatch, *accounts)

    assert _approve(config, roles) == 0
    err = capsys.readouterr().err
    assert "lose the audience" not in err and "not checked" not in err


def test_an_installation_that_cannot_be_read_does_not_stop_the_approval(
    tmp_path, monkeypatch, capsys
):
    config = _installed(tmp_path, monkeypatch, _account())

    def refuse(*_args, **_kwargs):
        raise rs.RealmSyncError("broken declaration")

    monkeypatch.setattr(rs, "installation_plan", refuse)
    assert _approve(config, "acl-readers") == 0
    assert "not checked whether a service account loses the audience: broken declaration" in (
        capsys.readouterr().err)
    assert _recorded(config)[("papaia-studio-gateway", "mcp-paperless")].confirmed


@pytest.mark.parametrize("accounts", [[_account()], []], ids=["account", "no account"])
def test_the_realm_sync_prints_the_warning_and_keeps_its_exit_code(
    tmp_path, monkeypatch, capsys, accounts
):
    config = _installed(tmp_path, monkeypatch, *accounts)
    assert _approve(config, "acl-readers") == 0
    before = _outbox_rows(config)
    capsys.readouterr()

    # Without the secret of the sync account the run ends before it reaches Keycloak.
    tree = {"": {"COMPOSE_PROFILES": "rag"}, rs.kcs._KEYCLOAK_NODE: {}}
    assert rs.sync(tree, config, REPO) == 1

    err = capsys.readouterr().err
    assert err.count("lose the audience mcp-paperless") == len(accounts)
    assert "is not set" in err
    assert _outbox_rows(config) == before

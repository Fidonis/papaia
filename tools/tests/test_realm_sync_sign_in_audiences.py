"""papaia-ctl realm sync: the sign-in scope of the assistant's API.

`assist-api` signs persons in itself and is its own audience: the assistant's session
check accepts only a token whose `aud` is `assist-api`. The sync gives it `aud-assist-api`
as an optional scope it asks for at sign-in, from the declaration and without a pairing,
like `aud-flow` at Flow's console (tests/test_realm_sync_task_sources.py):

- never a default scope, and the scope maps no role, so the token scope of the sign-in
  client stays its module's roles;
- `assist-api` exchanges no token, so the scope is its only `aud-*` scope and no
  `papaia-one-aud-*` policy names it;
- the `azp` allow-list of `assist-api` still names only the clients of confirmed pairings;
- the assistant reads module roles only from the flat claim `roles`, so the scope also
  carries the `roles` mapper of `papaia-person`: it shows the realm roles of the token
  scope (the asking client's, after the sign-in and in Me's exchange) and adds none; every
  other `aud-*` scope carries it as well (a kit-based add-on server reads the same claim);
- its two person policies have mode STRICT, so its own code-flow sign-in with the
  scope passes the code-to-token request;
- without the assistant there is no scope and no policy for it.
"""

from __future__ import annotations

from lib import addon_azp
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync import REGISTER, _flow, _pairings, _paperless, _plan, _run, _studio
from tests.test_realm_sync_policies import _assist

API = "assist-api"
SCOPE = "aud-assist-api"


def _me() -> rs.Module:
    return rs.Module("papaia-me", [{"id": "me.ui", "kind": "ui", "identity": ["person"]}], {})


def test_assist_api_signs_in_and_exchanges_no_token():
    assert not REGISTER.clients[API].token_exchange
    assert API in REGISTER.audiences
    assert rs.SIGN_IN_AUDIENCES[API] == (API,)
    spec = _plan([_assist()]).clients[API]
    assert (spec.kind, spec.token_exchange) == ("confidential", False)


def test_aud_assist_api_is_an_optional_sign_in_scope_of_assist_api_without_a_pairing():
    plan = _plan([_assist()])
    assert plan.clients[API].optional_scopes == {SCOPE}
    assert plan.exchange_scopes[SCOPE] == API
    assert not {s for s in plan.clients[API].default_scopes if rs.is_exchange_scope(s)}
    realm = FakeRealm()
    _run(realm, plan)
    assert realm.scope_names(API, "optional") == {SCOPE}
    assert not {n for n in realm.scope_names(API, "default") if n.startswith("aud-")}
    scope = realm.scope_by_name(SCOPE)
    mappers = {m["name"]: m for m in scope["protocolMappers"]}
    assert set(mappers) == {"audience", "roles"}
    assert mappers["audience"]["config"]["included.client.audience"] == API
    assert not scope["_role_scope"]
    assert _run(realm, plan) == []
    assert _run(realm, plan, apply=False) == []


def test_the_sign_in_scope_adds_no_pair_policy_and_keeps_the_person_policies():
    plan = _plan([_assist()])
    assert not [n for n in plan.policies if n.startswith(rs.PAIR_POLICY_PREFIX)]
    assert {
        f"{rs.PERSON_POLICY_PREFIX}{API}-client-credentials",
        f"{rs.PERSON_POLICY_PREFIX}{API}-exchange",
    } <= set(plan.policies)


def test_the_token_scope_of_assist_api_is_unchanged_by_the_sign_in_scope(monkeypatch):
    with_scope = _plan([_assist()])
    monkeypatch.delitem(rs.SIGN_IN_AUDIENCES, API)
    without = _plan([_assist()])
    assert without.clients[API].optional_scopes == set()
    assert with_scope.clients[API].role_scope == without.clients[API].role_scope
    assert with_scope.clients[API].default_scopes == without.clients[API].default_scopes


def test_with_the_me_pairing_the_allowlist_still_names_only_the_paired_client():
    pairings = _pairings(("papaia-me", API, ["r"], "confirmed"))
    plan = _plan([_assist(), _me()], pairings)
    assert plan.clients[API].optional_scopes == {SCOPE}
    assert SCOPE in plan.clients["papaia-me"].optional_scopes
    assert set(addon_azp.released(plan, pairings, API)) == {"papaia-me"}
    realm = FakeRealm()
    _run(realm, plan)
    assert realm.scope_names(API, "optional") == {SCOPE}
    assert SCOPE in realm.scope_names("papaia-me", "optional")
    assert _run(realm, plan, apply=False) == []


def test_without_the_assistant_there_is_no_sign_in_scope_for_it():
    plan = _plan([_flow()])
    assert API not in plan.clients
    assert SCOPE not in plan.exchange_scopes
    assert not [n for n in plan.policies if API in n]


def _assist_with_roles() -> rs.Module:
    """The assistant as it declares its roles: the API's two roles, both visible in its ui."""
    return rs.Module(
        "papaia-assist",
        [
            {
                "id": "assist.api",
                "kind": "rest",
                "audience": API,
                "identity": ["person"],
                "roles": [{"name": "assist-member"}, {"name": "assist-admin"}],
            },
            {
                "id": "assist.ui",
                "kind": "ui",
                "identity": ["person"],
                "ui": [{"id": "assist", "visible_for_roles": ["assist-member", "assist-admin"]}],
            },
        ],
        {},
    )


def _roles_mapper() -> dict:
    return next(m for m in rs._person_mappers() if m["name"] == "roles")


def test_every_exchange_scope_gets_the_flat_roles_claim():
    roles = rs._exchange_roles_mapper()
    assert roles == _roles_mapper()
    assert roles["protocolMapper"] == "oidc-usermodel-realm-role-mapper"
    assert roles["config"]["claim.name"] == "roles"
    assert roles["config"]["multivalued"] == "true"
    # a scoped realm role mapper shows the token scope's roles and adds none
    assert not rs._adds_role(roles)
    for audience in (API, "papaia-data", "mcp-paperless"):
        assert rs._exchange_mappers(audience) == [rs._audience_mapper(audience), roles]


def test_the_person_policies_of_the_assistant_api_are_strict():
    plan = _plan([_assist()])
    for kind in ("client-credentials", "exchange"):
        policy = plan.policies[f"{rs.PERSON_POLICY_PREFIX}{API}-{kind}"]
        assert policy["mode"] == "STRICT"
        assert policy["conditions"][-1]["configuration"] == {"type": "Any", "scopes": [SCOPE]}


def test_aud_assist_api_carries_the_roles_mapper_of_the_person_claims_and_maps_no_role():
    plan = _plan([_assist_with_roles(), _flow()])
    realm = FakeRealm()
    _run(realm, plan)
    scope = realm.scope_by_name(SCOPE)
    mappers = {m["name"]: m for m in scope["protocolMappers"]}
    assert set(mappers) == {"audience", "roles"}
    wanted = _roles_mapper()
    assert rs._same_mapper(mappers["roles"], wanted)
    assert not scope["_role_scope"]
    assert _run(realm, plan) == []
    assert _run(realm, plan, apply=False) == []


def test_other_exchange_scopes_carry_one_audience_mapper_and_the_roles_mapper():
    pairings = _pairings(
        ("papaia-me", API, ["r"], "confirmed"),
        ("papaia-studio-gateway", "mcp-paperless", ["r"], "confirmed"),
    )
    plan = _plan([_assist_with_roles(), _me(), _studio(), _paperless()], pairings)
    realm = FakeRealm()
    _run(realm, plan)
    other = [n for n in plan.exchange_scopes if n != SCOPE]
    assert other
    for name in other:
        scope = realm.scope_by_name(name)
        audience, roles = scope["protocolMappers"]
        assert audience["protocolMapper"] == "oidc-audience-mapper"
        assert audience["config"]["included.client.audience"] == plan.exchange_scopes[name]
        assert rs._same_mapper(roles, _roles_mapper())
        assert not scope["_role_scope"]
    assert _run(realm, plan) == []
    assert _run(realm, plan, apply=False) == []


def test_an_add_on_scope_from_the_previous_core_gets_the_roles_mapper_on_the_next_sync():
    pairings = _pairings(("papaia-studio-gateway", "mcp-paperless", ["r"], "confirmed"))
    plan = _plan([_studio(), _paperless()], pairings)
    realm = FakeRealm()
    _run(realm, plan)
    name = "aud-mcp-paperless"
    scope = realm.scope_by_name(name)
    # as the previous core left it: the audience mapper only
    scope["protocolMappers"] = [m for m in scope["protocolMappers"] if m["name"] == "audience"]
    (audience,) = scope["protocolMappers"]
    expected = [
        (name, "mapper roles set (the realm roles of the token scope)", "exchange_right_changed")
    ]
    assert [(c.name, c.action, c.event) for c in _run(realm, plan, apply=False)] == expected
    assert [(c.name, c.action, c.event) for c in _run(realm, plan)] == expected
    scope = realm.scope_by_name(name)
    assert audience in scope["protocolMappers"]
    assert {m["name"] for m in scope["protocolMappers"]} == {"audience", "roles"}
    assert not scope["_role_scope"]
    assert _run(realm, plan) == []


def test_a_scope_from_the_previous_core_gets_the_roles_mapper_and_keeps_its_audience():
    plan = _plan([_assist_with_roles()])
    realm = FakeRealm()
    _run(realm, plan)
    scope = realm.scope_by_name(SCOPE)
    # as the previous core left it: the audience mapper only
    scope["protocolMappers"] = [m for m in scope["protocolMappers"] if m["name"] == "audience"]
    (audience,) = scope["protocolMappers"]
    changes = _run(realm, plan)
    assert [(c.name, c.action, c.event) for c in changes] == [
        (SCOPE, "mapper roles set (the realm roles of the token scope)", "exchange_right_changed")
    ]
    scope = realm.scope_by_name(SCOPE)
    assert audience in scope["protocolMappers"]
    assert _run(realm, plan) == []


def test_a_changed_or_foreign_mapper_on_aud_assist_api_is_reported_and_replaced():
    plan = _plan([_assist_with_roles()])
    realm = FakeRealm()
    _run(realm, plan)
    scope = realm.scope_by_name(SCOPE)
    roles = next(m for m in scope["protocolMappers"] if m["name"] == "roles")
    roles["config"] = {**roles["config"], "claim.name": "realm_roles"}
    scope["protocolMappers"].append(
        {
            "id": "foreign-1",
            "name": "admin",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-hardcoded-role-mapper",
            "config": {"role": "papaia-admin"},
        }
    )
    planned = _run(realm, plan, apply=False)
    assert {(c.action, c.event) for c in planned} == {
        ("mapper roles removed", "exchange_right_changed"),
        ("mapper admin removed", "exchange_right_changed"),
        ("mapper roles set (the realm roles of the token scope)", "exchange_right_changed"),
    }
    _run(realm, plan)
    mappers = {m["name"]: m for m in realm.scope_by_name(SCOPE)["protocolMappers"]}
    assert set(mappers) == {"audience", "roles"}
    assert rs._same_mapper(mappers["roles"], _roles_mapper())
    assert _run(realm, plan) == []


def test_me_exchanges_with_the_same_scope_and_its_token_scope_holds_the_assist_roles_only():
    pairings = _pairings(("papaia-me", API, ["r"], "confirmed"))
    plan = _plan([_assist_with_roles(), _me()], pairings)
    assert SCOPE in plan.clients["papaia-me"].optional_scopes
    assert plan.clients[API].optional_scopes == {SCOPE}
    # the flat claim shows the roles of the asking client's token scope: for papaia-me the
    # assistant's roles through visible_for_roles, never papaia-admin
    me_scope = plan.clients["papaia-me"].role_scope
    assert {"assist-member", "assist-admin"} <= me_scope
    assert "papaia-admin" not in me_scope
    assert "papaia-admin" not in plan.clients[API].role_scope
    realm = FakeRealm()
    _run(realm, plan)
    names = {m["name"] for m in realm.scope_by_name(SCOPE)["protocolMappers"]}
    assert names == {"audience", "roles"}
    assert _run(realm, plan, apply=False) == []

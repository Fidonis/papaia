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
- without the assistant there is no scope and no policy for it.
"""

from __future__ import annotations

from lib import addon_azp
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync import REGISTER, _flow, _pairings, _plan, _run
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
    (mapper,) = scope["protocolMappers"]
    assert mapper["config"]["included.client.audience"] == API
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

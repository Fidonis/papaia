"""The account that reads the knowledge base (Fidonis/papaia#1000), as a throwaway Keycloak
of the pinned version enforces it: the realm the sync built lets it obtain a token of the
search server, and no other client.

Start one as for tests/test_realm_sync_live.py and point the tests at it. Without the
variables the tests are skipped. They replace the realm `papaia` of that Keycloak, so never
point them at an installation.
"""

from __future__ import annotations

import json
import secrets
import urllib.error
import urllib.parse
import urllib.request

import pytest

from lib import realm_sync as rs
from tests.test_realm_sync_knowledge_account import (
    ACCOUNT,
    SCOPE,
    SEARCH,
    _flow,
    _paired,
    _plan,
)
from tests.test_realm_sync_live import PASSWORD, URL, _admin, _client
from tests.test_service_accounts_live import TOKEN_URL, _master_call, _token

pytestmark = pytest.mark.skipif(
    not (URL and PASSWORD),
    reason="no throwaway Keycloak (PAPAIA_TEST_KEYCLOAK_URL, PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD)",
)
PROBE = "svc-live-probe"


@pytest.fixture(scope="module")
def realm(tmp_path_factory):
    try:
        _admin("DELETE", "/papaia")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    _admin("POST", "", {"realm": "papaia", "enabled": True})
    api = rs.AdminApi(URL, None, rs.sync_token(URL, None, PASSWORD, secrets.token_hex(24)))
    keys = rs.keystore(tmp_path_factory.mktemp("config"))

    def sync(plan: rs.Plan, apply: bool = True) -> list[rs.Change]:
        return rs.reconcile(api.call, plan, apply=apply, keys=keys, master=_master_call)

    sync(_plan(_flow(), pairings=_paired()))
    return sync, keys


def test_the_account_obtains_a_token_of_the_search_server(realm):
    sync, keys = realm
    assert sync(_plan(_flow(), pairings=_paired()), apply=False) == []
    status, claims = _token(keys, ACCOUNT, scope=SCOPE)
    assert status == 200, claims
    assert (claims["aud"], claims["azp"]) == (SEARCH, ACCOUNT)
    # The search server reads both: the grant names `sub`, its audit rows the name.
    user = _master_call("GET", f"/clients/{_client(ACCOUNT)['id']}/service-account-user")
    assert claims["sub"] == user["id"]
    assert claims["preferred_username"] == f"service-account-{ACCOUNT}"


def test_another_client_with_the_scope_is_refused(realm):
    secret = secrets.token_hex(24)
    _admin(
        "POST",
        "/papaia/clients",
        {
            "clientId": PROBE,
            "publicClient": False,
            "standardFlowEnabled": False,
            "serviceAccountsEnabled": True,
            "secret": secret,
            "defaultClientScopes": ["basic"],
            "optionalClientScopes": [SCOPE],
        },
    )
    try:
        form = {
            "grant_type": "client_credentials",
            "scope": SCOPE,
            "client_id": PROBE,
            "client_secret": secret,
        }
        request = urllib.request.Request(TOKEN_URL, data=urllib.parse.urlencode(form).encode())
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(request, timeout=10)  # noqa: S310
        assert refused.value.code == 400
        assert json.loads(refused.value.read())["error"] != "invalid_scope"
        # Without the scope the client signs in: it is the audience that is refused.
        del form["scope"]
        request = urllib.request.Request(TOKEN_URL, data=urllib.parse.urlencode(form).encode())
        with urllib.request.urlopen(request, timeout=10) as answer:  # noqa: S310
            assert answer.status == 200
    finally:
        _admin("DELETE", f"/papaia/clients/{_client(PROBE)['id']}")


def test_the_account_loses_the_audience_with_its_declaration(realm):
    sync, keys = realm
    closed = _plan(_flow(audiences=()), pairings=_paired())
    sync(closed)
    assert sync(closed, apply=False) == []
    status, body = _token(keys, ACCOUNT, scope=SCOPE)
    assert status == 400, body
    status, claims = _token(keys, ACCOUNT)
    assert status == 200, claims
    assert claims.get("aud") != SEARCH

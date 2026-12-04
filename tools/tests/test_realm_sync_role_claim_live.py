"""The flat claim `roles` for the assistant's API against a throwaway Keycloak of the pinned
version: the scope `aud-assist-api` carries the `roles` mapper of `papaia-person`, so a
person's token for `assist-api` names the person's assistant roles flat, after the API's own
sign-in and in a token `papaia-me` exchanged for it. The claim shows only the roles of the
asking client's token scope, the same ones `realm_access` names: never `papaia-admin`, which
the person holds as well. Without the scope no token gets the flat claim.

Start one with tests/fixtures/keycloak/docker-compose.yml and point the tests at it, as
for tests/test_realm_sync_live.py:

    export PAPAIA_TEST_KEYCLOAK_URL=http://127.0.0.1:58340
    export PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD=<the bootstrap admin password>

Without both variables the tests are skipped. They replace the realm `papaia` of that
Keycloak, so never point them at an installation. Token values are never printed; only
decoded claims are compared.
"""

from __future__ import annotations

import secrets
import urllib.error

import pytest

from lib import realm_sync as rs
from tests.test_realm_sync import REGISTER, _pairings
from tests.test_realm_sync_live import (  # noqa: F401
    _admin,
    _password_grant,
    _role,
    pytestmark,
    realm,
)
from tests.test_realm_sync_policies_live import _claims, _exchange, _token_request
from tests.test_realm_sync_sign_in_audiences import API, SCOPE, _assist_with_roles, _me

USER = "anna-roles-live"
ME = "papaia-me"


def _plan() -> rs.Plan:
    return rs.build_plan(
        REGISTER, [_assist_with_roles(), _me()], _pairings((ME, API, ["r"], "confirmed"))
    )


def _sign_in(client_id: str, password: str, scope: str) -> dict:
    """The person's own token of `client_id` with `scope`, by the password grant for this
    one request (`_password_grant`): the claims a code-flow sign-in with that scope gets."""
    with _password_grant(client_id):
        status, body = _token_request(
            client_id,
            {"grant_type": "password", "username": USER, "password": password, "scope": scope},
        )
    assert status == 200, body.get("error")
    return _claims(body["access_token"]) | {"_token": body["access_token"]}


def _audiences(claims: dict) -> list[str]:
    aud = claims.get("aud")
    return aud if isinstance(aud, list) else [aud]


def _realm_access(claims: dict) -> set[str]:
    return set((claims.get("realm_access") or {}).get("roles", []))


@pytest.fixture(scope="module")
def synced(realm):  # noqa: F811
    api, _ = realm
    plan = _plan()
    rs.reconcile(api.call, plan, apply=True)
    second = rs.reconcile(api.call, plan, apply=True)
    check = rs.reconcile(api.call, plan, apply=False)
    password = secrets.token_urlsafe(24)
    try:
        _admin(
            "POST",
            "/papaia/users",
            {
                "username": USER,
                "enabled": True,
                "email": "anna-roles-live@example.invalid",
                "emailVerified": True,
                "firstName": "Anna",
                "lastName": "Roles",
                "credentials": [{"type": "password", "value": password, "temporary": False}],
            },
        )
    except urllib.error.HTTPError as exc:
        if exc.code != 409:
            raise
    (user,) = _admin("GET", f"/papaia/users?username={USER}&exact=true")
    _admin(
        "PUT",
        f"/papaia/users/{user['id']}/reset-password",
        {"type": "password", "value": password, "temporary": False},
    )
    _admin(
        "POST",
        f"/papaia/users/{user['id']}/role-mappings/realm",
        [_role("assist-member"), _role("papaia-admin")],
    )
    return second, check, password


def test_the_scope_carries_the_roles_mapper_maps_no_role_and_a_second_sync_is_clean(synced):
    second, check, _ = synced
    assert second == []
    assert check == []
    (scope,) = [s for s in _admin("GET", "/papaia/client-scopes") if s["name"] == SCOPE]
    assert {m["name"] for m in scope.get("protocolMappers") or []} == {"audience", "roles"}
    mappings = _admin("GET", f"/papaia/client-scopes/{scope['id']}/scope-mappings")
    assert not mappings.get("realmMappings")
    assert not mappings.get("clientMappings")


def test_a_sign_in_at_the_assistant_api_names_the_assist_roles_flat(synced):
    *_, password = synced
    claims = _sign_in(API, password, f"openid {SCOPE}")
    assert API in _audiences(claims)
    roles = set(claims.get("roles") or [])
    assert "assist-member" in roles
    assert "papaia-admin" not in roles
    # the flat claim adds no role: it is the token scope's realm roles, as in realm_access
    assert roles == _realm_access(claims)
    # without the scope: no assist-api audience and no flat claim
    plain = _sign_in(API, password, "openid")
    assert API not in _audiences(plain)
    assert "roles" not in plain


def test_me_exchanges_for_the_assistant_api_and_the_token_names_the_assist_roles_flat(synced):
    *_, password = synced
    subject = _sign_in(ME, password, "openid")
    assert "roles" not in subject
    status, result = _exchange(ME, subject["_token"], SCOPE, API)
    assert status == 200, result["error"]
    claims = result["claims"]
    assert _audiences(claims) == [API]
    assert claims["azp"] == ME
    assert claims["sub"] == subject["sub"]
    roles = set(claims.get("roles") or [])
    # assist-member reaches papaia-me's token scope through the assistant's visible_for_roles
    assert "assist-member" in roles
    assert "papaia-admin" not in roles
    assert roles == _realm_access(claims)

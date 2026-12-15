"""The flat claim `roles` for the assistant's API against a throwaway Keycloak of the pinned
version: the scope `aud-assist-api` carries the `roles` mapper of `papaia-person`, so a
person's token for `assist-api` names the person's assistant roles flat, after the API's own
sign-in and in a token `papaia-me` exchanged for it. The claim shows only the roles of the
asking client's token scope, the same ones `realm_access` names: never `papaia-admin`, which
the person holds as well. Without the scope no token gets the flat claim. Every other exchange
scope carries the same mapper: a token `papaia-me` exchanges for an add-on's audience
(`mcp-paperless`, with a pairing role) names that role flat as well, for a kit-based server.

The person policies of `assist-api` have mode STRICT: a code-flow sign-in with the scope, as
a browser walks it (PKCE S256), and the refresh of its token pass, while `client_credentials`
with the scope and an exchange for it with a subject token without `sid` stay refused.

Start one with tests/fixtures/keycloak/docker-compose.yml and point the tests at it, as
for tests/test_realm_sync_live.py:

    export PAPAIA_TEST_KEYCLOAK_URL=http://127.0.0.1:58340
    export PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD=<the bootstrap admin password>

Without both variables the tests are skipped. They replace the realm `papaia` of that
Keycloak, so never point them at an installation. Token values are never printed; only
decoded claims are compared.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import html
import http.cookiejar
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request

import pytest

from lib import realm_sync as rs
from tests.test_realm_sync import REGISTER, _pairings, _paperless
from tests.test_realm_sync_live import (  # noqa: F401
    URL,
    _admin,
    _client,
    _password_grant,
    _put_client,
    _role,
    pytestmark,
    realm,
)
from tests.test_realm_sync_policies_live import (
    ACCESS_TOKEN,
    TE,
    _claims,
    _exchange,
    _token_request,
)
from tests.test_realm_sync_sign_in_audiences import API, SCOPE, _assist_with_roles, _me

USER = "anna-roles-live"
ADDON = "mcp-paperless"
ADDON_SCOPE = "aud-mcp-paperless"
# A realm role the pairing papaia-me -> mcp-paperless names (ADR 0040).
ADDON_ROLE = "paperless-team-live"
ME = "papaia-me"
PROBE = "svc-roles-live-probe"
# The browser never follows the redirect to it; nothing listens there.
CALLBACK = "http://127.0.0.1:9/signin/callback"


def _plan() -> rs.Plan:
    return rs.build_plan(
        REGISTER,
        [_assist_with_roles(), _me(), _paperless()],
        _pairings(
            (ME, API, ["r"], "confirmed"),
            (ME, ADDON, ["r"], "confirmed", {"roles": [ADDON_ROLE]}),
        ),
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@contextlib.contextmanager
def _callback(client_id: str):
    """`CALLBACK` as the only sign-in address of `client_id` for the requests in the block
    (without a declaration the sync sets none); the client is put back afterwards."""
    client = _client(client_id)
    try:
        _put_client(client, redirectUris=[CALLBACK])
        yield
    finally:
        _put_client(client)


def _code_flow(
    client_id: str,
    password: str,
    scope: str,
    *,
    username: str = USER,
    redirect_uri: str = CALLBACK,
    redeem=None,
) -> tuple[int, dict]:
    """A person's own sign-in at `client_id` as a browser walks it: the authorization
    request with `scope` and PKCE S256, the login form, the redirect with the code and the
    code-to-token request, whose status and body it returns. `redeem` sends that request
    with the client's own authentication (default: its secret)."""
    send = redeem or functools.partial(_token_request, client_id)
    jar = http.cookiejar.CookieJar()
    jar._policy.return_ok_secure = lambda cookie, request: True  # plain http on loopback
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), _NoRedirect)
    verifier = secrets.token_urlsafe(40)
    digest = hashlib.sha256(verifier.encode()).digest()
    query = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": scope,
        "state": secrets.token_urlsafe(8),
        "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
        "code_challenge_method": "S256",
    }
    url = f"{URL}/realms/papaia/protocol/openid-connect/auth?{urllib.parse.urlencode(query)}"
    data = None
    for _ in range(10):
        try:
            with opener.open(urllib.request.Request(url, data=data), timeout=15) as resp:
                location, page = None, resp.read().decode()
        except urllib.error.HTTPError as exc:
            location, page = exc.headers.get("Location"), exc.read().decode(errors="replace")
        if location and location.startswith(f"{redirect_uri}?"):
            params = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
            assert "code" in params, params.get("error")
            return send(
                {
                    "grant_type": "authorization_code",
                    "code": params["code"][0],
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                }
            )
        if location:
            url, data = urllib.parse.urljoin(url, location), None
            continue
        form = re.search(r'<form[^>]*id="kc-form-login"[^>]*>', page)
        assert form and data is None, "no login form"
        url = html.unescape(re.search(r'action="([^"]+)"', form.group(0)).group(1))
        data = urllib.parse.urlencode({"username": username, "password": password}).encode()
    raise AssertionError("the sign-in did not end")


def _audiences(claims: dict) -> list[str]:
    aud = claims.get("aud")
    return aud if isinstance(aud, list) else [aud]


def _realm_access(claims: dict) -> set[str]:
    return set((claims.get("realm_access") or {}).get("roles", []))


@pytest.fixture(scope="module")
def synced(realm):  # noqa: F811
    api, _ = realm
    plan = _plan()
    try:
        _admin("POST", "/papaia/roles", {"name": ADDON_ROLE})
    except urllib.error.HTTPError as exc:
        if exc.code != 409:
            raise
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
        [_role("assist-member"), _role("papaia-admin"), _role(ADDON_ROLE)],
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
    assert subject["person_id"] == subject["sub"]
    status, result = _exchange(ME, subject["_token"], SCOPE, API)
    assert status == 200, result["error"]
    claims = result["claims"]
    assert _audiences(claims) == [API]
    assert claims["azp"] == ME
    assert claims["sub"] == subject["sub"]
    # the person, from papaia-me's own mapper, and never a service as well
    assert claims["person_id"] == subject["sub"]
    assert "client_id" not in claims
    roles = set(claims.get("roles") or [])
    # assist-member reaches papaia-me's token scope through the assistant's visible_for_roles
    assert "assist-member" in roles
    assert "papaia-admin" not in roles
    assert roles == _realm_access(claims)
    assert len(claims["roles"]) == len(roles)


def test_me_exchanges_for_an_add_on_audience_and_the_token_names_the_pairing_role_flat(synced):
    *_, password = synced
    (scope,) = [s for s in _admin("GET", "/papaia/client-scopes") if s["name"] == ADDON_SCOPE]
    assert {m["name"] for m in scope.get("protocolMappers") or []} == {"audience", "roles"}
    mapped = _admin("GET", f"/papaia/client-scopes/{scope['id']}/scope-mappings/realm")
    assert {r["name"] for r in mapped} == {ADDON_ROLE}
    subject = _sign_in(ME, password, "openid")
    status, result = _exchange(ME, subject["_token"], ADDON_SCOPE, ADDON)
    assert status == 200, result["error"]
    claims = result["claims"]
    assert _audiences(claims) == [ADDON]
    assert claims["azp"] == ME
    roles = set(claims.get("roles") or [])
    assert ADDON_ROLE in roles
    assert "papaia-admin" not in roles
    # the flat claim adds no role: the same roles as realm_access
    assert roles == _realm_access(claims)


def test_the_person_policies_of_the_assistant_api_are_strict(synced):
    policies = _admin("GET", "/papaia/client-policies/policies")["policies"]
    modes = {p["name"]: p.get("mode") for p in policies}
    for kind in ("client-credentials", "exchange"):
        assert modes[f"{rs.PERSON_POLICY_PREFIX}{API}-{kind}"] == "STRICT"


def test_a_code_flow_sign_in_with_the_scope_and_its_refresh_pass(synced):
    """In the default mode the person policy against client_credentials refused this
    code-to-token request (`grant-type` abstains there, `client-scopes` matched alone);
    STRICT leaves the sign-in and the refresh alone."""
    *_, password = synced
    with _callback(API):
        status, body = _code_flow(API, password, f"openid {SCOPE}")
        assert status == 200, body.get("error")
        claims = _claims(body["access_token"])
        assert API in _audiences(claims)
        assert claims.get("sid")
        # the client compares the subject of both tokens
        assert _claims(body["id_token"])["sub"] == claims["sub"]
        roles = set(claims.get("roles") or [])
        assert "assist-member" in roles
        assert "papaia-admin" not in roles
        assert roles == _realm_access(claims)
        status, renewed = _token_request(
            API, {"grant_type": "refresh_token", "refresh_token": body["refresh_token"]}
        )
        assert status == 200, renewed.get("error")
        again = _claims(renewed["access_token"])
        assert API in _audiences(again)
        assert again["sub"] == claims["sub"]
        assert set(again.get("roles") or []) == roles


def test_a_service_account_reaches_the_assistant_api_neither_directly_nor_by_exchange(synced):
    """STRICT keeps both refusals, each by its own person policy: `reject-request` for
    client_credentials with the scope, `jwt-claim-enforcer` for an exchange whose subject
    token has no `sid`."""
    try:
        _admin(
            "POST",
            "/papaia/clients",
            {
                "clientId": PROBE,
                "publicClient": False,
                "standardFlowEnabled": False,
                "serviceAccountsEnabled": True,
                "attributes": {"standard.token.exchange.enabled": "true"},
                "defaultClientScopes": ["basic"],
                "optionalClientScopes": [SCOPE],
            },
        )
        status, body = _token_request(PROBE, {"grant_type": "client_credentials", "scope": SCOPE})
        assert status == 400, body.get("error")
        assert body.get("error_description") == "Request not allowed"
        status, body = _token_request(PROBE, {"grant_type": "client_credentials"})
        assert status == 200, body.get("error")
        service = body["access_token"]
        assert "sid" not in _claims(service)
        status, body = _token_request(
            PROBE,
            {
                "grant_type": TE,
                "subject_token": service,
                "subject_token_type": ACCESS_TOKEN,
                "requested_token_type": ACCESS_TOKEN,
                "scope": SCOPE,
                "audience": API,
            },
        )
        assert status == 400, body.get("error")
        assert "'sid'" in (body.get("error_description") or "")
    finally:
        _admin("DELETE", f"/papaia/clients/{_client(PROBE)['id']}")

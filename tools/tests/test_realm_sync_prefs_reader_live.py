"""The preferences reader of a tool server (ADR 0046), enforced by a throwaway Keycloak of
the pinned version: real token exchanges with a signed client assertion against the realm
the sync built.

Start one as for tests/test_realm_sync_live.py and point the tests at it:

    export PAPAIA_TEST_KEYCLOAK_URL=http://127.0.0.1:58340
    export PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD=<the bootstrap admin password>

Without both variables the tests are skipped. They replace the realm `papaia` of that
Keycloak, so never point them at an installation. Token values are never printed; only
decoded claims are compared.
"""

from __future__ import annotations

import contextlib
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

import pytest
from papaia_kit.authz import (
    AzpAllowList,
    CheckChain,
    Effect,
    KeySet,
    Request,
    ServerConfig,
    Trust,
)

from lib import me_area
from lib import realm_sync as rs
from lib import service_account_keys as sak
from tests.test_realm_sync import REGISTER, _pairings, _studio
from tests.test_realm_sync_client_keys import _write
from tests.test_realm_sync_live import (  # noqa: F401
    URL,
    _admin,
    _client,
    _password_grant,
    _put_client,
    pytestmark,
    realm,
)
from tests.test_realm_sync_policies_live import ACCESS_TOKEN, TE, _claims, _secret
from tests.test_realm_sync_prefs_reader import (
    DECLARED,
    PAIRED,
    PAPERLESS,
    PREFS,
    SCOPE,
    _me,
    _tool_server,
)

TOKEN_URL = f"{URL}/realms/papaia/protocol/openid-connect/token"
GATEWAY, CHAT, STRANGER = "papaia-studio-gateway", "librechat", "live-unpaired"
CALLER = (GATEWAY, PAPERLESS, ["r"], "confirmed")
USER = "paul-live"
REFUSED = (400, 401, 403)


def _post(form: dict) -> tuple[int, dict]:
    req = urllib.request.Request(TOKEN_URL, data=urllib.parse.urlencode(form).encode())
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


@dataclass
class _Answer:
    """What an exchange answered; the token value stays out of assertion messages."""

    status: int
    claims: dict = field(default_factory=dict)
    error: str | None = None
    token: str = field(default="", repr=False)


class _Reader:
    """The tool server's side: its private key, and the requests it signs with it."""

    def __init__(self, root) -> None:
        self.store = sak.KeyStore(root / "module-volume")
        self.jwk = self.store.generate("svc-test-reader")
        self.folder = root / "addons" / "paperless"
        _write(self.folder, [self.jwk], "reader.jwks.json")

    def request(self, form: dict) -> tuple[int, dict]:
        key = self.store.key_path("svc-test-reader")
        return _post(
            dict(
                form,
                client_id=PAPERLESS,
                client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                client_assertion=sak.client_assertion(key, self.jwk, PAPERLESS, TOKEN_URL),
            )
        )

    def exchange(self, subject: str, **changes) -> _Answer:
        """One exchange as ADR 0046 asks for it; `changes` adds or replaces parameters, None
        removes one."""
        form = {
            "grant_type": TE,
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN,
            "requested_token_type": ACCESS_TOKEN,
            "scope": SCOPE,
            "audience": PREFS,
            **changes,
        }
        status, body = self.request({k: v for k, v in form.items() if v is not None})
        if status != 200:
            return _Answer(status, error=body.get("error"))
        token = body["access_token"]
        return _Answer(status, _claims(token), token=token)


def _audience_client(client_id: str, *audiences: str) -> None:
    """A confidential client outside the register whose tokens name `audiences`, as the
    chat's tokens name the servers it calls."""
    with contextlib.suppress(IndexError):
        _admin("DELETE", f"/papaia/clients/{_client(client_id)['id']}")
    _admin(
        "POST",
        "/papaia/clients",
        {
            "clientId": client_id,
            "enabled": True,
            "publicClient": False,
            "standardFlowEnabled": False,
            "protocolMappers": [
                {
                    "name": f"aud-{audience}",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {
                        "included.custom.audience": audience,
                        "access.token.claim": "true",
                    },
                }
                for audience in audiences
            ],
        },
    )


def _person_token(client_id: str, password: str) -> str:
    with _password_grant(client_id):
        status, body = _post(
            {
                "grant_type": "password",
                "client_id": client_id,
                "client_secret": _secret(client_id),
                "username": USER,
                "password": password,
                "scope": "openid",
            }
        )
    assert status == 200, body.get("error")
    return body["access_token"]


def _for_the_server(password: str) -> str:
    """The token a tool server receives from a paired client: exchanged for its audience."""
    own = _person_token(GATEWAY, password)
    status, body = _post(
        {
            "grant_type": TE,
            "client_id": GATEWAY,
            "client_secret": _secret(GATEWAY),
            "subject_token": own,
            "subject_token_type": ACCESS_TOKEN,
            "requested_token_type": ACCESS_TOKEN,
            "scope": f"aud-{PAPERLESS}",
        }
    )
    assert status == 200, body.get("error")
    return body["access_token"]


def _prefs_admits(token: str, plan: rs.Plan, pairings: list[rs.Pairing]) -> str:
    """The kit's check chain as `prefs` runs it for `GET /api/v1/preferences/me`, with
    the allow list the sync writes and the keys of the realm. Returns the person."""
    with urllib.request.urlopen(f"{URL}/realms/papaia/protocol/openid-connect/certs") as resp:
        keys = KeySet.from_jwks(json.loads(resp.read()))
    config = ServerConfig(
        audience=PREFS,
        issuer="https://keycloak.example.invalid/realms/papaia",
        trust=Trust.PLATFORM,
        writer="papaia-me",
        allowlist=AzpAllowList.from_dict(me_area.allowlist(plan, pairings)),
    )
    # The kit asks for an https issuer; the throwaway Keycloak speaks http.
    object.__setattr__(config, "issuer", f"{URL}/realms/papaia")
    chain = CheckChain(config, keys, audit=lambda row: None, revocations=None)
    request = Request(
        catalog_id="prefs", operation="read_own", effect=Effect.READ,
        no_role_required=True, roles=frozenset(),
    )
    return chain.check(token, request).person_id


@pytest.fixture(scope="module")
def installation(realm, tmp_path_factory):  # noqa: F811
    api, _ = realm
    reader = _Reader(tmp_path_factory.mktemp("host"))
    password = secrets.token_urlsafe(24)
    _admin(
        "POST",
        "/papaia/users",
        {
            "username": USER,
            "enabled": True,
            "email": "paul-live@example.invalid",
            "emailVerified": True,
            "firstName": "Paul",
            "lastName": "Live",
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        },
    )

    def sync(*pairings, **options) -> rs.Plan:
        plan = rs.build_plan(
            REGISTER,
            [_me(), _studio(), _tool_server("paperless", PAPERLESS, reader.folder, DECLARED)],
            _pairings(*pairings),
            **options,
        )
        rs.reconcile(api.call, plan, apply=True)
        assert rs.reconcile(api.call, plan, apply=False) == []
        return plan

    sync(CALLER)
    _audience_client(CHAT, PAPERLESS, "mcp-qdrant")
    _audience_client(STRANGER, PAPERLESS)
    return sync, reader, password


def test_without_the_approved_pairing_the_exchange_is_refused(installation):
    sync, reader, password = installation
    for pairings in ((CALLER,), (CALLER, (PAPERLESS, PREFS, ["r"], "pending"))):
        sync(*pairings)
        assert _client(PAPERLESS)["bearerOnly"] is True
        answer = reader.exchange(_for_the_server(password))
        assert answer.status in REFUSED, answer


def test_with_the_pairing_a_received_token_is_exchanged_for_preferences_only(installation):
    sync, reader, password = installation
    plan = sync(CALLER, PAIRED)
    subject = _for_the_server(password)
    assert _claims(subject)["aud"] == PAPERLESS
    for audience in (PREFS, None):
        answer = reader.exchange(subject, audience=audience)
        assert answer.status == 200, answer
        claims = answer.claims
        assert (claims["aud"], claims["azp"]) == (PREFS, PAPERLESS)
        assert claims["sub"] == _claims(subject)["sub"] == claims["person_id"]
        assert claims["sid"]
        assert _prefs_admits(answer.token, plan, _pairings(PAIRED)) == claims["sub"]
        assert not claims.get("roles") and not claims.get("realm_access")
        assert not claims.get("resource_access")

    chat = _person_token(CHAT, password)
    assert {PAPERLESS, "mcp-qdrant"} <= set(_claims(chat)["aud"])
    answer = reader.exchange(chat)
    assert answer.status == 200, answer
    assert answer.claims["aud"] == PREFS


@pytest.mark.parametrize(
    "changes",
    [
        {"scope": None},
        {"scope": None, "audience": None},
        {"scope": "openid"},
        {"scope": f"aud-{PAPERLESS}", "audience": None},
        {"scope": f"{SCOPE} aud-mcp-qdrant", "audience": None},
        {"audience": "mcp-qdrant"},
        {"requested_token_type": "urn:ietf:params:oauth:token-type:refresh_token"},
        {"requested_subject": "admin"},
    ],
    ids=["no scope", "no scope, no audience", "openid only", "another scope",
         "a second scope", "another audience", "a refresh token", "another person"],
)
def test_the_exchange_grants_the_one_scope_and_nothing_else(installation, changes):
    sync, reader, password = installation
    sync(CALLER, PAIRED)
    answer = reader.exchange(_for_the_server(password), **changes)
    assert answer.status in REFUSED, answer


def test_only_a_persons_token_of_a_listed_client_is_a_subject(installation):
    sync, reader, password = installation
    sync(CALLER, PAIRED)

    answer = reader.exchange(_person_token(STRANGER, password))
    assert answer.status in REFUSED, answer

    # a token of the chat's own account: the audience and the client fit, there is no sid
    chat = _client(CHAT)
    _put_client(chat, serviceAccountsEnabled=True)
    try:
        status, body = _post(
            {"grant_type": "client_credentials", "client_id": CHAT,
             "client_secret": _secret(CHAT)}
        )
        assert status == 200, body.get("error")
        assert "sid" not in _claims(body["access_token"])
        answer = reader.exchange(body["access_token"])
        assert answer.status in REFUSED, answer
    finally:
        _put_client(chat)

    # its own result is not a subject either
    answer = reader.exchange(_for_the_server(password))
    assert answer.status == 200, answer
    answer = reader.exchange(answer.token)
    assert answer.status in REFUSED, answer

    # a client that is no longer paired with the server, and a chat that is off
    gateway_token, chat_token = _for_the_server(password), _person_token(CHAT, password)
    sync(PAIRED)
    answer = reader.exchange(gateway_token)
    assert answer.status in REFUSED, answer
    answer = reader.exchange(chat_token)
    assert answer.status == 200, answer
    sync(PAIRED, chat_clients=())
    answer = reader.exchange(chat_token)
    assert answer.status in REFUSED, answer


def test_a_token_that_does_not_name_the_server_is_refused(installation):
    """The identity provider's own rule of the exchange, which the policy relies on: a
    listed caller's token of a person is a subject only if the server is its audience."""
    sync, reader, password = installation
    sync(CALLER, PAIRED)
    _audience_client(CHAT, "mcp-qdrant")
    try:
        for subject in (_person_token(GATEWAY, password), _person_token(CHAT, password)):
            claims = _claims(subject)
            assert claims["azp"] in (GATEWAY, CHAT) and claims["sid"]
            assert PAPERLESS not in str(claims.get("aud", ""))
            answer = reader.exchange(subject)
            assert answer.status in REFUSED, answer
    finally:
        _audience_client(CHAT, PAPERLESS, "mcp-qdrant")


def test_the_reader_has_no_grant_of_its_own(installation):
    sync, reader, _ = installation
    sync(CALLER, PAIRED)
    for grant in ("client_credentials", "urn:ietf:params:oauth:grant-type:device_code"):
        status, body = reader.request({"grant_type": grant, "scope": SCOPE})
        assert status in REFUSED, (grant, body.get("error"))
    status, _ = _post(
        {"grant_type": TE, "client_id": PAPERLESS, "client_secret": "a-guessed-secret",
         "subject_token": "x", "subject_token_type": ACCESS_TOKEN, "scope": SCOPE}
    )
    assert status in REFUSED


def test_revoking_the_pairing_takes_the_exchange_back(installation):
    sync, reader, password = installation
    sync(CALLER, PAIRED)
    subject = _for_the_server(password)
    answer = reader.exchange(subject)
    assert answer.status == 200, answer
    sync(CALLER)
    answer = reader.exchange(subject)
    assert answer.status in REFUSED, answer
    client = _client(PAPERLESS)
    assert client["bearerOnly"] is True
    assert not client["attributes"].get("jwks.string")
    assert rs.PREFS_READER_MARK not in client["attributes"]


def test_a_refused_key_file_takes_the_exchange_back(installation):
    sync, reader, password = installation
    sync(CALLER, PAIRED)
    subject = _for_the_server(password)
    assert reader.exchange(subject).status == 200
    key_file = reader.folder / "reader.jwks.json"
    written = key_file.read_text(encoding="utf-8")
    key_file.write_text("not json", encoding="utf-8")
    try:
        plan = sync(CALLER)
        assert any(PAPERLESS in w and "not used" in w for w in plan.warnings)
        answer = reader.exchange(subject)
        assert answer.status in REFUSED, answer
        assert _client(PAPERLESS)["bearerOnly"] is True
    finally:
        key_file.write_text(written, encoding="utf-8")

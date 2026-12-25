"""The person's groups in tokens exchanged for papaia Studio, read from real token
exchanges against a throwaway Keycloak of the pinned version (Fidonis/papaia#965).

A token `papaia-me` or `papaia-work` exchanges for `papaia-studio` (the workplace also for
`papaia-studio-builder-mcp`) names the person's groups as full paths, as a token of
`flow-console` does; a token for any other audience names none. The attribute `ty_qual` is
not mapped, also where a person has it.

Start one with tests/fixtures/keycloak/docker-compose.yml and point the tests at it, as
for tests/test_realm_sync_live.py:

    export PAPAIA_TEST_KEYCLOAK_URL=http://127.0.0.1:58340
    export PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD=<the bootstrap admin password>

Without both variables the tests are skipped. They replace the realm `papaia` of that
Keycloak, so never point them at an installation. Token values are never printed; only
decoded claims are compared.
"""

from __future__ import annotations

import json
import secrets

import pytest

from lib import realm_sync as rs
from tests.test_realm_sync_live import (  # noqa: F401
    _admin,
    _client,
    _password_grant,
    _put_client,
    pytestmark,
    realm,
)
from tests.test_realm_sync_studio_groups import (
    BUILDER,
    ME,
    OTHER_STUDIO,
    STUDIO,
    STUDIO_SCOPES,
    WORK,
    _studio_plan,
)
from tests.test_realm_sync_task_sources import CONSOLE
from tests.test_realm_sync_task_sources_live import REDIRECT, ConsoleKey, _exchange, _request

USER = "berta-groups-live"
LONER = "carl-groups-live"
# A top level group that carries a level, and a group further down the tree.
GROUPS = ["/papaia-studio-q3", "/sales/buyers"]


def _create_group(name: str, parent: str | None = None) -> str:
    base = f"/papaia/groups/{parent}/children" if parent else "/papaia/groups"
    _admin("POST", base, {"name": name})
    found = _admin("GET", f"{base}?search={name}&exact=true")
    return next(g["id"] for g in found if g["name"] == name)


def _create_person(username: str, password: str) -> str:
    _admin(
        "POST",
        "/papaia/users",
        {
            "username": username,
            "enabled": True,
            "email": f"{username}@example.invalid",
            "emailVerified": True,
            "firstName": "Berta",
            "lastName": "Live",
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        },
    )
    (user,) = _admin("GET", f"/papaia/users?username={username}&exact=true")
    return user["id"]


def _own_token(key: ConsoleKey, client_id: str, username: str, password: str) -> str:
    """A person's own token of `client_id`, with the password grant for this one request."""
    with _password_grant(client_id):
        status, body = _request(
            key,
            client_id,
            {"grant_type": "password", "username": username, "password": password,
             "scope": "openid"},
        )
    assert status == 200, (client_id, body.get("error"))
    return body["access_token"]


def _exchanged(key, client_id: str, username: str, password: str, audience: str) -> dict:
    own = _own_token(key, client_id, username, password)
    status, result = _exchange(key, client_id, own, f"aud-{audience}", audience)
    assert status == 200, (client_id, audience, result["error"])
    claims = result["claims"]
    assert (claims["aud"], claims["azp"]) == (audience, client_id)
    return claims


@pytest.fixture(scope="module")
def synced(realm, tmp_path_factory):  # noqa: F811
    api, _ = realm
    plan = _studio_plan()
    rs.reconcile(api.call, plan, apply=True)
    key = ConsoleKey(tmp_path_factory.mktemp("console-key"))
    console = _client(CONSOLE)
    attributes = dict(console.get("attributes") or {})
    attributes.update({"use.jwks.string": "true", "jwks.string": json.dumps({"keys": [key.jwk]})})
    _put_client(console, attributes=attributes, redirectUris=[REDIRECT])
    rs.reconcile(api.call, plan, apply=True)
    password = secrets.token_urlsafe(24)
    q3 = _create_group("papaia-studio-q3")
    buyers = _create_group("buyers", _create_group("sales"))
    person = _create_person(USER, password)
    for group in (q3, buyers):
        _admin("PUT", f"/papaia/users/{person}/groups/{group}")
    _create_person(LONER, password)
    # an operator who lets administrators set the level as an attribute
    profile = _admin("GET", "/papaia/users/profile")
    _admin("PUT", "/papaia/users/profile", dict(profile, unmanagedAttributePolicy="ADMIN_EDIT"))
    user = _admin("GET", f"/papaia/users/{person}")
    _admin("PUT", f"/papaia/users/{person}", dict(user, attributes={"ty_qual": ["4"]}))
    assert _admin("GET", f"/papaia/users/{person}")["attributes"]["ty_qual"] == ["4"]
    return api, plan, key, password


@pytest.mark.parametrize(
    ("client_id", "audience"), [(ME, STUDIO), (WORK, STUDIO), (WORK, BUILDER)]
)
def test_an_exchanged_token_for_studio_names_the_groups(synced, client_id, audience):
    _, _, key, password = synced
    claims = _exchanged(key, client_id, USER, password, audience)
    assert sorted(claims["groups"]) == GROUPS
    assert "ty_qual" not in claims


def test_a_token_of_flows_console_names_the_groups_in_the_same_form(synced):
    _, _, key, password = synced
    claims = _exchanged(key, CONSOLE, USER, password, STUDIO)
    # its default scope papaia-person and the Studio scope both map them: listed once
    assert sorted(claims["groups"]) == GROUPS


@pytest.mark.parametrize(
    ("client_id", "audience"),
    [
        (ME, "flow"),
        (ME, "papaia-data"),
        (ME, OTHER_STUDIO[0]),
        (ME, OTHER_STUDIO[1]),
        (WORK, "mcp-paperless"),
    ],
)
def test_a_token_for_another_audience_names_no_groups(synced, client_id, audience):
    _, _, key, password = synced
    assert "groups" not in _exchanged(key, client_id, USER, password, audience)


@pytest.mark.parametrize("client_id", [ME, WORK])
def test_the_clients_own_token_names_no_groups(synced, client_id):
    _, _, key, password = synced
    from tests.test_realm_sync_policies_live import _claims

    assert "groups" not in _claims(_own_token(key, client_id, USER, password))


def test_a_person_without_groups_gets_none(synced):
    _, _, key, password = synced
    assert not _exchanged(key, ME, LONER, password, STUDIO).get("groups")


def test_the_realm_stays_in_line_after_persons_exchanged_tokens(synced):
    api, plan, *_ = synced
    assert rs.reconcile(api.call, plan, apply=False) == []
    assert rs.reconcile(api.call, plan, apply=True) == []


def test_a_realm_of_an_earlier_core_gets_the_mapper_and_the_token_follows(synced):
    api, plan, key, password = synced
    scopes = {s["name"]: s for s in _admin("GET", "/papaia/client-scopes")}
    for name in STUDIO_SCOPES:
        scope = scopes[name]
        mapper = next(m for m in scope["protocolMappers"] if m["name"] == "groups")
        _admin(
            "DELETE",
            f"/papaia/client-scopes/{scope['id']}/protocol-mappers/models/{mapper['id']}",
        )
    assert "groups" not in _exchanged(key, ME, USER, password, STUDIO)
    check = rs.reconcile(api.call, plan, apply=False)
    assert sorted((c.name, c.action) for c in check) == [
        (name, "mapper groups set (the person's groups)") for name in sorted(STUDIO_SCOPES)
    ]
    rs.reconcile(api.call, plan, apply=True)
    assert rs.reconcile(api.call, plan, apply=False) == []
    assert sorted(_exchanged(key, ME, USER, password, STUDIO)["groups"]) == GROUPS

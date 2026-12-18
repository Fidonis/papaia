"""The persons of one module against a throwaway Keycloak of the pinned version
(Fidonis/papaia#792): the realm sync gives the confirmed account its audience and, alone,
the exception from the refusal of client_credentials; the account's own token reaches the
route; the route reads the realm as svc-papaia-people.

Start a Keycloak with tests/fixtures/keycloak/docker-compose.yml and point the tests at it,
as for tests/test_realm_sync_live.py (PAPAIA_TEST_KEYCLOAK_URL and
PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD; without both the tests are skipped). They replace the
realm `papaia` of that Keycloak, so never point them at an installation."""

from __future__ import annotations

import io
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request

import pytest

from lib import people_account
from lib import people_members as pm
from lib import realm_sync as rs
from lib import service_account_keys as sak
from tests.test_people import _group, _write_groups, pp
from tests.test_people_members import ACCOUNT, _declaring, _plan
from tests.test_realm_sync_live import PASSWORD, URL, _admin, _client

pytestmark = pytest.mark.skipif(
    not (URL and PASSWORD),
    reason="no throwaway Keycloak (PAPAIA_TEST_KEYCLOAK_URL, PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD)",
)

PROBE = "svc-live-members-probe"
SCOPE = "aud-papaia-people"


def _master_call(method: str, path: str, body=None):
    return _admin(method, f"/papaia{path}", body)


def _request(form: dict) -> tuple[int, dict]:
    url = f"{URL}/realms/papaia/protocol/openid-connect/token"
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode())
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _account_token(keys) -> tuple[int, dict]:
    url = f"{URL}/realms/papaia/protocol/openid-connect/token"
    return _request({
        "grant_type": "client_credentials", "client_id": ACCOUNT, "scope": SCOPE,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": sak.client_assertion(
            keys.key_path(ACCOUNT), keys.public_jwk(ACCOUNT), ACCOUNT, url),
    })


def _create(path: str, body: dict, lookup: str) -> str:
    _admin("POST", path, body)
    (found,) = _admin("GET", lookup)
    return found["id"]


def _user(name: str, *, enabled: bool = True) -> str:
    return _create(
        "/papaia/users",
        {"username": name, "enabled": enabled, "email": f"{name}@example.invalid",
         "firstName": name.title(), "lastName": "Live"},
        f"/papaia/users?username={name}&exact=true",
    )


def _role(name: str) -> dict:
    return _admin("GET", f"/papaia/roles/{name}")


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    try:
        _admin("DELETE", "/papaia")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    _admin("POST", "", {"realm": "papaia", "enabled": True})
    api = rs.AdminApi(URL, None, rs.sync_token(URL, None, PASSWORD, secrets.token_hex(24)))
    keys = rs.keystore(tmp_path_factory.mktemp("config"))

    def sync(*, confirmed: bool, apply: bool = True) -> list:
        return rs.reconcile(api.call, _plan(_declaring(), confirmed=confirmed), apply=apply,
                            keys=keys, master=_master_call)

    sync(confirmed=True)
    if keys.public_jwk(people_account.CLIENT_ID) is None:
        keys.generate(people_account.CLIENT_ID)
    people_account.align(_master_call, keys, enabled=True, apply=True, audit=None)

    sales = _create("/papaia/groups", {"name": "sales"}, "/papaia/groups?search=sales")
    _admin("POST", f"/papaia/groups/{sales}/children", {"name": "south"})
    (south,) = _admin("GET", f"/papaia/groups/{sales}/children")
    anna, ben, cem = _user("anna"), _user("ben"), _user("cem")
    dora = _user("dora", enabled=False)
    # Anna holds the role herself and sits in a subgroup, Ben holds it through a group.
    _admin("POST", f"/papaia/users/{anna}/role-mappings/realm", [_role("flow-member")])
    _admin("PUT", f"/papaia/users/{anna}/groups/{south['id']}")
    _admin("POST", f"/papaia/groups/{sales}/role-mappings/realm", [_role("flow-member")])
    _admin("PUT", f"/papaia/users/{ben}/groups/{sales}")
    _admin("POST", f"/papaia/users/{dora}/role-mappings/realm", [_role("flow-admin")])

    folder = tmp_path_factory.mktemp("people")
    _write_groups(folder / "groups.json",
                  [_group(sales, "/sales"), _group(south["id"], "/sales/south")])
    members = folder / "members.json"
    members.write_text(
        json.dumps(pm.document(_plan(_declaring(), confirmed=True).people_members)),
        encoding="utf-8")

    directory_api = pp.AdminApi(URL, None, keys.key_path(people_account.CLIENT_ID).parent)
    lookup = pp.Lookup(
        pp.TokenVerifier(pp.Keys(directory_api.jwks), f"{URL}/realms/papaia"),
        pp.Directory(directory_api),
        groups=pp.GroupList(folder / "groups.json"),
        members=pp.MemberClients(members),
        out=io.StringIO(),
    )
    return {"keys": keys, "sync": sync, "lookup": lookup, "sales": sales,
            "south": south["id"], "anna": anna, "ben": ben, "cem": cem, "dora": dora}


def test_the_second_sync_reports_no_change(stack):
    assert stack["sync"](confirmed=True, apply=False) == []


def test_the_confirmed_account_reads_the_persons_of_its_module(stack):
    status, body = _account_token(stack["keys"])
    assert status == 200, body

    status, answer, _ = stack["lookup"].handle_members(
        f"Bearer {body['access_token']}", "", None)

    assert status == 200, answer
    people = {p["sub"]: p for p in answer["people"]}
    assert set(people) == {stack["anna"], stack["ben"], stack["dora"]}
    assert people[stack["anna"]]["roles"] == ["flow-member"]
    assert people[stack["anna"]]["groups"] == sorted([stack["sales"], stack["south"]])
    assert people[stack["ben"]]["roles"] == ["flow-member"]
    assert people[stack["ben"]]["groups"] == [stack["sales"]]
    assert people[stack["dora"]]["active"] is False
    assert people[stack["dora"]]["mail"] == "dora@example.invalid"


def test_no_other_client_obtains_the_audience_with_client_credentials(stack):
    secret = secrets.token_hex(24)
    _admin("POST", "/papaia/clients", {
        "clientId": PROBE, "publicClient": False, "standardFlowEnabled": False,
        "serviceAccountsEnabled": True, "secret": secret,
        "defaultClientScopes": ["basic"], "optionalClientScopes": [SCOPE],
    })
    try:
        form = {"grant_type": "client_credentials", "client_id": PROBE, "client_secret": secret}
        # The client itself works; only asking for the audience is refused.
        assert _request(form)[0] == 200
        status, body = _request({**form, "scope": SCOPE})
        assert status == 400, body.get("error")
    finally:
        _admin("DELETE", f"/papaia/clients/{_client(PROBE)['id']}")


def test_an_account_no_longer_confirmed_obtains_no_token_for_the_audience(stack):
    stack["sync"](confirmed=False)
    status, body = _account_token(stack["keys"])
    assert status == 400, body.get("error")
    stack["sync"](confirmed=True)
    assert _account_token(stack["keys"])[0] == 200

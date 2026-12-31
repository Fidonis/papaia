"""papaia-ctl realm external against a real Keycloak (tests/test_external_realm.py runs the
same flows in memory).

The throwaway Keycloak is the one of tests/test_realm_sync_live.py (PAPAIA_TEST_KEYCLOAK_URL,
PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD). The tests replace the realms `company`,
`company-import`, `company-rights` and `company-roles` of it. Without both variables they are
skipped.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request

import pytest

from lib import catalog
from lib import external_realm as er
from lib import external_realm_access as era
from lib import realm_sync as rs
from tests.test_external_realm import MEMORY_SCOPE, PROFILES, REPO, Installation
from tests.test_realm_sync_live import PASSWORD, URL, _admin

pytestmark = pytest.mark.skipif(
    not (URL and PASSWORD),
    reason="no throwaway Keycloak (PAPAIA_TEST_KEYCLOAK_URL, PAPAIA_TEST_KEYCLOAK_ADMIN_PASSWORD)",
)

REALM = "company"
SETUP = "papaia-setup"
FULL = ("manage-clients", "manage-realm", "manage-users", "view-users")


def _realm_client(realm: str, client_id: str) -> dict:
    return _admin("GET", f"/{realm}/clients?clientId={client_id}")[0]


def _access_client(realm: str, client_id: str, rights: tuple[str, ...]) -> str:
    """A client of the operator with a service account that holds `rights` alone."""
    secret = secrets.token_hex(24)
    _admin("POST", f"/{realm}/clients", {
        "clientId": client_id, "secret": secret, "publicClient": False,
        "standardFlowEnabled": False, "serviceAccountsEnabled": True,
    })  # fmt: skip
    client = _realm_client(realm, client_id)
    management = _realm_client(realm, "realm-management")
    user = _admin("GET", f"/{realm}/clients/{client['id']}/service-account-user")["id"]
    roles = [_admin("GET", f"/{realm}/clients/{management['id']}/roles/{r}") for r in rights]
    _admin("POST", f"/{realm}/users/{user}/role-mappings/clients/{management['id']}", roles)
    return secret


def _new_realm(name: str) -> None:
    try:
        _admin("DELETE", f"/{name}")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    _admin("POST", "", {"realm": name, "enabled": True})


def _ordered(value):
    """Keycloak returns its lists in no fixed order."""
    if isinstance(value, dict):
        return {k: _ordered(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return sorted((_ordered(v) for v in value), key=json.dumps)
    return value


def _others(realm: str, planned: set[str]) -> str:
    """Everything of the realm that is not one of the planned objects."""
    settings = _admin("GET", f"/{realm}")
    clients = [c for c in _admin("GET", f"/{realm}/clients") if c["clientId"] not in planned]
    scopes = [s for s in _admin("GET", f"/{realm}/client-scopes") if s["name"] not in planned]
    roles = [r for r in _admin("GET", f"/{realm}/roles?briefRepresentation=false")
             if r["name"] not in planned]  # fmt: skip
    policies = [_admin("GET", f"/{realm}/client-policies/{k}") for k in ("policies", "profiles")]
    defaults = [_admin("GET", f"/{realm}/default-{k}-client-scopes")
                for k in ("default", "optional")]  # fmt: skip
    return json.dumps(_ordered([settings, clients, scopes, roles, policies, defaults]))


def _install(tmp_path, realm: str) -> Installation:
    inst = Installation(tmp_path, PROFILES, flow=True)
    inst.root["OIDC_ISSUER"] = f"{URL}/realms/{realm}"
    return inst


def _command(inst: Installation, tmp_path, mode: str, secret: str, client: str = SETUP, **kw):
    path = tmp_path / f"secret-{client}"
    path.write_text(secret)
    path.chmod(0o600)
    return er.main(inst.tree, inst.config, REPO, mode, client=client, secret_file=str(path), **kw)


@pytest.fixture(scope="module")
def applied(tmp_path_factory):
    """A realm with a system of its own in it, brought in line once."""
    tmp_path = tmp_path_factory.mktemp("external")
    _new_realm(REALM)
    secret = _access_client(REALM, SETUP, FULL)
    _admin("POST", f"/{REALM}/clients", {
        "clientId": "erp", "publicClient": False, "redirectUris": ["https://erp.example.org/*"],
        "serviceAccountsEnabled": True, "authorizationServicesEnabled": True,
        "attributes": {"note": "ours"},
    })  # fmt: skip
    _admin("POST", f"/{REALM}/groups", {"name": "sales"})
    _admin("POST", f"/{REALM}/groups",
           {"name": "bundle", "attributes": {"papaia.technical": ["true"]}})  # fmt: skip
    inst = _install(tmp_path, REALM)
    target = inst.target()
    planned = {*target.clients, *target.scopes, *target.roles}
    before = _others(REALM, planned)
    assert _command(inst, tmp_path, "plan", secret) == 1
    assert _others(REALM, planned) == before
    assert not {c["clientId"] for c in _admin("GET", f"/{REALM}/clients")} & set(target.clients)
    code = _command(inst, tmp_path, "apply", secret)
    return inst, tmp_path, secret, planned, before, code


def test_one_run_brings_the_realm_in_line_and_a_second_changes_nothing(applied, capsys):
    inst, tmp_path, secret, _, _, code = applied
    assert code == 0
    assert _command(inst, tmp_path, "plan", secret) == 0, capsys.readouterr().out
    rows = len(inst.rows())
    assert _command(inst, tmp_path, "apply", secret) == 0
    assert len(inst.rows()) == rows


def test_an_access_that_only_reads_is_enough_for_the_plan(applied):
    inst, tmp_path, *_ = applied
    secret = _access_client(REALM, "papaia-look", ("view-clients", "view-realm", "view-users"))
    try:
        assert _command(inst, tmp_path, "plan", secret, client="papaia-look") == 0
    finally:
        _admin("DELETE", f"/{REALM}/clients/{_realm_client(REALM, 'papaia-look')['id']}")


def test_everything_else_in_the_realm_is_as_before(applied):
    _, _, _, planned, before, _ = applied
    assert _others(REALM, planned) == before


def test_the_groups_are_read_with_their_technical_mark(applied):
    groups = {g["path"]: g["technical"] for g in catalog.current_groups(applied[0].config)}
    assert groups == {"/sales": False, "/bundle": True}


def _findings(inst: Installation, realm: str) -> era.Findings:
    where = era.realm_of(f"{URL}/realms/{realm}")
    era.discover(where, None)
    return era.sign_in_findings(where, er.sign_ins(inst.target()), era.fetcher(None))


def test_the_provider_tells_without_an_access_what_it_lacks(applied):
    inst = applied[0]
    found = _findings(inst, REALM)
    assert found.asked >= 6 and (found.clients, found.scopes, found.unclear) == ([], [], [])
    me = _realm_client(REALM, "papaia-me")
    scope = next(s for s in _admin("GET", f"/{REALM}/client-scopes") if s["name"] == MEMORY_SCOPE)
    path = f"/{REALM}/clients/{me['id']}/optional-client-scopes/{scope['id']}"
    console = _realm_client(REALM, "flow-console")
    _admin("DELETE", path)
    _admin("PUT", f"/{REALM}/clients/{console['id']}", dict(console, enabled=False))
    try:
        found = _findings(inst, REALM)
        assert found.scopes == [("papaia-me", MEMORY_SCOPE)]
        assert found.clients == ["flow-console"]
    finally:
        _admin("PUT", path)
        _admin("PUT", f"/{REALM}/clients/{console['id']}", console)


def _token(realm: str, **form) -> dict:
    req = urllib.request.Request(
        f"{URL}/realms/{realm}/protocol/openid-connect/token",
        data=urllib.parse.urlencode(form).encode(),
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        token = json.loads(resp.read())["access_token"]
    body = token.split(".")[1]
    return {**json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))), "raw": token}


def test_a_person_reaches_the_memory_with_an_exchanged_token(applied):
    inst = applied[0]
    me = _realm_client(REALM, "papaia-me")
    group = next(g for g in _admin("GET", f"/{REALM}/groups") if g["name"] == "sales")
    _admin("POST", f"/{REALM}/users", {
        "username": "anna", "enabled": True, "email": "anna@example.org", "emailVerified": True,
        "firstName": "Anna", "lastName": "Example", "groups": ["/sales"],
        "credentials": [{"type": "password", "value": "test-only", "temporary": False}],
    })  # fmt: skip
    assert group["path"] == "/sales"
    _admin("PUT", f"/{REALM}/clients/{me['id']}", dict(me, directAccessGrantsEnabled=True))
    try:
        client = {"client_id": "papaia-me",
                  "client_secret": inst.secret("infra/me", "ME_OIDC_CLIENT_SECRET")}  # fmt: skip
        own = _token(REALM, grant_type="password", username="anna", password="test-only",
                     scope="openid", **client)  # fmt: skip
        assert "memory_groups" not in own and "papaia-memory" not in str(own.get("aud"))
        exchanged = _token(
            REALM, grant_type=rs.TOKEN_EXCHANGE_GRANT, subject_token=own["raw"],
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            scope=MEMORY_SCOPE, audience="papaia-memory", **client,
        )  # fmt: skip
    finally:
        _admin("PUT", f"/{REALM}/clients/{me['id']}", me)
    assert exchanged["aud"] == "papaia-memory"
    assert exchanged["memory_groups"] == ["/sales"]
    assert exchanged["person_id"] == exchanged["sub"]


def test_adding_to_a_client_of_the_operator_keeps_its_authorization_services(applied):
    """A partial update would switch them off; the client goes back whole."""
    inst, tmp_path, secret, _, _, _ = applied
    me = _realm_client(REALM, "papaia-me")
    _admin("DELETE", f"/{REALM}/clients/{me['id']}")
    _admin("POST", f"/{REALM}/clients", {
        "clientId": "papaia-me", "publicClient": False, "serviceAccountsEnabled": True,
        "authorizationServicesEnabled": True, "redirectUris": ["https://me.example.org/*"],
        "secret": "theirs", "attributes": {"note": "ours"},
    })  # fmt: skip
    before = _realm_client(REALM, "papaia-me")
    assert _command(inst, tmp_path, "apply", secret) == 1
    assert _ordered(_realm_client(REALM, "papaia-me")) == _ordered(before)
    assert _command(inst, tmp_path, "apply", secret, adopt=["client:papaia-me"]) == 1
    after = _realm_client(REALM, "papaia-me")
    assert after["authorizationServicesEnabled"] is True and after["secret"] == "theirs"
    assert after["attributes"]["note"] == "ours"
    assert after["attributes"][rs.TOKEN_EXCHANGE] == "true"
    assert MEMORY_SCOPE in after["optionalClientScopes"]
    assert after["redirectUris"] == before["redirectUris"]


def test_a_role_of_the_operator_counts_only_when_named(tmp_path, capsys):
    name = "company-roles"
    _new_realm(name)
    secret = _access_client(name, SETUP, FULL)
    for role in ("work-admin", "prefs-read"):
        _admin("POST", f"/{name}/roles", {"name": role, "attributes": {"note": ["ours"]}})
    before = _admin("GET", f"/{name}/roles/work-admin")
    inst = _install(tmp_path, name)

    def members() -> set[str]:
        found = _admin("GET", f"/{name}/roles/{rs.ADMIN_ROLE}/composites")
        return {r["name"] for r in found}

    assert _command(inst, tmp_path, "apply", secret) == 1
    assert "work-admin" not in members() and "flow-admin" in members()
    assert _admin("GET", f"/{name}/clients?clientId=librechat") == []
    work = _realm_client(name, "papaia-work")
    path = f"/{name}/clients/{work['id']}/scope-mappings/realm"
    assert "work-admin" not in {r["name"] for r in _admin("GET", path)}
    adopt = ["role:work-admin,role:prefs-read"]
    capsys.readouterr()
    assert _command(inst, tmp_path, "apply", secret, adopt=adopt) == 0, capsys.readouterr().out
    assert "work-admin" in members()
    assert "work-admin" in {r["name"] for r in _admin("GET", path)}
    assert _admin("GET", f"/{name}/roles/work-admin") == before
    rows = len(inst.rows())
    assert _command(inst, tmp_path, "apply", secret) == 1
    assert len(inst.rows()) == rows and "work-admin" in members()
    _admin("DELETE", f"/{name}")


@pytest.mark.parametrize(
    ("rights", "refused"),
    [
        (FULL, set()),
        (("manage-clients", "manage-realm", "manage-users"), set()),
        (("manage-clients", "manage-realm"), {"service-account"}),
        (("manage-clients", "view-realm"), {"role", "service-account"}),
    ],
)
def test_what_each_set_of_rights_can_do(tmp_path, rights, refused, capsys):
    """The table of docs/external-realm.md."""
    name = "company-rights"
    _new_realm(name)
    secret = _access_client(name, SETUP, rights)
    code = _command(_install(tmp_path, name), tmp_path, "apply", secret)
    out = capsys.readouterr().out
    kinds = {line.split()[1] for line in out.splitlines() if line.startswith("refused: ")}
    assert kinds == refused, out
    assert code == (1 if refused else 0), out
    # Without a role there is nothing to map; that part waits for whoever creates them.
    assert ("waits: " in out) is ("role" in refused)
    _admin("DELETE", f"/{name}")


def test_the_exported_files_can_be_imported(tmp_path, capsys):
    name = "company-import"
    _new_realm(name)
    secret = _access_client(name, SETUP, FULL)
    inst = _install(tmp_path, name)
    out = tmp_path / "files"
    assert er.main(inst.tree, inst.config, REPO, "export", out=out) == 0
    for path in sorted((out / "client-scopes").iterdir()):
        _admin("POST", f"/{name}/client-scopes", json.loads(path.read_text()))
    added = [
        _admin("POST", f"/{name}/partialImport", json.loads((out / file).read_text()))["added"]
        for file in ("partial-import.json", "clients-with-every-role.json")
    ]
    target = inst.target()
    assert sum(added) == len(target.clients) + len(target.roles), added
    capsys.readouterr()
    assert _command(inst, tmp_path, "plan", secret) == 1
    lines = capsys.readouterr().out.splitlines()
    assert not [line for line in lines if line.endswith(": created") or line.startswith("held")]
    left = [line for line in lines if line.startswith(("fail: ", "conflict: "))]
    # What STEPS.txt says the import cannot carry, and nothing else.
    expected = ("roles in token scope", "realm roles granted", "copy the client's secret",
                "group list", "marked as a member", "added to the composite")  # fmt: skip
    assert not [line for line in left if not any(e in line for e in expected)], left


def test_a_client_imported_before_its_scopes_lacks_them(tmp_path):
    """Why STEPS.txt puts the scopes first."""
    name = "company-import"
    _new_realm(name)
    inst = _install(tmp_path, name)
    out = tmp_path / "files"
    assert er.main(inst.tree, inst.config, REPO, "export", out=out) == 0
    _admin("POST", f"/{name}/partialImport", json.loads((out / "partial-import.json").read_text()))
    assert MEMORY_SCOPE not in _realm_client(name, "papaia-me")["optionalClientScopes"]


def test_a_wrong_secret_is_refused_without_being_repeated(applied, capsys):
    inst, tmp_path, *_ = applied
    wrong = "wrong-" + secrets.token_hex(8)
    assert _command(inst, tmp_path, "plan", wrong) == 1
    err = capsys.readouterr().err
    assert "refuses the sign-in (HTTP 401" in err and wrong not in err


def test_the_environment_is_a_throwaway():
    assert urllib.parse.urlsplit(os.environ["PAPAIA_TEST_KEYCLOAK_URL"]).hostname == "127.0.0.1"

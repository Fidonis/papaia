"""The persons of one module at papaia-people (`GET /v1/people/module-members`,
Fidonis/papaia#792): the route of `src/infra/people/people.py`, the operator's confirmation
(`lib/people_members.py`, `papaia-ctl addon members`) and what the realm sync makes of a
declared account before and after it."""

from __future__ import annotations

import argparse
import io
import json
import shutil
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest
import yaml

from lib import cli_addon, compat, doctor
from lib import pairing_approval as pa
from lib import people_members as pm
from lib import realm_sync as rs
from tests import test_chat_optin as chat
from tests.test_people import (
    ANNA,
    BEN,
    CEM,
    DORA,
    EMIL,
    ISSUER,
    NOW,
    Clock,
    FakeUsers,
    _group,
    _person,
    _write_groups,
    pp,
)
from tests.test_people import signer as signer  # noqa: F401 - the shared fixture
from tests.test_people_account import FakeRealm, _assist, _keys
from tests.test_people_account import _pairings as _gate_pairing
from tests.test_realm_sync import REGISTER, _flow

REPO = Path(__file__).resolve().parents[2]
ACCOUNT = "svc-flow-notify"
SALES, SOUTH, BUNDLE, ROLES_GROUP = "g-sales", "g-south", "g-bundle", "g-flow"
# root trusts its own files; the file checks are asserted as an ordinary user.
posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and descriptors")


# ─────────────────────────────────────────────────────────────────────────
# the route
# ─────────────────────────────────────────────────────────────────────────


class Realm(FakeUsers):
    """FakeUsers plus the full account listing and `GET /users/{id}/groups`."""

    def __init__(self) -> None:
        super().__init__()
        self.users = [
            _person(ANNA, "Anna", "Albers", "anna@example.test", {"flow-member", "assist-member"}),
            _person(BEN, "Ben", "Berger", "ben@example.test", {"flow-admin", "flow-member"}),
            _person(CEM, "Cem", "van Dijk", "cem@example.test", {"assist-member"}),
            _person(DORA, "Dora", "Dietz", "dora@example.test", {"flow-member"}, enabled=False),
            _person(EMIL, "Emil", "Ebner", "emil@example.test", {"flow-member"},
                    username="service-account-svc-flow-notify"),
        ]
        self.groups_of = {ANNA: ["/sales/south", "/studio-authors"], BEN: ["/elsewhere"]}
        self.fail_on: str | None = None
        self.before_second_listing = None
        self.listings = 0

    def get(self, path: str, params: dict):
        if self.fail_on and path.endswith(self.fail_on):
            raise pp.DirectoryError("HTTP 500")
        if path == "/users" and "exact" not in params:
            self.calls.append((path, dict(params)))
            first, size = int(params["first"]), int(params["max"])
            if first == 0:
                self.listings += 1
                if self.listings == 2 and self.before_second_listing:
                    self.before_second_listing()
            return [{k: v for k, v in u.items() if not k.startswith("_")}
                    for u in self.users[first : first + size]]
        if path.startswith("/users/") and path.endswith("/groups"):
            first, size = int(params["first"]), int(params["max"])
            paths = self.groups_of.get(path.split("/")[2], [])[first : first + size]
            return [{"id": f"id{p}", "path": p} for p in paths]
        return super().get(path, params)


def _member_list(path: Path, accounts: dict | None = None) -> None:
    if accounts is None:
        accounts = {ACCOUNT: {"module": "flow", "roles": ["flow-admin", "flow-member"],
                              "fields": list(rs.MEMBER_FIELDS)}}
    path.write_text(json.dumps(pm.document(accounts)), encoding="utf-8")


@pytest.fixture
def stack(signer, tmp_path):  # noqa: F811
    realm, clock, out = Realm(), Clock(), io.StringIO()
    groups_file = tmp_path / "groups.json"
    _write_groups(groups_file, [_group(SALES, "/sales"), _group(SOUTH, "/sales/south"),
                                _group(BUNDLE, "/studio-authors", technical=True)])
    members = tmp_path / "members.json"
    _member_list(members)
    verifier = pp.TokenVerifier(
        pp.Keys(lambda: {"keys": [signer.jwk()]}, clock=clock), ISSUER, wall=lambda: NOW
    )
    lookup = pp.Lookup(verifier, pp.Directory(realm), groups=pp.GroupList(groups_file),
                       members=pp.MemberClients(members), clock=clock, wall=lambda: NOW, out=out)
    return types.SimpleNamespace(realm=realm, clock=clock, out=out, lookup=lookup,
                                 signer=signer, members=members, groups_file=groups_file)


def _ask(stack, query="", **claims):
    claims = {"azp": ACCOUNT, "sid": None, "auth_time": None, **claims}
    return stack.lookup.handle_members(f"Bearer {stack.signer.token(**claims)}", query, None)


def _rows(stack) -> list[dict]:
    return [json.loads(line) for line in stack.out.getvalue().splitlines()]


def test_the_list_holds_every_account_with_a_role_of_the_module_and_nothing_else(stack):
    status, body, _ = _ask(stack)

    assert status == 200 and body["complete"] is True
    people = {p["sub"]: p for p in body["people"]}
    # no role of the module (Cem), and a service account (Emil), are not listed
    assert set(people) == {ANNA, BEN, DORA}
    assert people[ANNA] == {
        "sub": ANNA, "user_name": "anna", "display_name": "Anna Albers",
        "mail": "anna@example.test", "active": True, "roles": ["flow-member"],
        "groups": [SALES, SOUTH],  # the offered groups; never the technical one
    }
    assert people[BEN]["roles"] == ["flow-admin", "flow-member"] and people[BEN]["groups"] == []
    assert people[DORA]["active"] is False
    (row,) = _rows(stack)
    assert (row["catalog_id"], row["identity_kind"], row["service_account"]) == (
        "people.module_members", "service", ACCOUNT)
    assert row["object_ref"] == {"type": "module", "id": "flow"}
    assert row["detail"] == {"count": 3}
    assert "Anna" not in stack.out.getvalue() and "example.test" not in stack.out.getvalue()


def test_a_person_carries_no_field_the_module_did_not_declare(stack):
    _member_list(stack.members, {ACCOUNT: {"module": "flow", "roles": ["flow-member"],
                                           "fields": ["mail"]}})
    status, body, _ = _ask(stack)

    assert status == 200
    assert {frozenset(p) for p in body["people"]} == {frozenset({"sub", "active", "roles",
                                                                 "mail"})}
    assert not [path for path, _ in stack.realm.calls if path.endswith("/groups")]


def test_an_account_deleted_during_the_scan_is_an_error(stack):
    users = stack.realm.users
    real = stack.realm.get

    def get(path, params):
        if path.endswith("/composite") and ANNA in path:
            raise pp.DirectoryError("HTTP 404")
        return real(path, params)

    stack.realm.get = get
    assert users and _ask(stack)[1] == {"error": "directory_unavailable"}


def test_a_large_realm_is_listed_across_every_page(stack):
    stack.realm.users += [
        _person(f"00000000-0000-4000-8000-{i:012d}", "M", f"No{i}", f"m{i}@example.test",
                {"flow-member"})
        for i in range(250)
    ]
    status, body, _ = _ask(stack)
    assert status == 200 and len(body["people"]) == 253


@pytest.mark.parametrize("claims, code", [
    ({"sid": "4f1c9a7e"}, "service_token_required"),
    ({"azp": "svc-flow-events"}, "module_not_confirmed"),
    ({"azp": "assist-gate"}, "module_not_confirmed"),
])
def test_only_a_service_token_of_a_listed_account_is_answered(stack, claims, code):
    status, body, _ = _ask(stack, **claims)
    assert (status, body) == (403, {"error": code})
    assert not stack.realm.calls
    assert _rows(stack)[0]["result"] == "denied"


def test_a_token_for_another_audience_is_refused(stack):
    assert _ask(stack, aud="account")[0] == 401
    assert _ask(stack, aud=["papaia-people", "account"])[0] == 401


@pytest.mark.parametrize("content", [None, "no json", '{"format": "other", "accounts": {}}',
                                     '{"format": "papaia.people-members-allowlist/1"}',
                                     '{"format": "papaia.people-members-allowlist/1", '
                                     '"accounts": {"a": {"module": "flow", "roles": []}}}'])
def test_without_a_readable_member_list_nobody_is_answered(stack, content):
    if content is None:
        stack.members.unlink()
    else:
        stack.members.write_text(content, encoding="utf-8")
    status, body, _ = _ask(stack)
    assert (status, body) == (503, {"error": "member_list_unavailable"})


def test_a_revoke_holds_with_the_next_request(stack):
    assert _ask(stack)[0] == 200
    _member_list(stack.members, {})
    assert _ask(stack)[1] == {"error": "module_not_confirmed"}


def test_the_route_takes_no_parameter(stack):
    assert _ask(stack, "role=flow-member")[1] == {"error": "invalid_query"}


def test_the_lookup_route_stays_closed_to_a_member_account(stack):
    token = stack.signer.token(azp=ACCOUNT, sid=None)
    status, _, _ = stack.lookup.handle(f"Bearer {token}", "q=Anna+Albers&role=assist-member", None)
    assert status == 403


@pytest.mark.parametrize("fail_on", ["/users", "/composite", "/groups"])
def test_a_failing_directory_request_is_an_error_and_never_a_shorter_list(stack, fail_on):
    stack.realm.fail_on = fail_on
    status, body, _ = _ask(stack)
    assert (status, body) == (502, {"error": "directory_unavailable"})
    assert _rows(stack)[0]["result"] == "error"


@pytest.mark.parametrize("change", ["deleted", "created"])
def test_accounts_that_change_while_the_list_is_read_discard_it(stack, change):
    users = stack.realm.users
    stack.realm.before_second_listing = (
        (lambda: users.pop(0)) if change == "deleted"
        else (lambda: users.append(_person("00000000-0000-4000-8000-000000000001", "N", "Ew",
                                           "new@example.test", set())))
    )
    status, body, headers = _ask(stack)
    assert (status, body) == (503, {"error": "directory_changed"})
    assert headers["Retry-After"] == "30"


def test_a_realm_beyond_the_bound_is_an_error(stack, monkeypatch):
    monkeypatch.setattr(pp, "MAX_ACCOUNTS", 100)
    stack.realm.users += [
        _person(f"00000000-0000-4000-8000-{i:012d}", "M", f"No{i}", f"m{i}@example.test", set())
        for i in range(150)
    ]
    assert _ask(stack)[1] == {"error": "too_many_accounts"}


def test_without_a_readable_group_list_the_answer_is_an_error(stack):
    stack.groups_file.unlink()
    assert _ask(stack)[1] == {"error": "group_list_unavailable"}


def test_an_account_is_rate_limited(stack):
    for _ in range(pp.MEMBERS_PER_CLIENT):
        assert _ask(stack)[0] == 200
    status, body, headers = _ask(stack)
    assert (status, body) == (429, {"error": "rate_limited"}) and int(headers["Retry-After"]) > 0


# ─────────────────────────────────────────────────────────────────────────
# the realm sync
# ─────────────────────────────────────────────────────────────────────────


def _declaring(*audiences: str, fields: tuple[str, ...] | None = rs.MEMBER_FIELDS) -> rs.Module:
    module = _flow(service_accounts=[{
        "id": ACCOUNT, "purpose": {"en": "Notifications"}, "owner_sub": "anna",
        "deputy_sub": "dora", "audiences": list(audiences or ("papaia-people",)),
        "effects": ["read"], "credential": "private_key_jwt",
    }])
    module.module_members = None if fields is None else {"fields": list(fields)}
    return module


def _granted(*fields: str) -> dict:
    return {("papaia-flow", ACCOUNT): frozenset(fields or rs.MEMBER_FIELDS)}


def _plan(module: rs.Module, *, confirmed: bool, profile: bool = True) -> rs.Plan:
    return rs.build_plan(
        REGISTER, [module], [],
        core_audiences=frozenset({"papaia-people"}) if profile else frozenset(),
        members_confirmed=_granted() if confirmed else {},
    )


CC_POLICY = f"{rs.PERSON_POLICY_PREFIX}papaia-people-client-credentials"


def test_an_unconfirmed_account_waits_without_the_scope():
    plan = _plan(_declaring(), confirmed=False)
    account = plan.clients[ACCOUNT]
    assert account.optional_scopes == set()
    assert account.record[rs.MEMBERS_ATTRIBUTE] == "false"
    assert plan.people_members == {}
    assert any("addon members allow papaia-flow" in note for note in plan.notes)


@pytest.mark.parametrize("confirmed, conditions", [
    (False, ["grant-type", "client-scopes"]),
    (True, ["grant-type", "client-scopes", "client-attributes"]),
])
def test_the_refusal_of_client_credentials_stays_beside_a_paired_gateway(confirmed, conditions):
    plan = rs.build_plan(
        REGISTER, [_declaring(), _assist()], _gate_pairing(("assist-gate", "papaia-people", ["x"])),
        core_audiences=frozenset({"papaia-people"}),
        members_confirmed=_granted() if confirmed else {},
    )
    assert [c["condition"] for c in plan.policies[CC_POLICY]["conditions"]] == conditions
    assert plan.clients["assist-gate"].record == {}


def test_a_confirmed_account_gets_the_scope_and_alone_the_exception():
    plan = _plan(_declaring(), confirmed=True)
    account = plan.clients[ACCOUNT]
    assert account.optional_scopes == {"aud-papaia-people"}
    assert account.record[rs.MEMBERS_ATTRIBUTE] == "true"
    entry = plan.people_members[ACCOUNT]
    assert entry["module"] == "papaia-flow"
    assert entry["roles"] and all(r.startswith("flow-") for r in entry["roles"])
    excluded = plan.policies[CC_POLICY]["conditions"][-1]
    assert excluded["condition"] == "client-attributes"
    assert excluded["configuration"]["is-negative-logic"] is True
    assert json.loads(excluded["configuration"]["attributes"]) == [
        {"key": rs.MEMBERS_ATTRIBUTE, "value": "true"}]
    # the exchange rule of the audience stays as it was
    exchange = plan.policies[f"{rs.PERSON_POLICY_PREFIX}papaia-people-exchange"]
    assert [c["condition"] for c in exchange["conditions"]] == ["grant-type", "client-scopes"]


def test_a_confirmation_of_another_account_or_module_counts_for_nothing():
    plan = rs.build_plan(
        REGISTER, [_declaring()], [], core_audiences=frozenset({"papaia-people"}),
        members_confirmed={("papaia-flow", "svc-flow-events"): frozenset(rs.MEMBER_FIELDS),
                           ("other", ACCOUNT): frozenset(rs.MEMBER_FIELDS)},
    )
    assert plan.people_members == {} and plan.clients[ACCOUNT].optional_scopes == set()


@pytest.mark.parametrize("declared, confirmed, served", [
    (("mail",), ("mail",), ["mail"]),
    (("mail",), ("mail", "groups"), ["mail"]),
    (None, ("mail",), []),
    (("mail", "groups"), ("mail",), None),  # a field the operator never saw: waits
])
def test_the_list_carries_the_declared_fields_only_once_confirmed(declared, confirmed, served):
    plan = rs.build_plan(
        REGISTER, [_declaring(fields=declared)], [],
        core_audiences=frozenset({"papaia-people"}), members_confirmed=_granted(*confirmed),
    )
    entry = plan.people_members.get(ACCOUNT)
    assert (entry and entry["fields"]) == served
    assert bool(plan.clients[ACCOUNT].optional_scopes) == (served is not None)


@pytest.mark.parametrize("declared", [
    ["mail"], {"fields": "mail"}, {"fields": ["mail", "mail"]}, {"fields": ["phone"]},
    {"fields": [], "account": ACCOUNT}, {},
])
def test_a_malformed_field_declaration_stops_the_sync(declared):
    module = _declaring()
    module.module_members = declared
    with pytest.raises(rs.RealmSyncError, match="module_members"):
        _plan(module, confirmed=True)


def test_without_the_profile_nothing_is_assigned_or_listed():
    plan = _plan(_declaring(), confirmed=True, profile=False)
    assert plan.people_members == {} and plan.clients[ACCOUNT].optional_scopes == set()


def test_the_reconcile_assigns_the_scope_and_takes_it_away_again(tmp_path):
    fake, keys = FakeRealm(), _keys(tmp_path)
    rs.reconcile(fake.call, _plan(_declaring(), confirmed=True), apply=True, keys=keys,
                 master=fake.call)
    scope = fake.scope_by_name("aud-papaia-people")
    assert scope["id"] in fake.by_client_id(ACCOUNT)["_optional"]
    rs.reconcile(fake.call, _plan(_declaring(), confirmed=False), apply=True, keys=keys,
                 master=fake.call)
    client = fake.by_client_id(ACCOUNT)
    assert scope["id"] not in client["_optional"]
    assert client["attributes"][rs.MEMBERS_ATTRIBUTE] == "false"


# ─────────────────────────────────────────────────────────────────────────
# the confirmation and the list
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture
def config(tmp_path, monkeypatch) -> Path:
    config = tmp_path / "config"
    config.mkdir(mode=0o700)
    monkeypatch.setattr(rs, "load_modules",
                        lambda *a, **k: [_named(_declaring(), "papaia-flow")])
    return config


def _named(module: rs.Module, name: str) -> rs.Module:
    module.name = name
    return module


def _list(config: Path) -> dict:
    return json.loads((config / pm.LIST_DIR / pm.LIST_FILE).read_text(encoding="utf-8"))


def _audit_rows(config: Path) -> list[dict]:
    path = rs.audit_path(config)
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@posix
def test_allow_names_the_shown_account_and_revoke_takes_it_out_at_once(config):
    with pytest.raises(pm.MembersError, match=ACCOUNT):
        pm.allow(config, REPO, "papaia-flow", person="host:anna", approve="papaia-flow")
    assert pm.load(config) == []

    assert pm.allow(config, REPO, "papaia-flow", person="host:anna", approve=ACCOUNT)
    assert not pm.allow(config, REPO, "papaia-flow", person="host:anna", approve=ACCOUNT)
    path = config / "security" / pm.FILE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert pm.confirmed(config) == _granted()
    assert [r["state"] for r in pm.listing(config, REPO)] == ["confirmed"]

    pm.render(config, {"people"})
    assert _list(config)["accounts"] == {}
    pm.sync_allowlist(_plan(_declaring(), confirmed=True), config, apply=True)
    assert set(_list(config)["accounts"]) == {ACCOUNT}
    assert pp.MemberClients(config / pm.LIST_DIR / pm.LIST_FILE).of(ACCOUNT)[0] == "papaia-flow"
    assert pm.sync_allowlist(_plan(_declaring(), confirmed=True), config, apply=False) == []

    pm.revoke(config, "papaia-flow", person="host:anna")
    assert _list(config)["accounts"] == {} and pm.confirmed(config) == {}
    assert [r["state"] for r in pm.listing(config, REPO)] == ["waiting"]
    events = [r for r in _audit_rows(config) if r.get("event") == pa.EVENT]
    assert len(events) >= 2
    with pytest.raises(pm.MembersError, match="not confirmed"):
        pm.revoke(config, "papaia-flow", person="host:anna")


@posix
def test_a_field_added_later_needs_a_new_confirmation(config, monkeypatch):
    def declare(*fields):
        monkeypatch.setattr(rs, "load_modules", lambda *a, **k: [
            _named(_declaring(fields=fields), "papaia-flow")])

    declare("mail")
    assert pm.allow(config, REPO, "papaia-flow", person="host:anna", approve=ACCOUNT)
    assert pm.confirmed(config) == _granted("mail")

    declare("mail", "groups")
    assert [r["state"] for r in pm.listing(config, REPO)] == ["waiting"]
    assert pm.allow(config, REPO, "papaia-flow", person="host:anna", approve=ACCOUNT)
    assert pm.confirmed(config) == _granted("mail", "groups")
    assert [r["state"] for r in pm.listing(config, REPO)] == ["confirmed"]


@posix
def test_the_operator_is_shown_what_the_module_receives(config, monkeypatch, capsys):
    monkeypatch.setattr(rs, "load_modules", lambda *a, **k: [
        _named(_declaring(fields=("mail",)), "papaia-flow")])
    args = argparse.Namespace(config_dir=str(config), repo_root=str(REPO), name="papaia-flow",
                              account_only=False)
    assert pm.cmd_show(args) == 0
    shown = capsys.readouterr().out
    assert "mail address" in shown and "display name" not in shown


@posix
def test_an_uninstall_forgets_the_confirmation(config):
    assert not pm.forget(config, "papaia-flow")
    assert not (config / "security").exists()

    pm.allow(config, REPO, "papaia-flow", person="host:anna", approve=ACCOUNT)
    pm.sync_allowlist(_plan(_declaring(), confirmed=True), config, apply=True)
    assert not pm.forget(config, "another")

    assert pm.forget(config, "papaia-flow")
    assert pm.load(config) == [] and _list(config)["accounts"] == {}


def test_an_older_target_core_names_the_generation_the_audience_needs():
    account = {"id": ACCOUNT, "audiences": ["papaia-people"]}
    manifest = {"exposes": [{"audience": "papaia-flow", "service_accounts": [account]}]}
    assert ("a service account with the audience papaia-people", 28) in (
        compat.manifest_generation_features(manifest)
    )
    account["audiences"] = ["mcp-flow"]
    assert [g for _, g in compat.manifest_generation_features(manifest)] == [7]


def test_an_installed_add_on_declares_its_fields_in_the_manifest(tmp_path):
    addon, config = tmp_path / "papaia-flow", tmp_path / "config"
    addon.mkdir()
    config.mkdir(mode=0o700)
    manifest = {
        "name": "papaia-flow", "version": "0.5.0", "requires": {"addon_api": [28]},
        "module_members": {"fields": ["mail"]}, "exposes": _declaring().exposes,
    }
    (addon / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (config / "deployment.yaml").write_text(yaml.safe_dump(
        {"addons": [{"name": "papaia-flow", "path": str(addon), "active": True}]}
    ), encoding="utf-8")

    (account,) = pm.declared(config, REPO)["papaia-flow"]
    assert (account.id, account.person_fields) == (ACCOUNT, ("mail",))
    # the gate takes the key with a core of generation 28 and refuses an older one
    assert ("module_members", 28) in compat.manifest_generation_features(manifest)
    del manifest["exposes"]  # the gate reads a full catalog entry, not this realm fixture
    for current, fits in ((28, True), (27, False)):
        result = compat.evaluate_addon(
            "papaia-flow", manifest, compat.CoreTarget(addon_api=(1, current)))
        assert (result.status == compat.STATUS_OK) is fits, result


@posix
def test_addon_uninstall_removes_the_confirmation(tmp_path):
    inst = chat._installation(tmp_path)
    chat._install(inst, chat._probe(tmp_path, writes=False))
    path = inst.config / "security" / pm.FILE
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(f"format: {pm.FORMAT}\nmodules:\n- {{module: probe, account: {ACCOUNT}, "
                    "fields: [], confirmed_by: 'host:anna'}\n", encoding="utf-8")
    path.chmod(0o600)
    args = argparse.Namespace(config_dir=str(inst.config), repo_root=str(inst.repo),
                              name="probe", purge_data=False, force=False)

    assert cli_addon.cmd_addon_uninstall(args) == 0

    assert pm.load(inst.config) == []


@posix
def test_a_module_without_the_declaration_cannot_be_confirmed(config):
    with pytest.raises(pm.MembersError, match="declares no service account"):
        pm.allow(config, REPO, "other", person="host:anna", approve=ACCOUNT)


@posix
def test_a_foreign_or_broken_confirmation_file_is_refused_by_the_sync(config):
    path = config / "security" / pm.FILE
    path.parent.mkdir(mode=0o700)
    path.write_text("format: papaia.people-members/1\nmodules: nope\n", encoding="utf-8")
    with pytest.raises(rs.RealmSyncError):
        pm.confirmed(config)
    path.write_text("format: papaia.people-members/1\nmodules: []\n", encoding="utf-8")
    path.chmod(0o666)
    with pytest.raises(rs.RealmSyncError):
        pm.confirmed(config)


@posix
def test_without_the_profile_nothing_is_rendered(config):
    pm.render(config, {"lifecycle"})
    assert not (config / pm.LIST_DIR).exists()
    assert pm.sync_allowlist(_plan(_declaring(), confirmed=False), config, apply=True) == []
    assert not (config / pm.LIST_DIR).exists()


@posix
@pytest.mark.parametrize("profiles, confirmed, declared, status, says", [
    ("lifecycle", False, True, "warn", "profile 'people' is off"),
    ("people", False, True, "warn", "addon members allow papaia-flow"),
    ("people", True, True, "pass", "confirmed: papaia-flow"),
    ("people", False, False, "skip", "no module"),
])
def test_doctor_names_a_module_that_cannot_list_its_persons(
    config, monkeypatch, profiles, confirmed, declared, status, says
):
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    if not declared:
        monkeypatch.setattr(rs, "load_modules", lambda *a, **k: [])
    if confirmed:
        pm.allow(config, REPO, "papaia-flow", person="host:anna", approve=ACCOUNT)
    ctx = types.SimpleNamespace(configured=True, files_dir=config, repo_root=REPO)
    result = doctor.check_people_members(ctx)
    assert (result.status, says in result.summary) == (status, True), result.summary


# The shell takes the confirmation only with the account named or asked on a terminal.
_SHELL = """set -euo pipefail
DEFAULT_CONFIG_DIR=/tmp
error() { echo "$*" >&2; }
warn() { echo "$*" >&2; }
usage() { :; }
is_tty() { return 1; }
_require_setup_done() { :; }
py_cli() { echo "py $*"; }
source "@ADDON@"
cmd_addon_members "$@"
"""


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash missing")
@pytest.mark.parametrize("args, code, out", [
    (["allow", "flow"], 2, "py addon-members-show --name=flow\n"),
    (["allow", "flow", f"--approve={ACCOUNT}"], 0,
     f"py addon-members-allow --name=flow --approve={ACCOUNT}\n"),
    (["allow", "flow", "-y"], 2, ""),
    (["revoke", "flow"], 0, "py addon-members-revoke --name=flow\n"),
    (["list", "--json"], 0, "py addon-members-list --json\n"),
    (["grant", "flow"], 2, ""),
])
def test_the_command_confirms_only_explicitly(tmp_path, args, code, out):
    script = tmp_path / "members.sh"
    script.write_text(_SHELL.replace("@ADDON@", (REPO / "tools/lib/sh/addon.sh").as_posix()),
                      encoding="utf-8", newline="\n")
    done = subprocess.run([shutil.which("bash"), script.as_posix(), *args], capture_output=True,
                          text=True, check=False)
    assert done.returncode == code, done.stderr
    assert done.stdout.endswith(out) if out else done.stdout == ""

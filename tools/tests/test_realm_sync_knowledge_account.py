"""The one declared account beside persons (Fidonis/papaia#1000): Flow's
`svc-flow-knowledge` reads the knowledge base in workflows and holds the audience of the
search server, which admits persons only, for reads and nothing else."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from papaia_kit.authz import AzpAllowList

from lib import addon_azp
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync import _pairings

REPO = Path(__file__).resolve().parents[2]
REGISTER = rs.load_register()
ACCOUNT = "svc-flow-knowledge"
SEARCH = "mcp-qdrant"
SCOPE = f"aud-{SEARCH}"
POLICY = f"{rs.PERSON_POLICY_PREFIX}{SEARCH}-client-credentials"
# The servers of the core profile `rag` (core_profile_audiences).
RAG = {SEARCH: frozenset({"person"}), "mcp-qdrant-ingest": frozenset({"person"})}
QDRANT_ADDON = rs.Module(
    "qdrant",
    [{"id": "qdrant.collections", "kind": "mcp", "audience": SEARCH, "identity": ["person"]}],
    {},
)


def _flow(
    account: str = ACCOUNT,
    audiences: tuple = (SEARCH,),
    effects: tuple = ("read",),
    roles: tuple = (),
) -> rs.Module:
    declared = {
        "id": account,
        "purpose": {"en": "Read documents of the knowledge base in workflows"},
        "owner_sub": "dora",
        "deputy_sub": "anna",
        "roles": list(roles),
        "audiences": list(audiences),
        "effects": list(effects),
        "credential": "private_key_jwt",
    }
    entry = {
        "id": "flow.runs",
        "kind": "rest",
        "audience": "flow",
        "identity": ["person"],
        "service_accounts": [declared],
    }
    return rs.Module("papaia-flow", [entry], {})


def _plan(*modules: rs.Module, served: dict | None = RAG, pairings: list | None = None) -> rs.Plan:
    return rs.build_plan(REGISTER, list(modules), pairings or [], profile_audiences=served)


def _paired() -> list[rs.Pairing]:
    """Flow's own pairing with the search server: the scope exists, whoever else holds it."""
    return _pairings(("flow-engine", SEARCH, ["r"], "confirmed"))


def _exempted(plan: rs.Plan) -> list[dict]:
    """The client-attribute conditions of the refusal of client_credentials."""
    return [
        c["configuration"]
        for c in plan.policies[POLICY]["conditions"]
        if c["condition"] == "client-attributes"
    ]


def test_the_account_is_registered_by_the_core_until_the_kit_lists_it():
    snapshot = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
    listed = {e["name"] for e in snapshot["entries"] if e["kind"] == "service-account"}
    assert ACCOUNT not in listed, "the kit lists it: drop it from PROFILE_ENTRIES"
    assert REGISTER.service_accounts[ACCOUNT].owner == "papaia-flow"


def test_the_account_holds_the_search_audience_for_reads():
    plan = _plan(_flow())
    spec = plan.clients[ACCOUNT]
    assert spec.optional_scopes == {SCOPE}
    # `profile`: the search server tells a service account from a person by its name.
    assert spec.default_scopes == {"basic", "roles", "service_account", "profile"}
    assert spec.record[rs.READ_ONLY_ATTRIBUTE] == "true"
    assert _exempted(plan) == [
        {
            "attributes": json.dumps([{"key": rs.READ_ONLY_ATTRIBUTE, "value": "true"}]),
            "is-negative-logic": True,
        }
    ]
    # The exchange stays what it is for persons: the account exchanges nothing.
    exchange = plan.policies[f"{rs.PERSON_POLICY_PREFIX}{SEARCH}-exchange"]
    assert not [c for c in exchange["conditions"] if c["condition"] == "client-attributes"]


def test_the_scope_the_account_holds_maps_no_role():
    """The account's user keeps the default roles of the realm, `user` among them: a role
    mapped by the scope would open every grant to that role without a grant to the account."""
    doc = {
        "format": rs.PAIRINGS_FORMAT,
        "pairings": [
            {"client": "flow-engine", "audience": SEARCH, "effects": ["r"],
             "state": "confirmed", "roles": ["user"]}
        ],
    }  # fmt: skip
    pairings = rs.parse_pairings(doc, REGISTER)

    plan = _plan(_flow(), pairings=pairings)

    assert plan.clients[ACCOUNT].optional_scopes == {SCOPE}
    assert SCOPE not in plan.scope_roles
    assert any(f"audience {SEARCH}: the roles user" in note for note in plan.notes)
    # While the account does not hold the audience, the pairing's role is mapped as before.
    open_to_persons = _plan(_flow(audiences=()), pairings=pairings)
    assert open_to_persons.scope_roles.get(SCOPE) == frozenset({"user"})


def test_the_sync_takes_a_mapped_role_off_the_scope_and_gives_it_back_without_flow(tmp_path):
    """Also a role the account does not hold: a scope that maps roles is left out of the token
    of a user who holds none of them, so the account would get no audience."""
    roles = {"qdrant-readers", "user"}
    realm, keys = FakeRealm(), rs.keystore(tmp_path / "config")
    for role in sorted(roles):
        realm.add_realm_role(role)
    paired = rs.parse_pairings(
        {
            "format": rs.PAIRINGS_FORMAT,
            "pairings": [
                {"client": client, "audience": SEARCH, "effects": ["r"], "state": "confirmed",
                 "roles": sorted(roles)}
                for client in ("flow-engine", "papaia-work")
            ],
        },
        REGISTER,
    )  # fmt: skip
    work = rs.Module("papaia-work", [], {})

    def run(plan: rs.Plan, apply: bool = True) -> list[rs.Change]:
        return rs.reconcile(realm.call, plan, apply=apply, keys=keys, master=realm.call)

    def mapped() -> set[str]:
        return set(realm.scope_by_name(SCOPE)["_role_scope"])

    run(_plan(_flow(audiences=()), work, pairings=paired))
    assert mapped() == roles

    held = _plan(_flow(), work, pairings=paired)
    drift = {c.name for c in run(held, apply=False) if c.name.startswith(f"{SCOPE}/")}
    assert drift == {f"{SCOPE}/{role}" for role in roles}
    run(held)
    assert mapped() == set()
    assert SCOPE in realm.scope_names(ACCOUNT, "optional")
    assert run(held, apply=False) == []

    without_flow = _plan(work, pairings=paired)
    run(without_flow)
    assert mapped() == roles
    assert ACCOUNT not in {client["clientId"] for client in realm.clients.values()}
    assert run(without_flow, apply=False) == []


def test_the_server_of_an_add_on_leaves_the_audience_closed_to_the_account():
    # The add-ons' server has no effects per client: it would not limit the account.
    plan = _plan(QDRANT_ADDON, _flow(), served=None, pairings=_paired())
    spec = plan.clients[ACCOUNT]
    assert spec.optional_scopes == set()
    assert spec.default_scopes == {"basic", "roles", "service_account"}
    assert spec.record[rs.READ_ONLY_ATTRIBUTE] == "false"
    assert _exempted(plan) == []
    assert any("core's profile rag serves it" in note for note in plan.notes)
    assert addon_azp._reader(plan, SEARCH) is None


def test_the_account_is_refused_the_audience_with_a_role():
    # A role would bring the grants of that role along, which the search server honours.
    with pytest.raises(rs.RealmSyncError, match=r"effects \[read\] and no role only"):
        _plan(_flow(roles=("work-user",)))


@pytest.mark.parametrize(
    "effects", [("write",), ("read", "write"), ("read", "delete"), ("read", "check")]
)
def test_the_account_is_refused_the_audience_with_any_other_effect(effects):
    refused = r"persons only; .* effects \[read\] and no role only"
    with pytest.raises(rs.RealmSyncError, match=refused):
        _plan(_flow(effects=effects))


@pytest.mark.parametrize(
    "account, audience",
    [("svc-flow-events", SEARCH), (ACCOUNT, "mcp-qdrant-ingest")],
    ids=["another account", "another audience of persons"],
)
def test_no_other_account_and_no_other_audience_of_persons(account, audience):
    with pytest.raises(rs.RealmSyncError, match=f"{audience} accepts persons only$"):
        _plan(_flow(account=account, audiences=(audience,)))


def test_without_the_account_the_audience_stays_closed_to_every_client():
    plan = _plan(_flow(account="svc-flow-events", audiences=()), pairings=_paired())
    assert _exempted(plan) == []
    assert rs.READ_ONLY_ATTRIBUTE not in plan.clients["svc-flow-events"].record


def test_the_account_waits_while_no_search_server_is_installed():
    plan = _plan(_flow(), served=None)
    spec = plan.clients[ACCOUNT]
    assert spec.optional_scopes == set()
    assert spec.record[rs.READ_ONLY_ATTRIBUTE] == "false"
    assert POLICY not in plan.policies


def test_the_realm_holds_the_account_and_withdraws_it_with_the_audience(tmp_path):
    realm, keys = FakeRealm(), rs.keystore(tmp_path / "config")

    def run(plan: rs.Plan, apply: bool = True) -> list[rs.Change]:
        return rs.reconcile(realm.call, plan, apply=apply, keys=keys, master=realm.call)

    open_plan = _plan(_flow(), pairings=_paired())
    run(open_plan)
    assert run(open_plan, apply=False) == []
    assert realm.by_client_id(ACCOUNT)["attributes"][rs.READ_ONLY_ATTRIBUTE] == "true"
    assert SCOPE in realm.scope_names(ACCOUNT, "optional")
    assert "profile" in realm.scope_names(ACCOUNT, "default")
    # Its key lies in security/service-accounts/, from where the add-on mounts it.
    assert keys.key_path(ACCOUNT).is_file()

    closed = _plan(_flow(audiences=()), pairings=_paired())
    run(closed)
    assert run(closed, apply=False) == []
    assert realm.by_client_id(ACCOUNT)["attributes"][rs.READ_ONLY_ATTRIBUTE] == "false"
    assert SCOPE not in realm.scope_names(ACCOUNT, "optional")
    (policy,) = [p for p in realm.policies if p["name"] == POLICY]
    assert not [c for c in policy["conditions"] if c["condition"] == "client-attributes"]


def test_the_search_server_lists_the_account_with_read_and_nothing_else(tmp_path):
    config = tmp_path / "papaia-config"
    config.mkdir()
    (config / ".env").write_text("COMPOSE_PROFILES=rag\n", encoding="utf-8")
    plan = _plan(_flow())

    addon_azp.sync_allowlists(plan, [], config, REPO, apply=True)

    path = addon_azp.allowlist_path(config, SEARCH)
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["audiences"] == {SEARCH: {ACCOUNT: ["read"]}}
    effects = AzpAllowList.from_dict(doc).effects(SEARCH, ACCOUNT)
    assert {e.value for e in effects} == {"read"}
    ingest = addon_azp.allowlist_path(config, "mcp-qdrant-ingest")
    assert json.loads(ingest.read_text(encoding="utf-8"))["audiences"] == {
        "mcp-qdrant-ingest": {}
    }
    # The catalog's `azp` names the clients of pairings, never the account.
    assert ACCOUNT not in addon_azp.released(plan, [], SEARCH)

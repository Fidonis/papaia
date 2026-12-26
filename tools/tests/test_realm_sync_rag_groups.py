"""papaia-ctl realm sync: the person's groups in tokens exchanged for the search server of
the profile `rag` (Fidonis/papaia#992).

The search server checks a person's rights on collections against the grants of the
person's groups and the `acl_groups` of the documents, and reads the groups from the claim
`groups`. Me, the workplace and Flow's engine reach it with tokens they exchange, and none
of them maps groups. So the scope `aud-mcp-qdrant` carries the `groups` mapper of Studio's
scopes (full paths, access token and introspection only); the ingester's scope does not.
"""

from __future__ import annotations

import json

from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync_core_servers import REGISTER, TWO_PERSONS, _pairings, _work

SCOPE, INGEST = "aud-mcp-qdrant", "aud-mcp-qdrant-ingest"
SERVED = {"mcp-qdrant": frozenset({"person"}), "mcp-qdrant-ingest": frozenset({"person"})}


def _plan() -> rs.Plan:
    return rs.build_plan(
        REGISTER,
        [_work()],
        _pairings(
            ("papaia-work", "mcp-qdrant", ["r"], "confirmed", TWO_PERSONS),
            ("papaia-work", "mcp-qdrant-ingest", ["r"], "confirmed", TWO_PERSONS),
        ),
        profile_audiences=SERVED,
    )


def _mappers(realm: FakeRealm, scope: str) -> dict[str, dict]:
    return {m["name"]: m for m in realm.scope_by_name(scope)["protocolMappers"]}


def _run(realm: FakeRealm, plan: rs.Plan, **kw) -> list[rs.Change]:
    return rs.reconcile(realm.call, plan, apply=kw.pop("apply", True), **kw)


def test_the_search_servers_scope_names_the_groups_with_full_paths():
    realm = FakeRealm()
    plan = _plan()
    assert {SCOPE, INGEST} <= set(plan.exchange_scopes)
    _run(realm, plan)
    mappers = _mappers(realm, SCOPE)
    assert set(mappers) == {"audience", "roles", "groups"}
    groups = mappers["groups"]
    assert rs._same_mapper(groups, rs._exchange_groups_mapper())
    assert groups["config"]["claim.name"] == "groups"
    assert groups["config"]["full.path"] == "true"
    assert groups["config"]["access.token.claim"] == "true"
    assert groups["config"]["introspection.token.claim"] == "true"
    assert groups["config"]["id.token.claim"] == "false"
    assert groups["config"]["userinfo.token.claim"] == "false"
    assert not rs._adds_role(groups) and not rs._adds_audience(groups)
    assert _run(realm, plan) == []
    assert _run(realm, plan, apply=False) == []


def test_the_ingesters_scope_and_the_workplace_client_map_no_groups():
    realm = FakeRealm()
    _run(realm, _plan())
    assert set(_mappers(realm, INGEST)) == {"audience", "roles"}
    mappers = realm.by_client_id("papaia-work")["protocolMappers"]
    assert [m["name"] for m in mappers] == [rs.PERSON_ID_CLAIM]


def test_an_existing_installation_gets_the_groups_mapper_and_nothing_else(tmp_path):
    realm = FakeRealm()
    plan = _plan()
    _run(realm, plan)
    scope = realm.scope_by_name(SCOPE)
    scope["protocolMappers"] = [m for m in scope["protocolMappers"] if m["name"] != "groups"]
    expected = [(SCOPE, "mapper groups set (the person's groups)", "exchange_right_changed")]
    check = _run(realm, plan, apply=False)
    assert [(c.name, c.action, c.event) for c in check] == expected
    with rs.AuditLog(tmp_path / "audit.jsonl", "run-1") as audit:
        done = _run(realm, plan, audit=audit)
    assert [(c.name, c.action, c.event) for c in done] == expected
    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert len(rows) == 1
    assert _run(realm, plan, apply=False) == []

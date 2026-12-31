"""papaia-ctl realm sync: the person's groups in tokens exchanged for papaia Studio
(Fidonis/papaia#965) and papaia Flow.

A standard token exchange maps the claims of the exchanging client, and neither `papaia-me`
nor `papaia-work` maps groups. So the scopes `aud-papaia-studio` and
`aud-papaia-studio-builder-mcp` carry the `groups` mapper of the shared person claims, full
paths as `flow-console` names them. Flow lists a task assigned to a group only when the
token names the group, so `aud-flow` and `aud-papaia-flow-use` carry it as well. No other
exchange scope does, but the one of the search server. The level of
qualification arrives as the group `papaia-studio-q<level>`; the attribute `ty_qual` is not
mapped.

The same exchanges run against a real Keycloak in tests/test_realm_sync_studio_groups_live.py.
"""

from __future__ import annotations

import json

import pytest

from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync import REGISTER, _flow, _pairings, _paperless, _plan, _run, _studio
from tests.test_realm_sync_policies import _data

STUDIO, BUILDER = "papaia-studio", "papaia-studio-builder-mcp"
STUDIO_SCOPES = {f"aud-{STUDIO}": STUDIO, f"aud-{BUILDER}": BUILDER}
# The task list (`GET /api/v1/me/tasks`) and the tool `list_tasks` of the chat's surface.
FLOW_SCOPES = {"aud-flow": "flow", "aud-papaia-flow-use": "papaia-flow-use"}
GROUP_SCOPES = {**STUDIO_SCOPES, **FLOW_SCOPES}
# Studio's other audiences: nothing Me or the workplace read there is decided by a group.
OTHER_STUDIO = ("papaia-studio-me", "papaia-studio-assist")
ME, WORK = "papaia-me", "papaia-work"


def _studio_full() -> rs.Module:
    studio = _studio()
    studio.exposes.extend(
        {"id": f"studio.{n}", "kind": kind, "audience": audience, "identity": ["person"]}
        for n, kind, audience in (
            ("api", "rest", STUDIO),
            ("builder", "mcp", BUILDER),
            ("personal", "rest", OTHER_STUDIO[0]),
            ("assistant", "rest", OTHER_STUDIO[1]),
        )
    )
    return studio


def _module(name: str) -> rs.Module:
    return rs.Module(name, [{"id": f"{name}.ui", "kind": "ui", "identity": ["person"]}], {})


def _studio_plan() -> rs.Plan:
    pairings = [
        (ME, STUDIO, ["x"], "confirmed"),
        (WORK, STUDIO, ["x"], "confirmed"),
        (WORK, BUILDER, ["r"], "confirmed"),
        ("flow-console", STUDIO, ["x"], "confirmed"),
        (ME, OTHER_STUDIO[0], ["r"], "confirmed"),
        (ME, OTHER_STUDIO[1], ["r"], "confirmed"),
        (ME, "flow", ["x"], "confirmed"),
        ("assist-gate", "papaia-flow-use", ["x"], "confirmed"),
        (ME, "papaia-flow-me", ["r"], "confirmed"),
        (ME, "papaia-data", ["x"], "confirmed"),
        (WORK, "mcp-paperless", ["r"], "confirmed"),
    ]
    flow = _flow()
    flow.exposes.extend(
        {"id": f"flow.{n}", "kind": kind, "audience": f"papaia-flow-{n}", "identity": ["person"]}
        for n, kind in (("use", "mcp"), ("me", "rest"))
    )
    modules = [flow, _studio_full(), _data(), _paperless(), _module(ME), _module(WORK),
               _module("papaia-assist")]  # fmt: skip
    return _plan(modules, _pairings(*pairings))


def _mappers(realm: FakeRealm, scope: str) -> dict[str, dict]:
    return {m["name"]: m for m in realm.scope_by_name(scope)["protocolMappers"]}


def _person_groups(realm: FakeRealm) -> dict:
    return _mappers(realm, "papaia-person")["groups"]


def _as_previous_core(realm: FakeRealm) -> None:
    """The scopes as a core without the groups mapper left them."""
    for name in GROUP_SCOPES:
        scope = realm.scope_by_name(name)
        scope["protocolMappers"] = [m for m in scope["protocolMappers"] if m["name"] != "groups"]


def _rows(path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_the_audiences_that_get_groups_are_studios_flows_and_the_search_server_of_rag():
    # mcp-qdrant: tests/test_realm_sync_rag_groups.py (Fidonis/papaia#992)
    assert rs.GROUP_AUDIENCES == {*GROUP_SCOPES.values(), "mcp-qdrant"}
    assert {REGISTER.audience(a).owner for a in STUDIO_SCOPES.values()} == {"papaia-studio"}
    assert {REGISTER.audience(a).owner for a in FLOW_SCOPES.values()} == {"papaia-flow"}


def test_the_exchange_scopes_name_the_groups_as_flows_console_does():
    plan = _studio_plan()
    realm = FakeRealm()
    _run(realm, plan)
    for name, audience in GROUP_SCOPES.items():
        mappers = _mappers(realm, name)
        assert set(mappers) == {"audience", "roles", "groups"}
        assert mappers["audience"]["config"]["included.client.audience"] == audience
        groups = mappers["groups"]
        console = _person_groups(realm)
        assert groups["protocolMapper"] == console["protocolMapper"]
        assert groups["protocolMapper"] == "oidc-group-membership-mapper"
        # the mapper of flow-console in all but two switches: the ID token and userinfo are
        # the asking client's own and get no group from an exchange scope
        assert groups["config"] == dict(
            console["config"],
            **{"id.token.claim": "false", "userinfo.token.claim": "false"},
        )
        assert console["config"]["id.token.claim"] == "true"
        assert groups["config"]["claim.name"] == "groups"
        assert groups["config"]["full.path"] == "true"
        assert groups["config"]["access.token.claim"] == "true"
        assert groups["config"]["introspection.token.claim"] == "true"
        # a claim about the person, neither a role nor an audience
        assert not rs._adds_role(groups) and not rs._adds_audience(groups)
    assert f"aud-{STUDIO}" in realm.scope_names(ME, "optional")
    assert set(STUDIO_SCOPES) <= realm.scope_names(WORK, "optional")
    assert _run(realm, plan) == []
    assert _run(realm, plan, apply=False) == []


def test_no_other_exchange_scope_and_no_client_of_me_or_work_maps_groups():
    plan = _studio_plan()
    realm = FakeRealm()
    _run(realm, plan)
    other = set(plan.exchange_scopes) - set(GROUP_SCOPES)
    assert {"aud-papaia-flow-me", "aud-papaia-data", "aud-mcp-paperless"} <= other
    assert {f"aud-{a}" for a in OTHER_STUDIO} <= other
    for name in other:
        assert set(_mappers(realm, name)) == {"audience", "roles"}, name
    for client_id in (ME, WORK):
        mappers = realm.by_client_id(client_id)["protocolMappers"]
        assert [m["name"] for m in mappers] == [rs.PERSON_ID_CLAIM]
        assert realm.scope_names(client_id, "default") == set(rs.DEFAULT_SCOPES)


def test_an_existing_installation_gets_the_groups_mapper_and_nothing_else(tmp_path):
    plan = _studio_plan()
    realm = FakeRealm()
    _run(realm, plan)
    _as_previous_core(realm)
    expected = [
        (name, "mapper groups set (the person's groups)", "exchange_right_changed")
        for name in sorted(GROUP_SCOPES)
    ]
    check = _run(realm, plan, apply=False)
    assert sorted((c.name, c.action, c.event) for c in check) == expected
    with rs.AuditLog(tmp_path / "audit.jsonl", "run-1") as audit:
        done = _run(realm, plan, audit=audit)
    assert sorted((c.name, c.action, c.event) for c in done) == expected
    assert len(_rows(tmp_path / "audit.jsonl")) == len(expected)
    assert _run(realm, plan, apply=False) == []


@pytest.mark.parametrize("client_id", [ME, WORK])
def test_a_groups_mapper_an_operator_put_on_the_client_stays(client_id):
    plan = _studio_plan()
    realm = FakeRealm()
    _run(realm, plan)
    client = realm.by_client_id(client_id)
    own = {
        "name": "site-groups",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-group-membership-mapper",
        "config": {"claim.name": "groups", "full.path": "false", "access.token.claim": "true"},
    }
    realm.call("POST", f"/clients/{client['id']}/protocol-mappers/models", own)
    assert _run(realm, plan) == []
    assert "site-groups" in {m["name"] for m in realm.by_client_id(client_id)["protocolMappers"]}


def test_a_hand_made_mapper_on_a_studio_scope_stays_only_as_the_core_writes_it():
    plan = _studio_plan()
    realm = FakeRealm()
    _run(realm, plan)
    # the same mapper, added by hand before the core had it: nothing to do
    assert _run(realm, plan) == []
    # names instead of full paths is not the form the core documents
    _mappers(realm, f"aud-{STUDIO}")["groups"]["config"]["full.path"] = "false"
    changes = _run(realm, plan)
    assert sorted(c.action for c in changes) == [
        "mapper groups removed",
        "mapper groups set (the person's groups)",
    ]
    assert _mappers(realm, f"aud-{STUDIO}")["groups"]["config"]["full.path"] == "true"
    assert _run(realm, plan, apply=False) == []

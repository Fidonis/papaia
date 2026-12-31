"""papaia-ctl realm sync: every token of a person names the person by `person_id`.

Modules name the person of a token by the claim `person_id`, the Keycloak user id (Flow
answers 403 to a token without it). A standard token exchange maps the claims of the
exchanging client, not those of the subject token, so a token exchanged for a module
audience carries `person_id` only if the client that exchanges maps it:

- every managed client that issues tokens for persons (sign-in, public and exchange-only
  clients) carries one client mapper `person_id` (user property `id`, access token and
  introspection only); Flow's console gets the claim from `papaia-person`;
- bearer-only clients and declared service accounts never carry a mapper that writes the
  claim: a token with `person_id` and `client_id` is refused as both person and service;
- no further claim and no default scope comes with it;
- an installation synced by an earlier core gets the mapper on the next sync, `--check`
  reports it before, and a changed or misplaced mapper is replaced or removed.

The exchange itself runs against a real Keycloak in tests/test_realm_sync_task_sources_live.py
and tests/test_realm_sync_role_claim_live.py.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lib import keycloak_role_sync
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync import _flow, _pairings, _paperless, _plan, _run, _studio
from tests.test_realm_sync_policies import _data

CLAIM = rs.PERSON_ID_CLAIM
ACCOUNT = {
    "id": "svc-flow-events",
    "purpose": {"en": "Event runs"},
    "owner_sub": "anna",
    "deputy_sub": "dora",
    "audiences": ["mcp-paperless"],
    "effects": ["read"],
    "credential": "private_key_jwt",
}


def _flow_with_me(**extra) -> rs.Module:
    """Flow with its API for Mein Bereich (`papaia-flow-me`)."""
    flow = _flow(**extra)
    flow.exposes.append(
        {"id": "flow.me", "kind": "me", "audience": "papaia-flow-me", "identity": ["person"]}
    )
    return flow


def _paperless_both() -> rs.Module:
    """Paperless's tool server, for persons and for service accounts."""
    paperless = _paperless()
    paperless.exposes[0]["identity"] = ["person", "service"]
    return paperless


def _me() -> rs.Module:
    return rs.Module("papaia-me", [{"id": "me.ui", "kind": "ui", "identity": ["person"]}], {})


def _person_plan(**flow) -> rs.Plan:
    return _plan(
        [_flow_with_me(**flow), _studio(), _data(), _me(), _paperless_both()],
        _pairings(("papaia-me", "papaia-flow-me", ["r"], "confirmed")),
    )


def _issuers(plan: rs.Plan) -> set[str]:
    """The managed clients that issue tokens for persons."""
    return {c for c, s in plan.clients.items() if s.kind not in ("bearer", rs.SERVICE_ACCOUNT)}


def _claim_mappers(realm: FakeRealm, client_id: str) -> list[dict]:
    return [
        m
        for m in realm.by_client_id(client_id).get("protocolMappers") or []
        if CLAIM in (m.get("name"), (m.get("config") or {}).get("claim.name"))
    ]


def test_every_managed_client_that_issues_tokens_for_persons_maps_person_id():
    plan = _person_plan()
    issuers = _issuers(plan)
    # the client of the issue and one of every kind that issues person tokens
    assert {"papaia-me", "flow-engine", "flow-cli", "papaia-studio-gateway", "papaia-data"} <= (
        issuers
    )
    realm = FakeRealm()
    _run(realm, plan)
    for client_id in issuers - rs.PERSON_SCOPE_CLIENTS:
        (mapper,) = _claim_mappers(realm, client_id)
        assert mapper["protocolMapper"] == "oidc-usermodel-property-mapper", client_id
        assert mapper["config"] == rs.PERSON_ID_MAPPER["config"], client_id
        # the person id only: Keycloak's default scopes stay as they were
        assert realm.scope_names(client_id, "default") == set(rs.DEFAULT_SCOPES), client_id
    assert _run(realm, plan, apply=False) == []
    assert _run(realm, plan) == []


TEMPLATE = (Path(__file__).resolve().parents[2]
            / "src/infra/keycloak/realm-import/papaia-realm.json.template")


def test_of_the_realm_template_only_the_chat_maps_the_same_person_id():
    """The chat sends its own token to Flow's tool server (Fidonis/papaia#1075)."""
    clients = json.loads(TEMPLATE.read_text(encoding="utf-8"))["clients"]
    found = {
        client["clientId"]: mapper
        for client in clients
        for mapper in client.get("protocolMappers") or []
        if CLAIM in (mapper["name"], mapper["config"].get("claim.name"))
    }
    assert set(found) == {"librechat"}
    mapper = found["librechat"]
    assert {k: mapper[k] for k in rs.PERSON_ID_MAPPER} == rs.PERSON_ID_MAPPER
    # A service account of the chat would be both person and service in one token.
    (chat,) = [c for c in clients if c["clientId"] == "librechat"]
    assert chat["serviceAccountsEnabled"] is False


def test_an_installed_chat_gets_the_mapper_once_and_keeps_the_others(monkeypatch):
    clients = json.loads(TEMPLATE.read_text(encoding="utf-8"))["clients"]
    (chat,) = [c for c in clients if c["clientId"] == "librechat"]
    live = [m for m in chat["protocolMappers"] if m["name"] != CLAIM]
    before = [dict(m) for m in live]

    def api(base_url, ctx, token, method, path, body=None):
        if path.startswith("/clients?"):
            return [{"id": "1"}]
        if method == "POST":
            live.append(body)
            return None
        return live

    monkeypatch.setattr(keycloak_role_sync, "_api", api)
    realm = {"clients": [chat]}
    assert keycloak_role_sync._sync_protocol_mappers("", None, "t", realm) == 1
    assert live[:-1] == before and live[-1]["name"] == CLAIM
    assert keycloak_role_sync._sync_protocol_mappers("", None, "t", realm) == 0


def test_the_mapper_names_the_user_id_in_the_access_token_only():
    config = rs.PERSON_ID_MAPPER["config"]
    assert config["user.attribute"] == "id"
    assert config["claim.name"] == "person_id"
    assert config["jsonType.label"] == "String"
    assert config["access.token.claim"] == "true"
    assert config["introspection.token.claim"] == "true"
    assert config["id.token.claim"] == "false"
    assert config["userinfo.token.claim"] == "false"


def test_flow_console_gets_person_id_from_the_shared_person_scope_only():
    plan = _person_plan()
    realm = FakeRealm()
    _run(realm, plan)
    assert "flow-console" in plan.clients
    assert not plan.clients["flow-console"].person_id
    assert _claim_mappers(realm, "flow-console") == []
    scope = realm.scope_by_name(rs.PERSON_SCOPE)
    assert "person_id" in {m["name"] for m in scope["protocolMappers"]}


def test_the_exchanging_client_of_mein_bereich_maps_person_id():
    """papaia-me exchanges a person's token for papaia-flow-me: the exchanged token's
    claims come from papaia-me, so papaia-me maps `person_id`."""
    realm = FakeRealm()
    _run(realm, _person_plan())
    assert len(_claim_mappers(realm, "papaia-me")) == 1
    assert realm.scope_names("papaia-me", "optional") == {"aud-papaia-flow-me"}
    # The audience scope adds the audience and, where the realm sync maps the roles of
    # the exchanged token into it (Fidonis/papaia#710), the realm roles; never person_id.
    mappers = {m["name"]: m for m in realm.scope_by_name("aud-papaia-flow-me")["protocolMappers"]}
    assert mappers["audience"]["protocolMapper"] == "oidc-audience-mapper"
    assert set(mappers) <= {"audience", "roles"}
    if "roles" in mappers:
        assert mappers["roles"]["protocolMapper"] == "oidc-usermodel-realm-role-mapper"


def test_bearer_clients_never_map_person_id_and_no_managed_client_has_a_service_account():
    plan = _person_plan()
    realm = FakeRealm()
    _run(realm, plan)
    bearer = [c for c, s in plan.clients.items() if s.kind == "bearer"]
    assert {"papaia-flow-me", "mcp-paperless"} <= set(bearer)
    for client_id in bearer:
        assert not plan.clients[client_id].person_id
        assert _claim_mappers(realm, client_id) == [], client_id
    for client_id in plan.clients:
        assert realm.by_client_id(client_id)["serviceAccountsEnabled"] is False, client_id


def test_a_declared_service_account_never_maps_person_id():
    """The mapper would name the account's own user. The sync writes exactly the planned
    mappers (the realm side of accounts is pinned in tests/golden/realm-sync.json)."""
    plan = _person_plan(service_accounts=[ACCOUNT])
    accounts = [c for c, s in plan.clients.items() if s.service_account]
    assert accounts == ["svc-flow-events"]
    assert not plan.clients["svc-flow-events"].person_id
    assert plan.clients["flow-engine"].person_id


def test_an_installation_of_an_earlier_core_gets_the_mapper_on_the_next_sync(tmp_path):
    plan = _person_plan()
    realm = FakeRealm()
    _run(realm, plan)
    # the state an earlier core left: no client maps person_id
    for client_id in _issuers(plan):
        client = realm.by_client_id(client_id)
        client["protocolMappers"] = [
            m for m in client.get("protocolMappers") or [] if m["name"] != CLAIM
        ]
    written = len(realm.writes)
    drift = _run(realm, plan, apply=False)
    assert len(realm.writes) == written  # --check writes nothing
    assert {(c.kind, c.name) for c in drift} == {
        ("client", c) for c in _issuers(plan) - rs.PERSON_SCOPE_CLIENTS
    }
    assert {c.action for c in drift} == {"mapper person_id added (the person in its tokens)"}
    with rs.AuditLog(tmp_path / "audit.jsonl", "run-1") as audit:
        _run(realm, plan, audit=audit)
    assert len((tmp_path / "audit.jsonl").read_text().splitlines()) == len(drift)
    assert _run(realm, plan, apply=False) == []


@pytest.mark.parametrize(
    "change",
    [
        {"config": dict(rs.PERSON_ID_MAPPER["config"], **{"id.token.claim": "true"})},
        {"protocolMapper": "oidc-usermodel-attribute-mapper"},
    ],
)
def test_a_changed_mapper_is_reported_and_replaced(change):
    plan = _person_plan()
    realm = FakeRealm()
    _run(realm, plan)
    (mapper,) = _claim_mappers(realm, "papaia-me")
    mapper.update(change)
    drift = _run(realm, plan, apply=False)
    assert [(c.name, c.action) for c in drift] == [
        ("papaia-me", "mapper person_id removed (differs from the person id mapper)"),
        ("papaia-me", "mapper person_id added (the person in its tokens)"),
    ]
    _run(realm, plan)
    (mapper,) = _claim_mappers(realm, "papaia-me")
    assert mapper["config"] == rs.PERSON_ID_MAPPER["config"]
    assert _run(realm, plan, apply=False) == []


def test_a_person_id_mapper_on_a_bearer_client_is_removed():
    plan = _person_plan()
    realm = FakeRealm()
    _run(realm, plan)
    bearer = realm.by_client_id("papaia-flow-me")
    realm.call(
        "POST",
        f"/clients/{bearer['id']}/protocol-mappers/models",
        {**rs.PERSON_ID_MAPPER, "name": "who"},
    )
    drift = _run(realm, plan, apply=False)
    assert [(c.name, c.action) for c in drift] == [
        ("papaia-flow-me", "mapper who removed (the client issues no token for persons)")
    ]
    _run(realm, plan)
    assert _claim_mappers(realm, "papaia-flow-me") == []
    assert _run(realm, plan, apply=False) == []


@pytest.mark.parametrize("kind", ["script-person.js", "oidc-audience-mapper"])
@pytest.mark.parametrize("client_id", ["papaia-me", "papaia-flow-me"])
def test_a_mapper_removed_for_another_reason_is_removed_once(kind, client_id):
    """A mapper named `person_id` that adds a role or an audience is removed for that; the
    check of the person id does not remove it a second time (Keycloak answers 404)."""
    plan = _person_plan()
    realm = FakeRealm()
    _run(realm, plan)
    client = realm.by_client_id(client_id)
    client["protocolMappers"] = [m for m in client["protocolMappers"] if m["name"] != CLAIM]
    config = {"claim.name": CLAIM, "included.custom.audience": "papaia-data"}
    realm.call(
        "POST",
        f"/clients/{client['id']}/protocol-mappers/models",
        {"name": CLAIM, "protocolMapper": kind, "config": config},
    )
    _run(realm, plan)
    assert len(_claim_mappers(realm, client_id)) == (1 if client_id == "papaia-me" else 0)
    assert _run(realm, plan, apply=False) == []

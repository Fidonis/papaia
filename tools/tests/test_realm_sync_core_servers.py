"""The servers of core profiles without a module of their own count as installed in the
realm sync, as they do in the conflict check of `addon install` (Fidonis/papaia#666).

With the profile `rag` on, the core's tool server serves the audience `mcp-qdrant`: the
conflict check refuses the Qdrant add-on next to it, so a confirmed pairing to that audience
must become active as it does with the add-on.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import catalog, deployment
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm

REPO = Path(__file__).resolve().parents[2]
REGISTER = rs.load_register()
TWO_PERSONS = {"requested_by": "host:anna", "confirmed_by": "host:bert"}
WORK_PAIRING = ("papaia-work", "mcp-qdrant", ["r", "w", "d", "x"], "confirmed", TWO_PERSONS)
SCOPE = "aud-mcp-qdrant"


def _config(tmp_path: Path, profiles: str) -> Path:
    config = tmp_path / "papaia-config"
    config.mkdir()
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    return config


def _pairings(*rows) -> list[rs.Pairing]:
    doc = {
        "format": "papaia.pairings/1",
        "pairings": [
            {"client": c, "audience": a, "effects": e, "state": s, **extra}
            for c, a, e, s, extra in rows
        ],
    }
    return rs.parse_pairings(doc, REGISTER)


def _work() -> rs.Module:
    doc = yaml.safe_load((REPO / "src/infra/work/exposes.yaml").read_text(encoding="utf-8"))
    return rs.Module("papaia-work", doc["exposes"], {})


def _plan(served: dict[str, frozenset[str]] | None) -> rs.Plan:
    return rs.build_plan(REGISTER, [_work()], _pairings(WORK_PAIRING), profile_audiences=served)


def test_the_tool_server_of_rag_serves_mcp_qdrant_while_the_profile_is_on(tmp_path):
    config = _config(tmp_path, "litellm,rag,work")
    assert rs.core_profile_audiences(config, REPO, REGISTER) == {
        "mcp-qdrant": frozenset({"person"}), "mcp-qdrant-ingest": frozenset({"person"}),
    }


@pytest.mark.parametrize("profiles", ["litellm,work", "librechat-websearch,connect,work,me", ""])
def test_without_rag_no_core_profile_serves_an_audience(tmp_path, profiles):
    # The web crawler tool server has no registered audience, and the profiles that are
    # modules (connect, work) are planned as modules, not here.
    config = _config(tmp_path, profiles)
    assert rs.core_profile_audiences(config, REPO, REGISTER) == {}


def test_the_conflict_check_and_the_realm_sync_count_the_same_servers(tmp_path):
    # Every registered audience a core profile's entry names is counted by both: the conflict
    # check refuses an add-on that serves it, the realm sync treats it as installed.
    config = _config(tmp_path, ",".join(catalog.CORE_PROFILES))
    served = rs.core_profile_audiences(config, REPO, REGISTER)
    for profile, directory in catalog.CORE_PROFILES.items():
        if profile in rs.CORE_PROFILE_MODULES:
            continue
        doc = yaml.safe_load((REPO / directory / "exposes.yaml").read_text(encoding="utf-8"))
        for entry in doc["exposes"]:
            audience = entry.get("audience")
            assert (audience in served) == (audience in REGISTER.audiences), (profile, audience)


def test_the_qdrant_addon_is_refused_next_to_rag_for_the_audience_the_sync_counts(tmp_path):
    config = _config(tmp_path, "rag,work")
    addon = tmp_path / "qdrant"
    addon.mkdir()
    (addon / "papaia-app.yaml").write_text(
        yaml.safe_dump({
            "name": "qdrant",
            "exposes": [{"id": "qdrant.addon", "kind": "mcp", "audience": "mcp-qdrant",
                         "address": {"service": "qdrant-mcp", "port": 8000}}],
        }),
        encoding="utf-8",
    )
    deployed = {"addons": [{"name": "qdrant", "path": str(addon), "active": True}]}
    assert deployment.active_addons(deployed)
    found = catalog.conflicts(config, REPO, deployed, "qdrant")
    assert any("audience 'mcp-qdrant' is served by core:rag" in f for f in found), found
    assert "mcp-qdrant" in rs.core_profile_audiences(config, REPO, REGISTER)


def test_a_confirmed_pairing_to_the_tool_server_of_rag_is_active():
    plan = _plan({"mcp-qdrant": frozenset({"person"})})
    assert SCOPE in plan.clients["papaia-work"].optional_scopes
    assert plan.exchange_scopes[SCOPE] == "mcp-qdrant"
    assert not any("inactive until both sides are installed" in n for n in plan.notes)
    # The client of the audience stays the realm template's: the sync does not manage it.
    assert "mcp-qdrant" not in plan.clients


def test_without_the_tool_server_the_pairing_stays_inactive():
    plan = _plan(None)
    assert SCOPE not in plan.clients["papaia-work"].optional_scopes
    assert SCOPE not in plan.exchange_scopes
    assert any(
        n == "pairing inactive until both sides are installed: papaia-work -> mcp-qdrant (rwdx)"
        for n in plan.notes
    )


def test_a_waiting_pairing_to_the_tool_server_is_not_assigned():
    plan = rs.build_plan(
        REGISTER,
        [_work()],
        _pairings(("papaia-work", "mcp-qdrant", ["r"], "pending", {"requested_by": "host:anna"})),
        profile_audiences={"mcp-qdrant": frozenset({"person"})},
    )
    assert SCOPE not in plan.exchange_scopes
    assert any("pairing waiting for approval" in n for n in plan.notes)


def test_the_sync_creates_the_exchange_scope_and_its_audience_mapper():
    realm = FakeRealm()
    rs.reconcile(realm.call, _plan({"mcp-qdrant": frozenset({"person"})}), apply=True)
    assert SCOPE in realm.scope_names("papaia-work", "optional")
    scope = next(s for s in realm.scopes.values() if s["name"] == SCOPE)
    mappers = {m["name"]: m for m in scope["protocolMappers"]}
    assert set(mappers) == {"audience", "roles", "groups"}  # groups: Fidonis/papaia#992
    assert mappers["audience"]["config"]["included.client.audience"] == "mcp-qdrant"
    assert rs._same_mapper(mappers["roles"], rs._exchange_roles_mapper())
    assert rs._same_mapper(mappers["groups"], rs._exchange_groups_mapper())
    assert SCOPE not in realm.scope_names("papaia-work", "default")


def test_the_tool_server_of_rag_admits_persons_only_in_the_exchange_policies():
    # As with the add-on: no client_credentials, an exchange only for a person's token.
    plan = _plan({"mcp-qdrant": frozenset({"person"})})
    assert {f"{rs.PERSON_POLICY_PREFIX}mcp-qdrant-client-credentials",
            f"{rs.PERSON_POLICY_PREFIX}mcp-qdrant-exchange"} <= set(plan.policies)


def test_a_core_profile_declaration_that_cannot_be_read_stops_the_sync(tmp_path):
    config = _config(tmp_path, "rag")
    tree = tmp_path / "repo"
    (tree / "src/ai/rag").mkdir(parents=True)
    (tree / "src/ai/rag/exposes.yaml").write_text("exposes: 3\n", encoding="utf-8")
    with pytest.raises(rs.RealmSyncError, match="core profile rag"):
        rs.core_profile_audiences(config, tree, REGISTER)

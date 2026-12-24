"""papaia-manager's service routes for other modules (Fidonis/papaia#881).

The profile `manager` declares `rag.uploads` (`src/manager/exposes.yaml`, a copy of the
manager's `catalog/exposes.yaml`) for the audience `papaia-manager-api`. The catalog lists
it while the profile is on; the core writes the manager's azp allow list to
`security/manager-api/azp-allowlist.json`, which the manager reads through its mount of the
configuration directory: empty before the first realm sync and while no pairing counts, and
with the confirmed, assigned pairings once the naming register lists the audience.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from papaia_kit.authz import AzpAllowList

from lib import addon_azp, gen_override, kit_names
from lib import realm_sync as rs
from tests.test_catalog import NOW, REPO, _install, _services
from tests.test_catalog_azp import FLOW, TWO_PERSONS, _write_pairings

AUDIENCE = "papaia-manager-api"
ENTRY = "rag.uploads"
LIST_REF = "security/manager-api/azp-allowlist.json"
_REAL_LOAD = rs.load_register


@pytest.fixture
def registered(tmp_path, monkeypatch):
    """The naming register as the kit release with Fidonis/papaia-kit#120 gives it: the
    audience and bearer-only client papaia-manager-api with its exchange scope."""
    return _registered_snapshot(tmp_path, monkeypatch)


def _register_without_the_audience() -> dict:
    """The naming register of a kit without Fidonis/papaia-kit#120."""
    data = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
    names = (AUDIENCE, f"aud-{AUDIENCE}")
    data["entries"] = [e for e in data["entries"] if e["name"] not in names]
    scopes = data["exchange_scopes"]["scopes"]
    data["exchange_scopes"]["scopes"] = [s for s in scopes if s["audience"] != AUDIENCE]
    return data


def _use_register(tmp_path, monkeypatch, data: dict) -> Path:
    snapshot = tmp_path / "names_register.json"
    snapshot.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(rs, "load_register", lambda path=snapshot: _REAL_LOAD(path))
    monkeypatch.setattr(kit_names, "_SCOPES", kit_names.load(snapshot))
    return snapshot


def _registered_snapshot(tmp_path, monkeypatch):
    data = _register_without_the_audience()
    data["entries"] += [
        {"name": AUDIENCE, "kind": "audience", "owner": "papaia-manager"},
        {"name": AUDIENCE, "kind": "client", "owner": "papaia-manager"},
        {"name": f"aud-{AUDIENCE}", "kind": "scope", "owner": "papaia-manager"},
    ]
    data["exchange_scopes"]["scopes"].append({"audience": AUDIENCE, "scope": f"aud-{AUDIENCE}"})
    return _use_register(tmp_path, monkeypatch, data)


def _flow(monkeypatch) -> None:
    from tests.test_catalog import _flow_in_the_suite

    _flow_in_the_suite(monkeypatch)


def _list(config_dir: Path) -> dict:
    return json.loads((config_dir / LIST_REF).read_text())


# ── the declaration ──────────────────────────────────────────────────────────


def test_the_core_copy_matches_the_entry_the_manager_declares():
    doc = yaml.safe_load((REPO / "src/manager/exposes.yaml").read_text(encoding="utf-8"))
    (entry,) = doc["exposes"]
    assert entry["id"] == ENTRY and entry["kind"] == "rest"
    assert entry["address"] == {"service": "papaia-manager", "port": 8000, "scheme": "http"}
    assert entry["audience"] == AUDIENCE
    assert entry["identity"] == ["person", "service"]
    (operation,) = entry["operations"]
    assert (operation["name"], operation["version"], operation["effect"]) == (
        "put_document", 1, "write"
    )
    assert operation["path"] == "/api/v1/service/rag/uploads/documents"
    assert operation["data_class_max"] == "confidential"
    assert operation["resource"] == {"type": "collection", "id_field": "collection"}
    compose = yaml.safe_load((REPO / "src/manager/docker-compose.yml").read_text())
    assert "papaia-manager" in compose["services"]


def test_the_catalog_lists_the_entry_while_the_profile_is_on(tmp_path):
    from lib import catalog

    config_dir = _install(tmp_path, "manager", [])
    catalog.render(config_dir, REPO, now=NOW)
    entries = {e["id"]: e for e in _services(config_dir)["services"]}
    assert entries[ENTRY]["audience"] == AUDIENCE
    off = _install(tmp_path / "off", "rag", [])
    catalog.render(off, REPO, now=NOW)
    assert ENTRY not in {e["id"] for e in _services(off)["services"]}


# ── the allow list ───────────────────────────────────────────────────────────


def test_before_the_first_sync_the_list_exists_and_is_empty(tmp_path):
    config_dir = _install(tmp_path, "manager", [])
    assert addon_azp.audiences(config_dir, REPO)[AUDIENCE] == "papaia-manager"
    assert addon_azp.allowlist_path(config_dir, AUDIENCE) == config_dir / LIST_REF
    assert addon_azp.render(config_dir, REPO) is True
    doc = _list(config_dir)
    assert doc == {"version": 1, "audiences": {AUDIENCE: {}}}
    # The manager builds its chain from it and releases nobody.
    assert not AzpAllowList.from_dict(doc).effects(AUDIENCE, "flow-engine")
    # Its own folder, not one under security/addon-azp.
    assert not (config_dir / addon_azp.ALLOWLIST_ROOT / AUDIENCE).exists()


def test_the_list_goes_with_the_profile(tmp_path):
    config_dir = _install(tmp_path, "manager", [])
    addon_azp.render(config_dir, REPO)
    config_dir = _install(tmp_path, "rag", [])
    assert addon_azp.render(config_dir, REPO) is True
    assert not (config_dir / "security/manager-api").exists()
    assert addon_azp.render(config_dir, REPO) is False


def test_without_the_register_entry_the_sync_refuses_a_pairing(tmp_path, monkeypatch):
    # The kit release before Fidonis/papaia-kit#120 does not list the audience: the
    # realm sync refuses a pairing with it, and the render keeps the empty list.
    _flow(monkeypatch)
    _use_register(tmp_path, monkeypatch, _register_without_the_audience())
    config_dir = _install(tmp_path, "manager", [FLOW])
    addon_azp.render(config_dir, REPO)
    _write_pairings(config_dir, ("flow-engine", AUDIENCE, ["w"], "confirmed", TWO_PERSONS))
    tree = {"": {"COMPOSE_PROFILES": "manager"}}
    with pytest.raises(rs.RealmSyncError, match="not a registered audience"):
        rs.installation_plan(tree, config_dir, REPO)
    assert _list(config_dir) == {"version": 1, "audiences": {AUDIENCE: {}}}


def test_without_the_register_entry_the_sync_keeps_the_empty_list(tmp_path, monkeypatch):
    # The realm sync of an installation with the profile `manager` and a kit without the
    # entry: no exchange scope, the list stays empty and the sync goes on.
    _use_register(tmp_path, monkeypatch, _register_without_the_audience())
    config_dir = _install(tmp_path, "manager", [])
    tree = {"": {"COMPOSE_PROFILES": "manager"}}
    plan, pairings = rs.installation_plan(tree, config_dir, REPO)
    assert addon_azp.released(plan, pairings, AUDIENCE) == {}
    addon_azp.sync_allowlists(plan, pairings, config_dir, REPO, apply=True)
    assert _list(config_dir) == {"version": 1, "audiences": {AUDIENCE: {}}}


def test_a_confirmed_pairing_is_released_with_write(tmp_path, monkeypatch, registered):
    _flow(monkeypatch)
    config_dir = _install(tmp_path, "manager", [FLOW])
    _write_pairings(config_dir, ("flow-engine", AUDIENCE, ["w"], "confirmed", TWO_PERSONS))
    tree = {"": {"COMPOSE_PROFILES": "manager"}}
    plan, pairings = rs.installation_plan(tree, config_dir, REPO)
    # The sync keeps the bearer-only client the exchange scope's audience mapper names.
    assert plan.clients[AUDIENCE].kind == "bearer"
    assert f"aud-{AUDIENCE}" in plan.clients["flow-engine"].optional_scopes
    changes = addon_azp.sync_allowlists(plan, pairings, config_dir, REPO, apply=True)
    assert LIST_REF in [c.name for c in changes]
    doc = _list(config_dir)
    assert doc == {"version": 1, "audiences": {AUDIENCE: {"flow-engine": ["write"]}}}
    allowed = AzpAllowList.from_dict(doc).effects(AUDIENCE, "flow-engine")
    assert {e.value for e in allowed} == {"write"}

    # Revoked: the client leaves the list on the next sync.
    _write_pairings(config_dir)
    plan, pairings = rs.installation_plan(tree, config_dir, REPO)
    addon_azp.sync_allowlists(plan, pairings, config_dir, REPO, apply=True)
    assert _list(config_dir)["audiences"][AUDIENCE] == {}


def test_a_pairing_waiting_for_approval_is_not_released(tmp_path, monkeypatch, registered):
    _flow(monkeypatch)
    config_dir = _install(tmp_path, "manager", [FLOW])
    _write_pairings(
        config_dir, ("flow-engine", AUDIENCE, ["w"], "pending", {"requested_by": "host:anna"})
    )
    tree = {"": {"COMPOSE_PROFILES": "manager"}}
    plan, pairings = rs.installation_plan(tree, config_dir, REPO)
    addon_azp.sync_allowlists(plan, pairings, config_dir, REPO, apply=True)
    assert _list(config_dir)["audiences"][AUDIENCE] == {}


# ── the network path ─────────────────────────────────────────────────────────


def test_the_manager_joins_the_network_of_a_paired_add_on(tmp_path, registered):
    from tests.test_pairing_networks import _install_flow, _pair

    config_dir, repo_root = _install_flow(tmp_path, "rag,manager")
    _pair(config_dir, ("flow-engine", AUDIENCE, ["w"], "confirmed", TWO_PERSONS))
    assert gen_override.paired_services(config_dir, repo_root) == {
        "papaia-flow": ["papaia-manager"]
    }
    # Waiting for approval: no network.
    _pair(config_dir, ("flow-engine", AUDIENCE, ["w"], "pending", {"requested_by": "host:anna"}))
    assert gen_override.paired_services(config_dir, repo_root) == {}
    # Without the profile `manager` the manager joins nothing.
    config_dir, repo_root = _install_flow(tmp_path / "off", "rag")
    _pair(config_dir, ("flow-engine", AUDIENCE, ["w"], "confirmed", TWO_PERSONS))
    assert "papaia-manager" not in str(gen_override.paired_services(config_dir, repo_root))

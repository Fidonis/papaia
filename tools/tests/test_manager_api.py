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
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from papaia_kit.authz import AzpAllowList

from lib import addon_azp, compat, gen_override, images, kit_names, pki, status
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
    # TLS: a caller sends a person's token only over it (Fidonis/papaia#952).
    assert entry["address"] == {"service": "manager-tls", "port": 8443, "scheme": "https"}
    assert entry["audience"] == AUDIENCE
    assert entry["identity"] == ["person", "service"]
    (operation,) = entry["operations"]
    assert (operation["name"], operation["version"], operation["effect"]) == (
        "put_document", 1, "write"
    )
    assert operation["path"] == "/api/v1/service/rag/uploads/documents"
    assert operation["data_class_max"] == "confidential"
    assert operation["resource"] == {"type": "collection", "id_field": "collection"}
    compose = yaml.safe_load((REPO / "src/manager/docker-compose.yml").read_text("utf-8"))
    assert entry["address"]["service"] in compose["services"]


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


def test_the_managers_bridge_joins_the_network_of_a_paired_add_on(tmp_path, registered):
    from tests.test_pairing_networks import _install_flow, _pair

    config_dir, repo_root = _install_flow(tmp_path, "rag,manager")
    _pair(config_dir, ("flow-engine", AUDIENCE, ["w"], "confirmed", TWO_PERSONS))
    # The bridge alone: the manager itself joins no add-on network any more.
    assert gen_override.paired_services(config_dir, repo_root) == {
        "papaia-flow": ["manager-tls"]
    }
    # Waiting for approval: no network.
    _pair(config_dir, ("flow-engine", AUDIENCE, ["w"], "pending", {"requested_by": "host:anna"}))
    assert gen_override.paired_services(config_dir, repo_root) == {}
    # Without the profile `manager` nothing of the manager joins.
    config_dir, repo_root = _install_flow(tmp_path / "off", "rag")
    _pair(config_dir, ("flow-engine", AUDIENCE, ["w"], "confirmed", TWO_PERSONS))
    assert "papaia-manager" not in str(gen_override.paired_services(config_dir, repo_root))


# ── the TLS bridge (Fidonis/papaia#952) ──────────────────────────────────────

BRIDGE = "manager-tls"
MANAGER_DIR = REPO / "src" / "manager"


def _services_of_the_profile() -> dict:
    return yaml.safe_load((MANAGER_DIR / "docker-compose.yml").read_text("utf-8"))["services"]


def test_the_bridge_is_hardened_and_sits_where_the_manager_sits():
    bridge = _services_of_the_profile()[BRIDGE]
    assert bridge["profiles"] == ["manager"]
    assert bridge["read_only"] is True
    assert bridge["cap_drop"] == ["ALL"]
    assert bridge["security_opt"] == ["no-new-privileges:true"]
    assert bridge["user"] == "${UID:-1000}:${GID:-1000}"
    # The core network only: what reaches the manager there reaches the bridge, and doctor
    # probes the catalog address from it. Add-on networks come with a counted pairing.
    assert bridge["networks"] == ["papaia-net"]
    assert "ports" not in bridge and "environment" not in bridge
    assert bridge["volumes"] == [
        f"./{BRIDGE}/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro",
        f"${{PAPAIA_CONFIG_DIR}}/pki/core/{BRIDGE}:/run/papaia/tls:ro",
    ]
    assert list(bridge["depends_on"]) == ["papaia-manager"]
    # A module reaches the bridge by attaching it to its network; it is not sealed.
    assert BRIDGE not in compat.NEVER_ATTACHABLE


def test_one_service_of_the_core_carries_the_label_the_manager_finds_itself_by():
    # `self_spec()` of the manager filters the running containers by exactly this label and
    # refuses to start a runner when more than one matches.
    found: dict[str, str] = {}
    for path in compat.compose_files(REPO / "src" / "docker-compose.yml"):
        services = yaml.safe_load(path.read_text("utf-8")).get("services") or {}
        for name, body in services.items():
            found[name] = (body.get("labels") or {}).get("de.fidonis.module", "")
    assert [n for n, label in found.items() if label == "papaia-manager"] == ["papaia-manager"]
    # The bridge stays part of the manager's module in every view that groups by the label.
    assert status.module_display_name(found[BRIDGE]) == status.module_display_name(
        found["papaia-manager"]
    )


def test_the_bridge_runs_the_pinned_image_of_the_link_gateway():
    services = images.compose_services(REPO)
    assert services[BRIDGE] == services["link-gateway"]


def test_the_platform_pki_issues_the_bridge_a_certificate_for_its_catalog_name():
    issued = [r for r in pki.core_requests(REPO, {"manager"}) if r.name == BRIDGE]
    assert len(issued) == 1 and issued[0].dns == (BRIDGE,)
    assert BRIDGE not in {r.name for r in pki.core_requests(REPO, {"rag"})}


def test_the_bridge_forwards_to_the_manager_and_reads_nothing():
    text = (MANAGER_DIR / BRIDGE / "haproxy.cfg").read_text(encoding="utf-8")
    assert "    mode tcp" in text
    assert "server papaia-manager papaia-manager:8000 " in text
    assert 'bind :8443 ssl crt "@platform/server"' in text
    assert 'load crt "/run/papaia/tls/tls.crt" key "/run/papaia/tls/tls.key"' in text
    assert "mode http" not in text  # no request is parsed, no header is read or set


@pytest.mark.skipif(
    shutil.which("haproxy") is None or shutil.which("openssl") is None,
    reason="haproxy and openssl are needed",
)
def test_the_configuration_of_the_bridge_is_valid_haproxy(tmp_path):
    key, crt = tmp_path / "tls.key", tmp_path / "tls.crt"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "1",
         "-subj", f"/CN={BRIDGE}", "-addext", f"subjectAltName=DNS:{BRIDGE}"],
        check=True, capture_output=True, timeout=60,
    )
    conf = tmp_path / "haproxy.cfg"
    conf.write_text(
        (MANAGER_DIR / BRIDGE / "haproxy.cfg").read_text(encoding="utf-8")
        .replace("/run/papaia/tls", str(tmp_path)),
        encoding="utf-8",
    )
    done = subprocess.run(
        ["haproxy", "-c", "-f", str(conf)], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr

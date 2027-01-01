"""The connection registry as a source of papaia-egress (lib/connect_network.py, ADR 0055).

The registry has a source of its own, `papaia-connect`, with an empty allow list until the
operator turns on the direct connection of persons to Microsoft 365
(`CONNECT_M365_PERSONS=direct` in `infra/connect/.env`); then it holds exactly
`login.microsoftonline.com:443`. The registry's route out is closed only where nothing the
registry needs goes through it: its image reads the signing keys at an internal address, the
bundled identity provider runs on this host and the master key is not held by an
outside service.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from lib import (
    comm_matrix,
    connect_env,
    connect_network,
    egress,
    gen_override,
    me_connect,
    topology,
)

REPO = Path(__file__).resolve().parents[2]
NET = "papaia-connect-net"
EGRESS_NET = "papaia-papaia-connect-egress"
JWKS = "https://keycloak:8443/realms/papaia/protocol/openid-connect/certs"


def _config(tmp_path: Path, profiles: str = "connect,keycloak", connect_env_values=None,
            **root: str) -> Path:
    config_dir = tmp_path / "cfg"
    (config_dir / "security").mkdir(parents=True)
    (config_dir / "infra" / "connect").mkdir(parents=True)
    values = {"PAPAIA_PROJECT": "papaia", "COMPOSE_PROFILES": profiles,
              "OIDC_JWKS_URL": JWKS, **root}
    (config_dir / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    (config_dir / "infra" / "connect" / ".env").write_text(
        "".join(f"{k}={v}\n" for k, v in (connect_env_values or {}).items()))
    return config_dir


# ── the source ───────────────────────────────────────────────────────────────


def test_no_source_while_the_profile_is_off(tmp_path):
    config_dir = _config(tmp_path, "keycloak")
    assert connect_network.egress_source(config_dir) is None
    assert connect_network.override(config_dir) is None


def test_the_source_has_an_empty_allow_list_without_the_target(tmp_path):
    source = connect_network.egress_source(_config(tmp_path))
    assert source == {"name": "papaia-connect", "alias": "egress-papaia-connect",
                      "allow": [], "internal": []}


@pytest.mark.parametrize("value", ["", "off", "true", "1", "direct-dev", "Direct"])
def test_only_the_direct_setting_names_the_target(tmp_path, value):
    config_dir = _config(tmp_path, connect_env_values={"CONNECT_M365_PERSONS": value})
    assert connect_network.egress_source(config_dir)["allow"] == []


def test_the_direct_setting_allows_exactly_the_token_host(tmp_path):
    config_dir = _config(tmp_path, connect_env_values={"CONNECT_M365_PERSONS": "direct"})
    assert connect_network.egress_source(config_dir)["allow"] == [
        {"host": "login.microsoftonline.com", "ports": [443]}]


def test_the_operator_cannot_widen_the_allow_list_or_open_internal_ranges(tmp_path):
    config_dir = _config(
        tmp_path, connect_env_values={"CONNECT_M365_PERSONS": "direct",
                                      "RAG_INGEST_EGRESS_ALLOW": "files.example.org:443"},
        RAG_INGEST_EGRESS_ALLOW="files.example.org:443")
    (config_dir / egress.INTERNAL_TARGETS_FILE).write_text(
        "- name: lan\n  ranges: [10.20.30.0/24]\n  addons: [papaia-connect]\n")
    source = connect_network.egress_source(config_dir)
    assert source["allow"] == [{"host": "login.microsoftonline.com", "ports": [443]}]
    assert source["internal"] == []


def test_the_rendered_proxy_configuration_lists_the_source_beside_the_protected_hosts(tmp_path):
    config_dir = _config(tmp_path, connect_env_values={"CONNECT_M365_PERSONS": "direct"})
    (config_dir / egress.PROTECTED_HOSTS_FILE).write_text(
        "- name: tenant\n  hosts: [login.microsoftonline.com]\n  ports: [443]\n")
    config = json.loads(egress.render(config_dir, REPO).read_text())
    source = next(s for s in config["sources"] if s["name"] == "papaia-connect")
    assert source["allow"] == [{"host": "login.microsoftonline.com", "ports": [443]}]
    # The protected hosts are the proxy's to refuse first; the list reaches it untouched.
    assert config["protected"][0]["hosts"] == ["login.microsoftonline.com"]


def test_an_add_on_cannot_take_the_name_of_the_source(tmp_path, monkeypatch):
    config_dir = _config(tmp_path)
    monkeypatch.setattr(
        egress, "declarations",
        lambda *_: [{"name": "papaia-connect", "allow": [], "network": "x-papaia-connect-egress"}])
    with pytest.raises(egress.EgressError, match="papaia-connect"):
        egress.render(config_dir, REPO)


# ── the networks ─────────────────────────────────────────────────────────────


def _closed(tmp_path: Path, **kw):
    config_dir = _config(tmp_path, **kw)
    return connect_network.override(config_dir, reads_jwks=True)


def test_the_proxy_joins_a_network_of_its_own_with_the_registry_only(tmp_path):
    for reads in (True, False):
        doc = connect_network.override(_config(tmp_path / str(reads)), reads_jwks=reads)
        assert doc["networks"][EGRESS_NET] == {"name": EGRESS_NET, "internal": True}
        members = {n for n, b in doc["services"].items() if EGRESS_NET in b.get("networks", {})}
        assert members == {"connect", "papaia-egress"}
        assert doc["services"]["papaia-egress"]["networks"][EGRESS_NET] == {
            "aliases": ["egress-papaia-connect"]}
        # Never on the network of the consumers: me-web would share the allow list.
        assert NET not in doc["services"]["papaia-egress"]["networks"]


def test_the_route_stays_open_while_the_image_cannot_read_the_keys_inside(tmp_path):
    doc = connect_network.override(_config(tmp_path), reads_jwks=False)
    assert NET not in doc["networks"]
    assert "keycloak" not in doc["services"]
    environment = doc["services"]["connect"].get("environment", {})
    assert not environment
    assert not connect_network.route_closed(_config(tmp_path / "b"), reads_jwks=False)


def test_the_pinned_image_does_not_read_a_keys_address_so_the_route_stays_open():
    assert connect_network.image_reads_jwks(REPO) is False
    listed = json.loads((REPO / connect_env.ENV_LIST_REL).read_text())["reads"]
    assert connect_network.JWKS_VARIABLE not in listed


def test_the_route_closes_where_everything_the_registry_needs_is_inside(tmp_path):
    doc = _closed(tmp_path)
    assert doc["networks"][NET] == {"internal": True}
    # The keys come from the bundled identity provider at its internal address.
    assert doc["services"]["keycloak"] == {"networks": {NET: {}}}
    registry = doc["services"]["connect"]
    assert registry["environment"]["CONNECT_OIDC_JWKS_URL"] == JWKS
    proxy = "http://egress-papaia-connect:3128"
    assert registry["environment"]["HTTPS_PROXY"] == proxy
    assert registry["environment"]["https_proxy"] == proxy
    no_proxy = set(registry["environment"]["NO_PROXY"].split(","))
    assert {"localhost", "127.0.0.1", "keycloak", "papaia-audit", "connect-db"} <= no_proxy
    assert registry["environment"]["no_proxy"] == registry["environment"]["NO_PROXY"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"AUTH_PROVIDER": "external_oidc"},
        {"profiles": "connect"},
    ],
    ids=["external issuer", "identity provider elsewhere"],
)
def test_the_route_stays_open_without_the_bundled_identity_provider_here(tmp_path, kwargs):
    config_dir = _config(tmp_path, **kwargs)
    assert not connect_network.route_closed(config_dir, reads_jwks=True)
    doc = connect_network.override(config_dir, reads_jwks=True)
    assert NET not in doc["networks"]
    assert not doc["services"]["connect"].get("environment")


@pytest.mark.parametrize("provider", ["openbao"])
def test_the_route_stays_open_while_the_master_key_is_held_outside(tmp_path, provider):
    config_dir = _config(tmp_path, connect_env_values={"CONNECT_KEY_PROVIDER": provider})
    assert not connect_network.route_closed(config_dir, reads_jwks=True)


@pytest.mark.parametrize("provider", ["file", "pkcs11", ""])
def test_a_key_provider_inside_the_host_lets_the_route_close(tmp_path, provider):
    config_dir = _config(tmp_path, connect_env_values={"CONNECT_KEY_PROVIDER": provider})
    assert connect_network.route_closed(config_dir, reads_jwks=True)


def test_every_neighbour_of_the_registry_keeps_a_way_to_it(tmp_path):
    """A network without a route still carries traffic between its members: the registry
    keeps the database, the audit ingest and its consumers, and gains the identity provider."""
    base = yaml.safe_load((REPO / "src/infra/connect/docker-compose.yml").read_text())
    own = base["services"]["connect"]["networks"]
    assert own == [NET, "papaia-connect-db-net", "papaia-audit-ingest-net"]
    # The database and the audit ingest are internal in their own files already.
    assert base["networks"]["papaia-connect-db-net"]["internal"] is True
    audit = yaml.safe_load((REPO / "src/infra/audit/docker-compose.yml").read_text())
    assert audit["networks"]["papaia-audit-ingest-net"]["internal"] is True
    # Nothing is published and no service shares the registry's network name `host`.
    assert not base["services"]["connect"].get("ports")
    # Mein Bereich keeps its own routed network next to the registry's.
    assert me_connect.NETWORK == NET
    doc = _closed(tmp_path)
    assert set(doc["services"]) == {"connect", "keycloak", "papaia-egress"}


# ── the file ─────────────────────────────────────────────────────────────────


def test_the_override_is_a_core_override_and_written_with_the_others(tmp_path):
    assert connect_network.OVERRIDE in topology.CORE_OVERRIDES
    config_dir = _config(tmp_path)
    path = config_dir / "overrides" / connect_network.OVERRIDE
    assert path in gen_override.generate_overrides(config_dir, REPO)
    assert connect_network.generate_override(config_dir) == path
    assert yaml.safe_load(path.read_text())["services"]["papaia-egress"]
    (config_dir / ".env").write_text("PAPAIA_PROJECT=papaia\nCOMPOSE_PROFILES=keycloak\n")
    assert connect_network.generate_override(config_dir) is None
    assert not path.exists()


def test_the_documentation_names_the_source_and_its_one_host():
    text = (REPO / "docs" / "egress.md").read_text(encoding="utf-8")
    assert "papaia-connect" in text
    assert "login.microsoftonline.com" in text
    assert "CONNECT_M365_PERSONS" in text


def test_the_route_stays_open_without_a_key_address_of_the_installation(tmp_path):
    config_dir = _config(tmp_path, OIDC_JWKS_URL="")
    assert not connect_network.route_closed(config_dir, reads_jwks=True)
    doc = connect_network.override(config_dir, reads_jwks=True)
    assert NET not in doc["networks"]
    assert not doc["services"]["connect"].get("environment")


def test_an_unknown_key_provider_does_not_close_the_route(tmp_path):
    config_dir = _config(tmp_path, connect_env_values={"CONNECT_KEY_PROVIDER": "opnebao"})
    assert not connect_network.route_closed(config_dir, reads_jwks=True)


def test_hosts_the_operator_names_for_an_add_on_never_reach_the_registry(tmp_path, capsys):
    config_dir = _config(tmp_path, connect_env_values={"CONNECT_M365_PERSONS": "direct"})
    (config_dir / egress.OPERATOR_HOSTS_FILE).write_text(
        "- name: contoso\n  hosts: [contoso.sharepoint.com]\n  addons: [papaia-connect]\n")
    config = json.loads(egress.render(config_dir, REPO).read_text())
    source = next(s for s in config["sources"] if s["name"] == "papaia-connect")
    assert source["allow"] == [{"host": "login.microsoftonline.com", "ports": [443]}]
    assert "'papaia-connect' is not installed" in capsys.readouterr().err


def test_the_key_provider_of_the_root_env_wins(tmp_path):
    """Compose resolves it for the registry from the root .env first."""
    held_outside = _config(tmp_path / "a", connect_env_values={"CONNECT_KEY_PROVIDER": "file"},
                           CONNECT_KEY_PROVIDER="openbao")
    assert not connect_network.route_closed(held_outside, reads_jwks=True)
    inside = _config(tmp_path / "b", connect_env_values={"CONNECT_KEY_PROVIDER": "openbao"},
                     CONNECT_KEY_PROVIDER="file")
    assert connect_network.route_closed(inside, reads_jwks=True)


@pytest.mark.parametrize("value, hosts", [("direct", ["login.microsoftonline.com"]), ("", [])])
def test_the_firewall_list_names_the_token_host_only_with_the_setting(tmp_path, value, hosts):
    config_dir = _config(tmp_path, connect_env_values={"CONNECT_M365_PERSONS": value})
    found = [r for r in comm_matrix.routes(config_dir, REPO) if r["id"] == "K-37"]
    assert [r["to_address"] for r in found] == hosts
    assert all(r["ports"] == [443] and r["pending"] for r in found)

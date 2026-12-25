"""The networks of the profile rag beyond its fragment (lib/rag_network.py, ADR 0048
decisions 19, 20, 22 and 23): no route out for Qdrant, the search server and its bridge, the
ingester's only way to its sources through papaia-egress, and the registry on a network of
its own with the ingester."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import egress, rag_network

REPO = Path(__file__).resolve().parents[2]
FRAGMENT = REPO / "src" / "ai" / "rag" / "docker-compose.yml"


def _config(tmp_path: Path, profiles: str, **extra: str) -> Path:
    config_dir = tmp_path / "cfg"
    (config_dir / "security").mkdir(parents=True)
    values = {"PAPAIA_PROJECT": "papaia", "COMPOSE_PROFILES": profiles,
              "OIDC_TOKEN_URL": "https://keycloak:8443/realms/papaia/protocol/openid-connect/token",
              **extra}
    (config_dir / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    return config_dir


def _catalog(config_dir: Path, doc: dict) -> None:
    path = config_dir / rag_network.CATALOG_JOBS
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc))


def test_the_sealed_services_of_the_profile_leave_the_routed_core_network():
    services = yaml.safe_load(FRAGMENT.read_text())["services"]
    for name in ("qdrant", "qdrant-mcp", "qdrant-mcp-tls", "qdrant-ingest", "qdrant-ingest-tls"):
        networks = services[name]["networks"]
        assert "papaia-net" not in networks, name
        assert rag_network.NETWORK in networks, name
    declared = yaml.safe_load(FRAGMENT.read_text())["networks"]
    assert declared[rag_network.NETWORK]["internal"] is True


def test_no_override_without_the_profile_on_this_host(tmp_path):
    assert rag_network.override(_config(tmp_path, "keycloak,litellm")) is None
    # The workplace alone starts the extraction server without this override, so the
    # server is not on the extraction network of the profile and Compose creates none.
    assert rag_network.override(_config(tmp_path / "work", "keycloak,work")) is None
    services = yaml.safe_load(FRAGMENT.read_text())["services"]
    assert "papaia-rag-extract-net" not in services["qdrant-ingest-tika"]["networks"]


def test_the_extraction_server_joins_the_callers_of_the_profile(tmp_path):
    doc = rag_network.override(_config(tmp_path, "rag,work"), connect=False)
    assert doc["services"]["qdrant-ingest-tika"] == {
        "networks": {"papaia-rag-extract-net": {}}
    }


def test_peers_join_only_while_their_profile_runs_here(tmp_path):
    doc = rag_network.override(_config(tmp_path, "rag,keycloak,litellm,manager"), connect=False)
    services = doc["services"]
    for peer in ("keycloak", "litellm", "papaia-manager"):
        assert rag_network.NETWORK in services[peer]["networks"]
    for absent in ("librechat", "me-web", "nginx-proxy-manager", "link-gateway"):
        assert absent not in services


def test_the_workplace_and_the_bridges_share_a_network_of_their_own(tmp_path):
    doc = rag_network.override(_config(tmp_path, "rag,work,keycloak,litellm"), connect=False)
    net = "papaia-papaia-rag-work"
    assert doc["networks"][net] == {"name": net, "internal": True}
    members = {name for name, body in doc["services"].items() if net in body.get("networks", {})}
    assert members == {"papaia-work-bff", "qdrant-mcp-tls", "qdrant-ingest-tls"}
    # Nothing else of the profile is opened to the workplace.
    assert doc["services"]["papaia-work-bff"] == {"networks": {net: {}}}
    for bridge in ("qdrant-mcp-tls", "qdrant-ingest-tls"):
        assert set(doc["services"][bridge]["networks"]) == {rag_network.NETWORK, net}
    for server in ("qdrant", "qdrant-mcp", "qdrant-ingest"):
        assert net not in doc["services"].get(server, {}).get("networks", {})


@pytest.mark.parametrize("profiles", ["rag,keycloak,litellm,manager", "keycloak,work"])
def test_the_workplace_network_needs_the_profile_and_the_module(tmp_path, profiles):
    doc = rag_network.override(_config(tmp_path, profiles), connect=False) or {}
    assert not any(n.endswith("-papaia-rag-work") for n in doc.get("networks", {}))
    assert "papaia-work-bff" not in doc.get("services", {})


def test_the_workplace_network_follows_the_project(tmp_path):
    doc = rag_network.override(
        _config(tmp_path, "rag,work", PAPAIA_PROJECT="two"), connect=False
    )
    assert "two-papaia-rag-work" in doc["networks"]


def test_the_catalog_addresses_of_the_profile_are_the_members_of_the_workplace_network():
    """Every address the catalog names for the profile is reachable from the workplace."""
    catalog = yaml.safe_load((REPO / "src" / "ai" / "rag" / "exposes.yaml").read_text())
    named = {entry["address"]["service"] for entry in catalog["exposes"] if "address" in entry}
    assert named == set(rag_network.BRIDGES)
    services = yaml.safe_load(FRAGMENT.read_text())["services"]
    assert set(rag_network.BRIDGES) <= set(services)


def test_the_ingester_leaves_through_the_proxy_on_a_network_of_its_own(tmp_path):
    doc = rag_network.override(_config(tmp_path, "rag,egress"), connect=False)
    ingester = doc["services"]["qdrant-ingest"]
    net = "papaia-papaia-rag-egress"
    assert doc["networks"][net] == {"name": net, "internal": True}
    assert set(ingester["networks"]) == {rag_network.NETWORK, "papaia-rag-extract-net", net}
    assert ingester["environment"]["HTTPS_PROXY"] == "http://egress-papaia-rag:3128"
    assert "keycloak" in ingester["environment"]["NO_PROXY"].split(",")
    proxy = doc["services"][egress.SERVICE]["networks"]
    assert proxy[net] == {"aliases": ["egress-papaia-rag"]}


def test_the_direct_route_is_the_operators_choice(tmp_path):
    plain = rag_network.override(_config(tmp_path / "a", "rag"), connect=False)
    assert "papaia-net" not in plain["services"]["qdrant-ingest"]["networks"]
    direct = rag_network.override(
        _config(tmp_path / "b", "rag", RAG_INGEST_DIRECT_ROUTE="true"), connect=False
    )
    assert "papaia-net" in direct["services"]["qdrant-ingest"]["networks"]
    assert "qdrant-mcp" not in direct["services"]


def test_an_external_identity_provider_keeps_the_two_servers_routed(tmp_path):
    doc = rag_network.override(
        _config(tmp_path, "rag", AUTH_PROVIDER="external_oidc"), connect=False
    )
    assert "papaia-net" in doc["services"]["qdrant-mcp"]["networks"]
    assert "papaia-net" in doc["services"]["qdrant-ingest"]["networks"]


def test_the_registry_meets_the_ingester_on_an_internal_network(tmp_path):
    doc = rag_network.override(_config(tmp_path, "rag,connect"), connect=True)
    net = "papaia-papaia-rag-connect"
    assert doc["networks"][net] == {"name": net, "internal": True}
    assert doc["services"]["connect"]["networks"] == {net: {}}
    ingester = doc["services"]["qdrant-ingest"]
    assert net in ingester["networks"]
    env = ingester["environment"]
    assert env["QI_CONNECT_URL"] == "https://connect:8080"
    assert env["QI_CONNECT_TOKEN_URL"].startswith("https://keycloak:8443/")
    assert env["QI_CONNECT_CLIENT_CERT"].endswith("/client.crt")
    assert "papaia-connect-net" not in ingester["networks"]


def test_the_allow_list_follows_the_catalog(tmp_path):
    config_dir = _config(tmp_path, "rag", RAG_INGEST_EGRESS_ALLOW="files.example.org:8443")
    _catalog(config_dir, {
        "sources": [
            {"name": "nc", "type": "webdav", "url": "https://cloud.example.com/remote.php/dav"},
            {"name": "plain", "type": "webdav", "url": "http://old.example.com/dav"},
            {"name": "nas", "type": "smb", "host": "nas.example.com", "share": "docs"},
        ],
        "jobs": [
            {"id": "a", "source": {"ref": "nc"}},
            {"id": "b", "source": {"type": "s3", "bucket": "docs", "region": "eu-central-1"}},
            {"id": "c", "source": {"type": "sharepoint", "tenant_id": "t", "client_id": "c",
                                   "certificate": "x", "site": "s"}},
        ],
    })
    allow, blocked = rag_network.catalog_targets(config_dir)
    hosts = {a["host"]: a["ports"] for a in allow}
    assert hosts["cloud.example.com"] == [443]
    assert hosts["files.example.org"] == [8443]
    assert "docs.s3.eu-central-1.amazonaws.com" in hosts
    assert "graph.microsoft.com" in hosts and "login.microsoftonline.com" in hosts
    assert "old.example.com" not in hosts
    assert any("plain (webdav)" in b and "https only" in b for b in blocked)
    assert hosts["nas.example.com"] == [445]
    assert not any("nas (smb)" in b for b in blocked)


def test_sources_without_http_pass_the_tunnel_on_their_port(tmp_path):
    """ADR 0048 decision 23: the ingester dials sftp, ftp, smb and imap through the tunnel
    itself, so the proxy allows exactly their host and port."""
    config_dir = _config(tmp_path, "rag",
                         RAG_INGEST_EGRESS_ALLOW="ftp.example.com:50000-50009")
    _catalog(config_dir, {
        "sources": [
            {"name": "nas", "type": "smb", "host": "NAS.example.com", "share": "docs"},
            {"name": "files", "type": "sftp", "host": "sftp.example.com", "port": 2222},
            {"name": "mail", "type": "imap", "host": "mail.example.com", "user": "u",
             "pass": "${env:QI_SECRET_MAIL}"},
            {"name": "mail2", "type": "imap", "host": "mail2.example.com", "user": "u",
             "pass": "${env:QI_SECRET_MAIL}", "security": "starttls"},
            {"name": "old", "type": "ftp", "host": "ftp.example.com"},
            {"name": "legacy", "type": "ftp", "host": "legacy.example.com"},
            {"name": "netbios", "type": "smb", "host": "fileserver", "share": "x"},
        ],
    })
    allow, blocked = rag_network.catalog_targets(config_dir)
    hosts = {a["host"]: a["ports"] for a in allow}
    assert hosts["nas.example.com"] == [445]
    assert hosts["sftp.example.com"] == [2222]
    assert hosts["mail.example.com"] == [993]
    assert hosts["mail2.example.com"] == [143]
    assert hosts["ftp.example.com"] == [21, *range(50000, 50010)]
    assert hosts["legacy.example.com"] == [21]
    # Passive ftp needs the server's data ports; a NetBIOS name is a service name to Docker.
    assert any("legacy (ftp)" in b and "passive" in b for b in blocked)
    assert not any("old (ftp)" in b for b in blocked)
    assert any("fileserver" in b and "single label" in b for b in blocked)


def test_an_operator_range_is_bounded(tmp_path):
    config_dir = _config(tmp_path, "rag", RAG_INGEST_EGRESS_ALLOW="ftp.example.com:50000-50100")
    with pytest.raises(rag_network.RagNetworkError, match="more than 64 ports"):
        rag_network.catalog_targets(config_dir)
    config_dir = _config(tmp_path / "b", "rag", RAG_INGEST_EGRESS_ALLOW="ftp.example.com:9-8")
    with pytest.raises(rag_network.RagNetworkError):
        rag_network.catalog_targets(config_dir)


def test_a_service_name_is_never_on_the_allow_list(tmp_path):
    config_dir = _config(tmp_path, "rag")
    _catalog(config_dir, {"sources": [{"name": "x", "type": "webdav", "url": "https://qdrant/x"}]})
    allow, blocked = rag_network.catalog_targets(config_dir)
    assert allow == []
    assert any("single label" in b for b in blocked)


def test_the_proxy_source_carries_the_opened_ranges(tmp_path):
    config_dir = _config(tmp_path, "rag")
    (config_dir / egress.INTERNAL_TARGETS_FILE).write_text(
        "- name: nextcloud-lan\n  ranges: [192.168.10.20/32]\n  addons: [papaia-rag]\n"
    )
    _catalog(config_dir, {"sources": [
        {"name": "nc", "type": "webdav", "url": "https://192.168.10.20/remote.php/dav"}]})
    source = rag_network.egress_source(config_dir)
    assert source["name"] == "papaia-rag"
    assert source["allow"] == [{"host": "192.168.10.20", "ports": [443]}]
    assert source["internal"] == ["192.168.10.20/32"]


def test_a_bad_operator_entry_stops_the_render(tmp_path):
    config_dir = _config(tmp_path, "rag", RAG_INGEST_EGRESS_ALLOW="no-port")
    with pytest.raises(rag_network.RagNetworkError):
        rag_network.catalog_targets(config_dir)


def test_the_ingester_secret_exists_before_its_container_starts(tmp_path, monkeypatch):
    """The realm sync runs after the containers are up. Generated only there, the secret
    reached the ingester at the next start; the override now writes it first."""
    from lib import me_connect, rag_ingest_account

    monkeypatch.setattr(me_connect, "rag_service_registered", lambda: True)
    config_dir = _config(tmp_path, "rag,connect,keycloak")
    for rel in (rag_network.PLATFORM_CA, rag_network.LOCAL_CA):
        (config_dir / rel).parent.mkdir(parents=True, exist_ok=True)
        (config_dir / rel).write_text("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n")
    (config_dir / "ai" / "rag").mkdir(parents=True, exist_ok=True)
    (config_dir / "ai" / "rag" / ".env").write_text("QDRANT_API_KEY=x\n")
    assert rag_network.generate_override(config_dir) is not None
    first = rag_ingest_account.secret(config_dir, create=False)
    assert first
    rag_network.generate_override(config_dir)
    assert rag_ingest_account.secret(config_dir, create=False) == first
    assert (config_dir / rag_network.TRUST_DIR / "ca.pem").read_text().count("BEGIN") == 2


def test_a_first_setup_renders_the_override_before_the_certificates_exist(
    tmp_path, monkeypatch
):
    """`setup` renders the overrides before the local CA and the platform PKI are issued;
    the CA file follows with the next render, which `start` does."""
    from lib import me_connect, rag_ingest_account

    monkeypatch.setattr(me_connect, "rag_service_registered", lambda: True)
    config_dir = _config(tmp_path, "rag,connect,keycloak")
    (config_dir / "ai" / "rag").mkdir(parents=True)
    (config_dir / "ai" / "rag" / ".env").write_text("QDRANT_API_KEY=x\n")

    assert rag_network.generate_override(config_dir) is not None

    assert rag_ingest_account.secret(config_dir, create=False)
    assert not (config_dir / rag_network.TRUST_DIR / "ca.pem").exists()
    for rel in (rag_network.PLATFORM_CA, rag_network.LOCAL_CA):
        (config_dir / rel).parent.mkdir(parents=True, exist_ok=True)
        (config_dir / rel).write_text("-----BEGIN CERTIFICATE-----\nx\n")
    rag_network.generate_override(config_dir)
    assert (config_dir / rag_network.TRUST_DIR / "ca.pem").read_text().count("BEGIN") == 2


def test_setup_of_a_new_installation_with_rag_and_the_registry(tmp_path):
    from test_legacy_migration import Installation

    inst = Installation(
        tmp_path,
        ["--app-host=https://papaia.example.org", "--enable-rag=true",
         "--enable-connect=true", "--qdrant-host=https://qdrant.example.org"],
    )
    inst.setup(*inst.flags)

    assert (inst.config / "overrides" / rag_network.OVERRIDE).is_file()


def test_a_client_certificate_for_profiles_that_are_off_is_no_request():
    from lib import pki

    block = {"services": [{"name": "qdrant-ingest", "client": {"with_profiles": ["connect"]}}]}
    assert pki.parse_request(block, "rag", "rag/pki.yaml", profiles={"rag"}) == []
    [request] = pki.parse_request(block, "rag", "rag/pki.yaml", profiles={"rag", "connect"})
    assert request.client and not request.dns

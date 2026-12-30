"""The TLS bridges in front of the search server and of the ingester's tool server (ADR 0048
decision 14, Fidonis/papaia#882, Fidonis/papaia#868).

qdrant-mcp-rbac and qdrant-ingest have no TLS listener, and modules send a person's token
only over TLS. The profile `rag` runs `qdrant-mcp-tls` and `qdrant-ingest-tls`, HAProxy in
TCP mode with a server certificate of the platform PKI each, and the catalog entries
`qdrant.collections` and `qdrant.ingest` name them. The chat keeps calling `qdrant-mcp:8000`
and `qdrant-ingest:8300` directly.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import chat_servers, compat, images, knowledge_map, pki

REPO = Path(__file__).resolve().parents[2]
RAG_DIR = REPO / "src" / "ai" / "rag"
BRIDGE = "qdrant-mcp-tls"
INGEST_BRIDGE = "qdrant-ingest-tls"
# bridge -> (catalog entry, the server it forwards to, the chat's address of the entry)
BRIDGES = {
    BRIDGE: ("qdrant.collections", "qdrant-mcp:8000", "http://qdrant-mcp:8000/mcp"),
    INGEST_BRIDGE: ("qdrant.ingest", "qdrant-ingest:8300", "http://qdrant-ingest:8300/mcp"),
}
each_bridge = pytest.mark.parametrize("bridge", sorted(BRIDGES))


def _compose() -> dict:
    return yaml.safe_load((RAG_DIR / "docker-compose.yml").read_text(encoding="utf-8"))


def _entry(entry_id: str = "qdrant.collections") -> dict:
    doc = yaml.safe_load((RAG_DIR / "exposes.yaml").read_text(encoding="utf-8"))
    return next(e for e in doc["exposes"] if e["id"] == entry_id)


@each_bridge
def test_the_catalog_names_the_bridge_over_https(bridge):
    assert _entry(BRIDGES[bridge][0])["address"] == {
        "service": bridge, "port": 8443, "scheme": "https", "path": "/mcp",
    }


@each_bridge
def test_the_bridge_is_hardened_and_reads_only_its_own_certificate_folder(bridge):
    name = bridge
    bridge = _compose()["services"][name]
    assert bridge["profiles"] == ["rag"]
    assert bridge["read_only"] is True
    assert bridge["cap_drop"] == ["ALL"]
    assert bridge["security_opt"] == ["no-new-privileges:true"]
    assert bridge["user"] == "${UID:-1000}:${GID:-1000}"
    assert bridge["networks"] == ["papaia-rag-net"]
    assert "ports" not in bridge and "environment" not in bridge
    assert bridge["volumes"] == [
        f"./{name}/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro",
        f"${{PAPAIA_CONFIG_DIR}}/pki/core/{name}:/run/papaia/tls:ro",
    ]
    assert list(bridge["depends_on"]) == [BRIDGES[name][1].split(":")[0]]


@each_bridge
def test_the_bridge_runs_the_pinned_image_of_the_link_gateway(bridge):
    services = images.compose_services(REPO)
    assert services[bridge] == services["link-gateway"]


@each_bridge
def test_the_platform_pki_issues_the_bridge_a_certificate_for_its_catalog_name(bridge):
    found = pki.core_requests(REPO, {"rag"})
    issued = [r for r in found if r.name == bridge]
    assert len(issued) == 1 and issued[0].dns == (bridge,)
    assert bridge not in {r.name for r in pki.core_requests(REPO, {"keycloak"})}


def test_the_chat_keeps_the_plain_address_of_the_search_server():
    fragment = RAG_DIR / "integration" / "ai" / "librechat" / "librechat.yaml"
    text = fragment.read_text(encoding="utf-8")
    assert "http://qdrant-mcp:8000/mcp" in text
    assert BRIDGE not in text


@each_bridge
def test_the_chat_calls_the_server_and_not_the_bridge(bridge):
    entry, _target, chat = BRIDGES[bridge]
    address = f"https://{bridge}:8443/mcp"
    assert chat_servers._CHAT_ADDRESSES[address] == chat
    assert knowledge_map.CHAT_ADDRESSES[entry] == chat


def test_the_knowledge_map_knows_the_chat_address_of_the_entry():
    fragment = yaml.safe_load(
        (RAG_DIR / "integration" / "ai" / "librechat" / "librechat.yaml").read_text("utf-8")
    )
    url = fragment["mcpServers"]["Qdrant"]["url"]
    assert knowledge_map.CHAT_ADDRESSES["qdrant.collections"] == url


@each_bridge
def test_the_bridge_forwards_to_its_server_and_reads_nothing(bridge):
    text = (RAG_DIR / bridge / "haproxy.cfg").read_text(encoding="utf-8")
    target = BRIDGES[bridge][1]
    assert "    mode tcp" in text
    assert f"server {target.split(':')[0]} {target} " in text
    assert 'bind :8443 ssl crt "@platform/server"' in text
    assert 'load crt "/run/papaia/tls/tls.crt" key "/run/papaia/tls/tls.key"' in text
    assert "mode http" not in text  # no request is parsed, no header is read or set


@each_bridge
def test_no_add_on_is_refused_for_attaching_the_bridge(bridge):
    # A module reaches the bridge by attaching it to its network; it is not sealed.
    assert bridge not in compat.NEVER_ATTACHABLE


@pytest.mark.skipif(
    shutil.which("haproxy") is None or shutil.which("openssl") is None,
    reason="haproxy and openssl are needed",
)
@each_bridge
def test_the_configuration_is_valid_haproxy(tmp_path, bridge):
    key, crt = tmp_path / "tls.key", tmp_path / "tls.crt"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "1",
         "-subj", f"/CN={bridge}", "-addext", f"subjectAltName=DNS:{bridge}"],
        check=True, capture_output=True, timeout=60,
    )
    conf = tmp_path / "haproxy.cfg"
    conf.write_text(
        (RAG_DIR / bridge / "haproxy.cfg").read_text(encoding="utf-8")
        .replace("/run/papaia/tls", str(tmp_path)),
        encoding="utf-8",
    )
    done = subprocess.run(
        ["haproxy", "-c", "-f", str(conf)], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr

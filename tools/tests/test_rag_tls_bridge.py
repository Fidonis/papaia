"""The TLS bridge in front of the search server (ADR 0048 decision 14, Fidonis/papaia#882).

qdrant-mcp-rbac has no TLS listener, and modules send a person's token only over TLS. The
profile `rag` runs `qdrant-mcp-tls`, HAProxy in TCP mode with a server certificate of the
platform PKI, and the catalog entry `qdrant.collections` names it. The chat keeps calling
`qdrant-mcp:8000` directly.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import compat, images, knowledge_map, pki

REPO = Path(__file__).resolve().parents[2]
RAG_DIR = REPO / "src" / "ai" / "rag"
BRIDGE = "qdrant-mcp-tls"
CONFIG = RAG_DIR / "qdrant-mcp-tls" / "haproxy.cfg"


def _compose() -> dict:
    return yaml.safe_load((RAG_DIR / "docker-compose.yml").read_text(encoding="utf-8"))


def _entry() -> dict:
    doc = yaml.safe_load((RAG_DIR / "exposes.yaml").read_text(encoding="utf-8"))
    return next(e for e in doc["exposes"] if e["id"] == "qdrant.collections")


def test_the_catalog_names_the_bridge_over_https():
    assert _entry()["address"] == {
        "service": BRIDGE, "port": 8443, "scheme": "https", "path": "/mcp",
    }


def test_the_bridge_is_hardened_and_reads_only_its_own_certificate_folder():
    bridge = _compose()["services"][BRIDGE]
    assert bridge["profiles"] == ["rag"]
    assert bridge["read_only"] is True
    assert bridge["cap_drop"] == ["ALL"]
    assert bridge["security_opt"] == ["no-new-privileges:true"]
    assert bridge["user"] == "${UID:-1000}:${GID:-1000}"
    assert bridge["networks"] == ["papaia-rag-net"]
    assert "ports" not in bridge and "environment" not in bridge
    assert bridge["volumes"] == [
        "./qdrant-mcp-tls/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro",
        "${PAPAIA_CONFIG_DIR}/pki/core/qdrant-mcp-tls:/run/papaia/tls:ro",
    ]


def test_the_bridge_runs_the_pinned_image_of_the_link_gateway():
    services = images.compose_services(REPO)
    assert services[BRIDGE] == services["link-gateway"]


def test_the_platform_pki_issues_the_bridge_a_certificate_for_its_catalog_name():
    found = pki.core_requests(REPO, {"rag"})
    bridge = [r for r in found if r.name == BRIDGE]
    assert len(bridge) == 1 and bridge[0].dns == (BRIDGE,)
    assert BRIDGE not in {r.name for r in pki.core_requests(REPO, {"keycloak"})}


def test_the_chat_keeps_the_plain_address_of_the_search_server():
    fragment = RAG_DIR / "integration" / "ai" / "librechat" / "librechat.yaml"
    text = fragment.read_text(encoding="utf-8")
    assert "http://qdrant-mcp:8000/mcp" in text
    assert BRIDGE not in text


def test_the_knowledge_map_knows_the_chat_address_of_the_entry():
    fragment = yaml.safe_load(
        (RAG_DIR / "integration" / "ai" / "librechat" / "librechat.yaml").read_text("utf-8")
    )
    url = fragment["mcpServers"]["Qdrant"]["url"]
    assert knowledge_map.CHAT_ADDRESSES["qdrant.collections"] == url


def test_the_bridge_forwards_to_the_search_server_and_reads_nothing():
    text = CONFIG.read_text(encoding="utf-8")
    assert "    mode tcp" in text
    assert "server qdrant-mcp qdrant-mcp:8000 " in text
    assert 'bind :8443 ssl crt "@platform/server"' in text
    assert 'load crt "/run/papaia/tls/tls.crt" key "/run/papaia/tls/tls.key"' in text
    assert "mode http" not in text  # no request is parsed, no header is read or set


def test_no_add_on_is_refused_for_attaching_the_bridge():
    # A module reaches the bridge by attaching it to its network; it is not sealed.
    assert BRIDGE not in compat.NEVER_ATTACHABLE


@pytest.mark.skipif(
    shutil.which("haproxy") is None or shutil.which("openssl") is None,
    reason="haproxy and openssl are needed",
)
def test_the_configuration_is_valid_haproxy(tmp_path):
    key, crt = tmp_path / "tls.key", tmp_path / "tls.crt"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "1",
         "-subj", f"/CN={BRIDGE}", "-addext", f"subjectAltName=DNS:{BRIDGE}"],
        check=True, capture_output=True, timeout=60,
    )
    conf = tmp_path / "haproxy.cfg"
    conf.write_text(
        CONFIG.read_text(encoding="utf-8").replace("/run/papaia/tls", str(tmp_path)),
        encoding="utf-8",
    )
    done = subprocess.run(
        ["haproxy", "-c", "-f", str(conf)], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr

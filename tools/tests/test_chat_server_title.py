"""Chat server titles LibreChat accepts (lib/chat_servers.py).

LibreChat v0.8.9 checks every `mcpServers.<name>.title` against
`^[\\p{L}\\p{N}][\\p{L}\\p{N}\\p{M}'’ -]*$` and refuses its whole configuration, so the
chat does not start, when one title does not match. A module's catalog title such as
"Workflows in the chat (Flow)" stopped the chat that way. Every generated title is now
reduced to what LibreChat accepts.
"""

from __future__ import annotations

import dataclasses
import unicodedata
from pathlib import Path

import pytest
import yaml

from lib import chat_servers

LIBRECHAT_YAML = Path(__file__).resolve().parents[2] / "src" / "ai" / "librechat" / "librechat.yaml"


def _accepted(title: str) -> bool:
    """LibreChat's MCP_SERVER_TITLE_PATTERN, written out with the Unicode categories."""
    if not title:
        return False
    if unicodedata.category(title[0])[0] not in "LN":
        return False
    return all(
        unicodedata.category(char)[0] in "LNM" or char in "'’ -" for char in title[1:]
    )


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Workflows in the chat (Flow)", "Workflows in the chat Flow"),
        ("Start workflows (Flow)", "Start workflows Flow"),
        ("Flow: runs / tasks", "Flow runs tasks"),
        ("papaia Studio builder", "papaia Studio builder"),
        ("Abläufe im Chat (Flow)", "Abläufe im Chat Flow"),
        ("Café's tools – 2", "Café's tools 2"),
        ("Assistent’s Notizen", "Assistent’s Notizen"),
        ("- leading dash", "leading dash"),
        ("(Flow) first", "Flow first"),
        ("📎 Files", "Files"),
        ("éclair", "éclair"),
        ("Web-Crawler", "Web-Crawler"),
    ],
)
def test_a_title_is_reduced_to_what_librechat_accepts(title, expected):
    result = chat_servers.chat_title(title, "papaia-flow-use")
    assert result == expected
    assert _accepted(result)


@pytest.mark.parametrize("title", ["", "()", " - ", "📎"])
def test_a_title_with_nothing_left_falls_back_to_the_audience(title):
    assert chat_servers.chat_title(title, "papaia-flow-use") == "papaia-flow-use"


def test_an_accepted_title_is_unchanged():
    for title in ("Web Crawler", "papaia Studio builder", "Dateien 2", "O'Brien"):
        assert chat_servers.chat_title(title, "x") == title


def _server(title: str, audience: str = "papaia-flow-use") -> chat_servers.ChatServer:
    return chat_servers.ChatServer(
        provider="papaia-flow",
        catalog_id="flow.use",
        audience=audience,
        url="http://flow-api:8080/mcp",
        title=title,
        description="Finds workflows (by purpose) and starts them.",
    )


def test_the_generated_entry_carries_the_accepted_title():
    layer = chat_servers.fragment([_server("Workflows in the chat (Flow)")], set())
    entry = layer["mcpServers"]["papaia-flow-use"]
    assert entry["title"] == "Workflows in the chat Flow"
    # LibreChat does not check the description; the module's wording stays.
    assert entry["description"] == "Finds workflows (by purpose) and starts them."


def test_a_relayed_entry_carries_the_accepted_title():
    relayed = _server("Paperless: documents", audience="mcp-paperless")
    layer = chat_servers.fragment([], set(), [relayed])
    assert layer["mcpServers"]["mcp-paperless"]["title"] == "Paperless documents"


def test_the_shipped_configuration_holds_only_accepted_titles():
    servers = yaml.safe_load(LIBRECHAT_YAML.read_text(encoding="utf-8")).get("mcpServers") or {}
    for name, body in servers.items():
        title = (body or {}).get("title")
        if title is not None:
            assert _accepted(title), f"mcpServers.{name}.title {title!r}"


def test_a_fragment_describes_only_the_servers_it_names():
    # The profile rag names its search server in its fragment; the ingester's catalog
    # server of the same provider is generated.
    search = dataclasses.replace(
        _server("Search", "mcp-qdrant"), provider="core:rag", url="http://qdrant-mcp:8000/mcp"
    )
    ingest = dataclasses.replace(
        _server("Ingest", "mcp-qdrant-ingest"),
        provider="core:rag",
        url="http://qdrant-ingest:8300/mcp",
    )
    shipped = {"core:rag": {"http://qdrant-mcp:8000/mcp"}}
    layer = chat_servers.fragment([search, ingest], shipped)
    assert set(layer["mcpServers"]) == {"mcp-qdrant-ingest"}
    assert layer["mcpSettings"]["allowedDomains"] == ["http://qdrant-ingest:8300"]
    # A plain set still counts every server of the provider.
    assert chat_servers.fragment([search, ingest], {"core:rag"}) == {}
    # The catalog names the TLS bridge of the search server; the fragment names the server.
    bridged = dataclasses.replace(search, url="https://qdrant-mcp-tls:8443/mcp")
    assert chat_servers.fragment([bridged], shipped) == {}


def test_the_chat_calls_the_ingester_and_not_its_tls_bridge(monkeypatch, tmp_path):
    # The catalog names the ingester's TLS bridge for other modules (Fidonis/papaia#868);
    # the chat keeps the plain address, so it needs neither the platform CA nor the bridge.
    entry = {
        "id": "qdrant.ingest", "kind": "mcp", "trust": "platform", "identity": ["person"],
        "provider": "core:rag", "audience": "mcp-qdrant-ingest",
        "address": "https://qdrant-ingest-tls:8443/mcp",
        "title": {"en": "Document ingestion"},
    }
    monkeypatch.setattr(
        chat_servers.catalog, "build", lambda config_dir, repo_root: {"services": [entry]}
    )
    (server,) = chat_servers.servers(tmp_path, tmp_path)
    assert server.url == "http://qdrant-ingest:8300/mcp"
    layer = chat_servers.fragment([server], {"core:rag": {"http://qdrant-mcp:8000/mcp"}})
    assert layer["mcpServers"]["mcp-qdrant-ingest"]["url"] == "http://qdrant-ingest:8300/mcp"
    assert layer["mcpSettings"]["allowedDomains"] == ["http://qdrant-ingest:8300"]

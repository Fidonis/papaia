"""The rendered knowledge map names catalog ids (papaia-knowledge-map 0.3.0).

From 0.3.0 on the map server inventories connected MCP servers from the platform
catalog and ties a declared source to a catalog server only when one of its `mcp` or
`rag` paths names the server's catalog id. Declarations name chat servers by their
LibreChat name (`Qdrant`), a module's audience (`flow`, the name of the generated chat
entry) or the key of the module's own fragment (`papaia Studio`). The render writes the
catalog id wherever such a name identifies exactly one catalog entry, and names in
lints.yaml what the server cannot tie to the catalog.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from lib import knowledge_map

REPO = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
ROOT_ENV = {
    "OIDC_ISSUER": "https://auth.papaia.example/realms/papaia",
    "OIDC_TOKEN_URL": "https://keycloak:8443/realms/papaia/protocol/openid-connect/token",
    "OIDC_JWKS_URL": "https://keycloak:8443/realms/papaia/protocol/openid-connect/certs",
    "PAPAIA_SECURITY_PROFILE": "standard",
}


def _op(name: str, effect: str = "read", via: str = "tools") -> dict:
    return {"name": name, "effect": effect, "via": via, "data_class_max": "internal"}


def _entry(entry_id: str, provider: str, audience: str, address: str, *ops: str,
           kind: str = "mcp") -> dict:
    return {
        "id": entry_id, "provider": provider, "kind": kind, "audience": audience,
        "address": address, "operations": [_op(op) for op in ops],
    }


CATALOG = {
    "services": [
        _entry("qdrant.collections", "core:rag", "mcp-qdrant", "http://qdrant-mcp:8000/mcp",
               "search_collection_by_text", "list_collections"),
        _entry("flow.runs", "papaia-flow", "flow", "https://flow-api:8080/api", kind="rest"),
        _entry("flow.use", "papaia-flow", "flow", "https://flow-api:8080/mcp/use",
               "find_workflows"),
        _entry("studio.builder", "papaia-studio", "papaia-studio-builder-mcp",
               "http://papaia-studio-builder-mcp:8090/mcp", "find_apps"),
    ]
}
SERVERS = {
    # the rag profile's own fragment (the address of the catalog entry)
    "Qdrant": {"url": "http://qdrant-mcp:8000/mcp"},
    "QdrantIngest": {"url": "http://qdrant-ingest:8300/mcp"},
    # generated from the catalog, named after the audience (lib/chat_servers.py)
    "flow": {"url": "https://flow-api:8080/mcp/use"},
    # Studio's own fragment, pointing at its public address
    "papaia Studio": {"url": "https://tools.example.com/builder/mcp"},
    "KnowledgeMap": {"url": "http://knowledge-map-mcp:8200/mcp"},
}


def _studio(tmp_path: Path) -> dict:
    path = tmp_path / "addons" / "papaia-studio"
    fragment = path / "integration" / "ai" / "librechat" / "librechat.yaml"
    fragment.parent.mkdir(parents=True)
    fragment.write_text(yaml.safe_dump({"mcpServers": {"papaia Studio": {"url": "x"}}}))
    return {"name": "papaia-studio", "path": str(path), "active": True}


def _flow(tmp_path: Path) -> dict:
    path = tmp_path / "addons" / "papaia-flow"
    path.mkdir(parents=True)
    return {"name": "papaia-flow", "path": str(path), "active": True}


# ── the names of a catalog entry ─────────────────────────────────────────────


def test_each_name_that_identifies_one_catalog_server_is_an_alias(tmp_path):
    addons = [_flow(tmp_path), _studio(tmp_path)]
    aliases, warnings = knowledge_map.catalog_aliases(CATALOG, SERVERS, REPO, addons)
    assert warnings == []
    assert aliases == {
        # ids name themselves
        "qdrant.collections": "qdrant.collections",
        "flow.use": "flow.use",
        "studio.builder": "studio.builder",
        # the address of the shipped rag fragment
        "Qdrant": "qdrant.collections",
        # audiences: the chat names a catalog server after it
        "mcp-qdrant": "qdrant.collections",
        "flow": "flow.use",
        "papaia-studio-builder-mcp": "studio.builder",
        # the one server of Studio's own fragment
        "papaia Studio": "studio.builder",
    }
    # QdrantIngest has no catalog entry: two servers in the rag fragment, one entry.
    assert "QdrantIngest" not in aliases


def test_a_name_of_two_catalog_servers_is_no_alias(tmp_path):
    doc = {"services": [
        _entry("a.mcp", "addon-a", "mcp-a", "http://shared:8000/mcp"),
        _entry("b.mcp", "addon-b", "mcp-b", "http://shared:8000/mcp"),
    ]}
    aliases, warnings = knowledge_map.catalog_aliases(
        doc, {"Shared": {"url": "http://shared:8000/mcp"}}, REPO, []
    )
    assert "Shared" not in aliases
    assert warnings and "a.mcp, b.mcp" in warnings[0]


def test_without_a_catalog_nothing_is_renamed():
    assert knowledge_map.catalog_aliases(None, SERVERS, REPO, []) == ({}, [])
    entry = {"id": "x", "access": [{"via": "mcp", "target": "Qdrant"}]}
    assert knowledge_map.with_catalog_targets(entry, {}) is entry


def test_targets_and_the_servers_an_agent_uses_are_written_as_catalog_ids():
    aliases = {"Qdrant": "qdrant.collections", "flow": "flow.use"}
    entry = {
        "id": "wiki.main",
        "access": [
            {"via": "mcp", "target": "MediaWiki", "key_tools": ["search_pages"]},
            {"via": "rag", "target": "Qdrant", "collection": "wiki"},
            {"via": "a2a", "target": "flow"},
            {"via": "none", "location": "binder"},
        ],
    }
    served = knowledge_map.with_catalog_targets(entry, aliases)
    assert [p.get("target") for p in served["access"]] == [
        "MediaWiki", "qdrant.collections", "flow", None
    ]
    assert entry["access"][1]["target"] == "Qdrant"  # the collected entry stays as it was
    # A delegation target lists the chat servers it works with under `uses`.
    delegate = {"id": "delegate.x", "uses": ["flow", "CRM"], "access": []}
    assert knowledge_map.with_catalog_targets(delegate, aliases)["uses"] == ["flow.use", "CRM"]
    legacy = {"id": "old", "access": {"mcp_server": "Qdrant"}}
    assert knowledge_map.with_catalog_targets(legacy, aliases)["access"] == {
        "mcp_server": "qdrant.collections"
    }
    # A rendered server entry is ignored by the server while the catalog exists.
    server = {"id": "mcp.qdrant", "kind": "mcp", "access": [{"via": "mcp", "target": "Qdrant"}]}
    assert knowledge_map.with_catalog_targets(server, aliases) is server


# ── the render ───────────────────────────────────────────────────────────────


@pytest.fixture
def install(tmp_path: Path, monkeypatch):
    """A configuration with the chat servers of SERVERS, Flow and Studio declaring their
    knowledge with chat names, and the catalog of CATALOG."""
    config = tmp_path / "config"
    (config / "ai/librechat").mkdir(parents=True)
    (config / knowledge_map.LIBRECHAT_CONFIG_REL_PATH).write_text(
        yaml.safe_dump({"mcpServers": SERVERS})
    )
    flow, studio = _flow(tmp_path), _studio(tmp_path)
    for addon, target, tool in ((flow, "flow", "find_workflows"),
                                (studio, "papaia Studio", "find_apps")):
        manifest = {
            "name": addon["name"],
            "version": "0.1.0",
            "knowledge": {"sources": [{
                "id": f"{addon['name']}.things",
                "system": addon["name"],
                "coverage": f"what {addon['name']} knows",
                "access": [{"via": "mcp", "target": target, "key_tools": [tool]}],
                "required_roles": [f"{addon['name']}-member"],
            }]},
        }
        Path(addon["path"], "papaia-app.yaml").write_text(yaml.safe_dump(manifest))
    monkeypatch.setattr(knowledge_map, "load_catalog", lambda *a: (CATALOG, []))
    return config, [flow, studio]


def _manifest(config: Path, entry_id: str) -> dict:
    return yaml.safe_load((config / f"knowledge-map/manifests/{entry_id}.yaml").read_text())


def _lints(config: Path) -> dict:
    return yaml.safe_load((config / "knowledge-map/lints.yaml").read_text())


def test_the_manifests_name_the_catalog_ids_of_add_on_servers(install):
    config, addons = install
    knowledge_map.render(config, REPO, set(), addons, now=NOW)
    assert _manifest(config, "papaia-flow.things")["access"][0]["target"] == "flow.use"
    assert _manifest(config, "papaia-studio.things")["access"][0]["target"] == "studio.builder"
    codes = {(f["code"], f["target"]) for f in _lints(config)["findings"]}
    assert not {c for c in codes if c[0] in ("target_not_in_catalog", "key_tools_not_in_catalog",
                                             "dead_access_path")}
    # The rendered server entries keep their chat names and still see who reaches them.
    flow_server = _manifest(config, "mcp.flow")
    assert flow_server["access"][0]["target"] == "flow"
    assert flow_server["undeclared"] is False
    assert flow_server["required_roles"] == ["papaia-flow-member"]
    # The access facts are keyed as the manifests name the servers.
    servers = _lints(config)["servers"]
    assert sorted(servers) == ["QdrantIngest", "flow.use", "qdrant.collections", "studio.builder"]
    assert servers["flow.use"]["chat_servers"] == ["flow"]
    assert servers["flow.use"]["server_entries"] == ["mcp.flow"]
    assert servers["flow.use"]["entries"] == ["papaia-flow.things"]
    assert servers["studio.builder"]["entries"] == ["papaia-studio.things"]


def test_a_declaration_may_name_the_catalog_id_itself(install):
    config, addons = install
    sources = config / knowledge_map.SOURCES_REL_PATH
    sources.parent.mkdir(parents=True)
    sources.write_text(yaml.safe_dump({"sources": [{
        "id": "docs.handbook", "system": "Handbook", "coverage": "the handbook",
        "access": [{"via": "rag", "target": "qdrant.collections",
                    "key_tools": ["search_collection_by_text"]}],
        "required_roles": ["staff"],
    }]}))
    entries, _ = knowledge_map.collect_sources(
        REPO, config, set(), addons, chat_names={"qdrant.collections": "Qdrant"}
    )
    # Inside the render the path reaches the chat server Qdrant ...
    assert entries["docs.handbook"]["access"][0]["target"] == "Qdrant"
    assert entries["mcp.qdrant"]["undeclared"] is False
    knowledge_map.render(config, REPO, set(), addons, now=NOW)
    # ... and the manifest names the catalog id again.
    assert _manifest(config, "docs.handbook")["access"][0]["target"] == "qdrant.collections"
    assert _manifest(config, "mcp.qdrant")["required_roles"] == ["staff"]
    codes = {f["code"] for f in _lints(config)["findings"]}
    assert "dead_access_path" not in codes and "target_not_in_catalog" not in codes


def test_paths_the_server_cannot_tie_to_the_catalog_are_findings(install):
    config, addons = install
    sources = config / knowledge_map.SOURCES_REL_PATH
    sources.parent.mkdir(parents=True)
    sources.write_text(yaml.safe_dump({"sources": [
        {"id": "jobs.ingest", "system": "Ingest", "coverage": "ingest jobs",
         "access": [{"via": "mcp", "target": "QdrantIngest", "key_tools": ["list_jobs"]}]},
        {"id": "docs.search", "system": "Search", "coverage": "documents",
         "access": [{"via": "rag", "target": "Qdrant",
                     "key_tools": ["search_collection_by_text", "delete_everything"]}]},
    ]}))
    knowledge_map.render(config, REPO, set(), addons, now=NOW)
    findings = {(f["code"], f["target"]): f for f in _lints(config)["findings"]}
    assert ("target_not_in_catalog", "jobs.ingest") in findings
    assert "QdrantIngest" in findings[("target_not_in_catalog", "jobs.ingest")]["message"]
    dropped = findings[("key_tools_not_in_catalog", "docs.search")]
    assert "delete_everything" in dropped["message"]
    assert "search_collection_by_text" not in dropped["message"]
    assert _manifest(config, "jobs.ingest")["access"][0]["target"] == "QdrantIngest"


def test_without_a_catalog_the_manifests_keep_the_chat_names(install, monkeypatch):
    config, addons = install
    monkeypatch.setattr(knowledge_map, "load_catalog", lambda *a: (None, []))
    knowledge_map.render(config, REPO, set(), addons, now=NOW)
    assert _manifest(config, "papaia-flow.things")["access"][0]["target"] == "flow"
    codes = {f["code"] for f in _lints(config)["findings"]}
    assert "target_not_in_catalog" not in codes


def test_the_rag_module_names_its_catalog_entry_in_a_real_installation(tmp_path):
    """The rag profile's own declaration (`target: Qdrant`) against the catalog the core
    renders for the same installation."""
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(
        "".join(f"{k}={v}\n" for k, v in {**ROOT_ENV, "COMPOSE_PROFILES": "rag,knowledge-map"}
                .items())
    )
    (config / "deployment.yaml").write_text(yaml.safe_dump({"addons": []}))
    fragment = yaml.safe_load(
        (REPO / "src/ai/rag/integration/ai/librechat/librechat.yaml").read_text()
    )
    (config / "ai/librechat").mkdir(parents=True)
    (config / knowledge_map.LIBRECHAT_CONFIG_REL_PATH).write_text(yaml.safe_dump(fragment))
    doc, warnings = knowledge_map.load_catalog(config, REPO)
    assert doc is not None and warnings == []
    knowledge_map.render(config, REPO, {"rag", "knowledge-map"}, [], now=NOW)
    access = _manifest(config, "rag.qdrant")["access"][0]
    assert access["target"] == "qdrant.collections"
    entry = next(e for e in doc["services"] if e["id"] == "qdrant.collections")
    declared = {op["name"] for op in entry["operations"] if op["via"] == "tools"}
    assert set(access["key_tools"]) <= declared
    codes = {f["code"] for f in _lints(config)["findings"]}
    assert not codes & {"target_not_in_catalog", "key_tools_not_in_catalog", "dead_access_path"}

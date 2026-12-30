"""The route class the chat hands to the RAG search server (lib/rag_chat.py, docs/rag.md).

The render gives the chat's MCP entry of the search server the header `X-Papaia-Route-Class`
with the lowest route class among the models the chat offers; the overlay may set it, and a
value above the computed one is reported by the render and by `doctor rag`. The entry is
`Qdrant` of the profile rag, or `mcp-qdrant`, which the render generates from the catalog for
the search server of an add-on.
"""

from __future__ import annotations

import argparse
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from install_helpers import Installation
from test_doctor_rag import Docker

from lib import cli_addon, common, doctor, envtree, rag_chat, render_core, resolve, secrets

REAL_REPO = Path(__file__).resolve().parents[2]
GATEWAY = {"name": "Private-LLM", "baseURL": "http://litellm:4000/v1", "models": {"fetch": True}}


def _routes(**classes: str) -> dict:
    return {"model_list": [
        {"model_name": name, "model_info": {"papaia_max_class": value}}
        for name, value in classes.items()
    ]}


def _chat(*custom: dict, **endpoints) -> dict:
    return {"endpoints": {"custom": list(custom), **endpoints},
            "mcpServers": {"Qdrant": {"url": "http://qdrant-mcp:8000/mcp"}}}


# ── the computed class ─────────────────────────────────────────────────────


def test_the_class_is_the_lowest_route_class_of_the_gateway():
    gateway = _routes(**{"papaia-chat": "professional_secret", "local": "confidential"})
    assert rag_chat.chat_route_class(_chat(GATEWAY), gateway) == "confidential"


def test_one_public_route_lowers_the_class_for_the_whole_chat():
    gateway = _routes(**{"papaia-chat": "professional_secret", "hosted": "public"})
    assert rag_chat.chat_route_class(_chat(GATEWAY), gateway) == "public"


@pytest.mark.parametrize("chat", [
    _chat(GATEWAY, {"name": "Hosted", "baseURL": "https://api.example.invalid/v1"}),
    _chat(GATEWAY, hostedProvider={"apiKey": "user_provided"}),
    _chat({"name": "Near", "baseURL": "http://litellm:40000/v1"}),
])
def test_an_endpoint_outside_the_gateway_makes_the_chat_public(chat):
    gateway = _routes(**{"papaia-chat": "professional_secret"})
    assert rag_chat.outside_endpoints(chat)
    assert rag_chat.chat_route_class(chat, gateway) == "public"


def test_a_section_that_only_configures_the_chat_is_no_provider():
    chat = _chat(GATEWAY, all={"streamRate": 25}, assistants_like={"disableBuilder": True})
    assert rag_chat.outside_endpoints(chat) == []


@pytest.mark.parametrize("gateway", [None, {"model_list": []},
                                     {"model_list": [{"model_name": "x"}]}])
def test_without_usable_routes_the_chat_is_public(gateway):
    assert rag_chat.chat_route_class(_chat(GATEWAY), gateway) == "public"


def test_a_header_off_the_scale_is_refused():
    chat = _chat(GATEWAY)
    chat["mcpServers"]["Qdrant"]["headers"] = {rag_chat.HEADER: "secret"}
    with pytest.raises(rag_chat.RagChatError):
        rag_chat.check_rendered(chat)


def test_the_web_tools_count_only_while_their_profile_runs():
    chat = _chat(GATEWAY)
    chat["webSearch"] = {"searxngInstanceUrl": "http://searxng:8080"}
    chat["mcpServers"]["FirecrawlMCP"] = {"url": "http://mcp-firecrawl:3000/mcp"}
    assert rag_chat.web_tools(chat, ["librechat", "rag"]) == []
    assert rag_chat.web_tools(chat, ["librechat-websearch"]) == ["webSearch", "FirecrawlMCP"]


# ── the render ─────────────────────────────────────────────────────────────


def _setup(repo_root: Path, config_dir: Path, profiles: str) -> None:
    shutil.copytree(REAL_REPO / "src" / "ai" / "rag" / "integration",
                    repo_root / "src" / "ai" / "rag" / "integration")
    envtree.init(config_dir, repo_root, env_name="papaia")
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    tree = secrets.generate_missing_secrets(tree, envtree.load_seed_tree(repo_root))
    args = resolve.SetupArgs(config_dir=config_dir, app_host="http://host.docker.internal",
                             non_interactive=True)
    tree = resolve.resolve_hostnames(tree, args)
    tree = resolve.resolve_multi_env(tree, args)
    tree = resolve.resolve_reverse_proxy(tree, args)
    envtree.persist_tree(tree, config_dir, repo_root)
    env = common.parse_env_file(config_dir / ".env")
    env["COMPOSE_PROFILES"] = profiles
    (config_dir / ".env").write_text("".join(f"{k}={v}\n" for k, v in env.items()),
                                     encoding="utf-8")


def _overlay(config_dir: Path, rel: str, doc: dict) -> None:
    path = config_dir / "overlay" / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")


def _header(config_dir: Path) -> str | None:
    rendered = yaml.safe_load((config_dir / render_core.LIBRECHAT_CONFIG).read_text("utf-8"))
    entry = rendered["mcpServers"]["Qdrant"]
    assert entry["headers"]["Authorization"] == "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}"
    return entry["headers"].get(rag_chat.HEADER)


def _gateway_models(config_dir: Path, **classes: str) -> None:
    _overlay(config_dir, "ai/litellm/config.yaml", {"model_list": [
        {"model_name": name, "model_info": {"papaia_max_class": value}}
        for name, value in classes.items()
    ]})


def test_the_render_sets_the_lowest_route_class_of_the_gateway(repo_root, config_dir):
    _setup(repo_root, config_dir, "litellm,librechat,rag")
    _gateway_models(config_dir, local="confidential", other="employee")
    render_core.render(config_dir, repo_root)
    assert _header(config_dir) == "employee"


def test_a_public_route_makes_the_header_public(repo_root, config_dir):
    _setup(repo_root, config_dir, "litellm,librechat,rag")
    _gateway_models(config_dir, local="confidential", hosted="public")
    render_core.render(config_dir, repo_root)
    assert _header(config_dir) == "public"


def test_without_the_gateway_the_header_is_public(repo_root, config_dir):
    _setup(repo_root, config_dir, "librechat,rag")
    render_core.render(config_dir, repo_root)
    assert _header(config_dir) == "public"


def test_without_the_profile_there_is_no_entry_and_no_header(repo_root, config_dir):
    _setup(repo_root, config_dir, "litellm,librechat")
    render_core.render(config_dir, repo_root)
    rendered = yaml.safe_load((config_dir / render_core.LIBRECHAT_CONFIG).read_text("utf-8"))
    assert "Qdrant" not in rendered["mcpServers"]


def test_an_endpoint_the_overlay_adds_outside_the_gateway_makes_the_header_public(
    repo_root, config_dir
):
    _setup(repo_root, config_dir, "litellm,librechat,rag")
    _gateway_models(config_dir, local="confidential")
    _overlay(config_dir, render_core.LIBRECHAT_CONFIG, {"endpoints": {"custom": [
        {"name": "Hosted", "baseURL": "https://api.example.invalid/v1"}]}})
    render_core.render(config_dir, repo_root)
    assert _header(config_dir) == "public"


def test_the_overlay_sets_the_header_and_a_raise_is_reported(repo_root, config_dir, caplog):
    _setup(repo_root, config_dir, "litellm,librechat,rag")
    _gateway_models(config_dir, local="confidential", hosted="public")
    _overlay(config_dir, render_core.LIBRECHAT_CONFIG,
             {"mcpServers": {"Qdrant": {"headers": {rag_chat.HEADER: "internal"}}}})
    with caplog.at_level(logging.WARNING):
        render_core.render(config_dir, repo_root)
    assert _header(config_dir) == "internal"
    assert any("above public" in r.getMessage() for r in caplog.records)


def test_a_lower_header_from_the_overlay_is_not_reported(repo_root, config_dir, caplog):
    _setup(repo_root, config_dir, "litellm,librechat,rag")
    _gateway_models(config_dir, local="confidential")
    _overlay(config_dir, render_core.LIBRECHAT_CONFIG,
             {"mcpServers": {"Qdrant": {"headers": {rag_chat.HEADER: "public"}}}})
    with caplog.at_level(logging.WARNING):
        render_core.render(config_dir, repo_root)
    assert _header(config_dir) == "public"
    assert not any(rag_chat.HEADER in r.getMessage() for r in caplog.records)


def test_a_header_off_the_scale_stops_the_render(repo_root, config_dir):
    _setup(repo_root, config_dir, "litellm,librechat,rag")
    _overlay(config_dir, render_core.LIBRECHAT_CONFIG,
             {"mcpServers": {"Qdrant": {"headers": {rag_chat.HEADER: "top-secret"}}}})
    with pytest.raises(render_core.RenderError, match=rag_chat.HEADER):
        render_core.render(config_dir, repo_root)


def test_the_render_stays_idempotent(repo_root, config_dir):
    _setup(repo_root, config_dir, "litellm,librechat,rag")
    _gateway_models(config_dir, local="confidential")
    render_core.render(config_dir, repo_root)
    first = (config_dir / render_core.LIBRECHAT_CONFIG).read_bytes()
    render_core.render(config_dir, repo_root)
    assert (config_dir / render_core.LIBRECHAT_CONFIG).read_bytes() == first


# ── doctor rag ─────────────────────────────────────────────────────────────


def _doctor_config(tmp_path: Path, profiles: str, librechat: dict, gateway: dict) -> Path:
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    (config / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
    # An installation with `rag` routes an embedding model; `doctor rag` warns without one.
    embed = {"model_name": "papaia-embed",
             "model_info": {"mode": "embedding", "papaia_max_class": "professional_secret"}}
    gateway = {**gateway, "model_list": [*gateway["model_list"], embed]}
    for rel, doc in ((render_core.LIBRECHAT_CONFIG, librechat),
                     ("ai/litellm/config.yaml", gateway)):
        (config / rel).parent.mkdir(parents=True, exist_ok=True)
        (config / rel).write_text(yaml.safe_dump(doc), encoding="utf-8")
    return config


def _check(config: Path, monkeypatch) -> doctor.CheckResult:
    monkeypatch.setattr(doctor, "_core_container", lambda ctx, service: None)
    ctx = doctor.Context(config, REAL_REPO, run=Docker({}, {}), probes=doctor.Probes(),
                         now=datetime.now(timezone.utc))
    return doctor.check_rag(ctx)


def _with_header(value: str, **extra) -> dict:
    chat = _chat(GATEWAY)
    chat["mcpServers"]["Qdrant"]["headers"] = {rag_chat.HEADER: value}
    chat.update(extra)
    return chat


def test_doctor_passes_a_header_at_the_computed_class(tmp_path, monkeypatch):
    config = _doctor_config(tmp_path, "litellm,librechat,rag", _with_header("confidential"),
                            _routes(local="confidential"))
    result = _check(config, monkeypatch)
    assert result.status == doctor.PASS, result.summary
    assert result.details["chat_route_class"] == "confidential"


def test_doctor_warns_about_a_raised_header(tmp_path, monkeypatch):
    config = _doctor_config(tmp_path, "litellm,librechat,rag", _with_header("confidential"),
                            _routes(local="confidential", hosted="public"))
    result = _check(config, monkeypatch)
    assert result.status == doctor.WARN
    assert "above public" in result.summary


def test_doctor_warns_while_web_tools_run_beside_a_class_above_public(tmp_path, monkeypatch):
    chat = _with_header("internal", webSearch={"searxngInstanceUrl": "http://searxng:8080"})
    config = _doctor_config(tmp_path, "litellm,librechat,librechat-websearch,rag", chat,
                            _routes(local="internal"))
    result = _check(config, monkeypatch)
    assert result.status == doctor.WARN
    assert "offers webSearch beside RAG collections up to internal" in result.summary
    assert result.details["chat_web_tools"] == ["webSearch"]


def test_doctor_counts_a_missing_header_as_the_search_servers_default(tmp_path, monkeypatch):
    chat = _chat(GATEWAY)
    chat["mcpServers"]["Qdrant"].pop("headers", None)
    chat["webSearch"] = {"searxngInstanceUrl": "http://searxng:8080"}
    config = _doctor_config(tmp_path, "litellm,librechat,librechat-websearch,rag", chat,
                            _routes(local="internal", hosted="public"))
    result = _check(config, monkeypatch)
    assert result.status == doctor.WARN
    assert "offers webSearch beside RAG collections up to internal" in result.summary


def test_doctor_accepts_web_tools_beside_a_public_header(tmp_path, monkeypatch):
    chat = _with_header("public", webSearch={"searxngInstanceUrl": "http://searxng:8080"})
    config = _doctor_config(tmp_path, "litellm,librechat,librechat-websearch,rag", chat,
                            _routes(local="internal", hosted="public"))
    assert _check(config, monkeypatch).status == doctor.PASS


def test_a_declared_database_model_lowers_the_class_of_the_chat():
    gateway = {"model_list": [
        {"model_name": "papaia-chat", "model_info": {"papaia_max_class": "confidential"}}
    ]}
    env = {"PAPAIA_MODEL_DATABASE_ROUTES": "db-model=internal"}
    assert rag_chat.chat_route_class(_chat(GATEWAY), gateway) == "confidential"
    assert rag_chat.chat_route_class(_chat(GATEWAY), gateway, env) == "internal"
    env = {"PAPAIA_MODEL_DATABASE_ROUTES": "db-model"}
    assert rag_chat.chat_route_class(_chat(GATEWAY), gateway, env) == "public"


# ── the search server of an add-on ─────────────────────────────────────────


def _catalog_chat(**headers) -> dict:
    """The chat configuration with the generated entry of an add-on's search server, beside
    entries of other tool servers."""
    entry: dict = {"url": "http://qdrant-mcp:8000/mcp"}
    if headers:
        entry["headers"] = dict(headers)
    return {"endpoints": {"custom": [GATEWAY]},
            "mcpServers": {"mcp-qdrant": entry,
                           "mcp-qdrant-ingest": {"url": "http://qdrant-ingest:8300/mcp"},
                           "FirecrawlMCP": {"url": "http://mcp-firecrawl:3000/mcp"}}}


def test_the_search_servers_entries_are_found_by_name_and_audience():
    assert rag_chat.search_servers(_chat(GATEWAY)) == ["Qdrant"]
    assert rag_chat.search_servers(_catalog_chat()) == ["mcp-qdrant"]
    assert rag_chat.search_servers({"mcpServers": {"mcp-qdrant-ingest": {}}}) == []
    assert rag_chat.search_servers({"mcpServers": {"mcp-qdrant": None}}) == []
    assert rag_chat.header_layer("internal", ["mcp-qdrant"]) == {
        "mcpServers": {"mcp-qdrant": {"headers": {rag_chat.HEADER: "internal"}}}
    }


def test_a_header_off_the_scale_names_the_entry_of_the_addon():
    chat = _catalog_chat(**{rag_chat.HEADER: "secret"})
    with pytest.raises(rag_chat.RagChatError, match="mcpServers.mcp-qdrant"):
        rag_chat.check_rendered(chat, "mcp-qdrant")


def _operation(name: str, effect: str) -> dict:
    return {
        "name": name,
        "version": 1,
        "title": {"de": name, "en": name},
        "via": "tools",
        "effect": effect,
        "retry": "safe",
        "input_schema": {"type": "object"},
        "output_schema": {"type": "object"},
        "data_class_max": "internal",
        "rights_check": "server",
    }


def _search_addon(tmp_path: Path, name: str) -> Path:
    """An add-on that serves the search server's audience, as `qdrant` and `qdrant-connect`
    declare it in `exposes:`; it ships no chat fragment."""
    path = tmp_path / "addons" / name
    path.mkdir(parents=True)
    manifest = {
        "name": name,
        "version": "3.0.2",
        "requires": {"addon_api": [7]},
        "exposes": [{
            "id": "qdrant.collections",
            "kind": "mcp",
            "title": {"de": "Vektorsammlungen", "en": "Vector collections"},
            "description": {"de": "Sammlungen durchsuchen.", "en": "Search collections."},
            "address": {"service": "qdrant-mcp", "port": 8000, "path": "/mcp"},
            "audience": "mcp-qdrant",
            "identity": ["person"],
            "standard_operations": ["check_access"],
            "operations": [
                _operation("list_collections", "read"),
                {**_operation("check_access", "check"),
                 "resource": {"type": "collection", "id_field": "id"},
                 "input_schema": {"type": "object", "properties": {"id": {"type": "string"}}}},
            ],
        }],
    }
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False),
                                          encoding="utf-8")
    (path / "docker-compose.yml").write_text(
        "services:\n  qdrant-mcp:\n    image: example.invalid/qdrant-mcp:1.0.0\n",
        encoding="utf-8")
    return path


def _with_addon(tmp_path: Path, name: str) -> Installation:
    """An installation without the profile rag and with the add-on `name`, which the shipped
    compatibility matrix names as a module of the suite."""
    inst = Installation(tmp_path, ["--app-host=https://papaia.example.org"])
    (inst.repo / "compat").mkdir(exist_ok=True)
    shutil.copyfile(REAL_REPO / "compat" / "suite.yaml", inst.repo / "compat" / "suite.yaml")
    inst.setup(*inst.flags)
    args = argparse.Namespace(
        config_dir=str(inst.config), repo_root=str(inst.repo), name=name,
        path=str(_search_addon(tmp_path, name)), version=None, force=False, node=None,
    )
    assert cli_addon.cmd_addon_install(args) == 0
    return inst


def _servers(config_dir: Path) -> dict:
    rendered = yaml.safe_load((config_dir / render_core.LIBRECHAT_CONFIG).read_text("utf-8"))
    return rendered["mcpServers"]


def _computed(config_dir: Path) -> str:
    """The lowest route class of the chat's models in the rendered files."""
    rendered = yaml.safe_load((config_dir / render_core.LIBRECHAT_CONFIG).read_text("utf-8"))
    gateway = yaml.safe_load((config_dir / "ai/litellm/config.yaml").read_text("utf-8"))
    return rag_chat.chat_route_class(rendered, gateway,
                                     common.parse_env_file(config_dir / ".env"))


@pytest.mark.parametrize("addon", ["qdrant", "qdrant-connect"])
def test_the_render_names_the_route_class_to_the_search_server_of_an_addon(tmp_path, addon):
    inst = _with_addon(tmp_path, addon)
    servers = _servers(inst.config)
    assert "Qdrant" not in servers
    headers = servers["mcp-qdrant"]["headers"]
    assert headers["Authorization"] == "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}"
    assert headers[rag_chat.HEADER] == _computed(inst.config)
    # Only the search server gets the header.
    assert len(servers) > 1
    assert all(rag_chat.HEADER not in (entry.get("headers") or {})
               for name, entry in servers.items() if name != "mcp-qdrant")

    _gateway_models(inst.config, hosted="public")
    render_core.render(inst.config, inst.repo)
    assert _servers(inst.config)["mcp-qdrant"]["headers"][rag_chat.HEADER] == "public"


def test_the_overlay_and_doctor_rules_hold_for_the_search_server_of_an_addon(
    tmp_path, monkeypatch, caplog
):
    inst = _with_addon(tmp_path, "qdrant")
    _gateway_models(inst.config, hosted="public")
    monkeypatch.setattr(doctor, "_core_container", lambda ctx, service: None)

    def check() -> doctor.CheckResult:
        return doctor.check_rag(doctor.Context(
            inst.config, inst.repo, run=Docker({}, {}), probes=doctor.Probes(),
            now=datetime.now(timezone.utc)))

    def set_header(value: str) -> None:
        _overlay(inst.config, render_core.LIBRECHAT_CONFIG,
                 {"mcpServers": {"mcp-qdrant": {"headers": {rag_chat.HEADER: value}}}})
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            render_core.render(inst.config, inst.repo)

    render_core.render(inst.config, inst.repo)
    result = check()
    assert result.status == doctor.PASS, result.summary
    assert result.details["chat_route_class"] == "public"

    set_header("internal")
    assert _servers(inst.config)["mcp-qdrant"]["headers"][rag_chat.HEADER] == "internal"
    assert any("MCP server mcp-qdrant to internal, above public" in r.getMessage()
               for r in caplog.records)
    result = check()
    assert result.status == doctor.WARN
    assert "MCP server mcp-qdrant to internal, above public" in result.summary

    set_header("public")
    assert not any(rag_chat.HEADER in r.getMessage() for r in caplog.records)

    first = (inst.config / render_core.LIBRECHAT_CONFIG).read_bytes()
    render_core.render(inst.config, inst.repo)
    assert (inst.config / render_core.LIBRECHAT_CONFIG).read_bytes() == first

    with pytest.raises(render_core.RenderError, match="mcpServers.mcp-qdrant"):
        set_header("top-secret")


@pytest.mark.parametrize("profiles, chat, status, words", [
    ("litellm,librechat", _catalog_chat(**{rag_chat.HEADER: "confidential"}), doctor.PASS,
     "the rag profile is off; the chat hands the search server it reaches the route class "
     "confidential"),
    ("litellm,librechat", _catalog_chat(**{rag_chat.HEADER: "professional_secret"}),
     doctor.WARN, "above confidential"),
    ("litellm,librechat", _catalog_chat(), doctor.WARN,
     "mcp-qdrant has no X-Papaia-Route-Class header"),
    ("litellm,librechat", {"mcpServers": {"FirecrawlMCP": {}}}, doctor.SKIP,
     "the rag profile is off"),
    ("litellm,work", _catalog_chat(), doctor.SKIP, "the rag profile is off"),
], ids=["computed", "raised", "missing", "no-search-server", "chat-off"])
def test_doctor_reports_the_header_while_the_profile_is_off(
    tmp_path, monkeypatch, profiles, chat, status, words
):
    config = _doctor_config(tmp_path, profiles, chat, _routes(local="confidential"))
    result = _check(config, monkeypatch)
    assert result.status == status, result.summary
    assert words in result.summary

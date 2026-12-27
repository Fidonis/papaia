"""No web tools by default beside the RAG search server (Fidonis/papaia#862, docs/rag.md).

A model spec that starts with the search server, `Qdrant` of the profile rag or `mcp-qdrant`
of an add-on, gets no web search and no scraper from the installation defaults while that
entry returns collections above `public`.
What the spec sets itself stays; `doctor rag` reports that combination.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import chat_tools, rag_chat

QDRANT = rag_chat.SERVER
ADDON = rag_chat.AUDIENCE
SCRAPER = rag_chat.WEB_TOOL_SERVERS[0]


def _merged(*specs: dict) -> dict:
    return {
        "mcpServers": {QDRANT: {"url": "http://qdrant-mcp:8000/mcp"},
                       SCRAPER: {"url": "http://firecrawl-mcp:3000/mcp"}},
        "modelSpecs": {"list": list(specs)},
    }


def _spec(name: str, **extra) -> dict:
    return {"name": name, "preset": {"endpoint": "Private-LLM", "model": name}, **extra}


def _defaults(merged: dict, servers: list[str]) -> list[chat_tools.Own]:
    """What the render does: read what the specs set, add the defaults, add servers."""
    own = chat_tools.own_settings(merged)
    chat_tools.apply(merged, ["webSearch", "fileSearch"])
    for spec in merged["modelSpecs"]["list"]:
        names = spec.setdefault("mcpServers", [])
        names += [s for s in servers if s not in names]
    return own


def _separate(merged: dict, own: list, route_class: str | None) -> list[str]:
    """The render sets the header on the search server's entries, then separates."""
    if route_class is not None:
        for name in rag_chat.search_servers(merged):
            merged["mcpServers"][name]["headers"] = {rag_chat.HEADER: route_class}
    return chat_tools.separate_web(merged, own)


def _by_name(merged: dict) -> dict[str, dict]:
    return {s["name"]: s for s in merged["modelSpecs"]["list"]}


def test_a_spec_with_the_search_server_starts_without_web_tools():
    merged = _merged(_spec("local"))
    own = _defaults(merged, [QDRANT, SCRAPER])

    assert _separate(merged, own, "internal") == ["local"]

    spec = _by_name(merged)["local"]
    assert spec["webSearch"] is False
    assert spec["mcpServers"] == [QDRANT]
    assert spec["fileSearch"] is True


def test_a_spec_without_the_search_server_keeps_its_web_tools():
    merged = _merged(_spec("web"))
    own = _defaults(merged, [SCRAPER])

    assert _separate(merged, own, "internal") == []

    spec = _by_name(merged)["web"]
    assert spec["webSearch"] is True
    assert spec["mcpServers"] == [SCRAPER]


def test_the_search_server_the_spec_names_itself_counts_too():
    merged = _merged(_spec("own", mcpServers=[QDRANT]))
    own = _defaults(merged, [])

    _separate(merged, own, "confidential")

    assert _by_name(merged)["own"]["webSearch"] is False


def test_nothing_changes_while_the_search_server_returns_only_public():
    merged = _merged(_spec("local"))
    own = _defaults(merged, [QDRANT, SCRAPER])

    assert _separate(merged, own, "public") == []

    spec = _by_name(merged)["local"]
    assert spec["webSearch"] is True
    assert spec["mcpServers"] == [QDRANT, SCRAPER]


def test_a_missing_header_counts_as_the_search_servers_default_class():
    # The search server applies RBAC_DEFAULT_ROUTE_CLASS to a request without the header,
    # so a missing header is not `public`.
    merged = _merged(_spec("local"))
    own = _defaults(merged, [QDRANT, SCRAPER])

    assert _separate(merged, own, None) == ["local"]
    assert _by_name(merged)["local"]["mcpServers"] == [QDRANT]


def test_nothing_changes_without_a_search_server_in_the_configuration():
    merged = _merged(_spec("left-over", mcpServers=[QDRANT]))
    del merged["mcpServers"][QDRANT]
    own = _defaults(merged, [SCRAPER])

    assert _separate(merged, own, None) == []
    assert _by_name(merged)["left-over"]["webSearch"] is True


def test_the_default_class_is_the_one_of_the_search_server():
    compose = Path(__file__).resolve().parents[2] / "src" / "ai" / "rag" / "docker-compose.yml"
    services = yaml.safe_load(compose.read_text(encoding="utf-8"))["services"]
    env = services["qdrant-mcp"]["environment"]
    assert env["RBAC_DEFAULT_ROUTE_CLASS"] == rag_chat.SERVER_DEFAULT_CLASS


def test_what_the_spec_sets_itself_stays():
    merged = _merged(_spec("both", webSearch=True, mcpServers=[QDRANT, SCRAPER]))
    own = _defaults(merged, [])

    assert _separate(merged, own, "internal") == []

    spec = _by_name(merged)["both"]
    assert spec["webSearch"] is True
    assert spec["mcpServers"] == [QDRANT, SCRAPER]


def test_a_spec_that_switches_web_search_off_itself_is_left_as_it_is():
    merged = _merged(_spec("off", webSearch=False))
    own = _defaults(merged, [QDRANT])

    assert _separate(merged, own, "internal") == []
    assert _by_name(merged)["off"]["webSearch"] is False


def test_a_file_without_model_specs_is_left_alone():
    merged = {"mcpServers": {QDRANT: {}}}
    assert chat_tools.separate_web(merged, chat_tools.own_settings(merged)) == []
    assert merged == {"mcpServers": {QDRANT: {}}}


@pytest.mark.parametrize(
    "header",
    [f"    headers:\n      {rag_chat.HEADER}: internal\n", ""],
    ids=["header", "no-header"],
)
def test_the_render_separates_them_in_the_written_file(
    repo_root: Path, config_dir: Path, header: str
):
    from test_render_core import _set_profiles, _setup_minimal

    from lib import render_core

    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, "keycloak,librechat,litellm,librechat-websearch")
    overlay = config_dir / "overlay" / "ai" / "librechat" / "librechat.yaml"
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text(
        "mcpServers:\n"
        f"  {QDRANT}:\n"
        "    url: http://qdrant-mcp:8000/mcp\n"
        f"{header}"
        "modelSpecs:\n"
        "  list:\n"
        "    - name: rag\n"
        f"      mcpServers: [{QDRANT}]\n"
        "      preset: {endpoint: Private-LLM, model: local}\n"
        "    - name: plain\n"
        "      preset: {endpoint: Private-LLM, model: local}\n",
        encoding="utf-8",
    )

    render_core.render(config_dir, repo_root)

    rendered = yaml.safe_load((config_dir / "ai/librechat/librechat.yaml").read_text("utf-8"))
    specs = {s["name"]: s for s in rendered["modelSpecs"]["list"]}
    assert specs["rag"]["webSearch"] is False
    assert specs["plain"]["webSearch"] is True


def _addon(*specs: dict, **headers: str) -> dict:
    """The configuration with the entry of an add-on's search server."""
    merged = _merged(*specs)
    entry = merged["mcpServers"].pop(QDRANT)
    merged["mcpServers"][ADDON] = dict(entry, **headers)
    return merged


def test_a_spec_with_the_search_server_of_an_add_on_starts_without_web_tools():
    merged = _addon(_spec("local"))
    own = _defaults(merged, [ADDON, SCRAPER])

    assert _separate(merged, own, "internal") == ["local"]

    spec = _by_name(merged)["local"]
    assert spec["webSearch"] is False
    assert spec["mcpServers"] == [ADDON]


def test_an_add_on_entry_at_public_keeps_the_web_tools():
    merged = _addon(_spec("local"))
    own = _defaults(merged, [ADDON, SCRAPER])

    assert _separate(merged, own, "public") == []
    assert _by_name(merged)["local"]["webSearch"] is True


def test_each_entry_is_judged_by_its_own_header():
    merged = _merged(_spec("core", mcpServers=[QDRANT]), _spec("addon", mcpServers=[ADDON]))
    merged["mcpServers"][QDRANT]["headers"] = {rag_chat.HEADER: "public"}
    merged["mcpServers"][ADDON] = {"headers": {rag_chat.HEADER: "internal"}}
    own = _defaults(merged, [])

    assert chat_tools.separate_web(merged, own) == ["addon"]
    assert _by_name(merged)["core"]["webSearch"] is True

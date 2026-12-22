"""The tools every LibreChat model spec preselects in a new chat.

`render` gives every spec of the merged librechat.yaml the tool flags of the installation
setting chat.default_tools (default: web search and file search), unless the spec sets the
flag itself; web search only while its profile is on, and in security profile kritis only
when the operator sets it.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from test_render_core import _set_profiles, _setup_minimal

from lib import chat_tools, common, render_core
from tests import test_hosted_model as hosted
from tests.test_model_routes import _install, _model

LIBRECHAT = "ai/librechat/librechat.yaml"
WITH_WEB_SEARCH = "keycloak,librechat,litellm,librechat-websearch"
WITHOUT_WEB_SEARCH = "keycloak,librechat,litellm"

SPECS = (
    "modelSpecs:\n"
    "  list:\n"
    "    - name: local\n"
    "      preset: {endpoint: Private-LLM, model: local}\n"
    "    - name: no-search\n"
    "      webSearch: false\n"
    "      preset: {endpoint: Private-LLM, model: other}\n"
)


def _overlay(config_dir: Path, text: str) -> None:
    path = config_dir / "overlay" / LIBRECHAT
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _choose(config_dir: Path, tools: list[str]) -> None:
    path = config_dir / chat_tools.OVERLAY
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(chat_tools.dump(tools))


def _specs(config_dir: Path, repo_root: Path) -> dict[str, dict]:
    render_core.render(config_dir, repo_root)
    rendered = yaml.safe_load((config_dir / LIBRECHAT).read_text(encoding="utf-8"))
    return {spec["name"]: spec for spec in rendered["modelSpecs"]["list"]}


def test_every_spec_gets_web_and_file_search_by_default(
    repo_root: Path, config_dir: Path
) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, WITH_WEB_SEARCH)
    _overlay(config_dir, SPECS)

    specs = _specs(config_dir, repo_root)

    assert specs["local"]["webSearch"] is True
    assert specs["local"]["fileSearch"] is True
    assert "executeCode" not in specs["local"]
    assert "memory" not in specs["local"]
    assert "artifacts" not in specs["local"]


def test_a_flag_the_spec_sets_itself_is_kept(repo_root: Path, config_dir: Path) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, WITH_WEB_SEARCH)
    _overlay(config_dir, SPECS)

    specs = _specs(config_dir, repo_root)

    assert specs["no-search"]["webSearch"] is False
    assert specs["no-search"]["fileSearch"] is True


def test_web_search_is_not_preselected_without_its_profile(
    repo_root: Path, config_dir: Path
) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, WITHOUT_WEB_SEARCH)
    _overlay(config_dir, SPECS)

    specs = _specs(config_dir, repo_root)

    assert "webSearch" not in specs["local"]
    assert specs["local"]["fileSearch"] is True


@pytest.mark.parametrize(
    ("tools", "expected"),
    [
        ([], {}),
        (["fileSearch"], {"fileSearch": True}),
        (["webSearch", "artifacts"], {"webSearch": True, "artifacts": True}),
    ],
)
def test_the_setting_chooses_the_tools(
    repo_root: Path, config_dir: Path, tools: list[str], expected: dict
) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, WITH_WEB_SEARCH)
    _choose(config_dir, tools)
    _overlay(config_dir, SPECS)

    local = _specs(config_dir, repo_root)["local"]

    assert {k: v for k, v in local.items() if k in chat_tools.FLAGS} == expected


def test_a_stored_unknown_tool_stops_the_render(repo_root: Path, config_dir: Path) -> None:
    _setup_minimal(repo_root, config_dir)
    path = config_dir / chat_tools.OVERLAY
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("default_tools: [webSearch, codeRunner]\n", encoding="utf-8")
    _overlay(config_dir, SPECS)

    with pytest.raises(render_core.RenderError, match="unknown tool\\(s\\) codeRunner"):
        render_core.render(config_dir, repo_root)


def test_start_recreates_librechat_when_its_rendered_file_changes(
    repo_root: Path, config_dir: Path
) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, WITH_WEB_SEARCH)
    _overlay(config_dir, SPECS)
    label = config_dir / render_core.LIBRECHAT_CONFIG_OVERRIDE

    render_core.render(config_dir, repo_root)
    first = label.read_text(encoding="utf-8")
    render_core.render(config_dir, repo_root)
    assert label.read_text(encoding="utf-8") == first
    _choose(config_dir, ["fileSearch"])
    render_core.render(config_dir, repo_root)

    assert "org.papaia.config-hash" in first
    assert label.read_text(encoding="utf-8") != first


def test_a_file_without_model_specs_is_left_alone(repo_root: Path, config_dir: Path) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, WITH_WEB_SEARCH)
    render_core.render(config_dir, repo_root)
    rendered = yaml.safe_load((config_dir / LIBRECHAT).read_text(encoding="utf-8"))

    assert "modelSpecs" not in rendered


def test_preview_shows_the_defaults_render_writes(repo_root: Path, config_dir: Path) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, WITH_WEB_SEARCH)

    result = render_core.preview(config_dir, repo_root, LIBRECHAT, SPECS)
    local = yaml.safe_load(result["preview"])["modelSpecs"]["list"][0]

    assert local["webSearch"] is True
    assert local["fileSearch"] is True


# ── security profile kritis ──────────────────────────────────────────────


def _set_security_profile(config_dir: Path, profile: str) -> None:
    env_path = config_dir / ".env"
    values = common.parse_env_file(env_path)
    values["PAPAIA_SECURITY_PROFILE"] = profile
    env_path.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")


def _kritis(repo_root: Path, config_dir: Path) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, WITH_WEB_SEARCH)
    values = common.parse_env_file(config_dir / ".env")
    # kritis takes https hosts only.
    (config_dir / ".env").write_text(
        "".join(f"{k}={v.replace('http://', 'https://')}\n" for k, v in values.items()),
        encoding="utf-8",
    )
    _set_security_profile(config_dir, "kritis")


def test_kritis_preselects_no_web_search_by_default(repo_root: Path, config_dir: Path) -> None:
    _kritis(repo_root, config_dir)
    _overlay(config_dir, SPECS)

    specs = _specs(config_dir, repo_root)

    assert "webSearch" not in specs["local"]
    assert specs["local"]["fileSearch"] is True


def test_kritis_takes_the_operators_web_search_and_says_so(
    repo_root: Path, config_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _kritis(repo_root, config_dir)
    _choose(config_dir, ["webSearch", "fileSearch"])
    _overlay(config_dir, SPECS)

    specs = _specs(config_dir, repo_root)

    assert specs["local"]["webSearch"] is True
    assert "this security profile leaves out" in caplog.text


def test_kritis_keeps_a_spec_that_asks_for_web_search(repo_root: Path, config_dir: Path) -> None:
    _kritis(repo_root, config_dir)
    _overlay(config_dir, SPECS.replace("webSearch: false", "webSearch: true"))

    specs = _specs(config_dir, repo_root)

    assert specs["no-search"]["webSearch"] is True


@pytest.mark.parametrize(("profile", "web"), [("", True), ("standard", True),
                                              ("kritis", False), ("kritiss", False)])
def test_the_default_follows_the_security_profile(
    tmp_path: Path, profile: str, web: bool
) -> None:
    (tmp_path / ".env").write_text(f"PAPAIA_SECURITY_PROFILE={profile}\n", encoding="utf-8")

    assert chat_tools.default_tools(tmp_path) == (
        ["webSearch", "fileSearch"] if web else ["fileSearch"]
    )


# ── chat.default_mcp_servers ─────────────────────────────────────────────

SERVERS = {
    "endpoints": {"custom": [
        {"name": "Private-LLM", "baseURL": "http://litellm:4000/v1"},
        {"name": "Elsewhere", "baseURL": "https://llm.example/v1"},
    ]},
    "mcpServers": {
        "mcp-wiki": {"title": "Wiki", "url": "https://wiki.example/mcp"},
        "mcp-paperless": {"title": "Paperless", "url": "https://dms.example/mcp"},
        "MediaWiki": {"title": "MediaWiki", "url": "https://mw.example/mcp"},
    },
}
CATALOG = {
    "services": [
        {"kind": "mcp", "audience": "mcp-wiki", "address": "https://wiki.example/mcp",
         "operations": [{"data_class_max": "internal"}]},
        {"kind": "mcp", "audience": "papaia-paperless", "address": "https://dms.example/mcp/",
         "operations": [{"data_class_max": "internal"},
                        {"data_class_max": "professional_secret"}]},
    ],
}
ROUTES = {"local": "professional_secret", "cloud": "internal"}


def _apply_servers(merged: dict, config_dir: Path) -> None:
    chat_tools.apply_servers(merged, config_dir, config_dir, lambda: ROUTES)


def _merged(*specs: dict) -> dict:
    return {**yaml.safe_load(yaml.safe_dump(SERVERS)), "modelSpecs": {"list": list(specs)}}


def _spec(name: str, model: str, **extra) -> dict:
    return {"name": name, "preset": {"endpoint": "Private-LLM", "model": model}, **extra}


def _choose_servers(config_dir: Path, servers: list[str]) -> None:
    path = config_dir / chat_tools.OVERLAY
    path.parent.mkdir(parents=True, exist_ok=True)
    data = chat_tools.updated(config_dir, chat_tools.SERVERS_KEY, servers)
    assert data is not None
    path.write_bytes(data)


@pytest.fixture
def catalog_doc(monkeypatch: pytest.MonkeyPatch) -> dict:
    doc = yaml.safe_load(yaml.safe_dump(CATALOG))
    monkeypatch.setattr(chat_tools, "_catalog", lambda _c, _r: doc)
    return doc


def test_a_server_is_preselected_only_where_the_model_may_receive_it(
    tmp_path: Path, catalog_doc: dict
) -> None:
    _choose_servers(tmp_path, ["mcp-wiki", "mcp-paperless"])
    merged = _merged(_spec("local", "local"), _spec("cloud", "cloud"))

    _apply_servers(merged, tmp_path)

    specs = {s["name"]: s for s in merged["modelSpecs"]["list"]}
    assert specs["local"]["mcpServers"] == ["mcp-wiki", "mcp-paperless"]
    assert specs["cloud"]["mcpServers"] == ["mcp-wiki"]


def test_the_servers_a_spec_names_itself_come_first_and_stay(
    tmp_path: Path, catalog_doc: dict
) -> None:
    _choose_servers(tmp_path, ["mcp-wiki"])
    merged = _merged(_spec("cloud", "cloud", mcpServers=["MediaWiki", "mcp-wiki"]))

    _apply_servers(merged, tmp_path)

    assert merged["modelSpecs"]["list"][0]["mcpServers"] == ["MediaWiki", "mcp-wiki"]


def test_a_server_or_model_the_catalog_does_not_describe_is_kept_low(
    tmp_path: Path, catalog_doc: dict
) -> None:
    _choose_servers(tmp_path, ["MediaWiki", "mcp-wiki"])
    merged = _merged(_spec("local", "local"), _spec("unknown", "not-in-catalog"))

    _apply_servers(merged, tmp_path)

    specs = {s["name"]: s for s in merged["modelSpecs"]["list"]}
    # MediaWiki has no catalog entry: professional_secret, which the local route takes.
    assert specs["local"]["mcpServers"] == ["MediaWiki", "mcp-wiki"]
    # A model without a route class gets the lowest class: not even an internal server.
    assert "mcpServers" not in specs["unknown"]


def test_a_removed_server_is_left_out_and_reported(
    tmp_path: Path, catalog_doc: dict, caplog: pytest.LogCaptureFixture
) -> None:
    _choose_servers(tmp_path, ["mcp-gone", "mcp-wiki"])
    merged = _merged(_spec("local", "local"))

    _apply_servers(merged, tmp_path)

    assert merged["modelSpecs"]["list"][0]["mcpServers"] == ["mcp-wiki"]
    assert "mcp-gone" in caplog.text


def test_without_chosen_servers_no_spec_changes(tmp_path: Path, catalog_doc: dict) -> None:
    merged = _merged(_spec("local", "local"))

    _apply_servers(merged, tmp_path)

    assert "mcpServers" not in merged["modelSpecs"]["list"][0]


def test_a_model_of_an_endpoint_outside_the_gateway_is_kept_low(
    tmp_path: Path, catalog_doc: dict
) -> None:
    _choose_servers(tmp_path, ["mcp-wiki"])
    merged = _merged(
        {"name": "elsewhere", "preset": {"endpoint": "Elsewhere", "model": "local"}},
        {"name": "builtin", "preset": {"endpoint": "assistants", "model": "local"}},
        {"name": "no-endpoint", "preset": {"model": "local"}},
    )

    _apply_servers(merged, tmp_path)

    assert all("mcpServers" not in spec for spec in merged["modelSpecs"]["list"])


def test_the_highest_class_of_several_catalog_entries_counts(
    tmp_path: Path, catalog_doc: dict
) -> None:
    catalog_doc["services"].insert(0, {
        "kind": "mcp", "audience": "mcp-wiki",
        "operations": [{"data_class_max": "professional_secret"}],
    })
    _choose_servers(tmp_path, ["mcp-wiki"])
    merged = _merged(_spec("cloud", "cloud"))

    _apply_servers(merged, tmp_path)

    assert "mcpServers" not in merged["modelSpecs"]["list"][0]


def test_a_lowered_route_class_counts_in_the_same_render(
    repo_root: Path, config_dir: Path
) -> None:
    """librechat.yaml is written before LiteLLM's configuration: the preselection must not
    read the classes of the render before."""
    chat = yaml.safe_dump({
        "endpoints": {"custom": [{"name": "Gateway", "baseURL": "http://litellm:4000/v1"}]},
        "mcpServers": {"mcp-own": {"url": "https://own.example/mcp"}},
        "modelSpecs": {"list": [
            {"name": "own", "preset": {"endpoint": "Gateway", "model": "spec-model"}},
        ]},
    })
    _install(repo_root, config_dir,
             _model("spec-model", papaia_max_class="professional_secret"))
    hosted._set_root(config_dir, COMPOSE_PROFILES="librechat,litellm")
    _overlay(config_dir, chat)
    _choose_servers(config_dir, ["mcp-own"])

    assert _specs(config_dir, repo_root)["own"]["mcpServers"] == ["mcp-own"]

    _install(repo_root, config_dir, _model("spec-model", papaia_max_class="internal"))
    hosted._set_root(config_dir, COMPOSE_PROFILES="librechat,litellm")

    assert "mcpServers" not in _specs(config_dir, repo_root)["own"]


def test_both_settings_share_one_file(tmp_path: Path) -> None:
    _choose(tmp_path, ["fileSearch"])
    _choose_servers(tmp_path, ["mcp-wiki"])

    assert chat_tools.stored(tmp_path) == ["fileSearch"]
    assert chat_tools.stored_servers(tmp_path) == ["mcp-wiki"]
    assert chat_tools.updated(tmp_path, chat_tools.SETTING_KEY, None) == yaml.safe_dump(
        {"default_mcp_servers": ["mcp-wiki"]}, sort_keys=False
    ).encode()


def test_the_available_servers_carry_their_class(tmp_path: Path, catalog_doc: dict) -> None:
    path = tmp_path / LIBRECHAT
    path.parent.mkdir(parents=True)
    path.write_text(yaml.safe_dump(SERVERS), encoding="utf-8")

    found = {s.name: s for s in chat_tools.available_servers(tmp_path, tmp_path) or []}

    assert found["mcp-wiki"].data_class == "internal"
    assert found["mcp-paperless"].data_class == "professional_secret"  # matched by address
    assert found["MediaWiki"].described is False
    assert chat_tools.available_servers(tmp_path / "none", tmp_path) is None


@pytest.mark.parametrize("value", ["", " , ", "mcp-gone", "-bad"])
def test_parse_servers_refuses(value: str) -> None:
    with pytest.raises(chat_tools.ChatToolsError):
        chat_tools.parse_servers(value, ["mcp-wiki"])


def test_parse_servers_takes_none_and_known_names() -> None:
    assert chat_tools.parse_servers("none", ["mcp-wiki"]) == []
    assert chat_tools.parse_servers("mcp-wiki, mcp-wiki", ["mcp-wiki"]) == ["mcp-wiki"]

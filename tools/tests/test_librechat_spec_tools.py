"""The tools every LibreChat model spec preselects in a new chat.

`render` gives every spec of the merged librechat.yaml the tool flags of the installation
setting chat.default_tools (default: web search and file search), unless the spec sets the
flag itself; web search only while its profile is on.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from test_render_core import _set_profiles, _setup_minimal

from lib import chat_tools, render_core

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

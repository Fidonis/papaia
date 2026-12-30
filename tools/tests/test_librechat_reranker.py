"""The chat asks for reranking only while the reranker has a model (Fidonis/papaia#1083).

The model gateway refuses the key of a consumer without a model, so each web search logged a
401. `none` is a reranker type of LibreChat 0.8.9: it hands on the passages in their order.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from test_render_core import _set_profiles, _setup_minimal

from lib import envtree, render_core

REPO = Path(__file__).resolve().parents[2]
LIBRECHAT = "ai/librechat/librechat.yaml"
SHIPPED = next(
    line.partition("=")[2]
    for line in (REPO / "src/ai/jinaai/.env.example").read_text(encoding="utf-8").splitlines()
    if line.startswith("RERANKER_MODEL=")
)
SEARCH = {
    "searchProvider": "searxng",
    "jinaApiKey": "${JINA_API_KEY}",
    "jinaApiUrl": "${JINA_API_URL}",
    "rerankerType": "jina",
}
CORE_URL = "http://jina-reranker-api:8000/rerank"


def _env(config_dir: Path, module: str, **values: str) -> None:
    path = config_dir / "ai" / module / ".env"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")


def _search(tmp_path: Path, model: str | None, *, url: str = CORE_URL, base: dict | None = None,
            overlay: dict | None = None) -> dict:
    if model is not None:
        _env(tmp_path, "jinaai", RERANKER_MODEL=model)
    _env(tmp_path, "librechat", JINA_API_URL=url)
    # The overlay is part of the merged configuration, as in the render.
    own = (overlay or {}).get("webSearch") or {}
    merged = {"version": "1", "webSearch": {**SEARCH, **(base or {}), **own}}
    before = yaml.safe_dump(merged)
    found = render_core._without_missing_reranker(merged, overlay, tmp_path, REPO)
    assert yaml.safe_dump(merged) == before
    assert {k: v for k, v in found["webSearch"].items() if k != "rerankerType"} == {
        k: v for k, v in merged["webSearch"].items() if k != "rerankerType"}
    return found["webSearch"]


@pytest.mark.parametrize("model", [None, "", "  ", SHIPPED])
def test_without_a_model_nothing_is_reranked(tmp_path: Path, model: str | None) -> None:
    assert _search(tmp_path, model)["rerankerType"] == "none"


@pytest.mark.parametrize("model", ["papaia-rerank", "rerank/jina-reranker-v2-base-multilingual"])
def test_with_a_model_the_core_reranker_is_asked(tmp_path: Path, model: str) -> None:
    assert _search(tmp_path, model)["rerankerType"] == "jina"


@pytest.mark.parametrize("own", ["jina", "cohere", "none"])
def test_a_type_of_the_overlay_stays(tmp_path: Path, own: str) -> None:
    overlay = {"webSearch": {"rerankerType": own}}
    assert _search(tmp_path, SHIPPED, overlay=overlay)["rerankerType"] == own


def test_an_overlay_for_something_else_does_not_count_as_a_choice(tmp_path: Path) -> None:
    overlay = {"webSearch": {"safeSearch": 2}}
    assert _search(tmp_path, SHIPPED, overlay=overlay)["rerankerType"] == "none"


def test_another_jina_service_is_asked_whatever_the_core_reranker_has(tmp_path: Path) -> None:
    other = "https://api.jina.example/v1/rerank"
    assert _search(tmp_path, SHIPPED, url=other)["rerankerType"] == "jina"
    assert _search(tmp_path, SHIPPED, overlay={"webSearch": {"jinaApiUrl": other}})[
        "rerankerType"] == "jina"
    assert _search(tmp_path, SHIPPED, url="")["rerankerType"] == "none"


def test_another_type_and_a_chat_without_web_search_are_left_alone(tmp_path: Path) -> None:
    assert _search(tmp_path, SHIPPED, base={"rerankerType": "cohere"})["rerankerType"] == "cohere"
    for merged in ({"version": "1"}, {"webSearch": None}, None):
        assert render_core._without_missing_reranker(merged, None, tmp_path, REPO) == merged


def test_the_shipped_configuration_names_the_reranker_of_the_core() -> None:
    chat = yaml.safe_load((REPO / "src" / LIBRECHAT).read_text(encoding="utf-8"))["webSearch"]
    assert (chat["rerankerType"], chat["jinaApiUrl"]) == ("jina", "${JINA_API_URL}")
    example = (REPO / "src/ai/librechat/.env.example").read_text(encoding="utf-8")
    assert f"JINA_API_URL={CORE_URL}\n" in example
    compose = yaml.safe_load(
        (REPO / "src/ai/jinaai/docker-compose.yml").read_text(encoding="utf-8"))
    assert render_core.RERANKER_SERVICE in compose["services"]


def test_a_render_follows_the_model(repo_root: Path, config_dir: Path) -> None:
    _setup_minimal(repo_root, config_dir)
    _set_profiles(config_dir, "keycloak,librechat,litellm,web-search,librechat-websearch")
    example = repo_root / "src" / "ai" / "jinaai" / ".env.example"
    example.parent.mkdir(parents=True, exist_ok=True)
    example.write_text(f"RERANKER_MODEL={SHIPPED}\n", encoding="utf-8")
    source = repo_root / "src" / LIBRECHAT
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(yaml.safe_dump({"version": "1", "webSearch": SEARCH}), encoding="utf-8")

    def rendered(model: str) -> str:
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        tree.setdefault("ai/librechat", {})["JINA_API_URL"] = CORE_URL
        tree.setdefault("ai/jinaai", {})["RERANKER_MODEL"] = model
        envtree.persist_tree(tree, config_dir, repo_root)
        render_core.render(config_dir, repo_root)
        text = (config_dir / LIBRECHAT).read_text(encoding="utf-8")
        return yaml.safe_load(text)["webSearch"]["rerankerType"]

    assert rendered(SHIPPED) == "none"
    assert rendered("papaia-rerank") == "jina"

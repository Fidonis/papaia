"""Reranking through the gateway (ADR 0048 decision 21): a LocalAI model with `reranking:
true` renders as a local rerank route, the catalog leaves it out, and the search server gets
`papaia-rerank` only while that route exists."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import model_gateway, model_routes, rag_network, render_core

REPO = Path(__file__).resolve().parents[2]


def _rendered(config_dir: Path, entries: list[dict]) -> None:
    path = config_dir / model_routes.LITELLM_CONFIG
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"model_list": entries}))


def _rerank(name: str = "papaia-rerank") -> dict:
    return {
        "model_name": name,
        "litellm_params": {"model": "hosted_vllm/bge-reranker-v2-m3",
                           "api_base": "http://localai:8080/v1"},
        "model_info": {"mode": "rerank"},
    }


def _embed() -> dict:
    return {
        "model_name": "papaia-embed",
        "litellm_params": {"model": "hosted_vllm/bge-m3", "api_base": "http://localai:8080/v1"},
        "model_info": {"mode": "embedding"},
    }


def test_the_shipped_reranker_is_a_localai_model_with_reranking():
    doc = yaml.safe_load((REPO / "src/ai/localai/models/bge-reranker-v2-m3.yaml").read_text())
    assert doc["reranking"] is True
    assert doc["name"] == model_gateway.RERANKER_DEFAULT
    assert doc["parameters"]["model"] in model_gateway.LOCAL_RERANKERS[doc["name"]]
    assert model_gateway.ALIASES[model_gateway.RERANK_ALIAS] == model_gateway.DEFAULT_RERANK_VAR


def test_rerank_routes_are_found_by_their_mode():
    config = {"model_list": [_embed(), _rerank(), _rerank("papaia-rerank")]}
    assert model_routes.rerank_aliases(config) == ["papaia-rerank"]
    assert model_routes.embedding_aliases(config) == ["papaia-embed"]


def test_a_localai_reranker_renders_as_a_local_route(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=localai\n")
    url = model_gateway.LOCAL_RERANKERS[model_gateway.RERANKER_DEFAULT]
    original = render_core._effective_text  # noqa: SLF001

    def effective(rel_path, *rest):
        if rel_path == render_core.LOCALAI_MODELS_FILE:
            return url + "\n"
        return original(rel_path, *rest)

    monkeypatch.setattr(render_core, "_effective_text", effective)
    entries = render_core._localai_models(REPO, tmp_path, [])  # noqa: SLF001
    [entry] = [e for e in entries if e["model_name"] == model_gateway.RERANKER_DEFAULT]
    assert entry["litellm_params"]["model"] == "hosted_vllm/bge-reranker-v2-m3"
    assert entry["model_info"] == {"mode": "rerank"}


def test_the_search_server_gets_the_reranker_only_while_the_route_exists(tmp_path):
    (tmp_path / ".env").write_text("PAPAIA_PROJECT=papaia\nCOMPOSE_PROFILES=rag,litellm\n")
    _rendered(tmp_path, [_embed()])
    assert model_gateway.search_reranker(tmp_path) == ""
    doc = rag_network.override(tmp_path, connect=False)
    assert "environment" not in doc["services"].get("qdrant-mcp", {})
    _rendered(tmp_path, [_embed(), _rerank()])
    doc = rag_network.override(tmp_path, connect=False)
    assert doc["services"]["qdrant-mcp"]["environment"] == {"RERANK_MODEL": "papaia-rerank"}


def test_without_a_rendered_gateway_there_is_no_reranker(tmp_path):
    assert model_gateway.search_reranker(tmp_path) == ""


def test_module_keys_may_call_the_rerank_route():
    assert "/v1/rerank" in model_gateway.MODULE_ROUTES
    assert "papaia-rag-search" in model_gateway.RERANK_NEEDS


@pytest.mark.parametrize("name", ["all-proxy-models", "all-team-models", "no-default-models"])
def test_a_route_of_a_reserved_name_goes_on_no_module_key(tmp_path, name):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=rag,litellm\n")
    _rendered(tmp_path, [_embed(), {**_embed(), "model_name": name}, _rerank(), _rerank(name)])
    search, _ = model_gateway.core_module_needs(REPO, "papaia-rag-search", tmp_path)
    ingest, _ = model_gateway.core_module_needs(REPO, "papaia-rag-ingest", tmp_path)
    assert search == ["papaia-embed", "papaia-rerank"]
    assert ingest == ["papaia-embed"]

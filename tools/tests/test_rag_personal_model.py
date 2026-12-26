"""The model name new personal collections of the search server record (Fidonis/papaia#984):
the model behind `papaia-embed`, and the alias only where that model is not known or its route
would refuse what the route of the alias takes."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import model_gateway, model_routes, rag_images, rag_network

REPO = Path(__file__).resolve().parents[2]
ALIAS = rag_images.PERSONAL_EMBEDDING_MODEL
SEARCH = "papaia-rag-search"


def _embed(name: str, model: str = "nomic", cls: str = "internal", **info) -> dict:
    return {
        "model_name": name,
        "litellm_params": {"model": f"hosted_vllm/{model}", "api_base": "http://localai:8080/v1"},
        "model_info": {"mode": "embedding", "papaia_max_class": cls, **info},
    }


def _config(config_dir: Path, entries: list[dict], *, default: str = "") -> None:
    path = config_dir / model_routes.LITELLM_CONFIG
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"model_list": entries}), encoding="utf-8")
    (config_dir / ".env").write_text(
        "PAPAIA_PROJECT=papaia\nCOMPOSE_PROFILES=rag,litellm\n"
        f"PAPAIA_DEFAULT_EMBED_MODEL={default}\n",
        encoding="utf-8",
    )


def _search_env(config_dir: Path) -> dict:
    doc = rag_network.override(config_dir, connect=False)
    return doc["services"].get("qdrant-mcp", {}).get("environment", {})


def test_the_generated_alias_gives_the_name_of_its_model(config_dir):
    env = {model_gateway.DEFAULT_EMBED_VAR: "nomic"}
    config, _ = model_gateway.apply({"model_list": [_embed("nomic")]}, env)
    _config(config_dir, config["model_list"], default="nomic")

    assert [e["model_name"] for e in config["model_list"]] == ["nomic", ALIAS]
    assert model_gateway.personal_embedding_model(config_dir) == "nomic"
    assert _search_env(config_dir) == {"PERSONAL_EMBEDDING_MODEL": "nomic"}


def test_an_alias_of_the_overlay_gives_the_model_with_the_same_deployment(config_dir):
    _config(config_dir, [_embed("nomic"), _embed("other", "other"), _embed(ALIAS)])
    assert model_gateway.personal_embedding_model(config_dir) == "nomic"


def test_the_default_decides_between_two_names_of_one_model(config_dir):
    entries = [_embed("nomic"), _embed("nomic-2"), _embed(ALIAS)]
    _config(config_dir, entries)
    assert model_gateway.personal_embedding_model(config_dir) == ALIAS
    _config(config_dir, entries, default="nomic-2")
    assert model_gateway.personal_embedding_model(config_dir) == "nomic-2"


@pytest.mark.parametrize("entries", [
    [],
    [_embed("nomic")],
    [_embed(ALIAS)],
    [_embed("nomic", "other"), _embed(ALIAS)],
    # Not marked as an embedding route: the key of the search server does not hold it.
    [{**_embed("nomic"), "model_info": {"papaia_max_class": "internal"}}, _embed(ALIAS)],
    # The alias spreads over two deployments, the model names one of them.
    [_embed("nomic"), _embed(ALIAS), _embed(ALIAS, "other")],
], ids=["no model", "no alias", "alias alone", "another model behind it", "no embedding route",
        "two deployments"])
def test_the_alias_stays_where_no_model_is_known_behind_it(config_dir, entries):
    _config(config_dir, entries, default="nomic")
    assert model_gateway.personal_embedding_model(config_dir) == ALIAS
    assert "PERSONAL_EMBEDDING_MODEL" not in _search_env(config_dir)


def test_without_a_rendered_gateway_the_alias_stays(tmp_path):
    assert model_gateway.personal_embedding_model(tmp_path) == ALIAS


@pytest.mark.parametrize(("model", "alias", "expected"), [
    ("internal", "personal", ALIAS),
    ("internal", "professional_secret", ALIAS),
    ("personal", "professional_secret", "nomic"),
    ("personal", "personal", "nomic"),
    ("internal", "internal", "nomic"),
    ("personal", "internal", "nomic"),
])
def test_a_route_that_would_refuse_personal_documents_is_not_named(
    config_dir, model, alias, expected
):
    _config(config_dir, [_embed("nomic", cls=model), _embed(ALIAS, cls=alias)], default="nomic")
    assert model_gateway.personal_embedding_model(config_dir) == expected


def test_the_model_and_the_alias_are_both_judged_personal(config_dir):
    _config(config_dir, [_embed("nomic"), _embed("other", "other"), _embed(ALIAS)])
    _, judged, _ = model_gateway.core_module_judged(config_dir, REPO, SEARCH)
    assert judged == {"nomic": "personal", ALIAS: "personal", "other": "internal"}


def test_the_reranker_and_the_personal_model_are_set_together(config_dir):
    rerank = _embed(model_gateway.RERANK_ALIAS, "bge-reranker", mode="rerank")
    _config(config_dir, [_embed("nomic"), _embed(ALIAS), rerank])
    assert _search_env(config_dir) == {
        "PERSONAL_EMBEDDING_MODEL": "nomic", "RERANK_MODEL": model_gateway.RERANK_ALIAS,
    }

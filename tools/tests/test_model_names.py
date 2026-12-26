"""The models behind the aliases in `platform/model-names.json` (lib/model_names.py), which
the workplace shows to persons."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from lib import catalog, model_names, render_core
from tests.test_model_gateway import REAL_REPO
from tests.test_model_routes import _gateway_install, _install, _model


def _entry(name: str, model: object, **info) -> dict:
    return {
        "model_name": name,
        "litellm_params": {"model": model, "api_base": "http://localai:8080/v1",
                           "api_key": "os.environ/LOCALAI_API_KEY"},
        "model_info": {"papaia_max_class": "internal", **info},
    }


def _written(config_dir: Path) -> dict:
    return json.loads((config_dir / "platform" / "model-names.json").read_text("utf-8"))


@pytest.mark.parametrize(("model", "name"), [
    ("hosted_vllm/qwen2.5-7b", "qwen2.5-7b"),
    ("hosted_vllm/org/large-model", "org/large-model"),
    ("large-model", "large-model"),
    ("ollama_chat/yarn:7b", "yarn:7b"),
])
def test_the_provider_prefix_is_left_out(model, name):
    found = model_names.collect({"model_list": [_entry("papaia-chat", model)]})
    assert found == {"papaia-chat": {"models": [name], "vision": False}}


@pytest.mark.parametrize("model", [
    "os.environ/CHAT_MODEL",
    "huggingface/https://inference.example.org/models/one",
    "hosted_vllm/http://10.0.0.5:8080/one",
    "https://inference.example.org/models/one",
    "bedrock/arn:aws:bedrock:eu-central-1:123456789012:inference-profile/one",
    "bedrock/converse/arn:aws:bedrock:eu-central-1:123456789012:inference-profile/one",
    "hosted_vllm/",
])
def test_an_address_or_a_reference_is_no_model_name(model):
    assert model_names.collect({"model_list": [_entry("papaia-chat", model)]}) == {}


def test_every_deployment_counts():
    found = model_names.collect({"model_list": [
        _entry("papaia-chat", "hosted_vllm/b", supports_vision=True),
        _entry("papaia-chat", "hosted_vllm/a"),
        _entry("papaia-big", "hosted_vllm/c", supports_vision=True),
    ]})
    assert found == {
        "papaia-big": {"models": ["c"], "vision": True},
        "papaia-chat": {"models": ["a", "b"], "vision": False},
    }


def test_an_alias_without_a_readable_model_is_left_out():
    assert model_names.collect({"model_list": [
        _entry("papaia-chat", None), _entry("papaia-chat", "hosted_vllm/a"),
        {"model_name": "papaia-big"},
    ]}) == {}
    assert model_names.collect({}) == {}


@pytest.mark.parametrize("routing", [
    {"router_settings": {"fallbacks": [{"papaia-chat": ["spare"]}]}},
    {"litellm_settings": {"context_window_fallbacks": [{"papaia-chat": ["spare"]}]}},
    {"router_settings": {"default_fallbacks": ["spare"]}},
    {"router_settings": {"model_group_alias": {"papaia-chat": "spare"}}},
])
def test_a_model_the_requests_can_fall_back_to_counts(routing):
    # Which model answers is not known in advance, so persons read the alias.
    config = {"model_list": [
        _entry("papaia-chat", "hosted_vllm/a", supports_vision=True),
        _entry("spare", "hosted_vllm/b"),
    ], **routing}
    assert model_names.collect(config) == {
        "papaia-chat": {"models": ["a", "b"], "vision": False}
    }


def test_the_file_holds_names_only(tmp_path):
    config_dir = _gateway_install(tmp_path, config={"model_list": [
        _entry("papaia-chat", "hosted_vllm/a"), _entry("operator-model", "hosted_vllm/a"),
    ]})
    assert model_names.render(config_dir) is True
    assert _written(config_dir) == {
        "format": "papaia.model-names/1",
        "models": {"papaia-chat": {"models": ["a"], "vision": False}},
    }
    assert model_names.render(config_dir) is False


def test_the_file_follows_the_gateway(tmp_path):
    without = _gateway_install(tmp_path, profiles="rag")
    assert model_names.render(without) is False
    assert not (without / "platform" / "model-names.json").exists()

    (without / ".env").write_text("COMPOSE_PROFILES=litellm\n", encoding="utf-8")
    assert model_names.render(without) is True
    assert _written(without)["models"]
    (without / ".env").write_text("COMPOSE_PROFILES=rag\n", encoding="utf-8")
    assert model_names.render(without) is True
    assert _written(without)["models"] == {}


def test_a_configuration_that_cannot_be_read_is_an_error_of_the_platform_folder(tmp_path):
    config_dir = _gateway_install(tmp_path)
    (config_dir / render_core.LITELLM_CONFIG).write_text("model_list: [", encoding="utf-8")
    with pytest.raises(catalog.CatalogError):
        model_names.render(config_dir)


def test_a_change_of_the_default_model_reaches_the_file(repo_root, config_dir):
    _install(repo_root, config_dir, _model("one"), _model("two"), PAPAIA_DEFAULT_MODEL="one")
    render_core.render(config_dir, repo_root)
    before = _written(config_dir)["models"]
    _install(repo_root, config_dir, _model("one"), _model("two"), PAPAIA_DEFAULT_MODEL="two")
    render_core.render(config_dir, repo_root)
    after = _written(config_dir)["models"]
    assert before["papaia-chat"] == before["papaia-structured"]
    assert after["papaia-chat"] != before["papaia-chat"]


def test_the_workplace_reads_the_file_the_core_writes():
    compose = yaml.safe_load(
        (REAL_REPO / "src/infra/work/docker-compose.yml").read_text(encoding="utf-8")
    )
    bff = compose["services"]["papaia-work-bff"]
    path = bff["environment"]["WORK_MODEL_NAMES_FILE"]
    assert path.endswith(f"/{model_names.NAMES_FILE}")
    folder = path.rsplit("/", 1)[0]
    assert f"${{PAPAIA_CONFIG_DIR}}/platform:{folder}:ro" in bff["volumes"]

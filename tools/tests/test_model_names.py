"""The models behind the aliases in `platform/model-names.json` (lib/model_names.py), which
the workplace shows to persons, and the digest of what answers behind each alias."""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import stat
from pathlib import Path

import pytest
import yaml

from lib import catalog, model_names, render_core
from tests.test_model_gateway import REAL_REPO
from tests.test_model_routes import _gateway_install, _install, _model

KEY = b"k" * 32
ADDRESS = "http://localai:8080/v1"


def _entry(name: str, model: object, params: dict | None = None, **info) -> dict:
    return {
        "model_name": name,
        "litellm_params": {"model": model, "api_base": ADDRESS,
                           "api_key": "os.environ/LOCALAI_API_KEY", **(params or {})},
        "model_info": {"papaia_max_class": "internal", **info},
    }


def _collect(config: dict) -> dict[str, dict]:
    return model_names.collect(config, lambda: KEY)


def _shown(config: dict) -> dict[str, dict]:
    """The entries without their digest."""
    return {
        alias: {k: v for k, v in entry.items() if k != "target"}
        for alias, entry in _collect(config).items()
    }


def _target(*entries: dict, **routing) -> str:
    return _collect({"model_list": list(entries), **routing})["papaia-chat"]["target"]


def _written(config_dir: Path) -> dict:
    return json.loads((config_dir / "platform" / "model-names.json").read_text("utf-8"))


@pytest.mark.parametrize(("model", "name"), [
    ("hosted_vllm/qwen2.5-7b", "qwen2.5-7b"),
    ("hosted_vllm/org/large-model", "org/large-model"),
    ("large-model", "large-model"),
    ("ollama_chat/yarn:7b", "yarn:7b"),
])
def test_the_provider_prefix_is_left_out(model, name):
    found = _shown({"model_list": [_entry("papaia-chat", model)]})
    assert found == {"papaia-chat": {"models": [name], "vision": False}}


@pytest.mark.parametrize("model", [
    "huggingface/https://inference.example.org/models/one",
    "hosted_vllm/http://10.0.0.5:8080/one",
    "https://inference.example.org/models/one",
    "bedrock/arn:aws:bedrock:eu-central-1:123456789012:inference-profile/one",
    "bedrock/converse/arn:aws:bedrock:eu-central-1:123456789012:inference-profile/one",
    "hosted_vllm/",
])
def test_an_address_is_no_model_name_but_has_a_digest(model):
    found = _collect({"model_list": [_entry("papaia-chat", model)]})["papaia-chat"]
    assert found["models"] == []
    assert len(found["target"]) == 64


@pytest.mark.parametrize("entries", [
    [_entry("papaia-chat", "os.environ/CHAT_MODEL")],
    [_entry("papaia-chat", "hosted_vllm/a", {"api_base": "os.environ/CHAT_URL"})],
    [_entry("papaia-chat", "hosted_vllm/*")],
    [_entry("papaia-chat", None), _entry("papaia-chat", "hosted_vllm/a")],
    [{"model_name": "papaia-chat"}],
    [],
])
def test_an_alias_of_which_it_is_not_known_what_answers_is_left_out(entries):
    assert _collect({"model_list": entries}) == {}


def test_every_deployment_counts():
    found = _shown({"model_list": [
        _entry("papaia-chat", "hosted_vllm/b", supports_vision=True),
        _entry("papaia-chat", "hosted_vllm/a"),
        _entry("papaia-big", "hosted_vllm/c", supports_vision=True),
    ]})
    assert found == {
        "papaia-big": {"models": ["c"], "vision": True},
        "papaia-chat": {"models": ["a", "b"], "vision": False},
    }


def _routings(target: str) -> list[dict]:
    """Every setting that sends a request of papaia-chat to `target`."""
    return [
        {"router_settings": {"fallbacks": [{"papaia-chat": [target]}]}},
        {"litellm_settings": {"context_window_fallbacks": [{"papaia-chat": [target]}]}},
        {"router_settings": {"default_fallbacks": [target]}},
        {"router_settings": {"model_group_alias": {"papaia-chat": target}}},
        {"router_settings": {"model_group_alias": {"papaia-chat": {"model": target}}}},
    ]


@pytest.mark.parametrize("routing", _routings("spare"))
def test_a_model_the_requests_can_fall_back_to_counts(routing):
    # Which model answers is not known in advance, so persons read the alias.
    config = {"model_list": [
        _entry("papaia-chat", "hosted_vllm/a", supports_vision=True),
        _entry("spare", "hosted_vllm/b"),
    ], **routing}
    assert _shown(config) == {"papaia-chat": {"models": ["a", "b"], "vision": False}}


@pytest.mark.parametrize("routing", _routings("hosted_vllm/from-elsewhere"))
@pytest.mark.parametrize("further", [[], [_entry("hosted_vllm/*", "hosted_vllm/*")]])
def test_a_target_the_model_list_does_not_hold_leaves_the_alias_out(routing, further):
    # A model of LiteLLM's database, or one a wildcard entry serves: persons read the alias
    # instead of the configured model.
    config = {"model_list": [_entry("papaia-chat", "hosted_vllm/a"), *further], **routing}
    assert _collect(config) == {}


@pytest.mark.parametrize(("onto", "models"), [("spare", ["a", "b"]), ("gone", None)])
def test_a_fallback_to_a_group_alias_is_followed(onto, models):
    config = {
        "model_list": [_entry("papaia-chat", "hosted_vllm/a"), _entry("spare", "hosted_vllm/b")],
        "router_settings": {
            "fallbacks": [{"papaia-chat": ["group"]}], "model_group_alias": {"group": onto},
        },
    }
    found = _collect(config)
    assert (found["papaia-chat"]["models"] if found else None) == models


def test_a_target_behind_a_fallback_is_followed_too():
    config = {
        "model_list": [_entry("papaia-chat", "hosted_vllm/a"), _entry("spare", "hosted_vllm/b")],
        "router_settings": {"fallbacks": [{"papaia-chat": ["spare"]}, {"spare": ["gone"]}]},
    }
    assert _collect(config) == {}


def test_the_digest_is_keyed_and_its_input_stays():
    # A change of the input changes every digest of every installation, and with it what a
    # module has approved against it.
    one = json.dumps([None, "hosted_vllm/a", ADDRESS, None])
    text = json.dumps({"own": [one], "reached": [one]})
    assert _target(_entry("papaia-chat", "hosted_vllm/a")) == hmac.new(
        KEY, text.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    config = {"model_list": [_entry("papaia-chat", "hosted_vllm/a")]}
    other = model_names.collect(config, lambda: b"l" * 32)["papaia-chat"]["target"]
    assert other != _target(*config["model_list"])


@pytest.mark.parametrize("params", [
    {"model": "hosted_vllm/b"},
    {"model": "ollama/a"},
    {"api_base": "http://other:8080/v1"},
    {"api_base": "http://localai:8081/v1"},
    {"custom_llm_provider": "ollama"},
    {"order": 2},
])
def test_another_model_or_endpoint_changes_the_digest(params):
    before = _target(_entry("papaia-chat", "hosted_vllm/a"))
    assert _target(_entry("papaia-chat", "hosted_vllm/a", params)) != before


def test_the_digest_follows_which_deployment_is_which():
    here, there = {"api_base": "http://here/v1"}, {"api_base": "http://there/v1"}
    assert _target(
        _entry("papaia-chat", "hosted_vllm/a", here), _entry("papaia-chat", "hosted_vllm/b", there)
    ) != _target(
        _entry("papaia-chat", "hosted_vllm/a", there), _entry("papaia-chat", "hosted_vllm/b", here)
    )


def test_the_digest_tells_the_model_of_the_alias_from_its_fallback():
    routing = _routings("spare")[0]
    one, two, three = (f"hosted_vllm/{n}" for n in ("one", "two", "three"))
    before = _target(_entry("papaia-chat", one), _entry("spare", two), **routing)
    swapped = _target(_entry("papaia-chat", two), _entry("spare", one), **routing)
    other = _target(_entry("papaia-chat", one), _entry("spare", three), **routing)
    assert len({before, swapped, other}) == 3
    # `model_group_alias` sends the requests of the alias to the model that was the spare.
    mapped = _target(_entry("papaia-chat", one), _entry("spare", two), router_settings={
        **routing["router_settings"], "model_group_alias": {"papaia-chat": "spare"},
    })
    assert mapped != before


def test_what_answers_the_same_keeps_the_digest():
    first = _entry("papaia-chat", "hosted_vllm/a")
    second = _entry("papaia-chat", "hosted_vllm/b")
    before = _target(first, second)
    changed = _entry("papaia-chat", "hosted_vllm/a", {"api_key": "another", "rpm": 10},
                     supports_vision=True)
    assert _target(second, changed) == before
    assert _target(first, second, first) == before
    assert _target(first, second, _entry("unrelated", "hosted_vllm/c")) == before

    routing = _routings("spare")[0]
    assert _target(first, _entry("spare", "hosted_vllm/b"), **routing) == _target(
        first, _entry("reserve", "hosted_vllm/b"), **_routings("reserve")[0]
    )


@pytest.mark.parametrize(("model", "api_base"), [
    ("hosted_vllm/a", "http://user:secret@localai:8080/v1"),
    ("hosted_vllm/a", "http://user:se#cr?et@localai:8080/v1"),
    ("hosted_vllm/a", "http://localai:8080/v1?api-key=secret#secret"),
])
def test_no_user_part_or_query_of_a_url_flows_into_the_digest(model, api_base):
    assert _target(_entry("papaia-chat", model, {"api_base": api_base})) == _target(
        _entry("papaia-chat", model)
    )


def test_no_user_part_of_a_url_in_the_model_flows_into_the_digest():
    assert _target(
        _entry("papaia-chat", "huggingface/https://user:secret@example.org/one?token=secret")
    ) == _target(_entry("papaia-chat", "huggingface/https://example.org/one"))


def test_the_file_holds_names_and_digests_only(tmp_path):
    config_dir = _gateway_install(tmp_path, config={"model_list": [
        _entry("papaia-chat", "hosted_vllm/a",
               {"api_base": "http://user:hidden@localai:8080/v1", "api_key": "hidden-too"}),
        _entry("operator-model", "hosted_vllm/a"),
    ]})
    assert model_names.render(config_dir) is True
    text = (config_dir / "platform" / "model-names.json").read_text("utf-8")
    assert not any(part in text for part in ("localai", "hidden", "://"))
    written = _written(config_dir)
    assert written["format"] == "papaia.model-names/1"
    assert list(written["models"]) == ["papaia-chat"]
    assert set(written["models"]["papaia-chat"]) == {"models", "vision", "target"}
    assert model_names.render(config_dir) is False


def test_the_key_of_the_digests_is_made_once_and_kept(tmp_path):
    config_dir = _gateway_install(tmp_path)
    path = config_dir / "security" / "model-names-hmac.key"
    model_names.render(config_dir)
    key = path.read_bytes()
    target = _written(config_dir)["models"]["papaia-chat"]["target"]
    assert len(bytes.fromhex(key.decode("ascii").strip())) == 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    (config_dir / "platform" / "model-names.json").unlink()
    model_names.render(config_dir)
    assert path.read_bytes() == key
    assert _written(config_dir)["models"]["papaia-chat"]["target"] == target

    path.unlink()
    model_names.render(config_dir)
    assert _written(config_dir)["models"]["papaia-chat"]["target"] != target


@pytest.mark.parametrize("content", [b"", b"short\n", b"z" * 64, b"\xff\xfe"])
def test_a_damaged_key_leaves_the_digests_out_and_is_not_replaced(tmp_path, caplog, content):
    config_dir = _gateway_install(tmp_path)
    path = config_dir / "security" / "model-names-hmac.key"
    path.parent.mkdir()
    path.write_bytes(content)
    assert model_names.render(config_dir) is True
    entry = _written(config_dir)["models"]["papaia-chat"]
    assert set(entry) == {"models", "vision"}
    assert path.read_bytes() == content
    assert str(path) in caplog.text and "delete it for a new key" in caplog.text

    path.unlink()
    assert model_names.render(config_dir) is True
    assert len(_written(config_dir)["models"]["papaia-chat"]["target"]) == 64


def test_a_key_that_cannot_be_read_leaves_the_digests_out(tmp_path, caplog):
    config_dir = _gateway_install(tmp_path)
    path = config_dir / "security" / "model-names-hmac.key"
    path.mkdir(parents=True)
    assert model_names.render(config_dir) is True
    assert "target" not in _written(config_dir)["models"]["papaia-chat"]
    assert "cannot be used" in caplog.text


def test_a_key_that_could_not_be_made_leaves_nothing_behind(tmp_path, monkeypatch):
    config_dir = _gateway_install(tmp_path)
    folder = config_dir / "security"

    def full(_fd):
        raise OSError(errno.ENOSPC, "No space left on device")

    with monkeypatch.context() as patched:
        patched.setattr(model_names.os, "fsync", full)
        assert model_names._digest_key(config_dir) is None
    assert list(folder.iterdir()) == []
    model_names.render(config_dir)
    assert len(_written(config_dir)["models"]["papaia-chat"]["target"]) == 64


def test_a_key_that_is_there_is_never_replaced(tmp_path):
    # Two first renders at once: the second one must not take the first one's key away.
    path = tmp_path / "model-names-hmac.key"
    model_names._make_key(path)
    first = path.read_bytes()
    model_names._make_key(path)
    assert path.read_bytes() == first
    assert list(tmp_path.iterdir()) == [path]


def test_the_key_is_made_without_hard_links_too(tmp_path, monkeypatch):
    def refused(_source, _target):
        raise PermissionError(errno.EPERM, "Operation not permitted")

    config_dir = _gateway_install(tmp_path)
    with monkeypatch.context() as patched:
        patched.setattr(model_names.os, "link", refused)
        assert model_names._digest_key(config_dir) is not None
    assert [p.name for p in (config_dir / "security").iterdir()] == ["model-names-hmac.key"]


def test_a_damaged_key_stops_no_render(repo_root, config_dir):
    # `start` ends where a render fails; a file of names for persons is no reason for that.
    _install(repo_root, config_dir, _model("one"), PAPAIA_DEFAULT_MODEL="one")
    render_core.render(config_dir, repo_root)
    (config_dir / "security" / "model-names-hmac.key").write_text("", encoding="ascii")
    render_core.render(config_dir, repo_root)
    assert "target" not in _written(config_dir)["models"]["papaia-chat"]


def test_the_file_follows_the_gateway(tmp_path):
    without = _gateway_install(tmp_path, profiles="rag")
    assert model_names.render(without) is False
    assert not (without / "platform" / "model-names.json").exists()
    assert not (without / "security" / "model-names-hmac.key").exists()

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
    path = config_dir / "platform" / "model-names.json"
    first = path.read_bytes()
    before = _written(config_dir)["models"]
    render_core.render(config_dir, repo_root)
    assert path.read_bytes() == first

    _install(repo_root, config_dir, _model("one"), _model("two"), PAPAIA_DEFAULT_MODEL="two")
    render_core.render(config_dir, repo_root)
    after = _written(config_dir)["models"]
    assert before["papaia-chat"] == before["papaia-structured"]
    assert after["papaia-chat"]["models"] != before["papaia-chat"]["models"]
    assert after["papaia-chat"]["target"] != before["papaia-chat"]["target"]


def test_the_workplace_reads_the_file_the_core_writes():
    compose = yaml.safe_load(
        (REAL_REPO / "src/infra/work/docker-compose.yml").read_text(encoding="utf-8")
    )
    bff = compose["services"]["papaia-work-bff"]
    path = bff["environment"]["WORK_MODEL_NAMES_FILE"]
    assert path.endswith(f"/{model_names.NAMES_FILE}")
    folder = path.rsplit("/", 1)[0]
    assert f"${{PAPAIA_CONFIG_DIR}}/platform:{folder}:ro" in bff["volumes"]

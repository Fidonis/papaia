"""An add-on that turns speech into text through the model gateway: the declaration, what it
opens at both gateways, and that nobody else gains anything by it (lib/schema_supplement.py,
lib/model_gateway.py, lib/agentgateway.py). What model-guard does with it is in
test_model_guard.py, the running gateways are in test_model_gateway_docker.py and
test_gateway_default_docker.py."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import yaml

from lib import agentgateway, cli_addon, common, deployment, exposes, model_gateway
from lib import schema_supplement as supplement
from tests.test_model_gateway import (
    REAL_REPO,
    FakeLiteLLM,
    _env,
    _key_config,
    _need,
    _write_module,
)

DOCUMENT = json.loads(supplement.PATH.read_text(encoding="utf-8"))
SNAPSHOT = json.loads((exposes.SCHEMA_DIR / exposes.EXPOSES_SCHEMA).read_text(encoding="utf-8"))
HEAR = {"alias": "voice-stt", "features": ["transcription"], "min_context": 1024,
        "max_class": "professional_secret"}
WITHOUT = {**HEAR, "features": ["chat"]}
WITH_ROUTE = [*model_gateway.MODULE_ROUTES, *model_gateway.TRANSCRIPTION_ROUTES]
GONE = ("the vendored kit release lists the feature: remove lib/schema_supplement.json, "
        "lib/schema_supplement.py and its callers")


# ── the schema ─────────────────────────────────────────────────────────────


def test_the_supplement_goes_with_the_kit_release_that_lists_the_feature():
    assert not supplement.superseded(SNAPSHOT), GONE
    source = json.loads((REAL_REPO / "tools/lib/names_register.json").read_text("utf-8"))["source"]
    # A newer kit without the feature is looked at again, not taken over in silence.
    assert DOCUMENT["kit"] == source["version"]


def test_the_schema_differs_from_the_kit_in_the_one_feature():
    assert "transcription" in supplement._features(exposes.load_schema(exposes.EXPOSES_SCHEMA))
    extended = supplement.extend_exposes_schema(SNAPSHOT)
    reduced = copy.deepcopy(extended)
    supplement._features(reduced).remove("transcription")
    assert reduced == SNAPSHOT


@pytest.mark.parametrize("change", [
    {"model_features": ["transcription", "speech"]},
    {"model_features": ["chat"]},
    {"model_features": "transcription"},
    {"model_features": [["transcription"]]},
    {"format": "papaia.schema-supplement/2"},
    {"kit": 1},
    {"extra": 1},
])
def test_the_file_adds_nothing_else(change):
    with pytest.raises(supplement.InvalidSupplement):
        supplement.parse({**DOCUMENT, **change})


# ── the declaration ────────────────────────────────────────────────────────


def _manifest(*needs: dict) -> dict:
    return {"name": "flow", "exposes": [{"id": "a", "models": {"needs": list(needs)}}]}


def test_only_the_declaration_counts_never_the_name_of_the_model():
    assert model_gateway.transcribes(_manifest(_need("papaia-chat", "chat"), HEAR))
    assert not model_gateway.transcribes(_manifest(WITHOUT))
    assert not model_gateway.transcribes(_manifest({"alias": "voice-stt"}))
    assert not model_gateway.transcribes({"name": "x"})


def test_the_feature_stands_alone_in_its_need():
    with pytest.raises(model_gateway.ModelGatewayError, match="stands alone"):
        model_gateway.transcribes(_manifest({**HEAR, "features": ["transcription", "chat"]}))


@pytest.mark.parametrize("feature", ["speech", "audio", "Transcription", "transcription "])
def test_no_other_word_passes(feature):
    with pytest.raises(model_gateway.ModelGatewayError):
        model_gateway.transcribes(_manifest({**HEAR, "features": [feature]}))


def test_speech_output_is_on_no_key_of_an_add_on():
    routes = model_gateway.module_routes("flow", ["voice-stt", "voice-tts"], True)
    assert list(routes) == WITH_ROUTE
    assert not [r for r in routes if "speech" in r]


# ── LiteLLM ────────────────────────────────────────────────────────────────


def _with_module(config_dir: Path, tmp_path: Path, need: dict) -> None:
    _key_config(config_dir, tmp_path)
    (config_dir / "infra").mkdir(exist_ok=True)
    deployed = deployment.load(config_dir) or {}
    path = _write_module(tmp_path, [need])
    deployed["addons"] = [{"name": "flow", "path": str(path), "active": True}]
    deployment.save(config_dir, deployed)


@pytest.mark.parametrize(("need", "routes"), [
    (HEAR, WITH_ROUTE), (WITHOUT, list(model_gateway.MODULE_ROUTES)),
])
def test_the_key_gets_the_route_with_the_declaration_only(repo_root, config_dir, tmp_path,
                                                          need, routes):
    _with_module(config_dir, tmp_path, need)
    gateway = FakeLiteLLM()
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    (row,) = gateway.keys.values()
    assert (row["models"], row["allowed_routes"]) == (["voice-stt"], routes)
    # A second start changes nothing.
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    assert list(gateway.keys) == [row["token"]]


def test_a_withdrawn_declaration_replaces_the_key(repo_root, config_dir, tmp_path):
    _with_module(config_dir, tmp_path, HEAR)
    gateway = FakeLiteLLM()
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    (before,) = gateway.keys
    manifest = tmp_path / "flow-addon" / "papaia-app.yaml"
    document = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    document["exposes"][0]["models"]["needs"] = [WITHOUT]
    manifest.write_text(yaml.safe_dump(document), encoding="utf-8")
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    (row,) = gateway.keys.values()
    assert row["token"] != before
    assert row["allowed_routes"] == list(model_gateway.MODULE_ROUTES)


def test_the_start_of_the_add_on_makes_the_same_key(repo_root, config_dir, tmp_path, monkeypatch):
    _with_module(config_dir, tmp_path, HEAR)
    gateway = FakeLiteLLM()
    monkeypatch.setattr(model_gateway, "issuer_for", lambda _: gateway)
    monkeypatch.setattr(agentgateway, "refresh", lambda *_: True)
    manifest = yaml.safe_load((tmp_path / "flow-addon/papaia-app.yaml").read_text("utf-8"))
    assert cli_addon._ensure_model_key(config_dir, REAL_REPO, "flow", manifest) == 0
    (row,) = gateway.keys.values()
    assert row["allowed_routes"] == WITH_ROUTE


# ── agentgateway ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(("need", "marked"), [(HEAR, True), (WITHOUT, False)])
def test_the_entry_of_the_guard_says_it_with_the_declaration_only(
    repo_root, config_dir, tmp_path, need, marked
):
    _with_module(config_dir, tmp_path, need)
    key = "sk-" + "a1" * 12
    common.write_env_file(config_dir / "addons" / "flow" / ".env", {"PAPAIA_MODEL_KEY": key})
    keys, again = agentgateway._keys(config_dir, REAL_REPO, {"voice-stt"}, [], False)
    assert again == {} and _env(config_dir)["PAPAIA_MODEL_KEY"] == key
    (entry,) = keys.guard.values()
    expected = {"module": "flow", "judged": True,
                "need_classes": {"voice-stt": "professional_secret"}}
    assert entry == ({**expected, "transcription": True} if marked else expected)
    (row,) = keys.gateway
    assert row["allowedModels"] == ["voice-stt"]


def test_the_key_of_the_second_call_does_not_transcribe(repo_root, config_dir, tmp_path,
                                                        monkeypatch):
    _with_module(config_dir, tmp_path, HEAR)
    key = "sk-" + "a1" * 12
    common.write_env_file(config_dir / "addons" / "flow" / ".env", {"PAPAIA_MODEL_KEY": key})
    monkeypatch.setattr(agentgateway, "_memory_modules", lambda _: {"flow"})
    keys, again = agentgateway._keys(config_dir, REAL_REPO, {"voice-stt"}, [], True)
    marked = {k for k, v in keys.guard.items() if "transcription" in v}
    assert marked == {model_gateway.key_id(key)}
    assert [name for name in again if "flow" in name]


def test_no_core_module_gets_the_mark(repo_root, config_dir, monkeypatch, tmp_path):
    """The workplace has its speech routes by its name; its entry stays as it was."""
    _key_config(config_dir, tmp_path)
    monkeypatch.setattr(model_gateway, "module_grants", lambda *_: [
        ("papaia-work", "sk-work-0123456789abcdefghij", ["voice-stt"], {}, False)])
    keys, _ = agentgateway._keys(config_dir, REAL_REPO, {"voice-stt"}, [], False)
    (entry,) = keys.guard.values()
    assert set(entry) == {"module", "need_classes", "judged"}


def test_the_manifest_check_takes_the_need(repo_root, config_dir, tmp_path):
    section = yaml.safe_load(
        (_write_module(tmp_path, [HEAR]) / "papaia-app.yaml").read_text("utf-8"))["exposes"]
    exposes.check(section, "flow")
    section[0]["models"]["needs"][0]["features"] = ["speech"]
    with pytest.raises(exposes.ExposesError, match="features"):
        exposes.check(section, "flow")

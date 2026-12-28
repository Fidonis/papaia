"""Where a key variable of a model may go, revoked keys of the operator's key file, the
files' refusals and what the migration report writes out (lib/hosted_model.py,
lib/model_file.py, lib/model_migration.py, lib/agentgateway.py). With the installation of
test_agentgateway.py and the helpers of test_agentgateway_standalone.py; on its own so that
neither file's shard comes near its time limit."""

from __future__ import annotations

import json

import pytest
import test_agentgateway as base
import test_agentgateway_standalone as standalone
import yaml
from install_helpers import Installation, run_cli
from test_model_gateway import FakeLiteLLM

from lib import (
    agentgateway,
    deployment,
    hosted_model,
    localai_native,
    model_file,
    model_gateway,
    model_migration,
    model_routes,
    render_core,
)

installation = base.installation
_guard_keys, _override, _profiles, _set = (
    base._guard_keys, base._override, base._profiles, base._set)
_HOST, _LOCAL, _GENERATED = standalone._HOST, standalone._LOCAL, standalone._GENERATED
DatabaseLiteLLM, _stored = standalone.DatabaseLiteLLM, standalone._stored
_key, _keys_sync, _standalone = standalone._key, standalone._keys_sync, standalone._standalone
_litellm, _operator_rows, _own_file = (
    standalone._litellm, standalone._operator_rows, standalone._own_file)
_remote, _render_code, _served = (
    standalone._remote, standalone._render_code, standalone._served)


@pytest.mark.parametrize(("pairs", "maximum", "stated"), [
    ("", "", "internal"),
    ("m=public", "", "public"),
    ("m=confidential", "", "internal"),
    ("m=no-class", "", "internal"),
    # Never above what the installation gives its other routes.
    ("", "public", "public"),
    ("m=confidential", "public", "public"),
    ("", "confidential", "internal"),
])
def test_the_report_states_the_class_of_every_model(tmp_path, pairs, maximum, stated):
    (tmp_path / ".env").write_text(
        f"PAPAIA_MODEL_DATABASE_ROUTES={pairs}\n"
        + (f"PAPAIA_MODEL_MAX_CLASS={maximum}\n" if maximum else ""), encoding="utf-8")
    text = model_migration.report(tmp_path, DatabaseLiteLLM(_stored("m")))
    assert [item["class"] for item in yaml.safe_load(text)["models"]] == [stated]


@pytest.mark.parametrize("path", [
    "/v1", "/", "", "/api/v1", "/inference/v1", "/engines/v1", "/compatible-mode/v1",
    "/v1beta",
])
def test_the_report_writes_the_usual_paths_of_a_model_api(tmp_path, path):
    url = f"http://localai:8080{path}"
    text = model_migration.report(tmp_path, DatabaseLiteLLM(_stored("m", api_base=url)))
    assert [item["url"] for item in yaml.safe_load(text)["models"]] == [url]


@pytest.mark.parametrize("path", [
    "/synthetic0123456789/v1", "/v1/synthetic-part", "/proxy/v1", "/v1;synthetic",
])
def test_the_report_leaves_any_other_path_out(tmp_path, path):
    admin = DatabaseLiteLLM(_stored("m", api_base=f"https://{_HOST}:8443{path}"))
    text = model_migration.report(tmp_path, admin)
    assert "synthetic" not in text and "proxy" not in text
    [item] = yaml.safe_load(text)["models"]
    assert item["url"] == f"https://{_HOST}:8443/$LEFT-OUT"
    # The proposal is not taken as it is.
    _own_file(tmp_path, model_file.MODELS_FILE, "models", item)
    with pytest.raises(model_file.ModelFileError, match="`url`"):
        model_file.models(tmp_path)


@pytest.mark.parametrize("upstream", [
    "sk-synthetic0123456789abcdef", "org/0123456789abcdef0123456789abcdef",
    "https://inference.example.lan/synthetic/v1",
])
def test_the_report_leaves_out_a_model_name_in_the_form_of_a_key(tmp_path, upstream):
    admin = DatabaseLiteLLM(_stored("m", model=f"hosted_vllm/{upstream}"))
    text = model_migration.report(tmp_path, admin)
    assert upstream not in text
    assert [item["model"] for item in yaml.safe_load(text)["models"]] == ["$LEFT-OUT"]


@pytest.mark.parametrize(("params", "why"), [
    ({"model": "sk-synthetic0123456789abcdef"}, "it names no provider"),
    ({"model": "sk-synthetic0123456789abcdef/served"}, "is not one agentgateway is given"),
    ({"model": "served", "custom_llm_provider": "sk-synthetic0123456789abcdef"},
     "is not one agentgateway is given"),
])
def test_the_report_quotes_no_provider_that_has_the_form_of_a_key(tmp_path, params, why):
    text = model_migration.report(tmp_path, DatabaseLiteLLM(_stored("m", **params)))
    assert "synthetic" not in text
    assert "# NOT MOVED 'm'" in text and why in text


# ── where a key variable may go ────────────────────────────────────────────

_ON = {"COMPOSE_PROFILES": "localai,voice"}
_NATIVE = {"COMPOSE_PROFILES": "localai", "PAPAIA_LOCALAI_RUNTIME": "native"}


@pytest.mark.parametrize(("variable", "base", "local", "env", "allowed"), [
    ("MODEL_KEY_A", "http://any:1/v1", True, {}, True),
    ("MODEL_KEY_A", "https://h/v1", False, {}, False),
    ("INFERENCE_HOST_A", "https://h/v1", False, {}, True),
    ("INFERENCE_HOST_A", "http://any:1/v1", True, {}, False),
    ("TEST_HOSTED_A", "https://h/v1", False, {}, True),
    ("TEST_HOSTED_A", "http://any:1/v1", True, {}, False),
    ("LOCALAI_API_KEY", "http://localai:8080/v1", True, _ON, True),
    ("LOCALAI_API_KEY", "http://localai:8080/v1", True, {}, False),
    ("LOCALAI_API_KEY", "http://localai:8080/v1", True, _NATIVE, False),
    ("LOCALAI_API_KEY", "http://host.docker.internal:8080/v1", True, _NATIVE, True),
    ("LOCALAI_API_KEY", "http://host.docker.internal:8080/v1", True, _ON, False),
    ("LOCALAI_API_KEY", "http://any:1/v1", True, _ON, False),
    ("LOCALAI_API_KEY", "https://h/v1", False, _ON, False),
    ("VOICE_API_KEY", "http://speaches:8000/v1", True, _ON, True),
    ("VOICE_API_KEY", "http://chatterbox:8004/v1", True, _ON, True),
    ("VOICE_API_KEY", "http://speaches:8000/v1", True, {"COMPOSE_PROFILES": "localai"}, False),
    ("VOICE_API_KEY", "http://localai:8080/v1", True, _ON, False),
    ("SESSION_KEY", "http://any:1/v1", True, _ON, False),
])
def test_a_key_variable_goes_only_where_it_belongs(variable, base, local, env, allowed):
    env = dict(env)
    if "PAPAIA_LOCALAI_RUNTIME" in env:
        env[localai_native.RUNTIME_KEY] = env.pop("PAPAIA_LOCALAI_RUNTIME")
    assert hosted_model.may_take_key(variable, base, local, env) is allowed


def _addon(inst: Installation, name: str, *entries: dict, services: tuple[str, ...] = ()
           ) -> None:
    """An active add-on with `entries` in its fragment and `services` in its compose file."""
    folder = inst.workspace / "addons-of-the-test" / name
    fragment = folder / "integration" / "ai" / "litellm" / "config.yaml"
    fragment.parent.mkdir(parents=True)
    fragment.write_text(yaml.safe_dump({"model_list": list(entries)}), encoding="utf-8")
    (folder / "papaia-app.yaml").write_text(yaml.safe_dump(
        {"name": name, "version": "0.1.0", "requires": {"addon_api": [7]},
         "networks": {"app_network": f"{name}-net"}}), encoding="utf-8")
    if services:
        (folder / "docker-compose.yml").write_text(yaml.safe_dump(
            {"services": {s: {"image": "synthetic"} for s in services}}), encoding="utf-8")
    deployed = deployment.load(inst.config)
    deployed["addons"] = [*(deployed.get("addons") or []),
                          {"name": name, "path": str(folder), "active": True}]
    deployment.save(inst.config, deployed)


@pytest.mark.parametrize(("variable", "base"), [
    ("INFERENCE_HOST_API_KEY", _LOCAL),
    ("TEST_HOSTED_API_KEY", _LOCAL),
    ("LOCALAI_API_KEY", "http://other-server:8000/v1"),
    ("VOICE_API_KEY", _LOCAL),
    ("LOCALAI_API_KEY", "http://speaches:8000/v1"),
    ("VOICE_API_KEY", "http://speaches:8000/v1"),  # the profile voice is off
])
def test_the_model_file_names_a_key_only_where_it_belongs(
        installation, capsys, variable, base):
    _profiles(installation.config, drop=("agentgateway",))
    _addon(installation, "other", services=("other-server", "speaches"))
    _own_file(installation.config, model_file.MODELS_FILE, "models",
              {"name": "own", "url": base, "key": variable})
    assert _render_code(installation) != 0
    assert f"{variable} is not a key for its `url`" in capsys.readouterr().err


def test_the_model_file_names_the_keys_of_the_stack_for_its_servers(installation):
    _profiles(installation.config, "voice", drop=("agentgateway",))
    _own_file(installation.config, model_file.MODELS_FILE, "models",
              {"name": "own-local", "url": _LOCAL, "key": "LOCALAI_API_KEY"},
              {"name": "own-voice", "url": "http://speaches:8000/v1", "key": "VOICE_API_KEY",
               "type": "transcription"})
    run_cli(installation.repo, installation.config, "render")
    assert {"own-local", "own-voice"} <= {e["model_name"] for e in _litellm(installation)}


def test_the_models_of_the_stack_keep_the_keys_of_its_servers(installation):
    _profiles(installation.config, "voice")
    run_cli(installation.repo, installation.config, "render")
    served = _served(installation)
    assert served[_GENERATED]["params"]["apiKey"] == "$LOCALAI_API_KEY"
    assert served["voice-stt"]["params"]["apiKey"] == "$VOICE_API_KEY"


def test_a_server_that_does_not_run_gets_no_key(installation):
    _addon(installation, "other", services=("speaches",))
    overlay = installation.config / "overlay" / "ai" / "litellm" / "config.yaml"
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text(yaml.safe_dump({"model_list": [
        _remote("heard", "http://speaches:8000/v1", "os.environ/VOICE_API_KEY")]}),
        encoding="utf-8")
    run_cli(installation.repo, installation.config, "render")
    assert "heard" not in _served(installation)
    assert "VOICE_API_KEY" not in _override(installation)["services"]["agentgateway"][
        "environment"]


def test_a_model_of_an_add_on_takes_no_key_at_agentgateway(installation, caplog):
    _set(installation.config / "ai" / "litellm" / ".env", MODEL_KEY_OWN="synthetic-own-key")
    _set(installation.config / ".env", PAPAIA_DEFAULT_MODEL="brought-own")
    _addon(installation, "other",
           _remote("brought-own", "http://other-server:8000/v1", "os.environ/MODEL_KEY_OWN"),
           _remote("brought-stack", _LOCAL, "os.environ/LOCALAI_API_KEY"),
           _remote("brought-open", "http://other-server:8000/v1", "none"),
           services=("other-server",))
    caplog.clear()
    run_cli(installation.repo, installation.config, "render")
    served = _served(installation)
    assert "brought-open" in served
    assert not {"brought-own", "brought-stack", "papaia-chat"} & set(served)
    assert all(m["params"]["apiKey"] != "$MODEL_KEY_OWN" for m in served.values())
    # LiteLLM keeps them, and the alias of one says where it came from.
    litellm = {e["model_name"]: e for e in _litellm(installation)}
    assert {"brought-own", "brought-stack", "brought-open"} <= set(litellm)
    assert litellm["papaia-chat"]["model_info"][model_routes.ADDON_KEY] is True
    assert "for a model of an add-on" in caplog.text


# ── revoked keys of the key file ───────────────────────────────────────────


def _tool(inst: Installation, *names: str) -> None:
    _own_file(inst.config, model_file.KEYS_FILE, "keys",
              *({"name": n, "models": [_GENERATED]} for n in names))


def test_a_revoked_key_of_the_key_file_is_not_taken_again(installation, caplog):
    """Without the erasure journal and with LiteLLM, which empties its own waiting list."""
    path = installation.config / agentgateway.OWN_KEYS_DIR / "my-tool"
    _tool(installation, "my-tool")
    run_cli(installation.repo, installation.config, "render")
    old = path.read_text(encoding="ascii")
    _tool(installation)
    run_cli(installation.repo, installation.config, "render")
    model_gateway.sync(installation.config, installation.repo, FakeLiteLLM())

    _tool(installation, "my-tool")
    path.write_text(old, encoding="ascii")
    caplog.clear()
    run_cli(installation.repo, installation.config, "render")
    new = path.read_text(encoding="ascii")
    assert new != old
    assert model_gateway.key_id(old) not in _guard_keys(installation)
    assert model_gateway.key_id(new) in _guard_keys(installation)
    assert old not in (installation.config / model_gateway.REVOKED_FILE).read_text("utf-8")
    assert "its former key is revoked" in caplog.text


def test_a_line_removed_while_the_profile_is_off_revokes_its_key(installation):
    path = installation.config / agentgateway.OWN_KEYS_DIR / "my-tool"
    _tool(installation, "my-tool", "kept")
    run_cli(installation.repo, installation.config, "render")
    old = path.read_text(encoding="ascii")
    _profiles(installation.config, drop=("agentgateway",))
    _tool(installation, "kept")
    run_cli(installation.repo, installation.config, "render")
    assert not path.exists()
    assert (installation.config / agentgateway.OWN_KEYS_DIR / "kept").is_file()
    assert _operator_rows(installation)[-1] == ("model_key_revoked", "operator-my-tool")

    _tool(installation, "my-tool", "kept")
    _profiles(installation.config, "agentgateway")
    run_cli(installation.repo, installation.config, "render")
    assert path.read_text(encoding="ascii") != old
    assert model_gateway.key_id(old) not in _guard_keys(installation)


@pytest.mark.parametrize("content", ["", "# keys: []\n", "keys:\n", "{}\n", None])
def test_only_a_list_in_the_key_file_takes_a_key_away(tmp_path, content):
    assert not model_file.keys_listed(tmp_path)
    path = tmp_path / model_file.KEYS_FILE
    path.parent.mkdir(parents=True)
    if content is not None:
        path.write_text(content, encoding="utf-8")
    assert not model_file.keys_listed(tmp_path)
    path.write_text("keys: []\n", encoding="utf-8")
    assert model_file.keys_listed(tmp_path)


@pytest.mark.parametrize("profile", ["on", "off"])
def test_a_key_file_without_the_list_revokes_nothing(installation, caplog, profile):
    """Only a list without the name takes its key for good."""
    path = installation.config / agentgateway.OWN_KEYS_DIR / "my-tool"
    _tool(installation, "my-tool")
    run_cli(installation.repo, installation.config, "render")
    old = path.read_text(encoding="ascii")
    if profile == "off":
        _profiles(installation.config, drop=("agentgateway",))
    keys = installation.config / model_file.KEYS_FILE
    keys.write_text("# keys: []\n", encoding="utf-8")
    caplog.clear()

    run_cli(installation.repo, installation.config, "render")

    assert "not accepted and not revoked" in caplog.text
    assert path.read_text(encoding="ascii") == old
    assert ("model_key_revoked", "operator-my-tool") not in _operator_rows(installation)
    # The control: the empty list takes the key.
    keys.write_text("keys: []\n", encoding="utf-8")
    run_cli(installation.repo, installation.config, "render")
    assert not path.exists()


def test_a_key_file_that_cannot_be_read_keeps_its_keys_while_the_profile_is_off(
        installation, caplog):
    path = installation.config / agentgateway.OWN_KEYS_DIR / "my-tool"
    _tool(installation, "my-tool")
    run_cli(installation.repo, installation.config, "render")
    _profiles(installation.config, drop=("agentgateway",))
    (installation.config / model_file.KEYS_FILE).write_text("keys: [", encoding="utf-8")
    caplog.clear()
    run_cli(installation.repo, installation.config, "render")
    assert "once the file can be read" in caplog.text
    assert path.is_file()


def test_the_erasure_journal_records_a_revoked_key_of_the_key_file(tmp_path):
    config, backup = tmp_path / "config", tmp_path / "backup"
    config.mkdir()
    backup.mkdir()
    (config / ".env").write_text(
        f"COMPOSE_PROFILES=lifecycle\nPAPAIA_BACKUP_DIR={backup}\n", encoding="utf-8")
    render_core.ensure_lifecycle_journal(config)
    path = config / "a-key"
    key = "sk-" + "a1" * 12
    for _ in range(2):
        path.write_text(key, encoding="ascii")
        model_gateway.revoke_file_key(
            config, base.REPO, "operator-my-tool", path, reason="operator_key_removed",
            correlation=model_gateway.new_correlation())
        assert not path.exists()
    journal = backup / "erasure-journal" / "model-gateway.jsonl"
    [entry] = [json.loads(line) for line in journal.read_text("utf-8").splitlines()]
    assert entry["kind"] == "key_revoke" and model_gateway.key_id(key) in entry["object_ref"]
    assert key not in journal.read_text("utf-8")
    # The journal alone holds it too, as on a host that starts from a backup.
    (config / model_gateway.REVOKED_FILE).unlink()
    assert model_gateway.key_id(key) in model_gateway.gone_ids(config, base.REPO)


# ── a key named twice, and values that are no keys ─────────────────────────


@pytest.mark.parametrize(("read", "rel", "text"), [
    (model_file.models, model_file.MODELS_FILE,
     "models:\n  - name: a\n    url: http://localai:8080/v1\n    url: http://other/v1\n"),
    (model_file.models, model_file.MODELS_FILE,
     "models:\n  - name: a\n    url: http://localai:8080/v1\nmodels: []\n"),
    (model_file.keys, model_file.KEYS_FILE,
     "keys:\n  - name: a\n    models: [m]\n    class: public\n    class: internal\n"),
])
def test_a_key_named_twice_in_a_mapping_is_refused(tmp_path, read, rel, text):
    (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / rel).write_text(text, encoding="utf-8")
    with pytest.raises(model_file.ModelFileError, match="names a key its mapping already has"):
        read(tmp_path)


@pytest.mark.parametrize("value", ["sk-1234", "sk-" + "a" * 21, "sk-has spaces in it 0123456"])
def test_without_litellm_a_value_that_is_no_key_is_replaced(installation, monkeypatch, value):
    _standalone(installation)
    _set(installation.config / "infra" / "work" / ".env", WORK_LITELLM_API_KEY=value)
    assert agentgateway.refresh(installation.config, installation.repo)
    assert model_gateway.key_id(value) not in _guard_keys(installation)
    assert _keys_sync(installation, monkeypatch) == 0
    key = _key(installation, "papaia-work")
    assert key != value and model_gateway.key_id(key) in _guard_keys(installation)


def test_without_litellm_a_key_of_its_shortest_form_stays(installation, monkeypatch):
    _standalone(installation)
    key = "sk-" + "Ab1_-" * 4 + "xy"
    _set(installation.config / "infra" / "work" / ".env", WORK_LITELLM_API_KEY=key)
    assert _keys_sync(installation, monkeypatch) == 0
    assert _key(installation, "papaia-work") == key
    assert model_gateway.key_id(key) in _guard_keys(installation)

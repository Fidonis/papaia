"""agentgateway without LiteLLM, its way to models outside the installation, the
operator's model and key files and the migration report (lib/agentgateway.py,
lib/model_file.py, lib/model_migration.py). Next to test_agentgateway.py, with its
installation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import test_agentgateway as base
import yaml
from install_helpers import Installation, run_cli
from test_model_gateway import FakeLiteLLM
from test_model_guard import load_guard

from lib import (
    agentgateway,
    cli,
    cli_pki,
    hosted_model,
    model_file,
    model_gateway,
    model_migration,
    model_routes,
    subnet_pool,
)

MODULE_KEYS, SEARCH_KEY, WORK_KEY = base.MODULE_KEYS, base.SEARCH_KEY, base.WORK_KEY
installation = base.installation
_config, _guard_keys, _keys_by_name = base._config, base._guard_keys, base._keys_by_name
_memory_ids, _override, _profiles, _set = (
    base._memory_ids, base._override, base._profiles, base._set)


# ── without LiteLLM ────────────────────────────────────────────────────────


def _standalone(inst: Installation) -> None:
    _profiles(inst.config, drop=("litellm",))
    run_cli(inst.repo, inst.config, "render")


def _keys_sync(inst: Installation, monkeypatch) -> int:
    def no_litellm(*args, **kwargs):
        raise AssertionError("LiteLLM is switched off")

    monkeypatch.setattr(model_gateway, "connect", no_litellm)
    return cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "model-keys-sync"])


def _key(inst: Installation, module: str) -> str | None:
    return model_gateway._current_key(inst.config, module)


def test_agentgateway_runs_without_litellm(installation):
    for rel in (model_routes.ROUTES_FILE, "audit/outbox/litellm.jsonl"):
        (installation.config / rel).unlink()
    _standalone(installation)
    served = {m["name"] for m in _config(installation)["llm"]["models"]}
    assert "papaia-chat" in served
    routes = model_routes.read_route_file(installation.config)
    assert served <= set(routes)
    assert (installation.config / "audit" / "outbox" / "litellm.jsonl").is_file()
    assert model_gateway.key_id(WORK_KEY) in _guard_keys(installation)


def test_a_key_litellm_made_stays_without_it(installation, monkeypatch):
    _standalone(installation)
    assert _keys_sync(installation, monkeypatch) == 0
    for module, key in MODULE_KEYS.items():
        assert _key(installation, module) == key
    assert model_gateway.key_id(WORK_KEY) in _guard_keys(installation)


def test_papaia_ctl_makes_the_key_a_module_lacks(installation, monkeypatch):
    _standalone(installation)
    _set(installation.config / "infra" / "work" / ".env", WORK_LITELLM_API_KEY="")
    assert _keys_sync(installation, monkeypatch) == 0
    key = _key(installation, "papaia-work")
    assert key and key.startswith("sk-") and key != WORK_KEY
    assert model_gateway.key_id(key) in _guard_keys(installation)
    assert model_gateway.key_id(key) in _memory_ids(installation)
    # A second run keeps it.
    assert _keys_sync(installation, monkeypatch) == 0
    assert _key(installation, "papaia-work") == key


def test_a_key_revoked_without_litellm_is_deleted_there_when_it_returns(installation):
    _standalone(installation)
    gone = model_gateway.key_id(SEARCH_KEY)
    assert model_gateway.revoke_module_key(
        installation.config, installation.repo, "papaia-rag-search", None,
        reason="addon_uninstall") == "revoked"
    assert _key(installation, "papaia-rag-search") is None
    assert model_gateway.pending_revocations(installation.config) == [
        {"key_id": gone, "module": "papaia-rag-search"}]
    # A restored .env brings the value back: it stays revoked and is replaced.
    _set(installation.config / "ai" / "rag" / ".env", QDRANT_MCP_EMBEDDING_API_KEY=SEARCH_KEY)
    assert agentgateway.refresh(installation.config, installation.repo)
    assert gone not in _guard_keys(installation)
    assert model_gateway.ensure_module_key(
        installation.config, installation.repo, "papaia-rag-search", ["papaia-embed"],
        None) == "replaced"
    assert _key(installation, "papaia-rag-search") != SEARCH_KEY

    litellm = FakeLiteLLM()
    litellm.keys[gone] = {"token": gone, "key_alias": "module-papaia-rag-search"}
    _profiles(installation.config, "litellm")
    model_gateway.sync(installation.config, installation.repo, litellm)
    assert gone not in litellm.keys
    assert model_gateway.pending_revocations(installation.config) == []


def test_the_sync_without_litellm_keeps_what_waits_for_it(installation, monkeypatch):
    waiting = [{"key_id": model_gateway.key_id("sk-old"), "module": "papaia-work"}]
    model_gateway._save_pending(installation.config, waiting)
    _standalone(installation)
    assert _keys_sync(installation, monkeypatch) == 0
    assert model_gateway.pending_revocations(installation.config) == waiting


def test_without_litellm_a_gateway_that_cannot_be_written_fails_the_sync(
        installation, monkeypatch):
    _standalone(installation)
    monkeypatch.setattr(agentgateway, "refresh", lambda *_: False)
    assert _keys_sync(installation, monkeypatch) == 1


# ── models outside the installation ────────────────────────────────────────

_HOST = "inference.example.lan"


def _outside(inst: Installation, *entries: dict, hosted_key: str = "",
             **root: str) -> None:
    """Declare the inference host (or switch the test model on), add the entries to the
    operator's overlay with their keys and render."""
    _set(inst.config / ".env", **root)
    keys = inst.config / "ai" / "litellm" / ".env"
    _set(keys, INFERENCE_HOST_KEY="synthetic-host-key")
    if hosted_key:
        path = inst.config / "ai" / "litellm" / "test-hosted.env"
        path.write_text(f"TEST_HOSTED_API_KEY={hosted_key}\n", encoding="utf-8")
        path.chmod(0o600)
    overlay = inst.config / "overlay" / "ai" / "litellm" / "config.yaml"
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text(yaml.safe_dump({"model_list": list(entries)}), encoding="utf-8")
    run_cli(inst.repo, inst.config, "render")


def _remote(name: str, base: str, key: str) -> dict:
    return {"model_name": name, "litellm_params": {
        "model": "hosted_vllm/served", "api_base": base, "api_key": key}}


def _served(inst: Installation) -> dict[str, dict]:
    return {m["name"]: m for m in _config(inst)["llm"]["models"]}


def test_a_declared_host_is_reached_through_the_exit(installation):
    _outside(installation,
             _remote("lan-chat", f"https://{_HOST}:8443/v1", "os.environ/INFERENCE_HOST_KEY"),
             PAPAIA_MODEL_TRUSTED_ENDPOINTS=f"https://{_HOST}:8443")
    model = _served(installation)["lan-chat"]
    assert model["backendTunnel"] == {"proxy": {"host": "egress-agentgateway:3128"}}
    assert model["params"]["apiKey"] == "$INFERENCE_HOST_KEY"
    assert all("backendTunnel" not in m for n, m in _served(installation).items()
               if n != "lan-chat")

    override = _override(installation)
    gateway = override["services"]["agentgateway"]
    [net] = override["networks"]
    assert net.endswith("-agentgateway-egress") and override["networks"][net]["internal"]
    assert gateway["networks"] == {net: {}}
    # A pool of the operator places it like the other exits.
    assert net in subnet_pool.core_keys(installation.config, installation.repo)
    assert override["services"]["papaia-egress"]["networks"][net] == {
        "aliases": ["egress-agentgateway"]}
    # The installation's CA stays trusted: it signed the certificate of Keycloak.
    assert gateway["environment"]["SSL_CERT_DIR"] == "/certs/trust:/etc/agentgateway/ca"
    assert [v["target"] for v in gateway["volumes"]] == ["/certs/trust"]
    assert "env_file" not in gateway

    sources = {s["name"]: s for s in json.loads(
        (installation.config / "infra" / "egress" / "egress.json").read_bytes())["sources"]}
    assert sources["agentgateway"]["allow"] == sources["litellm"]["allow"] == [
        {"host": _HOST, "ports": [8443]}]
    assert sources["agentgateway"]["alias"] == "egress-agentgateway"


def test_the_gateway_is_named_as_a_reader_of_the_trust_bundle(installation):
    _set(installation.config / ".env",
         PAPAIA_MODEL_TRUSTED_ENDPOINTS=f"https://{_HOST}:8443")
    assert cli_pki._trust_readers(installation.config)[-2:] == ("litellm", "agentgateway")


def test_a_declared_host_without_litellm_has_one_source(installation):
    _profiles(installation.config, drop=("litellm",))
    _outside(installation,
             _remote("lan-chat", "http://192.168.10.5:8000/v1", "none"),
             PAPAIA_MODEL_TRUSTED_ENDPOINTS="http://192.168.10.5:8000")
    model = _served(installation)["lan-chat"]
    assert model["backendTunnel"] == {
        "proxy": {"host": "egress-agentgateway:3128"}, "mode": "connect"}
    assert model["params"]["apiKey"] == "not-needed"
    sources = json.loads(
        (installation.config / "infra" / "egress" / "egress.json").read_bytes())["sources"]
    assert [s["name"] for s in sources if s["name"] in ("litellm", "agentgateway")] == [
        "agentgateway"]
    assert not hosted_model.override_path(installation.config).exists()
    assert model_routes.read_route_file(installation.config)["lan-chat"] == "internal"


def test_the_key_of_the_test_model_stays_in_its_file(installation):
    _outside(installation,
             _remote("test-remote", "https://api.example.org/v1",
                     "os.environ/TEST_HOSTED_API_KEY"),
             hosted_key="synthetic-hosted-key", PAPAIA_TEST_EXTERNAL_MODEL="1")
    assert _served(installation)["test-remote"]["params"]["apiKey"] == "$TEST_HOSTED_API_KEY"
    gateway = _override(installation)["services"]["agentgateway"]
    assert gateway["env_file"] == [{
        "path": "${PAPAIA_CONFIG_DIR}/ai/litellm/test-hosted.env", "required": True}]
    assert "SSL_CERT_DIR" not in gateway["environment"]
    for rel in (agentgateway.OVERRIDE, agentgateway.CONFIG_FILE, agentgateway.KEYS_FILE):
        assert "synthetic-hosted-key" not in (installation.config / rel).read_text("utf-8")


@pytest.mark.parametrize(("base", "variable", "served"), [
    ("http://localai:8080/v1", "LOCALAI_API_KEY", True),
    ("http://localai:8080/v1", "MODEL_KEY_OWN", True),
    ("http://speaches:8000/v1", "LOCALAI_API_KEY", False),
    ("http://localai:8080/v1", "LITELLM_MASTER_KEY", False),
    ("http://localai:8080/v1", "SESSION_KEY", False),
    ("http://localai:8080/v1", "AGW_DB_PASSWORD", False),
    ("http://localai:8080/v1", "AGENTGATEWAY_CLIENT_SECRET", False),
    ("http://localai:8080/v1", "OIDC_COOKIE_SECRET", False),
    ("http://localai:8080/v1", "INFERENCE_HOST_KEY", False),
])
def test_a_model_takes_its_key_from_the_named_variables_only(base, variable, served):
    config = {"model_list": [_remote("m", base, f"os.environ/{variable}")]}
    models, variables, warnings = agentgateway.translate(
        config, {variable: "synthetic"}, lambda _: True, env={"COMPOSE_PROFILES": "localai"})
    assert [m["name"] for m in models] == (["m"] if served else [])
    assert list(variables) == ([variable] if served else [])
    assert bool(warnings) != served


# ── the operator's model and key files ─────────────────────────────────────

_LOCAL = "http://localai:8080/v1"
# A model the render generates from LocalAI's list.
_GENERATED = "qwen2.5-7b-instruct-q4"


def _own_file(config: Path, rel: str, field: str, *items: dict) -> None:
    path = config / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({field: list(items)}), encoding="utf-8")


def _render_code(inst: Installation) -> int:
    return cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config), "render"])


def _litellm(inst: Installation) -> list[dict]:
    text = (inst.config / "ai" / "litellm" / "config.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)["model_list"]


def _operator_rows(inst: Installation) -> list[tuple[str, str]]:
    path = inst.config / "audit" / "papaia-ctl.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [(r["event"], r["detail"]["key_alias"]) for r in rows
            if str(r.get("detail", {}).get("key_alias", "")).startswith("operator-")]


def test_a_model_of_the_model_file_is_served_by_both_gateways(installation):
    _set(installation.config / "ai" / "litellm" / ".env", MODEL_KEY_OWN="synthetic-own-key")
    items = [
        {"name": f"own-{kind}", "url": _LOCAL, "model": f"served-{kind}", "type": kind,
         "key": "MODEL_KEY_OWN"}
        for kind in model_file.TYPES
    ]
    _own_file(installation.config, model_file.MODELS_FILE, "models", *items)
    run_cli(installation.repo, installation.config, "render")

    litellm = {e["model_name"]: e for e in _litellm(installation)}
    gateway = _served(installation)
    for kind, mode in model_file.TYPES.items():
        entry = litellm[f"own-{kind}"]
        assert entry["litellm_params"]["model"] == f"hosted_vllm/served-{kind}"
        assert entry["model_info"].get("mode") == mode
        assert entry["model_info"]["papaia_max_class"]
        assert gateway[f"own-{kind}"]["params"]["apiKey"] == "$MODEL_KEY_OWN"
        assert gateway[f"own-{kind}"]["params"]["baseUrl"] == _LOCAL


def test_the_model_file_replaces_a_generated_model_of_the_same_name(installation):
    assert _GENERATED in {e["model_name"] for e in _litellm(installation)}
    _own_file(installation.config, model_file.MODELS_FILE, "models",
              {"name": _GENERATED, "url": _LOCAL, "model": "another"})
    run_cli(installation.repo, installation.config, "render")
    [entry] = [e for e in _litellm(installation) if e["model_name"] == _GENERATED]
    assert entry["litellm_params"]["model"] == "hosted_vllm/another"
    assert _served(installation)[_GENERATED]["params"]["model"] == "another"


def test_a_name_of_the_overlay_is_not_defined_again(installation, capsys):
    overlay = installation.config / "overlay" / "ai" / "litellm" / "config.yaml"
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text(
        yaml.safe_dump({"model_list": [_remote("twice", _LOCAL, "none")]}), encoding="utf-8")
    _own_file(installation.config, model_file.MODELS_FILE, "models",
              {"name": "twice", "url": _LOCAL})
    assert _render_code(installation) != 0
    assert "keep one definition" in capsys.readouterr().err


@pytest.mark.parametrize("section", ["router_settings", "litellm_settings"])
def test_a_group_alias_is_not_defined_as_a_model(installation, capsys, section):
    overlay = installation.config / "overlay" / "ai" / "litellm" / "config.yaml"
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text(yaml.safe_dump(
        {section: {"model_group_alias": {"grouped": _GENERATED}}}), encoding="utf-8")
    _own_file(installation.config, model_file.MODELS_FILE, "models",
              {"name": "grouped", "url": _LOCAL})
    assert _render_code(installation) != 0
    assert "keep one definition" in capsys.readouterr().err


def test_a_model_of_the_model_file_outside_needs_a_declared_host(installation, capsys):
    _own_file(installation.config, model_file.MODELS_FILE, "models",
              {"name": "own-remote", "url": f"https://{_HOST}:8443/v1"})
    assert _render_code(installation) != 0
    capsys.readouterr()
    _set(installation.config / ".env",
         PAPAIA_MODEL_TRUSTED_ENDPOINTS=f"https://{_HOST}:8443")
    run_cli(installation.repo, installation.config, "render")
    assert "backendTunnel" in _served(installation)["own-remote"]


@pytest.mark.parametrize(("item", "why"), [
    ({"name": "a", "url": _LOCAL, "headers": {}}, "unknown field"),
    ({"name": "a", "url": _LOCAL, "key": "sk-literal"}, "never a value"),
    ({"name": "a", "url": _LOCAL, "key": "SESSION_KEY"}, "never a value"),
    ({"name": "a", "url": "http://localai:8080/$HOME"}, "`url`"),
    ({"name": "a", "url": "http://["}, "`url`"),
    ({"name": "a", "url": "http://localai:port/v1"}, "`url`"),
    ({"name": "a", "url": "http://user:pw@localai/v1"}, "`url`"),
    ({"name": "a", "url": _LOCAL, "model": "os.environ/SESSION_KEY"}, "`model`"),
    ({"name": "a", "url": _LOCAL, "type": ["chat"]}, "`type`"),
    ({"name": "papaia-chat", "url": _LOCAL}, "shipped aliases"),
    ({"name": "a b", "url": _LOCAL}, "no model name"),
])
def test_the_model_file_takes_its_fixed_fields_only(tmp_path, item, why):
    _own_file(tmp_path, model_file.MODELS_FILE, "models", item)
    with pytest.raises(model_file.ModelFileError) as refused:
        model_file.models(tmp_path)
    assert why in str(refused.value)
    assert "sk-literal" not in str(refused.value)


def test_the_model_file_names_a_model_once(tmp_path):
    _own_file(tmp_path, model_file.MODELS_FILE, "models",
              {"name": "a", "url": _LOCAL}, {"name": "a", "url": _LOCAL})
    with pytest.raises(model_file.ModelFileError, match="more than once"):
        model_file.models(tmp_path)


@pytest.mark.parametrize("name", ["a--b", "a-", "A", "x" * 41])
def test_a_key_name_model_guard_would_refuse_is_not_taken(tmp_path, name):
    _own_file(tmp_path, model_file.KEYS_FILE, "keys", {"name": name, "models": ["m"]})
    with pytest.raises(model_file.ModelFileError):
        model_file.keys(tmp_path)


def test_a_key_of_the_key_file_is_made_once_and_revoked_with_its_line(
        installation, monkeypatch):
    _own_file(installation.config, model_file.KEYS_FILE, "keys",
              {"name": "my-tool", "models": [_GENERATED], "class": "public"},
              {"name": "2nd", "models": [_GENERATED]})
    run_cli(installation.repo, installation.config, "render")
    path = installation.config / agentgateway.OWN_KEYS_DIR / "my-tool"
    key = path.read_text(encoding="ascii")
    key_id = model_gateway.key_id(key)
    assert key.startswith("sk-") and path.stat().st_mode & 0o777 == 0o600

    entry = _guard_keys(installation)[key_id]
    assert entry == {"module": "operator-my-tool", "judged": True,
                     "need_classes": {_GENERATED: "public"}}
    assert _keys_by_name(_config(installation))["operator-my-tool"]["allowedModels"] == [
        _GENERATED]
    guard = load_guard(monkeypatch)
    parsed = guard.parse_keys((installation.config / agentgateway.KEYS_FILE).read_bytes())
    assert parsed is not None and set(parsed) == set(_guard_keys(installation))
    for rel in (agentgateway.OVERRIDE, agentgateway.CONFIG_FILE, agentgateway.KEYS_FILE):
        assert key not in (installation.config / rel).read_text(encoding="utf-8")

    run_cli(installation.repo, installation.config, "render")
    assert path.read_text(encoding="ascii") == key
    assert _operator_rows(installation) == [
        ("model_key_created", "operator-my-tool"), ("model_key_created", "operator-2nd")]

    _own_file(installation.config, model_file.KEYS_FILE, "keys",
              {"name": "2nd", "models": [_GENERATED]})
    run_cli(installation.repo, installation.config, "render")
    assert not path.exists() and key_id not in _guard_keys(installation)
    assert _operator_rows(installation)[-1] == ("model_key_revoked", "operator-my-tool")


def test_a_key_is_not_called_revoked_while_the_gateway_may_still_take_it(
        installation, monkeypatch):
    _own_file(installation.config, model_file.KEYS_FILE, "keys",
              {"name": "my-tool", "models": [_GENERATED]})
    run_cli(installation.repo, installation.config, "render")
    _own_file(installation.config, model_file.KEYS_FILE, "keys")

    def stops(*args, **kwargs):
        raise agentgateway.AgentGatewayError("stops here")

    monkeypatch.setattr(agentgateway, "gateway_config", stops)
    assert _render_code(installation) != 0
    assert (installation.config / agentgateway.OWN_KEYS_DIR / "my-tool").is_file()
    assert [event for event, _ in _operator_rows(installation)] == ["model_key_created"]


def test_a_database_model_is_no_route_without_litellm(installation, capsys):
    _set(installation.config / ".env",
         PAPAIA_MODEL_DATABASE_ROUTES="from-the-database=internal")
    run_cli(installation.repo, installation.config, "render")
    assert model_routes.read_route_file(installation.config)["from-the-database"] == "internal"
    _standalone(installation)
    assert "from-the-database" not in model_routes.read_route_file(installation.config)


# ── the migration report ───────────────────────────────────────────────────


class DatabaseLiteLLM(FakeLiteLLM):
    def __init__(self, *models: dict) -> None:
        super().__init__()
        self.models = list(models)
        self.teams: list[dict] = []
        self.users: list[dict] = []

    def call(self, method, path, body=None):
        model_gateway.check_call(method, path)
        if (method, path) == ("GET", "/model/info"):
            return 200, {"data": self.models}
        if (method, path) == ("GET", "/team/list"):
            return 200, self.teams  # LiteLLM answers with the list itself
        if method == "GET" and path.startswith("/user/list?"):
            return 200, {"users": self.users, "total_pages": 1}
        return super().call(method, path, body)


def _stored(name: str, *, database: bool = True, mode=None, **params) -> dict:
    info = {"db_model": database} | ({"mode": mode} if mode else {})
    return {"model_name": name, "model_info": info,
            "litellm_params": {"model": "hosted_vllm/served", "api_base": _LOCAL} | params}


def test_the_report_proposes_the_models_of_the_database(tmp_path):
    (tmp_path / ".env").write_text(
        "PAPAIA_MODEL_DATABASE_ROUTES=plain=public\n", encoding="utf-8")
    admin = DatabaseLiteLLM(
        _stored("plain", extra_headers={"Authorization": "synthetic-secret"}),
        _stored("plain"),
        _stored("embeds", mode="embedding", custom_llm_provider="hosted_vllm",
                model="org/name"),
        _stored("cloud", model="bedrock/titan"),
        _stored("odd", mode="image_generation"),
        _stored("broken", api_base="http://["),
        _stored("configured", database=False),
    )
    for number in range(120):
        admin.keys[str(number)] = {"key_alias": f"tool-{number}", "models": []}
    admin.keys["m"] = {"key_alias": model_gateway.key_alias("papaia-work"), "models": ["x"]}
    admin.keys["n"] = {"key_alias": "evil\nmodels: []", "models": ["x"], "max_budget": 5}

    text = model_migration.report(tmp_path, admin)

    items = yaml.safe_load(text)["models"]
    assert items == [
        {"name": "plain", "url": _LOCAL, "model": "served", "type": "chat", "class": "public"},
        {"name": "embeds", "url": _LOCAL, "model": "org/name", "type": "embedding",
         "class": "internal"},
    ]
    assert "synthetic-secret" not in text and "'extra_headers'" in text
    for name in ("cloud", "odd", "broken"):
        assert f"# NOT MOVED '{name}'" in text
    assert "NOT MOVED 'plain': a further deployment" in text
    assert "configured" not in text and "module-papaia-work" not in text
    assert "'tool-119'" in text and "budget 5" in text
    # What the report proposes, the model file takes.
    _own_file(tmp_path, model_file.MODELS_FILE, "models", *items)
    assert [e["model_name"] for e in model_file.models(tmp_path)] == ["plain", "embeds"]

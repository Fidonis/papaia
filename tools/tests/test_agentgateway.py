"""agentgateway next to LiteLLM (lib/agentgateway.py, src/ai/agentgateway): what `render`
writes for the gateway, model-guard and the memory processor, and who shares a network
with whom. The files are read back with the parsers of the services themselves."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

import pytest
import yaml
from install_helpers import REPO, Installation, run_cli
from test_model_gateway import FakeLiteLLM
from test_model_guard import load_guard

from lib import (
    agentgateway,
    cli,
    cli_pki,
    common,
    compat,
    hosted_model,
    memory_profile,
    model_file,
    model_gateway,
    model_migration,
    model_routes,
    model_usage,
    replay_access,
    status,
    subnet_pool,
)

SRC = REPO / "src"
FLAGS = (
    "--app-host=https://papaia.example.org",
    "--enable-local-ai=true",
    "--localai-variant=cpu",
    "--enable-rag=true",
)
# Synthetic values only.
WORK_KEY = "sk-work-0123456789"
SEARCH_KEY = "sk-search-0123456789"
MEMORY_KEY = "sk-memory-0123456789"
MODULE_KEYS = {"papaia-work": WORK_KEY, "papaia-rag-search": SEARCH_KEY,
               "papaia-memory": MEMORY_KEY}


def _set(path: Path, **values: str) -> None:
    common.write_env_file(path, values)


def _profiles(config: Path, *add: str, drop: tuple[str, ...] = ()) -> None:
    current = common.parse_env_file(config / ".env")["COMPOSE_PROFILES"].split(",")
    wanted = [p for p in current if p not in drop] + [p for p in add if p not in current]
    _set(config / ".env", COMPOSE_PROFILES=",".join(wanted))


def _give_keys(config: Path) -> None:
    """What `model-keys-sync` leaves behind."""
    _set(config / "infra" / "work" / ".env", WORK_LITELLM_API_KEY=WORK_KEY)
    _set(config / "ai" / "rag" / ".env", QDRANT_MCP_EMBEDDING_API_KEY=SEARCH_KEY)
    target = config / memory_profile.MODEL_KEY_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(MEMORY_KEY, encoding="utf-8")
    for module, key in MODULE_KEYS.items():
        memory_profile.note_module_key(config, module, model_gateway.key_id(key))


@pytest.fixture
def installation(tmp_path: Path) -> Installation:
    inst = Installation(tmp_path, list(FLAGS))
    inst.setup(*FLAGS)
    _profiles(inst.config, "memory", "agentgateway")
    run_cli(inst.repo, inst.config, "render")
    _give_keys(inst.config)
    run_cli(inst.repo, inst.config, "render")
    return inst


def _config(inst: Installation) -> dict:
    return yaml.safe_load((inst.config / agentgateway.CONFIG_FILE).read_text(encoding="utf-8"))


def _guard_keys(inst: Installation) -> dict:
    return json.loads((inst.config / agentgateway.KEYS_FILE).read_bytes())["keys"]


def _memory_ids(inst: Installation) -> set[str]:
    """The key ids of the modules the memory knows, as the guard names them."""
    listed = json.loads((inst.config / memory_profile.MODULE_KEYS_FILE).read_bytes())["modules"]
    return {key_id for key_id in _guard_keys(inst)
            if hashlib.sha256(memory_profile._MODULE_KEY_DOMAIN + key_id.encode()).hexdigest()
            in listed}


def _keys_by_name(config: dict) -> dict[str, dict]:
    return {k["metadata"]["name"]: k for k in config["llm"]["policies"]["apiKey"]["keys"]}


def _override(inst: Installation) -> dict:
    return yaml.safe_load((inst.config / agentgateway.OVERRIDE).read_text(encoding="utf-8"))


# ── the gateway configuration ──────────────────────────────────────────────


def test_every_key_is_limited_to_models_the_gateway_serves(installation):
    config = _config(installation)
    served = {m["name"] for m in config["llm"]["models"]}
    keys = config["llm"]["policies"]["apiKey"]["keys"]
    assert keys and served
    for key in keys:
        assert key["allowedModels"], key["metadata"]
        assert set(key["allowedModels"]) <= served, key["metadata"]
    assert config["llm"]["policies"]["apiKey"]["mode"] == "strict"


def test_no_gateway_is_named_default_and_the_interface_stays_inside(installation):
    config = _config(installation)
    assert "default" not in config["gateways"]
    assert config["llm"]["gateways"] == ["models"]
    assert "ui" not in config
    assert config["config"]["adminAddr"].startswith("localhost:")
    assert config["config"]["statsAddr"].startswith("127.0.0.1:")


def test_the_request_log_holds_metadata_and_no_log_line_quotes_a_request(installation):
    config = _config(installation)
    log = config["frontendPolicies"]["accessLog"]
    assert log["database"] == {"llm": "metadata"}
    assert {"error", "http.path", "http.method", "http.host", "user_agent.name"} <= set(
        log["remove"])
    # Nothing the client wrote comes back under another name.
    assert "add" not in log
    # agent_llm warns with the whole answer of a model it cannot read.
    assert config["config"]["logging"]["level"] == "info,agent_llm=off"
    url = config["config"]["logging"]["database"]["url"]
    assert url == "postgres://agentgateway:$AGW_DB_PASSWORD@agentgateway-db:5432/agentgateway"
    assert config["config"]["standardAttributes"] == {"user": "extauthz.person"}
    assert "x-papaia-person" in config["llm"]["policies"]["transformations"]["request"]["remove"]


def test_the_secrets_of_the_request_log_survive_a_time_without_the_profile(installation):
    """The database keeps the password it was made with, and its rows their pseudonyms."""
    files = (agentgateway.DB_PASSWORD_FILE, model_usage.REPLAY_PASSWORD_FILE,
             model_usage.PSEUDONYM_KEY_FILE)
    before = {rel: (installation.config / rel).read_bytes() for rel in files}
    assert all(len(value.strip()) >= 32 for value in before.values())
    _profiles(installation.config, drop=("agentgateway",))
    run_cli(installation.repo, installation.config, "render")
    _profiles(installation.config, "agentgateway")
    run_cli(installation.repo, installation.config, "render")
    assert {rel: (installation.config / rel).read_bytes() for rel in files} == before


def test_papaia_replay_gets_the_key_and_the_password_with_lifecycle_alone(installation):
    folder = installation.config / replay_access.SECRET_DIR
    names = (replay_access.USAGE_KEY, replay_access.USAGE_PASSWORD)
    _profiles(installation.config, "lifecycle")
    replay_access.render_usage(installation.config)
    assert all((folder / name).is_file() for name in names)
    assert (folder / replay_access.USAGE_KEY).read_bytes().strip() == (
        installation.config / model_usage.PSEUDONYM_KEY_FILE).read_bytes().strip()
    _profiles(installation.config, drop=("lifecycle",))
    replay_access.render_usage(installation.config)
    assert not any((folder / name).exists() for name in names)


@pytest.mark.parametrize("value", ["0", "a week"])
def test_a_retention_that_is_no_number_of_days_stops_the_render(installation, value):
    _set(installation.config / ".env", PAPAIA_MODEL_USAGE_RETENTION_DAYS=value)
    with pytest.raises(agentgateway.AgentGatewayError, match=model_usage.RETENTION_VAR):
        agentgateway.render(installation.config, installation.repo)


def test_the_path_rewrite_drops_the_query(installation):
    """model-guard judges the body; a query must reach neither it nor a provider."""
    rewrite = _config(installation)["gateways"]["models"]["transformations"]["request"]["set"]
    assert rewrite[":path"].endswith('? "/v1" + request.path : request.path')
    assert "pathAndQuery" not in rewrite[":path"]


def test_headers_of_a_client_stay_at_the_gateway(installation):
    request = _config(installation)["llm"]["policies"]["transformations"]["request"]
    assert set(request["remove"]) >= {*agentgateway.MEMORY_HEADERS, "x-papaia-data-class",
                                      "x-papaia-correlation-id", "x-papaia-key-id", "cookie"}
    assert request["replace"].startswith("request.headers.filterKeys(k, k in [")
    assert "authorization" not in agentgateway.FORWARDED_HEADERS


def test_the_manager_reads_three_routes_and_the_metrics_have_their_own_key(installation):
    routes = {r["name"]: r for r in _config(installation)["routes"]}
    assert [(m["method"], m["path"]) for m in routes["manager-read"]["matches"]] == [
        ("GET", {"exact": "/api/runtime"}),
        ("GET", {"exact": "/api/config/resources/llm.model"}),
        ("POST", {"exact": "/api/logs/analytics/summary"}),
    ]
    for name, file in (("manager-read", agentgateway.MANAGER_KEY_FILE),
                       ("metrics", agentgateway.METRICS_KEY_FILE)):
        policy = routes[name]["policies"]["apiKey"]
        secret = (installation.config / file).read_text(encoding="ascii")
        assert policy["mode"] == "strict"
        assert [k["keyHash"] for k in policy["keys"]] == [
            f"sha256:{hashlib.sha256(secret.encode()).hexdigest()}"]
    copy = (installation.config / agentgateway.METRICS_KEY_COPY).read_text(encoding="ascii")
    assert copy == (installation.config / agentgateway.METRICS_KEY_FILE).read_text("ascii")


def test_no_key_stands_in_a_rendered_file(installation):
    provider = common.parse_env_file(
        installation.config / "ai" / "litellm" / ".env")["LOCALAI_API_KEY"]
    master = model_gateway.master_key(installation.config)
    for rel in (agentgateway.CONFIG_FILE, agentgateway.KEYS_FILE):
        text = (installation.config / rel).read_text(encoding="utf-8")
        for secret in (*MODULE_KEYS.values(), provider, master):
            assert secret and secret not in text, rel


def test_a_provider_key_is_only_ever_a_reference(installation):
    """The route of management that lists the models returns a key as it is written."""
    keys = [m["params"]["apiKey"] for m in _config(installation)["llm"]["models"]]
    assert keys and all(re.fullmatch(r"\$[A-Z0-9_]+|not-needed", key) for key in keys), keys


def test_the_gateway_gets_the_variables_its_models_name_and_no_other(installation):
    environment = _override(installation)["services"]["agentgateway"]["environment"]
    models = _config(installation)["llm"]["models"]
    named = {m["params"]["apiKey"][1:] for m in models if m["params"]["apiKey"].startswith("$")}
    assert set(environment) == named | {"SESSION_KEY", "AGW_DB_PASSWORD"}
    assert "LITELLM_MASTER_KEY" not in environment
    if os.name == "posix":
        assert (installation.config / agentgateway.OVERRIDE).stat().st_mode & 0o777 == 0o600


# ── model-guard and the processor read what is written ─────────────────────


def test_the_guard_takes_the_key_file(installation, monkeypatch):
    guard = load_guard(monkeypatch)
    parsed = guard.parse_keys((installation.config / agentgateway.KEYS_FILE).read_bytes())
    keys = _guard_keys(installation)
    assert set(parsed) == set(keys)
    hashes = {k["keyHash"].removeprefix("sha256:")
              for k in _config(installation)["llm"]["policies"]["apiKey"]["keys"]}
    assert hashes == set(keys)
    work = keys[model_gateway.key_id(WORK_KEY)]
    assert work["module"] == "papaia-work" and work["judged"] is True and work["need_classes"]


def test_the_second_call_has_a_key_of_its_own(installation):
    folder = installation.config / memory_profile.GATEWAY_DIR
    keys = _guard_keys(installation)
    named = _keys_by_name(_config(installation))
    expected = {"again-chat": ("librechat", False), "again-work": ("papaia-work", True),
                **{f"again-module-{m}": (m, True) for m in MODULE_KEYS}}
    for name, (module, judged) in expected.items():
        key = (folder / f"{name}-key").read_text(encoding="ascii")
        entry = keys[model_gateway.key_id(key)]
        assert (entry["module"], entry["judged"]) == (module, judged), name
        assert key not in MODULE_KEYS.values()
        if module in MODULE_KEYS:
            assert named[name]["allowedModels"] == named[module]["allowedModels"]
            assert entry["need_classes"] == keys[model_gateway.key_id(MODULE_KEYS[module])][
                "need_classes"]
    before = {p.name: p.read_text() for p in folder.glob("again-*")}
    run_cli(installation.repo, installation.config, "render")
    assert {p.name: p.read_text() for p in folder.glob("again-*")} == before


def test_the_chat_has_a_key_for_conversations_and_one_for_speech(installation):
    keys, named = _guard_keys(installation), _keys_by_name(_config(installation))
    for name, rel in (("chat", agentgateway.CHAT_KEY_FILE),):
        key = (installation.config / rel).read_text(encoding="ascii")
        entry = keys[model_gateway.key_id(key)]
        assert (entry["module"], entry["judged"]) == ("librechat", False)
        assert named[name]["allowedModels"] == named["again-chat"]["allowedModels"]
    before = (installation.config / agentgateway.CHAT_KEY_FILE).read_text(encoding="ascii")
    run_cli(installation.repo, installation.config, "render")
    assert (installation.config / agentgateway.CHAT_KEY_FILE).read_text(
        encoding="ascii") == before
    # Without a speech model there is no key that could use every model instead.
    assert "chat-speech" not in named


def test_the_processor_reads_its_failover_and_context_files(installation):
    folder = installation.config / memory_profile.GATEWAY_DIR
    failover = json.loads((folder / "failover.json").read_bytes())
    assert failover == {"format": "papaia.model-failover/1", "fallbacks": []}
    context = json.loads((folder / "model-context.json").read_bytes())
    assert context["format"] == "papaia.model-context/1"
    assert set(context["context"]) <= {m["name"] for m in _config(installation)["llm"]["models"]}


def test_the_processor_runs_with_the_memory_alone(installation):
    services = _override(installation)["services"]
    assert services["papaia-memory-gateway"]["profiles"] == ["memory"]
    assert services["papaia-memory"]["networks"] == ["papaia-memory-processor-net"]
    assert "extProc" in _config(installation)["llm"]["policies"]

    _profiles(installation.config, drop=("memory",))
    run_cli(installation.repo, installation.config, "render")
    services = _override(installation)["services"]
    assert set(services) == {"agentgateway", "model-guard"}
    assert "extProc" not in _config(installation)["llm"]["policies"]
    folder = installation.config / memory_profile.GATEWAY_DIR
    assert not list(folder.glob("again-*")) and not (folder / "failover.json").exists()
    assert not (folder / "model-context.json").exists()


# ── keys that go away ──────────────────────────────────────────────────────


def test_a_key_that_left_its_module_leaves_the_gateway(installation):
    _set(installation.config / "infra" / "work" / ".env", WORK_LITELLM_API_KEY="")
    assert agentgateway.refresh(installation.config, installation.repo)
    gone = model_gateway.key_id(WORK_KEY)
    assert gone not in _guard_keys(installation)
    assert not {"papaia-work", "again-work"} & set(_keys_by_name(_config(installation)))
    assert not (installation.config / memory_profile.GATEWAY_DIR / "again-work-key").exists()


def test_a_revocation_that_waits_for_litellm_counts_at_once(installation):
    model_gateway._save_pending(installation.config, [
        {"key_id": model_gateway.key_id(SEARCH_KEY), "module": "papaia-rag-search"}])
    assert agentgateway.refresh(installation.config, installation.repo)
    assert model_gateway.key_id(SEARCH_KEY) not in _guard_keys(installation)
    assert model_gateway.key_id(WORK_KEY) in _guard_keys(installation)


def test_the_master_key_is_no_module_key(installation):
    _set(installation.config / "infra" / "work" / ".env",
         WORK_LITELLM_API_KEY=model_gateway.master_key(installation.config))
    assert agentgateway.refresh(installation.config, installation.repo)
    master = model_gateway.key_id(model_gateway.master_key(installation.config))
    assert master not in _guard_keys(installation)


def test_switching_the_profile_off_removes_what_the_services_read(installation):
    secret = (installation.config / agentgateway.SESSION_KEY_FILE).read_text()
    _profiles(installation.config, drop=("agentgateway",))
    run_cli(installation.repo, installation.config, "render")
    for rel in (agentgateway.CONFIG_FILE, agentgateway.KEYS_FILE, agentgateway.OVERRIDE,
                agentgateway.METRICS_KEY_COPY, agentgateway.FAILOVER_FILE):
        assert not (installation.config / rel).exists(), rel
    assert not list((installation.config / memory_profile.GATEWAY_DIR).glob("again-*"))
    assert (installation.config / agentgateway.SESSION_KEY_FILE).read_text() == secret


def test_every_render_makes_the_folder_of_the_erasure_ledger(tmp_path):
    """The upkeep mounts it, and a restore that switches the profile on leaves state/ alone."""
    inst = Installation(tmp_path, list(FLAGS))
    inst.setup(*FLAGS)
    env = common.parse_env_file(inst.config / ".env")
    assert "agentgateway" not in common.cluster_profiles(env)
    run_cli(inst.repo, inst.config, "render")
    assert (inst.config / model_usage.LEDGER_DIR).is_dir()


@pytest.mark.parametrize("failure", [False, True])
def test_model_keys_sync_writes_the_keys_again(installation, monkeypatch, failure):
    """Also after a sync that stopped half way: a revocation it did counts at once."""
    def sync(config_dir, repo_root, admin, **_):
        _set(config_dir / "infra" / "work" / ".env", WORK_LITELLM_API_KEY="")
        if failure:
            raise model_gateway.Unavailable("LiteLLM stopped answering")
        return [], []

    monkeypatch.setattr(model_gateway, "connect", lambda config_dir: object())
    monkeypatch.setattr(model_gateway, "wait_ready", lambda admin, **_: None)
    monkeypatch.setattr(model_gateway, "sync", sync)
    code = cli.main(["--repo-root", str(installation.repo), "--config-dir",
                     str(installation.config), "model-keys-sync"])
    assert code == (1 if failure else 0)
    assert model_gateway.key_id(WORK_KEY) not in _guard_keys(installation)


# ── translation of the models ──────────────────────────────────────────────


def _entry(name: str, model: str, *, key=None, base="http://localai:8080/v1", **info):
    params = {"model": model, "api_base": base}
    if key is not None:
        params["api_key"] = key
    return {"model_name": name, "litellm_params": params, "model_info": info}


def _translate(*entries, env=None, local=lambda entry: True, **sections):
    return agentgateway.translate(
        {"model_list": list(entries), **sections}, env or {"MODEL_KEY_LOCAL": "v"}, local)


def test_a_model_is_translated_by_its_kind():
    models, variables, warnings = _translate(
        _entry("chat", "hosted_vllm/org/model", key="os.environ/MODEL_KEY_LOCAL"),
        _entry("embed", "hosted_vllm/bge", key="not-needed", mode="embedding"),
        _entry("rank", "hosted_vllm/reranker", mode="rerank"),
        _entry("voice-tts", "hosted_vllm/tts-1", mode="audio_speech"),
    )
    assert not warnings and variables == {"MODEL_KEY_LOCAL": "v"}
    found = {m["name"]: m for m in models}
    assert found["chat"]["params"] == {
        "model": "org/model", "baseUrl": "http://localai:8080/v1", "apiKey": "$MODEL_KEY_LOCAL"}
    assert [found[n]["provider"]["custom"]["formats"][0]["type"]
            for n in ("chat", "embed", "rank", "voice-tts")] == [
        "completions", "embeddings", "rerank", "completions"]
    # Never without a key: the gateway would send the one of the client on.
    assert {found[n]["params"]["apiKey"] for n in ("embed", "rank", "voice-tts")} == {
        "not-needed"}
    assert found["voice-tts"]["overrides"] == {"model": "tts-1"}
    assert not any("defaults" in m for m in models)
    assert agentgateway.speech_models(
        {"model_list": [_entry("voice-tts", "hosted_vllm/tts-1", mode="audio_speech")]},
        models) == ["voice-tts"]


def test_a_response_format_is_a_default_the_client_can_replace():
    entry = _entry("voice-tts", "hosted_vllm/tts-1", mode="audio_speech")
    entry["litellm_params"]["response_format"] = "mp3"
    models, _, warnings = _translate(entry)
    assert not warnings
    assert models[0]["defaults"] == {"response_format": "mp3"}
    assert models[0]["overrides"] == {"model": "tts-1"}


@pytest.mark.parametrize(("model", "upstream"), [
    ("org/name", "org/name"), ("name", "name"), ("hosted_vllm/org/name", "org/name"),
])
def test_a_provider_given_apart_keeps_the_name_of_the_model(model, upstream):
    entry = _entry("a", model)
    entry["litellm_params"]["custom_llm_provider"] = "hosted_vllm"
    models, _, warnings = _translate(entry)
    assert not warnings
    assert models[0]["params"]["model"] == upstream


@pytest.mark.parametrize(("entry", "why"), [
    (_entry("a", "hosted_vllm/x", key="sk-literal"), "names a variable"),
    (_entry("a", "hosted_vllm/x", key="os.environ/MODEL_KEY_UNSET"), "of its key is not set"),
    (_entry("a", "hosted_vllm/x", key="os.environ/SESSION_KEY"), "no key from SESSION_KEY;"),
    (_entry("a", "ollama/x"), "the provider ollama is not translated"),
    (_entry("a", "hosted_vllm/x", base="http://localai:8080/$HOME"), "cannot be written"),
    (_entry("a/*", "hosted_vllm/*"), "not one agentgateway can list"),
])
def test_a_model_that_cannot_be_written_safely_is_left_out(entry, why):
    models, variables, warnings = _translate(entry, env={"SESSION_KEY": "x"})
    assert models == [] and variables == {}
    assert len(warnings) == 1 and why.split()[-1] in warnings[0]
    assert "sk-literal" not in warnings[0]


def test_a_model_outside_the_installation_is_left_out():
    models, _, warnings = _translate(_entry("cloud", "hosted_vllm/x"), local=lambda entry: False)
    assert models == [] and "declared inference host" in warnings[0]


def test_what_agentgateway_does_not_do_is_said():
    first = _entry("chat", "hosted_vllm/a")
    first["litellm_params"]["rpm"] = 5
    models, _, warnings = _translate(
        first, _entry("chat", "hosted_vllm/b"),
        router_settings={"fallbacks": [{"chat": ["other"]}], "model_group_alias": {}},
    )
    assert [m["params"]["model"] for m in models] == ["a"]
    assert warnings == [
        "model chat: not applied by agentgateway: rpm",
        "model chat: agentgateway uses the first of its deployments only",
        "router_settings.fallbacks is not applied by agentgateway",
    ]


def test_the_context_of_a_name_is_its_smallest_and_needs_every_deployment():
    config = {"model_list": [
        _entry("a", "hosted_vllm/1", papaia_context=8000),
        _entry("a", "hosted_vllm/2", papaia_context=4096),
        _entry("b", "hosted_vllm/1", papaia_context=8000),
        _entry("b", "hosted_vllm/2"),
    ]}
    assert agentgateway.context_sizes(config, {"a", "b"}) == {"a": 4096}


# ── networks ───────────────────────────────────────────────────────────────


def _compose(overrides: dict) -> tuple[dict, dict]:
    """(service -> its networks, network -> definition) of the core with `overrides`."""
    services: dict[str, set[str]] = {}
    networks: dict[str, dict] = {}
    for path in compat.compose_files(SRC / "docker-compose.yml"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        networks.update({k: v or {} for k, v in (doc.get("networks") or {}).items()})
        for name, body in (doc.get("services") or {}).items():
            services.setdefault(name, set()).update(body.get("networks") or [])
    for name, body in overrides.items():
        services[name].update(body.get("networks") or [])
    return services, networks


def test_the_upkeep_of_the_request_log_keeps_no_volume():
    """The postgres image declares its data directory a volume; without this the upkeep,
    which stores nothing, would get an anonymous one with every new container."""
    doc = yaml.safe_load((SRC / "ai" / "agentgateway" / "docker-compose.yml").read_text("utf-8"))
    service = doc["services"]["agentgateway-db-maintenance"]
    assert service["tmpfs"] == ["/var/lib/postgresql/data"]


def test_only_their_peers_share_a_network_with_the_guard_and_the_processor(installation):
    services, networks = _compose(_override(installation)["services"])
    members = {
        name: {s for s, joined in services.items() if name in joined}
        for name in ("papaia-model-guard-net", "papaia-memory-gateway-net",
                     "papaia-memory-processor-net", "papaia-model-metrics-net",
                     "papaia-model-db-net")
    }
    assert members == {
        "papaia-model-guard-net": {"agentgateway", "model-guard"},
        "papaia-memory-gateway-net": {"agentgateway", "papaia-memory-gateway"},
        "papaia-memory-processor-net": {"papaia-memory-gateway", "papaia-memory"},
        "papaia-model-metrics-net": {"agentgateway", "model-gateway-prometheus"},
        "papaia-model-db-net": {"agentgateway", "agentgateway-db", "agentgateway-db-maintenance"},
    }
    assert all(networks[name].get("internal") is True for name in members)
    assert services["papaia-memory-gateway"] == {
        "papaia-memory-gateway-net", "papaia-memory-processor-net"}
    assert services["model-guard"] == {"papaia-model-guard-net", "papaia-audit-ingest-net"}
    assert services["model-gateway-prometheus"] == {"papaia-model-metrics-net"}
    assert services["agentgateway-db"] == {"papaia-model-db-net", "papaia-replay-usage-net"}
    assert services["agentgateway-db-maintenance"] == {"papaia-model-db-net"}
    assert networks["papaia-replay-usage-net"].get("internal") is True


def test_the_guard_listens_on_the_network_of_the_gateway_alone():
    doc = yaml.safe_load((SRC / "ai/agentgateway/docker-compose.yml").read_text("utf-8"))
    guard = doc["services"]["model-guard"]
    name = guard["environment"]["MODEL_GUARD_BIND"]
    assert guard["networks"]["papaia-model-guard-net"]["aliases"] == [name]
    assert not guard["networks"]["papaia-audit-ingest-net"]
    assert f"'{name}', 8000" in guard["healthcheck"]["test"][-1]


def test_no_service_of_the_gateway_takes_the_name_of_litellm():
    """While LiteLLM runs, a second answer to its name would get half the requests."""
    doc = yaml.safe_load((SRC / "ai/agentgateway/docker-compose.yml").read_text("utf-8"))
    for body in doc["services"].values():
        networks = body.get("networks")
        if isinstance(networks, dict):
            for settings in networks.values():
                assert "litellm" not in (settings or {}).get("aliases", [])
        assert "ports" not in body


def test_the_processor_runs_the_image_of_papaia_memory():
    doc = yaml.safe_load((SRC / "infra/memory/docker-compose.yml").read_text("utf-8"))
    services = doc["services"]
    assert services["papaia-memory-gateway"]["image"] == services["papaia-memory"]["image"]


def test_no_add_on_may_attach_the_gateway_or_what_serves_it():
    assert {"agentgateway", "agentgateway-db", "agentgateway-db-maintenance", "model-guard",
            "model-gateway-prometheus", "papaia-memory-gateway"} <= compat.NEVER_ATTACHABLE


def test_a_dollar_of_a_response_format_stays_a_dollar():
    """The gateway replaces `$NAME` anywhere in its file: a schema as it stands would leave
    the whole configuration unreadable, and `$SESSION_KEY` would hand that key on."""
    schema = {"$defs": {"a": {"type": "string"}}, "properties": {"x": {"$ref": "#/$defs/a"}},
              "description": "$SESSION_KEY", "examples": ["${LOCALAI_API_KEY}"]}
    entry = {"model_name": "schema", "litellm_params": {
        "model": "hosted_vllm/m", "api_base": "http://localai:8080/v1",
        "response_format": {"type": "json_schema", "json_schema": {"schema": schema}}}}
    models, _, _ = agentgateway.translate({"model_list": [entry]}, {}, lambda e: True)
    written = json.dumps(models[0]["defaults"])
    assert "$" not in written.replace("$$", "")
    assert json.loads(written.replace("$$", "$")) == {
        "response_format": entry["litellm_params"]["response_format"]}


def test_the_processor_counts_as_part_of_the_installation_with_both_profiles(installation):
    """`status` and `doctor` named it as running although its profile is off."""
    assert agentgateway.PROCESSOR in status.active_profiles(installation.config)
    _profiles(installation.config, drop=("memory",))
    assert agentgateway.PROCESSOR not in status.active_profiles(installation.config)


@pytest.mark.parametrize("script", ["lifecycle.sh", "backup.sh"])
def test_every_down_of_the_core_knows_the_processor(script):
    """A `down` of the core file alone leaves the processor running: its profile is on in
    the generated override only."""
    text = (REPO / "tools" / "lib" / "sh" / script).read_text(encoding="utf-8")
    assert not re.findall(r'docker compose -f "\$COMPOSE_FILE" --env-file "\$env_file" '
                          r'(?:down|stop)', text)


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
    assert gateway["environment"]["SSL_CERT_DIR"] == "/certs/trust"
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
    assert [s["name"] for s in sources] == ["agentgateway"]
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
    ("http://localai:8080/v1", "INFERENCE_HOST_KEY", False),
])
def test_a_model_takes_its_key_from_the_named_variables_only(base, variable, served):
    config = {"model_list": [_remote("m", base, f"os.environ/{variable}")]}
    models, variables, warnings = agentgateway.translate(
        config, {variable: "synthetic"}, lambda _: True)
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

    def call(self, method, path, body=None):
        model_gateway.check_call(method, path)
        if (method, path) == ("GET", "/model/info"):
            return 200, {"data": self.models}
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
        {"name": "embeds", "url": _LOCAL, "model": "org/name", "type": "embedding"},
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


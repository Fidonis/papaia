"""agentgateway as the default model gateway: which gateway a setup chooses, which names it
answers to and which keys its consumers get (lib/gateway_address.py, lib/resolve.py)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from install_helpers import REPO, Installation, run_cli
from test_agentgateway import _config, _override, _profiles, _set, installation  # noqa: F401
from test_agentgateway_access import KEY_SET

from lib import (
    addon_master_key,
    agentgateway,
    agentgateway_access,
    change_manifest,
    cli,
    common,
    deployment,
    direct_ports,
    doctor,
    envtree,
    gateway_address,
    ingress,
    model_file,
    model_gateway,
    model_usage,
    person,
    subnet_pool,
)

# ── providers outside the installation ──────────────────────────────────────

OUTSIDE = {
    "MISTRAL": ("https://api.mistral.ai", "https://api.mistral.ai/v1"),
    "TOGETHER": ("https://api.together.xyz", "https://api.together.xyz/v1"),
    # A compatible endpoint under a path of its own, as a cloud provider offers one.
    "CLOUD": ("https://models.example.com", "https://models.example.com/compatible/v1"),
}


def test_a_provider_declared_as_inference_host_is_served(installation):  # noqa: F811
    config = installation.config
    _set(config / ".env",
         PAPAIA_MODEL_TRUSTED_ENDPOINTS=",".join(host for host, _ in OUTSIDE.values()))
    _set(config / "ai" / "litellm" / ".env",
         **{f"INFERENCE_HOST_{name}": "fake" for name in OUTSIDE})
    folder = config / "overlay" / "ai" / "model-gateway"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "models.yaml").write_text("models:\n" + "".join(
        f"  - name: team-{name.lower()}\n    url: {url}\n    key: INFERENCE_HOST_{name}\n"
        "    class: internal\n" for name, (_, url) in OUTSIDE.items()), encoding="utf-8")

    run_cli(installation.repo, config, "render")

    served = {model["name"]: model for model in _config(installation)["llm"]["models"]}
    variables = _override(installation)["services"]["agentgateway"]["environment"]
    for name, (_, url) in OUTSIDE.items():
        model = served[f"team-{name.lower()}"]
        assert model["params"]["baseUrl"] == url
        assert model["params"]["apiKey"] == f"$INFERENCE_HOST_{name}"
        assert "proxy" in model["backendTunnel"], "an outside model goes through the exit"
        assert variables[f"INFERENCE_HOST_{name}"] == "fake"


# ── which gateway a setup chooses ───────────────────────────────────────────

FLAGS = ("--app-host=https://papaia.example.org",)
# With a server of models: a key without a model the gateway serves is not taken.
MODELS = ("--enable-local-ai=true", "--localai-variant=cpu")


def _serve_models(inst: Installation) -> None:
    """A model of each kind in the operator's model file."""
    folder = inst.config / "overlay" / "ai" / "model-gateway"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "models.yaml").write_text("models:\n" + "".join(
        f"  - name: team-{kind}\n    url: http://localai:8080/v1\n    key: LOCALAI_API_KEY\n"
        f"    type: {kind}\n" for kind in ("chat", "embedding", "rerank")), encoding="utf-8")


def _root(config: Path) -> dict[str, str]:
    return common.parse_env_file(config / ".env")


def _on(config: Path) -> set[str]:
    return set(_root(config)["COMPOSE_PROFILES"].split(","))


# The bundled proxy, which a switch needs no word about; a test names another one after it.
BUNDLED = "--reverse-proxy-provider=internal_nginx"
OWN_PROXY = "--reverse-proxy-provider=external_proxy"


def _new(tmp_path: Path, *flags: str) -> Installation:
    inst = Installation(tmp_path, [*FLAGS, BUNDLED, *flags])
    inst.setup(*FLAGS, BUNDLED, *flags)
    return inst


def test_a_new_installation_runs_on_agentgateway_without_litellm(tmp_path):
    inst = _new(tmp_path)

    root = _root(inst.config)
    assert root[gateway_address.SETTING] == "agentgateway"
    assert "agentgateway" in _on(inst.config)
    assert "litellm" not in _on(inst.config)
    assert root[gateway_address.ALIAS_KEY] == gateway_address.STANDBY_ALIAS
    before = dict(root)
    inst.setup()
    assert _root(inst.config)["COMPOSE_PROFILES"] == before["COMPOSE_PROFILES"]


def test_a_new_installation_can_choose_litellm(tmp_path):
    inst = _new(tmp_path, "--model-gateway=litellm")

    assert _root(inst.config)[gateway_address.SETTING] == "litellm"
    assert "litellm" in _on(inst.config)
    assert "agentgateway" not in _on(inst.config)
    assert _root(inst.config)[gateway_address.ALIAS_KEY] == gateway_address.NAME


def test_an_installation_from_before_keeps_litellm_and_switches_both_ways(tmp_path):
    inst = _new(tmp_path, "--model-gateway=litellm")
    # As an installation from 1.15 is: no setting at all.
    path = inst.config / ".env"
    path.write_bytes(b"".join(
        line for line in path.read_bytes().splitlines(keepends=True)
        if not line.startswith(gateway_address.SETTING.encode() + b"=")))

    inst.setup()
    assert _root(inst.config).get(gateway_address.SETTING, "") == ""
    assert "agentgateway" not in _on(inst.config)

    inst.setup("--model-gateway=agentgateway")
    assert _root(inst.config)[gateway_address.SETTING] == "agentgateway"
    assert {"agentgateway", "litellm"} <= _on(inst.config)

    inst.setup("--enable-litellm=false")
    assert "litellm" not in _on(inst.config)

    inst.setup("--model-gateway=litellm")
    assert _root(inst.config)[gateway_address.SETTING] == "litellm"
    assert {"agentgateway", "litellm"} <= _on(inst.config)
    assert _root(inst.config)[gateway_address.ALIAS_KEY] == gateway_address.NAME


def test_the_gateway_that_serves_cannot_be_switched_off(tmp_path, capsys):
    inst = _new(tmp_path, "--model-gateway=litellm")
    before = (inst.config / ".env").read_bytes()

    code = cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "setup", "--env=papaia", "--enable-litellm=false"])

    assert code != 0
    assert "--model-gateway=agentgateway" in capsys.readouterr().err
    assert (inst.config / ".env").read_bytes() == before


# ── the names of the gateway ────────────────────────────────────────────────


def _resolved(inst: Installation) -> dict:
    """`docker compose config` of the core as `start` assembles it, the override of
    agentgateway among its files (lib/sh/lifecycle.sh)."""
    if shutil.which("docker") is None:
        pytest.skip("no docker CLI to resolve the compose project with")
    envtree.materialize_core_env(inst.config, inst.repo)
    files = ["-f", str(inst.repo / "src" / "docker-compose.yml")]
    overrides = inst.config / "overrides"
    for path in [*sorted(overrides.glob("docker-compose.*.override.yml")),
                 inst.config / agentgateway.OVERRIDE]:
        if path.is_file():
            files += ["-f", str(path)]
    done = subprocess.run(
        ["docker", "compose", *files, "--env-file", str(inst.repo / "src" / ".env"),
         "config", "--format", "json"],
        capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _holders(document: dict, name: str) -> set[tuple[str, str]]:
    return {
        (service, network)
        for service, body in document["services"].items()
        for network, options in (body.get("networks") or {}).items()
        if name in ((options or {}).get("aliases") or [])
    }


def _rendered(inst: Installation, *flags: str) -> dict:
    inst.setup(*flags)
    run_cli(inst.repo, inst.config, "render")
    return _resolved(inst)


def test_one_service_holds_each_name_in_every_arrangement(tmp_path):
    inst = _new(tmp_path, "--model-gateway=litellm")
    neutral, former = gateway_address.NAME, gateway_address.LITELLM
    master = model_gateway.master_key(inst.config)

    alone = _rendered(inst)
    assert _holders(alone, neutral) == {("litellm", "papaia-net")}
    assert "agentgateway" not in alone["services"]
    assert alone["services"]["librechat"]["environment"]["LITELLM_API_KEY"] == master

    beside = _rendered(inst, "--model-gateway=agentgateway")
    assert _holders(beside, neutral) == {("agentgateway", "papaia-net")}
    assert "litellm" in beside["services"], "LiteLLM keeps its own name"
    assert _holders(beside, former) == set()

    only = _rendered(inst, "--enable-litellm=false")
    assert "litellm" not in only["services"]
    assert _holders(only, neutral) == {("agentgateway", "papaia-net")}
    assert _holders(only, former) == {("agentgateway", "papaia-net")}

    back = _rendered(inst, "--model-gateway=litellm")
    assert _holders(back, neutral) == {("litellm", "papaia-net")}
    assert _holders(back, former) == set()
    assert back["services"]["librechat"]["environment"]["LITELLM_API_KEY"] == master


# ── the keys of the consumers ───────────────────────────────────────────────


def _named_keys(inst: Installation) -> dict[str, list[str]]:
    keys = _config(inst)["llm"]["policies"]["apiKey"]["keys"]
    return {k["metadata"]["name"]: k["allowedModels"] for k in keys}


def test_the_consumers_get_keys_of_their_own_where_agentgateway_serves(tmp_path):
    inst = _new(tmp_path, *MODELS, "--enable-rag=true", "--enable-web-search=true")
    _serve_models(inst)
    master = model_gateway.master_key(inst.config)

    services = _rendered(inst)["services"]

    chat = services["librechat"]["environment"]
    ragapi = services["librechat-ragapi"]["environment"]
    held = {chat["LITELLM_API_KEY"], chat["LITELLM_SPEECH_API_KEY"], ragapi["OPENAI_API_KEY"],
            services["jina-reranker-api"]["environment"]["RERANKER_API_KEY"]}
    assert len(held) == 4 and master not in held
    assert all(value.startswith("sk-") for value in held)
    listed = {k["keyHash"] for k in _config(inst)["llm"]["policies"]["apiKey"]["keys"]}
    # The speech key has no model: the profile voice is off.
    assert {f"sha256:{model_gateway.key_id(value)}"
            for value in held - {chat["LITELLM_SPEECH_API_KEY"]}} <= listed
    assert f"sha256:{model_gateway.key_id(master)}" not in listed


def test_the_knowledge_map_embeds_with_a_route_its_key_may_use(tmp_path, capsys):
    inst = _new(tmp_path, *MODELS, "--enable-knowledge-map=true")
    default = "nomic-embed-text"

    def model(*flags: str) -> str:
        """As the container gets it."""
        service = _rendered(inst, *flags)["services"]["knowledge-map-mcp"]
        return service["environment"][agentgateway.MAP_EMBED_VAR]

    assert "To do: the knowledge map ranks by words only" in capsys.readouterr().out
    assert model() == default, "without an embedding route the default stays"
    _serve_models(inst)
    assert model() == "team-embedding"
    _set(inst.config / ".env", PAPAIA_DEFAULT_EMBED_MODEL="team-embedding")
    assert model() == "papaia-embed"
    assert "papaia-embed" in _named_keys(inst)["knowledge-map"]

    for path in (inst.config / "ai" / "knowledge-map" / ".env", inst.config / ".env"):
        _set(path, KM_EMBEDDING_MODEL="my-model")
        assert model() == "my-model", "a value of the operator counts"
        _set(path, KM_EMBEDDING_MODEL="")
    assert model() == "papaia-embed"
    assert model("--model-gateway=litellm") == default


def _embedding_route(name: str, *, outside: bool = False) -> dict:
    route: dict = {"name": name, "provider": {"custom": {"formats": [{"type": "embeddings"}]}}}
    return {**route, "backendTunnel": {"proxy": {}}} if outside else route


def test_the_knowledge_map_takes_no_provider_by_itself(tmp_path):
    def chosen(*models: dict) -> str | None:
        return agentgateway.map_embedding(tmp_path, REPO, list(models))

    route = _embedding_route
    alias, default = route("papaia-embed"), route("nomic-embed-text")
    outside = route("papaia-embed", outside=True)
    assert chosen() is None
    assert chosen(outside) is None, "the default stays, and the map ranks by words"
    assert chosen(outside, route("a-provider", outside=True)) is None
    assert chosen(outside, route("b-local")) == "b-local"
    assert chosen(outside, route("b-local"), default) is None, "a served default stays"
    assert chosen(route("b-local"), default, alias) == "papaia-embed"
    assert chosen(route("b-local"), route("nomic-embed-text", outside=True)) is None, (
        "a route the operator gave the name of the default is the map's, as before")


def test_the_knowledge_map_does_not_follow_the_default_model_to_a_provider(tmp_path):
    inst = _new(tmp_path, *MODELS, "--enable-knowledge-map=true")
    host, url = OUTSIDE["MISTRAL"]
    _set(inst.config / ".env", PAPAIA_MODEL_TRUSTED_ENDPOINTS=host,
         PAPAIA_DEFAULT_EMBED_MODEL="team-embedding")
    _set(inst.config / "ai" / "litellm" / ".env", INFERENCE_HOST_MISTRAL="fake")
    folder = inst.config / "overlay" / "ai" / "model-gateway"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "models.yaml").write_text(
        f"models:\n  - name: team-embedding\n    url: {url}\n    key: INFERENCE_HOST_MISTRAL\n"
        "    type: embedding\n    class: internal\n", encoding="utf-8")
    run_cli(inst.repo, inst.config, "render")

    assert "papaia-embed" in agentgateway.served_embeddings(inst.config)
    service = _override(inst)["services"]["knowledge-map-mcp"]
    assert agentgateway.MAP_EMBED_VAR not in service["environment"]
    found = agentgateway.map_finding(inst.config, inst.repo)
    assert "set KM_EMBEDDING_MODEL=papaia-embed" in found and "go to its provider" in found


def test_doctor_names_a_knowledge_map_that_ranks_by_words(tmp_path):
    settings = tmp_path / agentgateway.MAP_DIR / ".env"
    rendered = tmp_path / agentgateway.CONFIG_FILE
    for path in (settings, rendered):
        path.parent.mkdir(parents=True)
    _set(tmp_path / ".env", PAPAIA_MODEL_GATEWAY="agentgateway",
         COMPOSE_PROFILES="agentgateway,knowledge-map")
    ctx = SimpleNamespace(files_dir=tmp_path, repo_root=REPO)

    def findings(*models: dict, setting: str = "") -> list[str]:
        settings.write_text(f"KM_EMBEDDING_MODEL={setting}\n", encoding="utf-8")
        rendered.write_text(yaml.safe_dump({"llm": {"models": list(models)}}), encoding="utf-8")
        return doctor._gateway_findings(ctx)

    route = _embedding_route
    outside = route("papaia-embed", outside=True)
    assert findings(route("b-local")) == findings(route("nomic-embed-text")) == []
    assert findings(outside, setting="papaia-embed") == [], "the operator named the provider"

    [found] = findings(outside)
    assert "KM_EMBEDDING_MODEL is not set, so it asks for 'nomic-embed-text'" in found
    assert "ranks by words only" in found and "set KM_EMBEDDING_MODEL=papaia-embed" in found
    assert "the questions of persons then go to its provider" in found
    [found] = findings(outside, route("b-local"), setting="gone")
    assert "names 'gone'" in found and "set KM_EMBEDDING_MODEL=b-local" in found
    assert "provider" not in found
    [found] = findings()
    assert "no embedding route at all" in found and "models.yaml" in found
    assert "if the model is outside the installation, the questions" in found

    settings.unlink()
    assert doctor._gateway_findings(ctx) == [], "a node without the map"
    settings.write_text("", encoding="utf-8")
    _set(tmp_path / ".env", COMPOSE_PROFILES="agentgateway")
    assert doctor._gateway_findings(ctx) == []


def test_the_public_address_takes_model_calls_only_where_agentgateway_serves(tmp_path):
    inst = _new(tmp_path, *MODELS, "--enable-rag=true")
    _serve_models(inst)
    run_cli(inst.repo, inst.config, "render")

    config = _config(inst)
    gateways = config["gateways"]
    inside = gateways["models"]["transformations"]["request"]["set"]
    public = gateways["ui"]["transformations"]["request"]["set"]
    assert config["llm"]["gateways"] == ["models", "ui"]
    assert public["x-papaia-entry"] == "'public'"
    assert inside["x-papaia-entry"] == agentgateway_access.inner_entry()
    for part in ('"^(model-gateway|litellm|agentgateway)(:4000)?$"', '"x-forwarded-for"',
                 '? "internal" : "public"'):
        assert part in inside["x-papaia-entry"], part
    # The same rewrite for a model call; what else comes to that port keeps its query,
    # which the sign-in of the UI reads.
    assert public[":path"] != inside[":path"]
    assert public[":path"].startswith(inside[":path"].removesuffix("request.path"))
    assert public[":path"].endswith(
        '(request.path.startsWith("/v1/") ? request.path : request.pathAndQuery)')
    asked = config["llm"]["policies"]["extAuthz"]["includeRequestHeaders"]
    assert {"x-papaia-entry", *agentgateway_access.PROXY_HEADERS} <= set(asked)
    assert "x-papaia-entry" not in agentgateway.FORWARDED_HEADERS
    # The proxy host and the direct port reach that listener.
    port = gateways["ui"]["port"]
    assert [spec[5] for spec in ingress.CORE_PROXY_HOSTS if spec[3] == "agentgateway"] == [port]
    assert [p.target for p in direct_ports.CORE_DIRECT_PORTS
            if p.service == "agentgateway"] == [port]

    # With its signing keys the UI shares the listener.
    agentgateway_access.write_keys(inst.config, KEY_SET)
    agentgateway.render(inst.config, inst.repo)
    config = _config(inst)
    assert config["ui"]["gateways"] == ["ui"] and config["llm"]["gateways"] == ["models", "ui"]

    inst.setup("--model-gateway=litellm", "--enable-litellm=true")
    _profiles(inst.config, "agentgateway")
    run_cli(inst.repo, inst.config, "render")
    config = _config(inst)
    assert config["llm"]["gateways"] == ["models"]
    assert "transformations" not in config["gateways"]["ui"]


def _addon_holding(inst: Installation, name: str, key: str) -> None:
    folder = inst.workspace / "addons" / name
    folder.mkdir(parents=True, exist_ok=True)
    deployed = deployment.load(inst.config)
    deployed["addons"] = [{"name": name, "path": str(folder), "active": True}]
    deployment.save(inst.config, deployed)
    env = inst.config / "addons" / name / ".env"
    env.parent.mkdir(parents=True, exist_ok=True)
    env.write_text(f"EMBEDDING_API_KEY={key}\n", encoding="utf-8")


def test_the_master_key_counts_only_while_an_addon_holds_it(tmp_path):
    inst = _new(tmp_path, *MODELS, "--enable-rag=true")
    _serve_models(inst)
    _set(inst.config / "ai" / "librechat" / ".env", RAG_EMBEDDINGS_MODEL="team-embedding")
    run_cli(inst.repo, inst.config, "render")
    master = model_gateway.master_key(inst.config)
    assert addon_master_key.LABEL not in _named_keys(inst)

    _addon_holding(inst, "store", master)
    agentgateway.render(inst.config, inst.repo)

    allowed = _named_keys(inst)[addon_master_key.LABEL]
    served = _config(inst)["llm"]["models"]
    assert allowed == sorted({*agentgateway.models_of(served, "embeddings"),
                              *agentgateway.models_of(served, "rerank")})
    assert allowed and "papaia-chat" not in allowed
    ctx = SimpleNamespace(files_dir=inst.config, repo_root=inst.repo)
    assert any("store" in finding for finding in doctor._gateway_findings(ctx))

    _addon_holding(inst, "store", "sk-another-value")
    agentgateway.render(inst.config, inst.repo)
    assert addon_master_key.LABEL not in _named_keys(inst)
    assert doctor._gateway_findings(ctx) == []


def test_an_addon_of_an_earlier_generation_is_named_while_litellm_runs(tmp_path):
    inst = _new(tmp_path, "--model-gateway=litellm")
    inst.setup("--model-gateway=agentgateway")
    _addon_holding(inst, "store", "sk-another-value")
    env = inst.config / "addons" / "store" / ".env"
    env.write_text("EMBEDDING_API_URL=http://litellm:4000/v1\n", encoding="utf-8")
    ctx = SimpleNamespace(files_dir=inst.config, repo_root=inst.repo)

    findings = doctor._gateway_findings(ctx)

    assert len(findings) == 1 and "store" in findings[0] and "LiteLLM" in findings[0]
    env.write_text("# EMBEDDING_API_URL=http://litellm:4000/v1\n"
                   "EMBEDDING_API_URL=http://model-gateway:4000/v1\n", encoding="utf-8")
    assert doctor._gateway_findings(ctx) == []


# ── the first steps of a new installation ───────────────────────────────────


def test_doctor_names_a_file_search_without_a_route_until_it_has_one(tmp_path):
    inst = _new(tmp_path, *MODELS, "--enable-rag=true")
    run_cli(inst.repo, inst.config, "render")
    ctx = SimpleNamespace(files_dir=inst.config, repo_root=inst.repo)
    chat = inst.config / "ai" / "librechat" / ".env"
    default = common.parse_env_file(chat)[agentgateway.CHAT_EMBED_VAR]
    # No model for embeddings at all: nobody set file search up.
    assert agentgateway.served_embeddings(inst.config) == []
    assert doctor._gateway_findings(ctx) == []

    _serve_models(inst)
    run_cli(inst.repo, inst.config, "render")
    [finding] = doctor._gateway_findings(ctx)
    assert f"'{default}'" in finding and "set it to team-embedding" in finding
    _set(chat, RAG_EMBEDDINGS_MODEL="")
    assert doctor._gateway_findings(ctx) == [finding], "the default of the Compose file counts"

    _set(inst.config / ".env", PAPAIA_DEFAULT_EMBED_MODEL="team-embedding")
    run_cli(inst.repo, inst.config, "render")
    [finding] = doctor._gateway_findings(ctx)
    assert "set it to papaia-embed" in finding and "embedded again" in finding

    _set(chat, RAG_EMBEDDINGS_MODEL="papaia-embed")
    assert doctor._gateway_findings(ctx) == []

    _set(chat, RAG_EMBEDDINGS_MODEL="")
    inst.setup("--enable-librechat=false")
    assert doctor._gateway_findings(ctx) == []


RAG_KEYS = ("QDRANT_MCP_EMBEDDING_API_KEY", "QI_EMBEDDING_API_KEY")


def test_the_first_start_reports_no_key_setup_generated(tmp_path, caplog):
    inst = _new(tmp_path, *MODELS, "--enable-rag=true")
    _serve_models(inst)
    env = inst.config / "ai" / "rag" / ".env"
    generated = common.parse_env_file(env)
    for name in RAG_KEYS:
        assert generated[name] and not generated[name].startswith("sk-")

    def refused() -> list[str]:
        caplog.clear()
        agentgateway.render(inst.config, inst.repo)
        return [r.getMessage().split(":")[0] for r in caplog.records
                if "too short to be a key" in r.getMessage()]

    run_cli(inst.repo, inst.config, "render")
    assert refused() == []
    assert not {"papaia-rag-search", "papaia-rag-ingest"} & set(_named_keys(inst))

    # What the same start does after `up`.
    changed, failed = model_gateway.sync(inst.config, inst.repo, None)
    assert {"papaia-rag-search", "papaia-rag-ingest"} <= set(changed) and not failed
    assert refused() == []
    assert {"papaia-rag-search", "papaia-rag-ingest"} <= set(_named_keys(inst))
    assert all(common.parse_env_file(env)[name].startswith("sk-") for name in RAG_KEYS)

    # Off and on again: `setup` generates the values anew.
    inst.setup("--enable-rag=false")
    assert model_gateway.sync(inst.config, inst.repo, None) == ([], [])
    inst.setup("--enable-rag=true")
    again = common.parse_env_file(env)
    assert all(again[name] and not again[name].startswith("sk-") for name in RAG_KEYS)
    assert refused() == []
    changed, failed = model_gateway.sync(inst.config, inst.repo, None)
    assert {"papaia-rag-search", "papaia-rag-ingest"} <= set(changed) and not failed

    # A typed value is named, whatever its form.
    _set(env, QDRANT_MCP_EMBEDDING_API_KEY="sk-short", QI_EMBEDDING_API_KEY="my-key")
    assert sorted(refused()) == ["papaia-rag-ingest", "papaia-rag-search"]


# ── records left in LiteLLM ─────────────────────────────────────────────────


def _person_rows(inst: Installation) -> set[str]:
    return {row[1] for row in person.collect(inst.config, inst.repo)[1]}


def test_an_erasure_names_what_litellm_keeps_after_it_was_switched_off(tmp_path):
    inst = _new(tmp_path, "--model-gateway=litellm")
    run_cli(inst.repo, inst.config, "render")
    assert not _person_rows(inst) & {"litellm-chat-ids"}

    inst.setup("--model-gateway=agentgateway")
    inst.setup("--enable-litellm=false")
    run_cli(inst.repo, inst.config, "render")

    rows = [row for row in person.collect(inst.config, inst.repo)[1] if row[1] == "litellm"]
    assert len(rows) == 1 and rows[0][2] and rows[0][3] and rows[0][4] is None

    inst.setup("--enable-librechat=false")
    assert "litellm-chat-ids" in _person_rows(inst)


def test_an_installation_that_never_had_litellm_names_nothing_of_it(tmp_path):
    inst = _new(tmp_path)
    run_cli(inst.repo, inst.config, "render")

    assert not (inst.config / model_usage.LITELLM_SEEN_FILE).exists()
    assert not _person_rows(inst) & {"litellm", "litellm-chat-ids"}


# ── before a switch ─────────────────────────────────────────────────────────


def test_a_switch_that_loses_the_model_of_a_core_module_is_refused(tmp_path, capsys):
    inst = _new(tmp_path, *MODELS, "--model-gateway=litellm")
    overlay = inst.config / "overlay" / "ai" / "litellm"
    overlay.mkdir(parents=True, exist_ok=True)
    (overlay / "config.yaml").write_text(
        "model_list:\n  - model_name: team-llama\n    litellm_params:\n"
        "      model: ollama_chat/llama3\n      api_base: http://localai:8080\n",
        encoding="utf-8")
    _set(inst.config / ".env", PAPAIA_DEFAULT_MODEL="team-llama")
    run_cli(inst.repo, inst.config, "render")
    before = (inst.config / ".env").read_bytes()
    capsys.readouterr()

    code = cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "setup", "--env=papaia", "--model-gateway=agentgateway"])

    said = capsys.readouterr()
    assert code != 0
    assert "papaia-chat" in said.err and "models.yaml" in said.err
    assert (inst.config / ".env").read_bytes() == before


# ── a switch that cannot be made ─────────────────────────────────────────────

# 16 blocks of /24: room for the networks LiteLLM's installation has, none for the further
# ones of agentgateway.
SMALL_POOL = "--subnet-pool=10.231.0.0/20"
_OLLAMA = ("model_list:\n  - model_name: team-llama\n    litellm_params:\n"
           "      model: ollama_chat/llama3\n      api_base: http://localai:8080\n")


def _small_pool(inst: Installation) -> str:
    inst.setup(SMALL_POOL)
    return "PAPAIA_SUBNET_POOL"


def _ollama_default(inst: Installation) -> str:
    overlay = inst.config / "overlay" / "ai" / "litellm"
    overlay.mkdir(parents=True, exist_ok=True)
    (overlay / "config.yaml").write_text(_OLLAMA, encoding="utf-8")
    _set(inst.config / ".env", PAPAIA_DEFAULT_MODEL="team-llama")
    return "would not serve papaia-chat ("


def _broken_key_file(inst: Installation) -> str:
    """What only agentgateway reads, so that nothing shows before its render."""
    path = inst.config / model_file.KEYS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("keys: none\n", encoding="utf-8")
    return "keys.yaml"


@pytest.fixture
def on_litellm(tmp_path, monkeypatch) -> Installation:
    """An installation on LiteLLM, rendered; the networks of this host are not asked."""
    monkeypatch.setattr(subnet_pool, "host_networks", lambda *a, **k: None)
    inst = _new(tmp_path, *MODELS, "--model-gateway=litellm")
    run_cli(inst.repo, inst.config, "render")
    return inst


def _files(config: Path) -> dict[str, bytes]:
    return {path.relative_to(config).as_posix(): path.read_bytes()
            for path in sorted(config.rglob("*")) if path.is_file()}


def _answered_yes(inst: Installation) -> None:
    """What the upgrade of an earlier release leaves before it runs this one's setup: the
    setting and the profile of a yes, and nothing that a setup of this release writes."""
    path = inst.config / ".env"
    path.write_bytes(b"".join(
        line for line in path.read_bytes().splitlines(keepends=True)
        if not line.startswith(gateway_address.ALIAS_KEY.encode() + b"=")))
    profiles = _root(inst.config)["COMPOSE_PROFILES"]
    _set(path, PAPAIA_MODEL_GATEWAY="agentgateway",
         COMPOSE_PROFILES=profiles + ",agentgateway")


def _stayed(inst: Installation) -> None:
    root = _root(inst.config)
    assert root[gateway_address.SETTING] == "litellm"
    assert root[gateway_address.ALIAS_KEY] == gateway_address.NAME
    assert "litellm" in _on(inst.config) and "agentgateway" not in _on(inst.config)
    assert not (inst.config / agentgateway.OVERRIDE).exists()


@pytest.mark.parametrize("obstacle", [_small_pool, _ollama_default])
def test_a_switch_that_cannot_be_made_writes_nothing(on_litellm, capsys, obstacle):
    inst = on_litellm
    named = obstacle(inst)
    run_cli(inst.repo, inst.config, "render")
    before = _files(inst.config)
    capsys.readouterr()

    code = cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "setup", "--env=papaia", "--model-gateway=agentgateway"])

    said = capsys.readouterr().err
    assert code != 0 and named in said and "Nothing has been changed" in said, said
    assert _files(inst.config) == before


def test_a_new_installation_without_room_for_agentgateway_is_refused(tmp_path, monkeypatch,
                                                                     capsys):
    monkeypatch.setattr(subnet_pool, "host_networks", lambda *a, **k: None)
    inst = Installation(tmp_path, list(FLAGS))
    capsys.readouterr()

    code = cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "setup", "--env=papaia", *FLAGS, *MODELS, SMALL_POOL])

    said = capsys.readouterr().err
    assert code != 0 and "--model-gateway=litellm" in said, said
    assert not (inst.config / ".env").is_file()


@pytest.mark.parametrize("obstacle", [_small_pool, _ollama_default, _broken_key_file])
def test_an_upgrade_that_cannot_switch_stays_with_litellm(on_litellm, capsys, obstacle):
    inst = on_litellm
    named = obstacle(inst)
    run_cli(inst.repo, inst.config, "render")
    _answered_yes(inst)
    capsys.readouterr()

    inst.setup()

    said = capsys.readouterr()
    assert "NOT SWITCHED" in said.err and named in said.err, said.err
    assert "setup --model-gateway=agentgateway" in said.err
    _stayed(inst)
    # What `start` renders from, and what a later setup finds, is complete.
    run_cli(inst.repo, inst.config, "render")
    inst.setup()
    _stayed(inst)


def test_an_ollama_model_declared_by_its_v1_address_can_switch(on_litellm):
    """What docs/model-gateway.md tells an installation with Ollama to do."""
    inst = on_litellm
    _ollama_default(inst)
    # A name is defined once: the entry of LiteLLM's overlay goes, models.yaml takes over.
    (inst.config / "overlay" / "ai" / "litellm" / "config.yaml").unlink()
    path = inst.config / model_file.MODELS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("models:\n  - name: team-llama\n    url: http://localai:8080/v1\n"
                    "    model: llama3\n", encoding="utf-8")
    run_cli(inst.repo, inst.config, "render")

    inst.setup("--model-gateway=agentgateway")

    assert _root(inst.config)[gateway_address.SETTING] == "agentgateway"


def test_an_upgrade_that_can_switch_does(on_litellm):
    inst = on_litellm
    _answered_yes(inst)

    inst.setup()

    assert _root(inst.config)[gateway_address.SETTING] == "agentgateway"
    assert {"agentgateway", "litellm"} <= _on(inst.config)
    assert _root(inst.config)[gateway_address.ALIAS_KEY] == gateway_address.STANDBY_ALIAS


def test_a_switch_whose_render_fails_is_taken_back(on_litellm, capsys):
    inst = on_litellm
    named = _broken_key_file(inst)
    capsys.readouterr()

    code = cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "setup", "--env=papaia", "--model-gateway=agentgateway"])

    said = capsys.readouterr().err
    assert code != 0 and named in said and "NOT SWITCHED" in said, said
    _stayed(inst)
    run_cli(inst.repo, inst.config, "render")


# ── an own reverse proxy in front ────────────────────────────────────────────

FLAG = gateway_address.FORWARDS_FLAG
CONFIRMED = gateway_address.FORWARDS_KEY


def _findings(inst: Installation) -> str:
    ctx = SimpleNamespace(files_dir=inst.config, repo_root=inst.repo)
    return " ".join(doctor._gateway_findings(ctx))


def test_a_switch_behind_an_own_proxy_needs_the_word_about_its_forwards(on_litellm, capsys):
    inst = on_litellm
    inst.setup(OWN_PROXY)
    run_cli(inst.repo, inst.config, "render")
    before = _files(inst.config)
    capsys.readouterr()

    code = cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "setup", "--env=papaia", "--model-gateway=agentgateway"])

    said = capsys.readouterr().err
    assert code != 0 and FLAG in said and "upstream litellm" in said, said
    assert _files(inst.config) == before

    inst.setup("--model-gateway=agentgateway", FLAG)
    assert _root(inst.config)[CONFIRMED] == "true"
    assert "forwards" not in _findings(inst)
    # A later setup keeps it; the way back drops it, and the next switch asks again.
    inst.setup()
    assert _root(inst.config)[CONFIRMED] == "true"
    inst.setup("--model-gateway=litellm")
    assert not _root(inst.config)[CONFIRMED]
    assert cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "setup", "--env=papaia", "--model-gateway=agentgateway"]) != 0


def test_doctor_names_an_own_proxy_until_the_word_is_given(tmp_path):
    inst = _new(tmp_path, OWN_PROXY)

    assert "forwards" in _findings(inst) and FLAG in _findings(inst)

    inst.setup(FLAG)
    assert "forwards" not in _findings(inst)
    # Behind the bundled proxy there is nothing to confirm, and nothing is kept.
    inst.setup(BUNDLED)
    assert not _root(inst.config)[CONFIRMED]
    assert "forwards" not in _findings(inst)


def test_an_upgrade_behind_an_own_proxy_stays_without_the_word(on_litellm, capsys):
    inst = on_litellm
    inst.setup(OWN_PROXY)
    _answered_yes(inst)
    capsys.readouterr()

    inst.setup()

    assert FLAG in capsys.readouterr().err
    _stayed(inst)


@pytest.mark.parametrize("shape", ["single", "distributed"])
@pytest.mark.parametrize("provider", ["internal_nginx", "no_proxy", "external_proxy"])
def test_the_upgrade_asks_behind_an_own_proxy_for_the_word_with_the_switch(provider, shape):
    """Walked by the release that upgrades: its own code over this release's manifest."""
    entries = [e for e in change_manifest.load_manifest(
        REPO / "changes" / "1.16.0.yaml", "core")
        if "model-gateway-agentgateway" in e.id and e.applies_to["topology"] == [shape]]
    assert len(entries) == 3
    env = {"core": {"REVERSE_PROXY_PROVIDER": provider}}
    ctx = SimpleNamespace(env=env)

    def walk(answers: dict | None, assume_yes: bool = False) -> dict[str, tuple[str, dict]]:
        done = change_manifest.walk(entries, ctx, answers, interactive=False,
                                    assume_yes=assume_yes, ask=lambda _e: None,
                                    say=lambda _t: None)
        return {d.entry.id: (d.answer, d.entry.sets.get("env", {})) for d in done}

    (only,) = walk(None)
    assert walk(None)[only][0] == walk(None, assume_yes=True)[only][0] == "no"
    every = {e.key: "yes" for e in entries}
    ((asked, (answer, sets)),) = walk(every).items()
    assert (asked, answer) == (only, "yes")
    assert sets["PAPAIA_MODEL_GATEWAY"] == "agentgateway"
    assert (sets.get(CONFIRMED) == "true") == (provider == "external_proxy")
    # The yes of another provider's entry says nothing here.
    others = {e.key: "yes" for e in entries if e.id != only}
    assert walk(others)[only][0] == "no"

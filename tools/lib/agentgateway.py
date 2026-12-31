"""agentgateway, the second model gateway (profile `agentgateway`, docs/model-gateway.md).

While the profile is on, `render` writes next to LiteLLM's configuration what agentgateway,
model-guard and the memory processor read. The models come from LiteLLM's rendered
configuration and the keys are the module keys `model-keys-sync` made, so a module sends the
same key to either gateway. `refresh` writes it all again after a key changed; the three
services read their files anew without a restart. The gateway waits for an event of the file
system to do so, and none reaches it where the configuration lies on a Windows drive:
`take_effect` asks the running gateway whether it uses the file and restarts it if not.

Written below the configuration directory:

    ai/agentgateway/config/config.yaml   the gateway: key hashes, models, policies
    ai/model-guard/model-keys.json       who a key belongs to (papaia.model-keys/1)
    ai/model-guard/pseudonym-key         under it a person stands in the request log
    infra/memory/gateway/                failover.json, model-context.json, again-*-key
    overrides/agentgateway.compose.yml   the gateway's variables, papaia-replay's network
                                         and, with the memory, the processor

No provider key and no module key is written into the configuration: a provider key is a
variable of the gateway's container, a module key appears as its SHA-256. The override is
loaded by its name (lib/sh/lifecycle.sh), not with the `docker-compose.*.override.yml` files,
so that a checkout of a release without agentgateway leaves it alone.

The request log in agentgateway's database holds metadata only (lib/model_usage.py).
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path

import yaml

from . import (
    addon_master_key,
    agentgateway_access,
    common,
    config_owner,
    egress,
    gateway_address,
    hosted_model,
    memory_profile,
    model_file,
    model_gateway,
    model_prices,
    model_routes,
    model_usage,
    replay_access,
    topology,
)

PROFILE = model_routes.AGENTGATEWAY_PROFILE
BASE_DIR = Path("ai/agentgateway")
CONFIG_DIR = BASE_DIR / "config"
CONFIG_FILE = CONFIG_DIR / "config.yaml"
SECRETS_DIR = BASE_DIR / "secrets"
SESSION_KEY_FILE = SECRETS_DIR / "session-key"
MANAGER_KEY_FILE = SECRETS_DIR / "manager-read-key"
METRICS_KEY_FILE = SECRETS_DIR / "metrics-key"
# The keys of the core services that call LiteLLM with its master key: agentgateway has
# none, so each gets one of its own, limited to what it asks for. The chat has one for
# conversations and one for speech, so that the list of models each gets holds what it can
# use. None of them is judged by the data class, like the master key at LiteLLM.
CHAT_KEY_FILE = SECRETS_DIR / "chat-key"
CHAT_SPEECH_KEY_FILE = SECRETS_DIR / "chat-speech-key"
CHAT_EMBED_KEY_FILE = SECRETS_DIR / "chat-embed-key"
RERANK_KEY_FILE = SECRETS_DIR / "rerank-key"
MAP_KEY_FILE = SECRETS_DIR / "knowledge-map-key"
PROBE_KEY_FILE = SECRETS_DIR / "probe-key"
# Which container variable takes which of these keys while agentgateway serves the
# consumers: service -> (variable -> key).
CONSUMER_VARIABLES: dict[str, dict[str, str]] = {
    "librechat": {"LITELLM_API_KEY": "chat", "LITELLM_SPEECH_API_KEY": "chat-speech"},
    "librechat-ragapi": {"OPENAI_API_KEY": "chat-embed"},
    "jina-reranker-api": {"RERANKER_API_KEY": "rerank"},
    "knowledge-map-mcp": {"KM_EMBEDDING_API_KEY": "knowledge-map"},
}
# The address the reranker's own setting held up to 1.15: it names LiteLLM's service.
FORMER_RERANK_URL = "http://litellm:4000"
# The passwords of the gateway's database: of its owner and of papaia-replay's role.
DB_PASSWORD_FILE = SECRETS_DIR / "db-password"
# The keys of the operator's key file (model_file), one file each, made once.
OWN_KEYS_DIR = SECRETS_DIR / "operator"
OWN_KEY_PREFIX = "operator-"
# The copy of the metrics key Prometheus reads, alone in the folder it mounts.
METRICS_DIR = BASE_DIR / "metrics"
METRICS_KEY_COPY = METRICS_DIR / "key"
GUARD_DIR = Path("ai/model-guard")
KEYS_FILE = GUARD_DIR / "model-keys.json"
KEYS_FORMAT = "papaia.model-keys/1"
OVERRIDE = Path("overrides/agentgateway.compose.yml")
# The name of the override before it was loaded by name.
FORMER_OVERRIDE = Path("overrides/docker-compose.agentgateway.override.yml")
FAILOVER_FILE = memory_profile.GATEWAY_DIR / "failover.json"
FAILOVER_FORMAT = "papaia.model-failover/1"
CONTEXT_FILE = memory_profile.GATEWAY_DIR / "model-context.json"
CONTEXT_FORMAT = "papaia.model-context/1"
# The keys of the processor's second call (hook_adapter.AGAIN_PREFIX).
AGAIN_PREFIX = "again-"
CHAT_MODULE = "librechat"
PROBE_MODULE = "doctor"
# The key that says which version of the file the gateway has loaded: made from the content of
# the file, so a gateway that accepts it at its metrics runs exactly that version. The file
# holds its digest, in place of `_NO_DIGEST` while the content is hashed.
LOADED_LABEL = "loaded-version"
_NO_DIGEST = "0" * 64
_LOADED_RE = re.compile(
    rf"keyHash: sha256:([0-9a-f]{{64}})\n\s+metadata:\n\s+name: {LOADED_LABEL}\n")
# How long a running gateway may take to load a changed file, and to come back when restarted.
SETTLE_SECONDS = 10
RESTART_SECONDS = 60
PROBE_MODEL = "papaia-chat"
WORK_MODULE = "papaia-work"
HASH_LABEL = "org.papaia.config-hash"
PROCESSOR = "papaia-memory-gateway"
PROCESSOR_NETWORK = "papaia-memory-processor-net"
REPLAY_NETWORK = "papaia-replay-usage-net"
# The request log. The variable comes from the generated override.
DATABASE_URL = (f"postgres://{model_usage.DB_ROLE}:$AGW_DB_PASSWORD@{model_usage.DB_SERVICE}"
                f":5432/{model_usage.DB_NAME}")
# agent_llm writes a warning with the whole answer of a model it cannot read.
LOG_LEVEL = "info,agent_llm=off"
# Fields of the access log that hold what the client wrote: the message of an error quotes
# values of the body; path, method, Host and User-Agent are the client's own. They leave the
# log of the container, and none of them is added under another name. The access log
# settings do not reach the database: db/scrub.sql sees to that.
UNLOGGED_FIELDS = ("error", "http.path", "http.method", "http.host", "user_agent.name")
# What `render` writes about logs and about the person of a row. `kept_content` compares the
# rendered file with these.
ACCESS_LOG = {
    "remove": list(UNLOGGED_FIELDS),
    # Never `full`: no prompt, completion or tool call is stored.
    "database": {"llm": "metadata"},
}
LOGGING = {"level": LOG_LEVEL, "database": {"url": DATABASE_URL}}
STANDARD_ATTRIBUTES = {"user": "extauthz.person"}
# Every setting `render` writes under `config`, and every policy of the model routes.
CONFIG_KEYS = frozenset(
    {"session", "adminAddr", "statsAddr", "logging", "standardAttributes", "storage",
     "modelCatalog"})
MODEL_POLICIES = frozenset({"apiKey", "extAuthz", "extProc", "transformations"})

# The headers of the memory of a person: they call the processor and never reach a provider.
MEMORY_HEADERS = (
    "x-papaia-person-token",
    "x-papaia-module-key",
    "x-papaia-conversation",
    "x-papaia-memory",
)
# The only headers of a client that go on to a provider.
FORWARDED_HEADERS = (
    "content-type",
    "content-length",
    "content-encoding",
    "accept",
    "accept-encoding",
)
# Removed by name as well: the gateway sends every header on when the expression that
# selects FORWARDED_HEADERS cannot be evaluated.
REMOVED_HEADERS = (
    *MEMORY_HEADERS,
    "x-papaia-data-class",
    "x-papaia-correlation-id",
    "x-papaia-key-id",
    "x-papaia-person",
    "papaia_key_id",
    "cookie",
    "x-api-key",
    "api-key",
    "proxy-authorization",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-scheme",
    "x-real-ip",
    "origin",
    "referer",
)
UNVERSIONED_PATHS = (
    "/chat/completions",
    "/embeddings",
    "/rerank",
    "/audio/transcriptions",
    "/audio/speech",
)
# The management routes the manager may read, and nothing else of the admin interface.
MANAGER_ROUTES = (
    ("GET", "/api/runtime"),
    ("GET", "/api/config/resources/llm.model"),
    ("POST", "/api/logs/analytics/summary"),
)
# The prices of the served models (model_prices.document), for the same key.
PRICES_PATH = "/papaia/prices"
KEY_ID_EXPRESSION = "sha256.encode(apiKey.key.unredacted())"
PERSON_EXPRESSION = ('"x-papaia-person" in response.headers ? '
                     'response.headers["x-papaia-person"] : null')
# Providers of LiteLLM whose endpoint under `api_base` takes the same requests as
# agentgateway sends: the local ones without Ollama, whose API is its own.
TRANSLATED_PROVIDERS = hosted_model.LOCAL_PROVIDERS - {"ollama", "ollama_chat"}
AUDIO_MODES = frozenset({"audio_transcription", "audio_speech"})
# The api_key values of an endpoint without authentication.
NO_KEY_VALUES = frozenset({"not-needed", hosted_model.NO_KEY})
# Where each of the stack's own keys is made (lib/secrets.py).
SERVER_KEY_FILES = {"LOCALAI_API_KEY": "ai/localai/.env", "VOICE_API_KEY": "ai/voice/.env"}
# The folder of the trust bundle, as the gateway sees it. SSL_CERT_DIR is a list: it names
# this folder next to the one of the installation's CA, and the compose file names the public
# roots of the image in SSL_CERT_FILE.
TRUST_DIR = "/certs/trust"
# Parameters of a model that are translated, or harmless to leave to the client.
TRANSLATED_PARAMS = frozenset(
    {"model", "api_base", "api_key", "custom_llm_provider", "response_format",
     *model_prices.LITELLM_KEYS.values()})


class AgentGatewayError(ValueError):
    """What agentgateway needs cannot be written; the message never carries a key."""


def enabled(config_dir: Path) -> bool:
    return PROFILE in _profiles(config_dir)


def _profiles(config_dir: Path) -> set[str]:
    return common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))


# ── models ─────────────────────────────────────────────────────────────────


def runs_processor(profiles: set[str]) -> bool:
    """Whether the processor of the memory is part of the installation: it runs while both
    profiles are on."""
    return {PROFILE, memory_profile.PROFILE} <= profiles


def _as_written(value: object) -> object:
    """`value` as the gateway reads it back: it replaces `$NAME` anywhere in its
    configuration file by a variable of its environment, and reads `$$` as one `$`."""
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, dict):
        return {_as_written(k): _as_written(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_as_written(v) for v in value]
    return value


def provider_variables(config_dir: Path) -> dict[str, str]:
    """The values of the variables a model may name: ai/litellm/.env, where the operator
    keeps the keys of providers; the key of LocalAI and of the voice engines from where it is
    made while that file holds none."""
    found = common.parse_env_file(config_dir / hosted_model.LITELLM_ENV)
    for variable, rel in SERVER_KEY_FILES.items():
        if not found.get(variable) or found[variable].startswith("GENERATE_"):
            value = common.parse_env_file(config_dir / rel).get(variable)
            if value:
                found[variable] = value
    return found


def translate(
    config: Mapping,
    provider_env: Mapping[str, str],
    is_local: Callable[[dict], bool],
    through_exit: Callable[[dict], bool] = lambda _: False,
    host_env: Mapping[str, str] | None = None,
    env: Mapping[str, str] | None = None,
    priced: dict[str, tuple[str, dict[str, str]]] | None = None,
) -> tuple[list[dict], dict[str, str], list[str]]:
    """The models of agentgateway for LiteLLM's rendered configuration `config`, the
    variables they name with their values from `provider_env`, and one warning for each
    model or setting that is left out. `through_exit` holds for a model outside the
    installation that the render allows (hosted_model.outside_entries); `host_env` is the
    file of the hosted test model's key, which the container reads itself, and `env` the root
    .env: which of the stack's own model servers run. `priced` collects, for each served model
    that has a price, its upstream name and the price per million tokens."""
    models: list[dict] = []
    variables: dict[str, str] = {}
    warnings: list[str] = []
    seen: set[str] = set()
    repeated: set[str] = set()
    for entry in config.get("model_list") or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("model_name")
        if not model_routes.is_model_name(name):
            warnings.append(f"model {model_routes.shown(name)}: its name is not one "
                            "agentgateway can list")
            continue
        if name in seen:
            if name not in repeated:
                repeated.add(name)
                warnings.append(f"model {name}: agentgateway uses the first of its "
                                "deployments only")
            continue
        local = is_local(entry)
        if not local and not through_exit(entry):
            warnings.append(f"model {name}: it leaves the installation and is no route of a "
                            "declared inference host; agentgateway does not serve it")
            continue
        model, used, left_out = _model(
            name, entry, provider_env, local, host_env or {}, env or {})
        if model is None:
            warnings.append(f"model {name}: {left_out}")
            continue
        seen.add(name)
        models.append(model)
        variables.update(used)
        price = model_prices.of_entry(entry)
        if price and priced is not None:
            priced[name] = (model["params"]["model"], price)
        if left_out:
            warnings.append(f"model {name}: {left_out}")
    for section in ("router_settings", "litellm_settings"):
        values = config.get(section)
        if not isinstance(values, dict):
            continue
        for key in (*model_routes._FALLBACK_KEYS, model_routes._DEFAULT_FALLBACKS,
                    model_routes._GROUP_ALIAS):
            if values.get(key):
                warnings.append(f"{section}.{key} is not applied by agentgateway")
    return models, variables, warnings


def _model(
    name: str, entry: dict, provider_env: Mapping[str, str], local: bool,
    host_env: Mapping[str, str], env: Mapping[str, str],
) -> tuple[dict | None, dict[str, str], str]:
    """(model, variables, note) of one entry; no model when the note says why."""
    params = entry.get("litellm_params")
    info = entry.get("model_info") if isinstance(entry.get("model_info"), dict) else {}
    if not isinstance(params, dict) or not isinstance(params.get("model"), str):
        return None, {}, "it names no model"
    # As LiteLLM reads it: with a provider of its own the name keeps every other prefix.
    provider = params.get("custom_llm_provider")
    if provider is None:
        provider, _, upstream = params["model"].partition("/")
    else:
        upstream = params["model"].removeprefix(f"{provider}/")
    if provider not in TRANSLATED_PROVIDERS:
        return None, {}, f"the provider {model_routes.shown(provider)} is not translated"
    base = params.get("api_base")
    if not isinstance(base, str) or "$" in base or "$" in upstream or not upstream:
        return None, {}, "its endpoint or model name cannot be written"
    used: dict[str, str] = {}
    key = params.get("api_key")
    reference = hosted_model._ENV_REF.match(key) if isinstance(key, str) else None
    if reference:
        variable = reference.group(1)
        if local and info.get(model_routes.ADDON_KEY) is True:
            return None, {}, (f"agentgateway takes no key from {variable} for a model of an "
                              "add-on")
        if not hosted_model.may_take_key(variable, base, local, env):
            return None, {}, (f"agentgateway takes no key from {variable}; name it "
                              "MODEL_KEY_<NAME>")
        from_file = bool(hosted_model._KEY_VAR.fullmatch(variable))
        value = (host_env if from_file else provider_env).get(variable, "")
        if not value or value.startswith("GENERATE_"):
            return None, {}, f"the variable {variable} of its key is not set"
        if not from_file:
            used[variable] = value
        api_key = f"${variable}"
    elif key in (None, "") or key in NO_KEY_VALUES:
        # Never none at all: without a key of its own the client's one would be sent on.
        api_key = "not-needed"
    else:
        return None, {}, "its key stands in the configuration; name a variable instead"
    mode = info.get("mode")
    kind = {"embedding": "embeddings", model_routes.RERANK_MODE: "rerank"}.get(mode, "completions")
    custom: dict = {"formats": [{"type": kind}]}
    if model_prices.of_entry(entry):
        # Where the cost catalog of this model is looked up (gateway_config).
        custom["providerOverride"] = model_prices.provider(name)
    model: dict = {
        "name": name,
        "provider": {"custom": custom},
        "params": {"model": upstream, "baseUrl": base, "apiKey": api_key},
    }
    if not local:
        proxy = f"{egress.alias(hosted_model.AGENTGATEWAY_SOURCE)}:{egress.PORT}"
        model["backendTunnel"] = {"proxy": {"host": proxy}}
        if base.startswith("http://"):
            # By default agentgateway asks the proxy for a plain-HTTP URL without its port.
            model["backendTunnel"]["mode"] = "connect"
    if mode in AUDIO_MODES:
        model["overrides"] = {"model": upstream}
    if params.get("response_format") is not None:
        # A default, as for LiteLLM: what the client asks for wins.
        model["defaults"] = {"response_format": _as_written(params["response_format"])}
    ignored = sorted(str(p) for p in set(params) - TRANSLATED_PARAMS
                     if not (p == "ssl_verify" and params[p] is True))
    note = f"not applied by agentgateway: {', '.join(ignored)}" if ignored else ""
    return model, used, note


def speech_models(config: Mapping, models: list[dict]) -> list[str]:
    """The names of `models` that transcribe or speak."""
    audio = {
        e.get("model_name")
        for e in config.get("model_list") or []
        if isinstance(e, dict) and isinstance(e.get("model_info"), dict)
        and e["model_info"].get("mode") in AUDIO_MODES
    }
    return sorted(m["name"] for m in models if m["name"] in audio)


def chat_models(config: Mapping, models: list[dict]) -> list[str]:
    """The names of `models` that serve conversations."""
    audio = set(speech_models(config, models))
    return sorted(
        m["name"] for m in models
        if m["name"] not in audio and m["provider"]["custom"]["formats"][0]["type"] == "completions"
    )


def models_of(models: list[dict], kind: str) -> list[str]:
    """The names of `models` of one format: `embeddings` or `rerank`."""
    return sorted(
        m["name"] for m in models if m["provider"]["custom"]["formats"][0]["type"] == kind)


# The model the chat's file search embeds with (ai/librechat/.env, its RAG API).
CHAT_EMBED_VAR = "RAG_EMBEDDINGS_MODEL"
# The model the knowledge map ranks with (ai/knowledge-map/.env).
MAP_EMBED_VAR = "KM_EMBEDDING_MODEL"
MAP_DIR = "ai/knowledge-map"


def _rendered_models(config_dir: Path) -> list[dict] | None:
    try:
        document = yaml.safe_load((Path(config_dir) / CONFIG_FILE).read_text(encoding="utf-8"))
        models = document["llm"]["models"]
        models_of(models, "embeddings")
        return models
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, IndexError, TypeError):
        return None


def served_embeddings(config_dir: Path) -> list[str] | None:
    """The embedding routes of the rendered configuration, the only ones the key of the
    chat's file search holds. None while nothing is rendered or the file cannot be read."""
    models = _rendered_models(config_dir)
    return None if models is None else models_of(models, "embeddings")


def embedding_choice(routes: list[str]) -> str:
    """What to name in CHAT_EMBED_VAR: `papaia-embed` where the gateway has it, else a route."""
    alias = model_gateway.EMBED_ALIAS
    return alias if alias in routes else routes[0]


def _inside_embeddings(models: list[dict]) -> list[str]:
    """The embedding routes that do not leave the installation (`_model`)."""
    return models_of([m for m in models if "backendTunnel" not in m], "embeddings")


def _map_setting(config_dir: Path) -> str:
    """The operator's model of the knowledge map; Compose prefers the root `.env`."""
    found = (common.parse_env_file(Path(config_dir) / rel / ".env").get(MAP_EMBED_VAR, "").strip()
             for rel in (".", MAP_DIR))
    return next(filter(None, found), "")


def _map_default(repo_root: Path) -> str:
    """The model the Compose file gives the map while nothing names one."""
    try:
        text = (Path(repo_root) / "src" / MAP_DIR / "docker-compose.yml").read_text("utf-8")
    except OSError:
        return ""
    found = re.search(rf"\$\{{{MAP_EMBED_VAR}:-([^}}]+)\}}", text)
    return found[1] if found else ""


def map_embedding(config_dir: Path, repo_root: Path, models: list[dict]) -> str | None:
    """The model the knowledge map embeds with while the operator names none: a route inside
    the installation, `papaia-embed` first. None leaves the setting or the default of the
    Compose file, which stays where the gateway serves it. The map sends questions of
    persons and its key is not judged by class, so a route to a provider is the operator's
    to name. It keeps its vectors in memory only: another model mixes nothing."""
    if _map_setting(config_dir):
        return None
    inside = _inside_embeddings(models)
    if not inside:
        return None
    choice = embedding_choice(inside)
    if choice != model_gateway.EMBED_ALIAS and (
            _map_default(repo_root) in models_of(models, "embeddings")):
        return None
    return choice


def map_finding(config_dir: Path, repo_root: Path) -> str | None:
    """Why the knowledge map ranks by words only while agentgateway serves, and what
    changes it; None when it has a route or is off, or where its settings or the gateway's
    configuration are not on this host."""
    env = common.parse_env_file(Path(config_dir) / ".env")
    if ("knowledge-map" not in common.cluster_profiles(env)
            or gateway_address.active(env) != gateway_address.AGENTGATEWAY):
        return None
    models = _rendered_models(config_dir)
    if models is None or not (Path(config_dir) / MAP_DIR / ".env").is_file():
        return None
    setting = _map_setting(config_dir)
    used = setting or map_embedding(config_dir, repo_root, models) or _map_default(repo_root)
    routes = models_of(models, "embeddings")
    if used in routes:
        return None
    origin = f"{MAP_EMBED_VAR} names" if setting else f"{MAP_EMBED_VAR} is not set, so it asks for"
    said = (f"the knowledge map ranks by words only: {origin} '{used}', which agentgateway "
            "does not serve for embeddings; ")
    inside = _inside_embeddings(models)
    if routes:
        route = embedding_choice(inside or routes)
    else:
        route = "<route>"
        said += ("it has no embedding route at all: declare a model (type: embedding) in "
                 f"overlay/{model_file.MODELS_FILE}, ")
    said += f"set {MAP_EMBED_VAR}={route} in {MAP_DIR}/.env and run 'papaia-ctl start'"
    if not inside:
        said += (f" ({'this' if routes else 'if the'} model is outside the installation"
                 f"{':' if routes else ','} the questions of persons then go to its provider)")
    return said


def context_sizes(config: Mapping, names: set[str]) -> dict[str, int]:
    """Name -> the smallest context of its deployments; a name of which one deployment
    states none is left out."""
    sizes: dict[str, list[object]] = {}
    for entry in config.get("model_list") or []:
        if isinstance(entry, dict) and entry.get("model_name") in names:
            info = entry.get("model_info") if isinstance(entry.get("model_info"), dict) else {}
            sizes.setdefault(entry["model_name"], []).append(info.get(model_routes.CONTEXT_KEY))
    return {
        name: min(found)  # type: ignore[type-var]
        for name, found in sorted(sizes.items())
        if all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in found)
    }


# ── keys ───────────────────────────────────────────────────────────────────


class _Keys:
    """The keys of one render: what the gateway checks and what the guard knows."""

    def __init__(self, names: set[str]):
        self.names = names
        self.gateway: list[dict] = []
        self.guard: dict[str, dict] = {}

    def add(self, label: str, module: str, key: str, allowed: list[str],
            need_classes: dict[str, str], judged: bool) -> bool:
        """Whether the key was taken: one without a model the gateway serves is not, because
        an entry without `allowedModels` could use every model."""
        models = sorted(set(allowed) & self.names)
        key_id = model_gateway.key_id(key)
        if not models or key_id in self.guard:
            return False
        self.gateway.append({
            "keyHash": f"sha256:{key_id}",
            "metadata": {"name": label, "group": f"module:{module}"},
            "allowedModels": models,
        })
        self.guard[key_id] = {
            "module": module, "need_classes": dict(sorted(need_classes.items())), "judged": judged,
        }
        return True


def _memory_modules(config_dir: Path) -> set[str]:
    """The modules whose key the memory knows (gateway/modules.json)."""
    try:
        doc = json.loads((config_dir / memory_profile.MODULE_KEYS_FILE).read_bytes())
        return {m for m in doc["modules"].values() if isinstance(m, str)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return set()


def _again_key(path: Path) -> str:
    try:
        key = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        key = ""
    return key if key.startswith("sk-") else "sk-" + secrets.token_urlsafe(32)


def _operator_keys(config_dir: Path, repo_root: Path, keys: _Keys, audio: set[str]
                   ) -> list[str]:
    """Take the keys of the operator's key file, each made at its first render. A revoked
    key is never taken again: its name gets a new one. Returns the warnings: a new key in
    place of a revoked one, a key without a model the gateway serves, and one that names a
    model for speech, which model-guard opens to the modules' keys only."""
    wanted = model_file.keys(config_dir)
    folder = config_dir / OWN_KEYS_DIR
    gone = model_gateway.gone_ids(config_dir, repo_root) if wanted else set()
    correlation = model_gateway.new_correlation()
    warnings = []
    if wanted:
        _folder(folder, 0o700)
    for name, allowed, classes in wanted:
        def new_key() -> str:
            return "sk-" + secrets.token_urlsafe(32)

        made = not (folder / name).is_file()
        key = _secret(config_dir, OWN_KEYS_DIR / name, new_key)
        if model_gateway.key_id(key) in gone:
            (folder / name).unlink()
            key, made = _secret(config_dir, OWN_KEYS_DIR / name, new_key), True
            warnings.append(f"key {name} of {model_file.KEYS_FILE}: its former key is revoked; "
                            "the tool takes the new one from $PAPAIA_CONFIG_DIR/"
                            f"{(OWN_KEYS_DIR / name).as_posix()}")
        label = OWN_KEY_PREFIX + name
        if made:
            model_gateway.audit_key(config_dir, "model_key_created", label, key, allowed,
                                    correlation)
        if not keys.add(label, label, key, allowed, classes, True):
            warnings.append(f"key {name} of {model_file.KEYS_FILE}: the gateway serves none "
                            "of its models, so it is not taken")
        elif audio & set(allowed):
            warnings.append(f"key {name} of {model_file.KEYS_FILE}: a key of this file cannot "
                            "call the speech and transcription routes")
    return warnings


def _drop_operator_keys(config_dir: Path, repo_root: Path) -> list[str]:
    """Revoke every key that left the operator's key file and remove its file, so the name
    gets a new key should it return. Called once the gateway no longer accepts it. Without
    the key file, or one that holds no list `keys`, nothing is revoked, which cannot be
    undone: a file that was lost, moved or emptied is not the same as `keys: []`. Returns
    the warnings."""
    files = sorted(p for p in (config_dir / OWN_KEYS_DIR).glob("*") if p.is_file())
    if not files:
        return []
    wanted = {name for name, _, _ in model_file.keys(config_dir)}
    if not model_file.keys_listed(config_dir):
        state = ("holds no list `keys`" if (config_dir / model_file.KEYS_FILE).is_file()
                 else "is missing")
        return [f"{model_file.KEYS_FILE} {state}: the keys made for it "
                f"({', '.join(p.name for p in files)}) are not accepted and not revoked; "
                "`keys: []` in the file revokes them"]
    correlation = model_gateway.new_correlation()
    for path in files:
        if path.name not in wanted:
            model_gateway.revoke_file_key(
                config_dir, repo_root, OWN_KEY_PREFIX + path.name, path,
                reason="operator_key_removed", correlation=correlation)
    return []


def _drop_while_off(config_dir: Path, repo_root: Path) -> list[str]:
    """A key whose line left the key file is revoked while the profile is off too. Returns
    a warning for a key file that cannot be read: nothing accepts its keys meanwhile."""
    try:
        return _drop_operator_keys(config_dir, repo_root)
    except model_file.ModelFileError as exc:
        return [f"{exc}; the keys of removed lines are revoked once the file can be read"]
    except model_gateway.ModelGatewayError as exc:
        raise AgentGatewayError(str(exc)) from None


def _keys(config_dir: Path, repo_root: Path, names: set[str], chat: list[str], memory: bool
          ) -> tuple[_Keys, dict[str, str]]:
    """The keys, and the files of the processor's second call (name -> key)."""
    keys = _Keys(names)
    grants = model_gateway.module_grants(config_dir, repo_root)
    for module, key, aliases, classes in grants:
        keys.add(module, module, key, aliases, classes, True)
    again: dict[str, str] = {}
    if not memory:
        return keys, again
    folder = config_dir / memory_profile.GATEWAY_DIR

    def second(file: str, module: str, allowed: list[str], classes: dict, judged: bool) -> None:
        key = _again_key(folder / file)
        if keys.add(file.removesuffix("-key"), module, key, allowed, classes, judged):
            again[file] = key

    second(f"{AGAIN_PREFIX}chat-key", CHAT_MODULE, chat, {}, False)
    listed = _memory_modules(config_dir)
    for module, _key, aliases, classes in grants:
        if module == WORK_MODULE:
            second(f"{AGAIN_PREFIX}work-key", module, aliases, classes, True)
        if module in listed:
            second(f"{AGAIN_PREFIX}module-{module}-key", module, aliases, classes, True)
    return keys, again


# ── gateway configuration ──────────────────────────────────────────────────


def gateway_config(models: list[dict], keys: list[dict], manager_key: str, metrics_key: str,
                   memory: bool, priced: Mapping[str, tuple[str, dict[str, str]]] | None = None,
                   currency: str = model_prices.DEFAULT_CURRENCY) -> dict:
    """The whole configuration of agentgateway. No gateway is named `default`: the
    interface for management would attach to it. `priced` (translate) gives the gateway the
    rates it records costs with and the manager the list of them in `currency`; without a
    price neither is written."""
    versioned = json.dumps(list(UNVERSIONED_PATHS))
    policies: dict = {
        "apiKey": {"mode": "strict", "keys": keys},
        "extAuthz": {
            "host": "model-guard:8000",
            "includeRequestHeaders": [
                "content-type", "content-encoding", "x-papaia-data-class",
                "x-papaia-correlation-id", agentgateway_access.ENTRY_HEADER,
                # model-guard looks for them too: the gateway's own expression does not
                # see a header whose value is not UTF-8.
                *agentgateway_access.PROXY_HEADERS,
            ],
            "includeRequestBody": {"maxRequestBytes": 33554432},
            "policies": {"http": {"requestTimeout": "10s"}},
            "protocol": {"http": {
                "addRequestHeaders": {"x-papaia-key-id": KEY_ID_EXPRESSION},
                # The pseudonym model-guard answers with, for the request log.
                "metadata": {"person": PERSON_EXPRESSION},
            }},
        },
        "transformations": {"request": {
            "replace": f"request.headers.filterKeys(k, k in {json.dumps(list(FORWARDED_HEADERS))})",
            "remove": list(REMOVED_HEADERS),
        }},
    }
    if memory:
        condition = " || ".join(f'"{h}" in request.headers' for h in MEMORY_HEADERS)
        policies["extProc"] = {"conditional": [{
            "condition": condition,
            "host": f"{PROCESSOR}:9001",
            "failureMode": "failOpen",
            "requestAttributes": {"papaia_key_id": KEY_ID_EXPRESSION},
            "policies": {"http": {"requestTimeout": "1s"}},
        }]}

    def entry(digest: str, name: str) -> dict:
        return {"keyHash": f"sha256:{digest}", "metadata": {"name": name}}

    def only(key: str, name: str, *more: dict) -> dict:
        return {"apiKey": {"mode": "strict", "keys": [
            entry(model_gateway.key_id(key), name), *more]}}

    document = {
        "config": {
            "session": {"key": "$SESSION_KEY"},
            "adminAddr": "localhost:15000",
            "statsAddr": "127.0.0.1:15020",
            "logging": copy.deepcopy(LOGGING),
            "standardAttributes": dict(STANDARD_ATTRIBUTES),
        },
        "frontendPolicies": {"accessLog": copy.deepcopy(ACCESS_LOG)},
        "gateways": {
            "models": {"port": 4000, "transformations": {"request": {"set": {
                ":path": f'request.path in {versioned} ? "/v1" + request.path : request.path',
                agentgateway_access.ENTRY_HEADER: agentgateway_access.inner_entry(),
            }}}},
            "manager": {"port": 15001},
            "metrics": {"port": 15022},
        },
        "llm": {"gateways": ["models"], "policies": policies, "models": models},
        "routes": [
            {
                "name": "manager-read",
                "gateways": ["manager"],
                "matches": [{"method": m, "path": {"exact": p}} for m, p in MANAGER_ROUTES],
                "policies": only(manager_key, "manager"),
                "backends": [{"internal": "forward"}],
            },
            {
                "name": "metrics",
                "gateways": ["metrics"],
                "matches": [{"method": "GET", "path": {"exact": "/metrics"}}],
                "policies": only(metrics_key, "prometheus", entry(_NO_DIGEST, LOADED_LABEL)),
                "backends": [{"host": "127.0.0.1:15020"}],
            },
        ],
    }
    if priced:
        document["config"]["modelCatalog"] = model_prices.catalog(priced)
        document["routes"].insert(1, {
            "name": "manager-prices",
            "gateways": ["manager"],
            "matches": [{"method": "GET", "path": {"exact": PRICES_PATH}}],
            "policies": {**only(manager_key, "manager"), "directResponse": {
                "status": 200,
                "headers": {"content-type": '"application/json"'},
                "body": model_prices.document(
                    {name: price for name, (_, price) in sorted(priced.items())}, currency),
            }},
        })
    return document


# ── which version of the file the running gateway uses ─────────────────────

# Asked from model-guard, which holds the key of the probe and shares a network with the
# gateway, whose image has no interpreter. The key of the version is made there, so neither key
# leaves the container. Arguments: the digest of the content, that of the key in the file and
# how long to wait for a yes. Where the two do not belong together, the file was changed by
# hand or the container is another installation's, and the gateway is not asked.
_LOADED_SCRIPT = (
    "import hashlib,hmac,json,os,sys,time,urllib.error,urllib.request\n"
    "digest,named,wait=sys.argv[1:4]\n"
    "p=os.environ.get('PAPAIA_PROBE_KEY','').encode()\n"
    "k='sk-'+hmac.new(p,digest.encode(),'sha256').hexdigest()\n"
    "code=None\n"
    "if p and hashlib.sha256(k.encode()).hexdigest()==named:\n"
    "    q=urllib.request.Request('http://agentgateway:15022/metrics',"
    "headers={'Authorization':'Bearer '+k})\n"
    "    o=urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
    "    end=time.monotonic()+float(wait)\n"
    "    while True:\n"
    "        try:\n"
    "            with o.open(q,timeout=3) as r: code=r.status\n"
    "        except urllib.error.HTTPError as e: code=e.code\n"
    "        except OSError: code=0\n"
    "        if code==200 or time.monotonic()>=end: break\n"
    "        time.sleep(0.5)\n"
    "print(json.dumps({'loaded':code}))\n"
)


def _with_version(text: str, probe_key: str) -> str:
    """The file with the digest of the key made from its content."""
    if text.count(_NO_DIGEST) != 1:
        raise AgentGatewayError("the configuration of agentgateway has no place for its version")
    digest = hashlib.sha256(text.encode()).hexdigest()
    key = "sk-" + hmac.new(probe_key.encode(), digest.encode(), "sha256").hexdigest()
    return text.replace(_NO_DIGEST, model_gateway.key_id(key))


def loaded_question(config_dir: Path, wait: float) -> list[str] | None:
    """The command that asks, inside model-guard, whether the gateway runs the version of the
    file in `config_dir`, or in a node's bundle. None when that cannot be told: the file is
    missing, cannot be read here or was written by a release that did not mark it."""
    try:
        text = (config_dir / CONFIG_FILE).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    found = _LOADED_RE.findall(text)
    if len(found) != 1:
        return None
    content = text.replace(found[0], _NO_DIGEST)
    return ["python", "-I", "-c", _LOADED_SCRIPT, hashlib.sha256(content.encode()).hexdigest(),
            found[0], str(wait)]


def loaded_answer(stdout: str | None) -> bool | None:
    """Whether the gateway runs the version on disk; None when it did not say."""
    try:
        code = json.loads((stdout or "").strip())["loaded"]
    except (ValueError, KeyError, TypeError):
        return None
    return {200: True, 401: False}.get(code) if type(code) is int else None


def take_effect(config_dir: Path, *, runner: model_gateway.Runner | None = None) -> str | None:
    """Make sure that the running gateway of this host uses the file `render` wrote. It loads a
    changed file by itself within a second where the file system reports the change. A gateway
    that still runs an earlier version is restarted, unless it would refuse the new file and not
    come back. Returns what is left to do, or None; a gateway that does not run or cannot be
    asked reads the file when it starts, or is `doctor model_gateway`'s."""
    config_dir, run = Path(config_dir), runner or model_gateway._run

    def ask(wait: int) -> bool | None:
        question = loaded_question(config_dir, wait)
        if question is None:
            return None
        done = run(["docker", "exec", guard, *question], None,
                   wait + model_gateway.DOCKER_TIMEOUT_SECONDS)
        return loaded_answer(done.stdout) if done.returncode == 0 else None

    env = common.parse_env_file(config_dir / ".env")
    earlier = False
    try:
        listed = run(
            ["docker", "ps", "--filter", "status=running", "--filter",
             "label=com.docker.compose.project="
             + (env.get("COMPOSE_PROJECT_NAME") or "papaia"),
             "--format", '{{.Label "com.docker.compose.service"}} {{.ID}}'],
            None, model_gateway.DOCKER_TIMEOUT_SECONDS)
        running = dict(line.split() for line in (listed.stdout or "").splitlines()
                       if len(line.split()) == 2) if listed.returncode == 0 else {}
        gateway, guard = running.get("agentgateway"), running.get("model-guard")
        if not gateway or not guard or ask(SETTLE_SECONDS) is not False:
            return None
        earlier = True
        checked = run(["docker", "exec", gateway, "/app/agentgateway", "-f",
                       "/etc/agentgateway/config.yaml", "--validate-only"],
                      None, model_gateway.DOCKER_TIMEOUT_SECONDS)
        if checked.returncode != 0:
            return ("agentgateway refuses its new configuration and keeps the earlier one: run "
                    "'papaia-ctl start'; if that does not help, its log names the cause")
        print("agentgateway did not load its changed configuration; it is restarted.",
              file=sys.stderr)
        if run(["docker", "restart", gateway], None, RESTART_SECONDS).returncode != 0:
            return ("agentgateway still runs its earlier configuration and could not be "
                    "restarted: run 'papaia-ctl start'")
        if ask(RESTART_SECONDS) is not True:
            return "agentgateway was restarted and does not answer with its new configuration yet"
    except model_gateway.Unavailable as exc:
        if earlier:
            return (f"agentgateway may still run its earlier configuration ({exc}): run "
                    "'papaia-ctl start'")
    return None


def kept_content(config_dir: Path) -> str | None:
    """Why the rendered configuration of agentgateway could keep or pass on what a request or
    an answer says, or None when it is set as `render` sets it (`doctor
    model_gateway_content`). The rows that are stored are `doctor model_usage`'s."""
    path = Path(config_dir) / CONFIG_FILE
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        config = document["config"]
        policies = document["llm"]["policies"]
        unknown = [f"config.{key}" for key in sorted(set(config) - CONFIG_KEYS)]
        unknown += [f"llm.policies.{key}" for key in sorted(set(policies) - MODEL_POLICIES)]
        found = [name for name, holds, rendered in (
            ("the access log and the request log (frontendPolicies)",
             document.get("frontendPolicies"), {"accessLog": ACCESS_LOG}),
            ("the log level and fields (config.logging)", config.get("logging"), LOGGING),
            ("what names the person (config.standardAttributes)",
             config.get("standardAttributes"), STANDARD_ATTRIBUTES),
        ) if holds != rendered]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError, AttributeError):
        return (f"{path} cannot be read: whether agentgateway keeps request content is "
                "unknown; run 'papaia-ctl start' to render it")
    if not found and not unknown:
        return None
    return (f"{path} could keep or pass on request content: not as rendered are "
            f"{', '.join(found + unknown)}; run 'papaia-ctl start' to render it again")


# ── render ─────────────────────────────────────────────────────────────────


def _secret(config_dir: Path, rel: Path, make: Callable[[], str]) -> str:
    path = config_dir / rel
    try:
        value = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        value = ""
    except (OSError, ValueError) as exc:
        raise AgentGatewayError(f"{rel.as_posix()} cannot be read "
                                f"({type(exc).__name__})") from None
    if value:
        return value
    value = make()
    common.atomic_write(path, value, mode=0o600)
    return value


def _folder(path: Path, mode: int) -> None:
    common.ensure_dir(path)
    os.chmod(path, mode)


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_keys(path: Path, keys: dict[str, dict]) -> None:
    """The guard's key file, left as it is while its keys are the same."""
    try:
        before = json.loads(path.read_bytes())
        if before["format"] == KEYS_FORMAT and before["keys"] == keys:
            return
    except (OSError, ValueError, KeyError, TypeError):
        pass
    doc = {"format": KEYS_FORMAT, "generated_at": _stamp(), "keys": keys}
    common.atomic_write(path, json.dumps(doc, indent=1, sort_keys=True) + "\n", mode=0o644)


def _remove_again(folder: Path, keep: set[str]) -> None:
    for path in folder.glob(f"{AGAIN_PREFIX}*"):
        if path.name not in keep:
            path.unlink(missing_ok=True)


def _remove_memory_files(config_dir: Path) -> None:
    (config_dir / FAILOVER_FILE).unlink(missing_ok=True)
    (config_dir / CONTEXT_FILE).unlink(missing_ok=True)
    _remove_again(config_dir / memory_profile.GATEWAY_DIR, set())


def remove(config_dir: Path) -> None:
    """What the gateway reads goes with the profile; its secrets and the key of the
    pseudonyms stay for its return, as its database does."""
    config_dir = Path(config_dir)
    for rel in (CONFIG_FILE, KEYS_FILE, OVERRIDE, FORMER_OVERRIDE, METRICS_KEY_COPY):
        (config_dir / rel).unlink(missing_ok=True)
    _remove_memory_files(config_dir)
    replay_access.render_usage(config_dir)


def _literal(value: str) -> str:
    """A value of a compose file that stands for itself."""
    return value.replace("$", "$$")


def _way_out(config_dir: Path, document: dict, models: list[dict]) -> None:
    """Put the gateway behind papaia-egress while one of its models is outside the
    installation: an internal network of its own with the exit, the certificates of the
    trust bundle for a declared host and the key file of the hosted test model."""
    outside = [m for m in models if "backendTunnel" in m]
    if not outside:
        return
    env = common.parse_env_file(config_dir / ".env")
    source = hosted_model.AGENTGATEWAY_SOURCE
    net = hosted_model.network(env, source)
    gateway = document["services"]["agentgateway"]
    gateway["networks"] = {net: {}}
    hosted = [m for m in outside if m["params"]["apiKey"].startswith("$TEST_HOSTED_")]
    if hosted:
        gateway["env_file"] = [
            {"path": f"${{PAPAIA_CONFIG_DIR}}/{hosted_model.KEY_FILE}", "required": True}]
    if len(hosted) < len(outside):
        from . import pki  # needs fcntl

        # Mounted also while it is still empty: `start` writes the bundle after this render.
        _folder(pki.trust_bundle_path(config_dir).parent, 0o755)
        gateway["environment"]["SSL_CERT_DIR"] = f"{TRUST_DIR}:{agentgateway_access.CA_FOLDER}"
        gateway["volumes"] = [{
            "type": "bind", "source": "${PAPAIA_CONFIG_DIR}/certs/trust", "target": TRUST_DIR,
            "read_only": True, "bind": {"create_host_path": False},
        }]
    document["services"][egress.SERVICE] = {"networks": {
        egress.EGRESS_NETWORK: {}, net: {"aliases": [egress.alias(source)]}}}
    document["networks"] = {net: {"name": net, "internal": True}}


def _serve_consumers(config_dir: Path, services: dict, consumers: Mapping[str, str],
                     map_model: str | None) -> None:
    """While agentgateway serves the consumers: its names on papaia-net, for the core
    services that call LiteLLM with its master key a key of their own, and for the knowledge
    map a model that key may use."""
    env = common.parse_env_file(config_dir / ".env")
    services["agentgateway"].setdefault("networks", {})["papaia-net"] = {
        "aliases": gateway_address.aliases(gateway_address.AGENTGATEWAY, env)}
    for service, names in CONSUMER_VARIABLES.items():
        services.setdefault(service, {}).setdefault("environment", {}).update(
            {variable: consumers[key] for variable, key in names.items()})
    if map_model:
        services["knowledge-map-mcp"]["environment"][MAP_EMBED_VAR] = _literal(map_model)
    reranker = common.parse_env_file(config_dir / "ai" / "jinaai" / ".env")
    if reranker.get("LITELLM_BASE_URL", "").strip().rstrip("/") == FORMER_RERANK_URL:
        url = env.get(gateway_address.KEY) or gateway_address.URL
        if topology.is_distributed(config_dir):
            # As `render` writes it for the chat: an alias does not reach another node.
            url = gateway_address.across_nodes(url)
        services["jina-reranker-api"]["environment"]["RERANKER_BASE_URL"] = url


def _override(config_dir: Path, variables: Mapping[str, str], models: list[dict],
              memory: bool, replay: bool, manager_key: str, probe_key: str,
              consumers: Mapping[str, str] | None = None,
              map_model: str | None = None) -> str:
    try:
        routes = (config_dir / model_routes.ROUTES_FILE).read_bytes()
    except OSError:
        raise AgentGatewayError(f"the route file {model_routes.ROUTES_FILE} is missing") from None
    # Both read the route file as a single mounted file, which a new one does not replace:
    # a changed class recreates them.
    label = {HASH_LABEL: hashlib.sha256(routes).hexdigest()}
    services: dict = {
        "agentgateway": {
            "environment": {k: _literal(v) for k, v in sorted(variables.items())},
        },
        # `doctor` asks the gateway from here (PAPAIA_PROBE_KEY, lib/doctor.py).
        "model-guard": {"labels": label, "environment": {"PAPAIA_PROBE_KEY": probe_key}},
        "agentgateway-db-maintenance": {"user": agentgateway_access.upkeep_user(config_dir)},
    }
    if memory:
        services[PROCESSOR] = {"profiles": [memory_profile.PROFILE], "labels": label}
        services["papaia-memory"] = {"networks": [PROCESSOR_NETWORK]}
    if replay:
        services["papaia-replay"] = {"networks": [REPLAY_NETWORK]}
    document: dict = {"services": services}
    _way_out(config_dir, document, models)
    if consumers is not None:
        # The manager reads the models and the usage on the gateway's management listener.
        services["papaia-manager"] = {
            "environment": {"AGENTGATEWAY_MANAGER_READ_KEY": manager_key}}
        _serve_consumers(config_dir, services, consumers, map_model)
    return common.generated_override_text(document)


def _translated(config_dir: Path, repo_root: Path
                ) -> tuple[dict, list[dict], list[str]] | None:
    """(LiteLLM's rendered configuration, the models agentgateway would serve of it, the
    routes it leaves out), or None while nothing is rendered."""
    if not (config_dir / model_routes.LITELLM_CONFIG).is_file():
        return None
    try:
        config = model_routes.load_rendered(config_dir)
        env = common.parse_env_file(config_dir / ".env")
        stack = hosted_model.rendered_stack_names(config_dir, repo_root)
        outside = hosted_model.outside_entries(config_dir, stack)
        models, _, warnings = translate(
            config,
            provider_variables(config_dir),
            lambda entry: hosted_model.is_local(entry, config_dir, env, stack),
            lambda entry: entry in outside,
            common.parse_env_file(config_dir / hosted_model.KEY_FILE),
            env,
        )
    except (model_routes.ModelRoutesError, model_gateway.ModelGatewayError,
            hosted_model.HostedModelError) as exc:
        raise AgentGatewayError(str(exc)) from None
    return config, models, warnings


def switch_check(config_dir: Path, repo_root: Path) -> tuple[list[str], list[str]]:
    """What a move from LiteLLM to agentgateway would lose of the rendered model routes,
    before anything changes: (aliases that an active core module uses and agentgateway
    would not serve, the routes agentgateway leaves out). Both empty while nothing is
    rendered yet."""
    config_dir, repo_root = Path(config_dir), Path(repo_root)
    translated = _translated(config_dir, repo_root)
    if translated is None:
        return [], []
    config, models, warnings = translated
    served = {m["name"] for m in models}
    today = {e.get("model_name") for e in config.get("model_list") or []
             if isinstance(e, dict)}
    try:
        lost = []
        for module in model_gateway.active_core_modules(config_dir):
            aliases, _classes = model_gateway.core_key_needs(config_dir, repo_root, module)
            optional = model_gateway.optional_alias(module)
            lost += [f"{alias} ({module})" for alias in aliases
                     if alias != optional and alias in today and alias not in served]
    except (model_routes.ModelRoutesError, model_gateway.ModelGatewayError,
            hosted_model.HostedModelError) as exc:
        raise AgentGatewayError(str(exc)) from None
    return lost, warnings


def not_served(config_dir: Path, repo_root: Path) -> set[str]:
    """The names of LiteLLM's rendered configuration agentgateway would not serve."""
    translated = _translated(Path(config_dir), Path(repo_root))
    if translated is None:
        return set()
    config, models, _ = translated
    listed = {e.get("model_name") for e in config.get("model_list") or [] if isinstance(e, dict)}
    return listed - {m["name"] for m in models}


def way_out_networks(config_dir: Path, repo_root: Path) -> list[str]:
    """The network the override of agentgateway adds for a model outside the installation,
    before that override is written."""
    config_dir = Path(config_dir)
    translated = _translated(config_dir, Path(repo_root))
    if translated is None or not any("backendTunnel" in m for m in translated[1]):
        return []
    env = common.parse_env_file(config_dir / ".env")
    return [hosted_model.network(env, hosted_model.AGENTGATEWAY_SOURCE)]


def _hand_back(config_dir: Path) -> None:
    """After a run as root: what it made belongs to the owner of the configuration again,
    who reads and replaces it in later runs and whom the database upkeep runs as. Not the
    memory's folder: its services run as `UID` of the root .env and read it (0700)."""
    config_owner.give_back(config_dir, tuple(
        place.as_posix() for place in (BASE_DIR, GUARD_DIR, OVERRIDE)))


def render(config_dir: Path, repo_root: Path) -> list[str]:
    """Write everything agentgateway, model-guard and the processor read while the profile
    is on, or remove it; returns what of LiteLLM's configuration agentgateway leaves out."""
    config_dir, repo_root = Path(config_dir), Path(repo_root)
    if not enabled(config_dir):
        remove(config_dir)
        return _drop_while_off(config_dir, repo_root)
    try:
        warnings = _render(config_dir, repo_root)
    except BaseException:
        # Handed back after a failed run too, or the owner's next run cannot replace what
        # this one made. The failure of the run is the one reported.
        with contextlib.suppress(OSError, config_owner.OwnerError):
            _hand_back(config_dir)
        raise
    _hand_back(config_dir)
    return warnings


def _render(config_dir: Path, repo_root: Path) -> list[str]:
    profiles = _profiles(config_dir)
    memory = memory_profile.PROFILE in profiles
    try:
        # Before anything is written: the job that deletes old rows would not start.
        model_usage.retention_days(common.parse_env_file(config_dir / ".env"))
        config = model_routes.load_rendered(config_dir)
        env = common.parse_env_file(config_dir / ".env")
        stack = hosted_model.rendered_stack_names(config_dir, repo_root)
        outside = hosted_model.outside_entries(config_dir, stack)
        priced: dict[str, tuple[str, dict[str, str]]] = {}
        models, variables, warnings = translate(
            config,
            provider_variables(config_dir),
            lambda entry: hosted_model.is_local(entry, config_dir, env, stack),
            lambda entry: entry in outside,
            common.parse_env_file(config_dir / hosted_model.KEY_FILE),
            env,
            priced,
        )
        currency = model_prices.currency(config_dir)
        names = {m["name"] for m in models}
        chat = chat_models(config, models)
        keys, again = _keys(config_dir, repo_root, names, chat, memory)
    except (model_routes.ModelRoutesError, model_gateway.ModelGatewayError,
            model_usage.ModelUsageError, hosted_model.HostedModelError,
            model_prices.PriceError) as exc:
        raise AgentGatewayError(str(exc)) from None

    for rel, mode in ((BASE_DIR, 0o700), (CONFIG_DIR, 0o755), (METRICS_DIR, 0o755),
                      (SECRETS_DIR, 0o700), (GUARD_DIR, 0o700)):
        _folder(config_dir / rel, mode)
    session = _secret(config_dir, SESSION_KEY_FILE, lambda: secrets.token_hex(32))
    manager = _secret(config_dir, MANAGER_KEY_FILE, lambda: "sk-" + secrets.token_hex(32))
    metrics = _secret(config_dir, METRICS_KEY_FILE, lambda: "sk-" + secrets.token_hex(32))
    # The superuser's: the database and its upkeep read it, the gateway never does.
    _secret(config_dir, DB_PASSWORD_FILE, lambda: secrets.token_hex(32))
    _secret(config_dir, model_usage.REPLAY_PASSWORD_FILE, lambda: secrets.token_hex(32))
    _secret(config_dir, model_usage.PSEUDONYM_KEY_FILE, lambda: secrets.token_hex(32))
    replay_access.render_usage(config_dir)
    common.write_if_changed(config_dir / METRICS_KEY_COPY, metrics, mode=0o644)
    embedding = models_of(models, "embeddings")
    consumers: dict[str, str] = {}
    for label, module, rel, allowed in (
        ("chat", CHAT_MODULE, CHAT_KEY_FILE, chat),
        ("chat-speech", CHAT_MODULE, CHAT_SPEECH_KEY_FILE, speech_models(config, models)),
        ("chat-embed", CHAT_MODULE, CHAT_EMBED_KEY_FILE, embedding),
        ("rerank", "reranker", RERANK_KEY_FILE, models_of(models, "rerank")),
        ("knowledge-map", "knowledge-map", MAP_KEY_FILE, embedding),
        # What `doctor model_ready` asks the default model with (model-guard holds it).
        ("probe", PROBE_MODULE, PROBE_KEY_FILE, [PROBE_MODEL]),
    ):
        consumers[label] = _secret(config_dir, rel, lambda: "sk-" + secrets.token_hex(32))
        keys.add(label, module, consumers[label], allowed, {}, False)
    serving = gateway_address.active(env) == gateway_address.AGENTGATEWAY
    shared = addon_master_key.accepted(config_dir) if serving else None
    if shared:
        keys.add(addon_master_key.LABEL, addon_master_key.LABEL, shared,
                 embedding + models_of(models, "rerank"), {}, False)
    try:
        warnings += _operator_keys(
            config_dir, repo_root, keys, set(speech_models(config, models)))
    except (model_file.ModelFileError, model_gateway.ModelGatewayError) as exc:
        raise AgentGatewayError(str(exc)) from None

    # The files of the processor and the guard before the gateway's: a key it accepts is
    # known to both by then.
    if memory:
        common.ensure_dir(config_dir / memory_profile.GATEWAY_DIR)
        common.write_if_changed(
            config_dir / FAILOVER_FILE,
            json.dumps({"format": FAILOVER_FORMAT, "fallbacks": []}) + "\n", mode=0o644)
        common.write_if_changed(
            config_dir / CONTEXT_FILE,
            json.dumps({"format": CONTEXT_FORMAT, "context": context_sizes(config, names)},
                       sort_keys=True) + "\n", mode=0o644)
        for file, key in again.items():
            common.write_if_changed(config_dir / memory_profile.GATEWAY_DIR / file, key,
                                    mode=0o644)
        _remove_again(config_dir / memory_profile.GATEWAY_DIR, set(again))
    else:
        _remove_memory_files(config_dir)
    _write_keys(config_dir / KEYS_FILE, keys.guard)
    document = gateway_config(
        models, keys.gateway, manager, metrics, memory, priced, currency)
    agentgateway_access.apply(config_dir, document, variables)
    if serving:
        agentgateway_access.serve_public(document, UNVERSIONED_PATHS)
    common.write_if_changed(
        config_dir / CONFIG_FILE,
        _with_version("# Generated by papaia-ctl render; do not edit.\n"
                      + yaml.safe_dump(document, sort_keys=False, width=4096),
                      consumers["probe"]),
        mode=0o644,
    )
    # 0600: it carries the provider keys and the session key.
    common.write_if_changed(
        config_dir / OVERRIDE,
        _override(config_dir,
                  {**variables, "SESSION_KEY": session},
                  models, memory, "lifecycle" in profiles, manager, consumers["probe"],
                  consumers if serving else None,
                  map_embedding(config_dir, repo_root, models)),
        mode=0o600,
    )
    (config_dir / FORMER_OVERRIDE).unlink(missing_ok=True)
    try:
        warnings += _drop_operator_keys(config_dir, repo_root)
    except (model_file.ModelFileError, model_gateway.ModelGatewayError) as exc:
        raise AgentGatewayError(str(exc)) from None
    return warnings


def refresh(config_dir: Path, repo_root: Path) -> bool:
    """Write the files again after a module key changed and make sure that the running gateway
    uses them (`take_effect`); in a distributed installation, hand them to its node. Returns
    False, with the reason on stderr, when that fails: the gateway then keeps the keys it
    had."""
    if not enabled(config_dir):
        return True
    try:
        render(config_dir, repo_root)
    except (AgentGatewayError, OSError) as exc:
        print(f"WARNING: agentgateway: the keys cannot be written: {exc}. It keeps the keys it "
              "had until the next 'papaia-ctl start'.", file=sys.stderr)
        return False
    if topology.is_distributed(config_dir):
        left = _hand_to_node(Path(config_dir), Path(repo_root))
    else:
        left = take_effect(config_dir)
    if left:
        print(f"WARNING: {left}", file=sys.stderr)
        return False
    return True


def hand_over_after_render(config_dir: Path, repo_root: Path) -> None:
    """For a `render` that no hand-over follows, and a `start` of another node: give
    agentgateway's node the files that were rendered, so that a key removed from the
    operator's key file stops counting there. A node that never got a bundle, or runs
    another release, is left to `start`. On one host, the running gateway takes them."""
    from . import cluster, envtree, nodes  # local: they build on what builds on this module

    if not enabled(config_dir):
        return
    if not topology.is_distributed(config_dir):
        if left := take_effect(config_dir):
            print(f"WARNING: {left}", file=sys.stderr)
        return
    try:
        loaded = cluster.load(config_dir, repo_root)
    except (cluster.ClusterError, topology.TopologyError) as exc:
        print(f"WARNING: agentgateway: its node did not get the new files: {exc}",
              file=sys.stderr)
        return
    node = loaded.topology.node_of(topology.AGENTGATEWAY_SERVICE)
    if loaded.topology.nodes[node].is_local:
        return
    state = nodes.read_state(config_dir, node)
    if not state.get("bundle_pushed_at"):
        return
    version = envtree.resolve_platform_version(repo_root)
    why = ""
    if state.get("release") != version:
        # The record is written when a release is installed there; the node knows what runs.
        running = nodes.node_version(config_dir, repo_root, node)
        if not running.get("reachable"):
            why = f"does not answer ({running.get('reason')})"
        elif running.get("papaia_version") != version:
            why = "runs another release than this checkout"
    if why:
        left = (f"agentgateway on node '{node}' still has the keys it had, since the node {why}."
                " 'papaia-ctl start' hands it the new ones.")
    else:
        left = cluster.push_gateway(loaded)
    if left:
        print(f"WARNING: {left}", file=sys.stderr)


def _hand_to_node(config_dir: Path, repo_root: Path) -> str | None:
    from . import cluster  # local: cluster builds on what builds on this module

    try:
        loaded = cluster.load(config_dir, repo_root)
    except (cluster.ClusterError, topology.TopologyError) as exc:
        return f"agentgateway: its node did not get the new files: {exc}"
    return cluster.push_gateway(loaded)

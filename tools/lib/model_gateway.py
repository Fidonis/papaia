"""The model gateway (LiteLLM): aliases only, one key per module, no stored contents.

Modules reach models through LiteLLM alone and name aliases, never a model or a provider
(docs/model-gateway.md):

* Aliases. The render adds `papaia-chat` and `papaia-structured` (mapped onto
  `PAPAIA_DEFAULT_MODEL`) and `papaia-embed` (onto `PAPAIA_DEFAULT_EMBED_MODEL`) to
  LiteLLM's model_list, each with the parameters of the model it names. An alias the
  overlay defines itself is kept as it is. `setup --local-ai` names the shipped default
  model, whose download the render adds to LocalAI's list, so nothing is entered by hand.
* No contents. The rendered configuration keeps prompts out of the spend logs, turns off
  message logging, redacts key information, and registers no logging callback other than
  the metrics and the listing filter. A layer that changes any of that is refused.
* Module keys. A module that declares `models.needs` in its `exposes:` gets a virtual key
  of its own: alias `module-<name>`, its aliases as the only models, budget tag
  `module:<name>`, and the data classes it declared per alias (`max_class`, one class of
  the kit scale) as `metadata.papaia_need_classes`, which the gateway compares with the
  class of the route (lib/model_routes.py, ADR 0031). The key goes into the add-on's
  `.env` as `PAPAIA_MODEL_KEY`; the master key stays inside the LiteLLM container, where
  the management calls run (`docker exec`; on the controller of a distributed
  installation with LiteLLM on another node through that node's shell, `model-admin`).
  Before a key is revoked or replaced,
  `key_revoke` with the key id (the SHA-256 LiteLLM stores, never the key) goes into the
  erasure journal `model-gateway`,
  so a restored database cannot bring the key back unnoticed. A revocation LiteLLM
  cannot take at that moment is kept and done at the next `start`.

Every key that is made or revoked is one row in the host's audit journal, with the
key id and never the key.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import logging
import os
import re
import secrets as stdlib_secrets
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

import yaml

from . import common, images, memory_profile, model_routes, rag_images, schema_supplement

logger = logging.getLogger(__name__)

KEY_VAR = "PAPAIA_MODEL_KEY"
# Core profiles whose module calls models with a key of its own, like an add-on
# (Fidonis/papaia#443): module -> (profile, directory of its exposes.yaml with the model
# needs, node of its .env, the variable its service reads the key from, the services
# that are started again when it changes: the ones that read it, and the ones that reach
# them by name and would keep the address of the container that is gone: work-web, whose
# nginx resolves papaia-work-bff once, Fidonis/papaia#786).
CORE_MODULES: dict[str, tuple[str, str, str, str, tuple[str, ...]]] = {
    "papaia-work": (
        "work", "src/infra/work", "infra/work", "WORK_LITELLM_API_KEY",
        ("papaia-work-bff", "work-web"),
    ),
    # The search server and the ingester of the profile rag embed with keys of their own
    # (Fidonis/papaia#859, ADR 0031 amendment 2); their needs follow the gateway's
    # embedding routes (ROUTE_NEEDS), not their exposes.yaml.
    "papaia-rag-search": (
        "rag", "src/ai/rag", "ai/rag", "QDRANT_MCP_EMBEDDING_API_KEY", ("qdrant-mcp",),
    ),
    "papaia-rag-ingest": (
        "rag", "src/ai/rag", "ai/rag", "QI_EMBEDDING_API_KEY", ("qdrant-ingest",),
    ),
    # papaia-memory reads its key from a file of its own at every call (KEY_FILES), so a new
    # key restarts nothing.
    "papaia-memory": ("memory", "src/infra/memory", "infra/memory", "model-key", ()),
}
# Core modules whose key is no line of a `.env`: module -> the file that holds it alone.
KEY_FILES: dict[str, Path] = {memory_profile.MODULE: memory_profile.MODEL_KEY_FILE}
# Core modules whose key the operator can give further chat models of the gateway, beyond the
# needs of their declaration (Fidonis/papaia#926): module -> (variable of its .env with those
# names, comma-separated; variable of its own list of offered models, which hides what it
# does not name).
EXTRA_MODEL_VARS: dict[str, tuple[str, str]] = {
    "papaia-work": ("WORK_EXTRA_MODELS", "WORK_MODELS"),
}
# Core modules whose model needs follow the rendered gateway configuration: module ->
# (the feature of the routes it needs, the class it declares for each). The RAG servers
# embed with the model each collection names, which can be any embedding route of the
# gateway, so their keys hold every route that serves embeddings. They declare `internal`,
# the default class of a collection: the pinned images name no class per request, so the
# gateway judges each of their requests at the declared class, and a declaration above the
# default route class would refuse every embedding of a fresh installation. The class
# rises once the images name the class of each collection in `x-papaia-data-class`
# (Fidonis/papaia#864, CLASS_HEADER_RELEASES).
ROUTE_NEEDS: dict[str, tuple[str, str]] = {
    "papaia-rag-search": ("embeddings", "internal"),
    "papaia-rag-ingest": ("embeddings", "internal"),
}
# Core modules of ROUTE_NEEDS that also rerank: their keys hold every reranking route of
# the gateway (lib/model_routes.py rerank_aliases), with the same class as their embeddings.
RERANK_NEEDS = frozenset({"papaia-rag-search"})
# The search server keeps a personal collection per person from qdrant-mcp-rbac 0.7.0 on,
# embedded with the model it records (`papaia-embed` or the model behind it,
# personal_embedding_model) and with the class `personal` in
# `x-papaia-data-class`. From that pinned release on its need of that model declares at
# least `personal`, so `start` and `doctor model_gateway_classes` name a route below it,
# which would refuse those requests with `class_exceeded`. Before it the need stays at
# ROUTE_NEEDS: the pinned release sends no header, and its requests would be judged at the
# declared class (ADR 0048 decision 8).
PERSONAL_NEEDS: dict[str, tuple[str, str, str, tuple[int, int, int]]] = {
    "papaia-rag-search": (
        rag_images.PERSONAL_EMBEDDING_MODEL, "personal", rag_images.SEARCH_SERVICE,
        rag_images.SEARCH_PERSONAL,
    ),
}
# From these releases on every embedding request of the module names the class of its
# collection in `x-papaia-data-class` (search server 0.7.0, ingester 1.4.0). Its key then
# declares the top of the scale for every need: the gateway judges each request by the
# class it names against the class of the route, so a collection above `internal` is
# embedded on a route that takes its class. While the key declared `internal`, every
# request for such a collection was refused with `class_exceeded`, on any route. The class
# a module is judged by in the warnings of `start` and `doctor` stays the one above
# (ROUTE_NEEDS, PERSONAL_NEEDS): the class every installation sends, not the highest a
# collection may hold.
CLASS_HEADER_RELEASES: dict[str, tuple[str, tuple[int, int, int]]] = {
    "papaia-rag-search": (rag_images.SEARCH_SERVICE, rag_images.SEARCH_PERSONAL),
    "papaia-rag-ingest": (rag_images.INGEST_SERVICE, rag_images.INGEST_CLASS_HEADER),
}
# The speech routes of the profile voice (src/ai/voice/integration/ai/litellm/config.yaml):
# while the profile is on, the key of the workplace holds them beside its chat aliases, and
# these variables of its .env name them. That is how the workplace knows the routes are there:
# the gateway hides them from every model listing (papaia_hooks), and a module key reaches no
# other listing.
VOICE_PROFILE = "voice"
VOICE_MODULE = "papaia-work"
VOICE_MODELS: dict[str, str] = {
    "WORK_VOICE_STT_MODEL": "voice-stt",
    "WORK_VOICE_TTS_MODEL": "voice-tts",
}
DEFAULT_MODEL_VAR = "PAPAIA_DEFAULT_MODEL"
DEFAULT_EMBED_VAR = "PAPAIA_DEFAULT_EMBED_MODEL"
# The reranking model of the search server (`papaia-rerank`); empty: no reranking.
DEFAULT_RERANK_VAR = "PAPAIA_DEFAULT_RERANK_MODEL"

# Alias -> the root variable that names the model it maps onto (M-01).
ALIASES: dict[str, str] = {
    "papaia-chat": DEFAULT_MODEL_VAR,
    "papaia-structured": DEFAULT_MODEL_VAR,
    "papaia-embed": DEFAULT_EMBED_VAR,
    "papaia-rerank": DEFAULT_RERANK_VAR,
}
EMBED_ALIAS = "papaia-embed"
RERANK_ALIAS = "papaia-rerank"
# A need of a core module's exposes.yaml that it runs without: module -> (alias, the setting
# of its .env that switches the use off). It counts only while the setting is not `off` and
# the rendered gateway configuration has an embedding route of that name. The workplace
# searches attached files by words where it may not embed them (Fidonis/papaia-work#74), so a
# route below the class of files is named, not warned about.
OPTIONAL_EMBEDDING_NEEDS: dict[str, tuple[str, str]] = {
    "papaia-work": (EMBED_ALIAS, "WORK_FILE_SEARCH"),
}

# The shipped default models (E-32) and where LocalAI downloads them. Each has a model
# description in src/ai/localai/models/ whose `parameters.model` is the file name.
CPU_DEFAULT = "qwen2.5-7b-instruct-q4"
GPU_DEFAULT = "qwen2.5-7b-instruct-q8"
SMALL_DEFAULT = "qwen2.5-1.5b-instruct"
LOCAL_DEFAULTS: dict[str, str] = {
    CPU_DEFAULT: "https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF/resolve/main/"
    "Qwen2.5-7B-Instruct-Q4_K_M.gguf",
    GPU_DEFAULT: "https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF/resolve/main/"
    "Qwen2.5-7B-Instruct-Q8_0.gguf",
    SMALL_DEFAULT: "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/"
    "qwen2.5-1.5b-instruct-q4_k_m.gguf",
}

# The shipped reranker (`PAPAIA_DEFAULT_RERANK_MODEL`, alias papaia-rerank): multilingual,
# served by LocalAI's llama.cpp backend (src/ai/localai/models/bge-reranker-v2-m3.yaml).
RERANKER_DEFAULT = "bge-reranker-v2-m3"
LOCAL_RERANKERS: dict[str, str] = {
    RERANKER_DEFAULT: "https://huggingface.co/gpustack/bge-reranker-v2-m3-GGUF/resolve/main/"
    "bge-reranker-v2-m3-Q4_K_M.gguf",
}

# (section, key, value) the rendered configuration must carry (M-06).
NO_CONTENT_SETTINGS: tuple[tuple[str, str, bool], ...] = (
    ("general_settings", "store_prompts_in_spend_logs", False),
    ("litellm_settings", "turn_off_message_logging", True),
    ("litellm_settings", "redact_user_api_key_info", True),
)
# The gateway's callbacks in the order they run: prometheus counts, the listing filter
# hides routes, the memory hook hands the person's token to papaia-memory (ADR 0052), the
# halt hook refuses requests while the platform halt is active (docs/halt.md), the class
# guard refuses a module request above the class of its route (ADR 0031); none of them
# passes on a request body. Every render registers these. src/ai/litellm/config.yaml does
# not name the memory hook: stage 0 of `upgrade` checks that file with the allowlist of the
# installed release, and 1.15.0 does not know the hook.
GATEWAY_CALLBACKS = (
    "prometheus",
    "papaia_hooks.papaia_listing_filter",
    "papaia_hooks.papaia_person_memory",
    "papaia_hooks.papaia_platform_halt",
    "papaia_hooks.papaia_class_guard",
)
ALLOWED_CALLBACKS = frozenset(GATEWAY_CALLBACKS)
# The routes a module key may call (LiteLLM's `allowed_routes` of the key, ADR 0031): the
# model calls the class guard judges, with their unversioned twins, and the listing, which
# sends nothing to a model. Every other route is refused for a module key. The text
# completion (`/v1/completions`) is not on the list: no feature of the kit needs it, and
# the pinned LiteLLM answers a refusal there without the error code header and the
# correlation id (docs/model-gateway.md).
MODULE_ROUTES = (
    "/v1/chat/completions",
    "/chat/completions",
    "/v1/embeddings",
    "/embeddings",
    "/v1/rerank",
    "/rerank",
    "/v1/models",
    "/models",
)
# The speech routes of the gateway, on a module key only beside a speech model
# (module_routes): transcription and speech, with their unversioned twins.
AUDIO_ROUTES = (
    "/v1/audio/transcriptions",
    "/audio/transcriptions",
    "/v1/audio/speech",
    "/audio/speech",
)
# The one speech route on the key of an add-on that declares the need for it (transcribes),
# with its unversioned twin. Never speech output.
TRANSCRIPTION_ROUTES = ("/v1/audio/transcriptions", "/audio/transcriptions")
# The gateway's own audit outbox, its counter and the quarantine of the rows papaia-audit
# refused (papaia_hooks, docs/model-gateway.md), mounted read-write into the gateway
# alone; `render` makes them, Compose must not.
OUTBOX_FILES = (
    Path("audit") / "outbox" / "litellm.jsonl",
    Path("audit") / "outbox" / "litellm.seq",
    Path("audit") / "outbox" / "litellm.quarantine.jsonl",
)
_CALLBACK_KEYS = (
    "callbacks",
    "success_callback",
    "failure_callback",
    "service_callback",
    "input_callback",
    "_async_success_callback",
    "_async_failure_callback",
)

# Response caching that stays inside the LiteLLM process; every other type (redis, s3,
# disk, the semantic caches, ...) would keep prompts and answers outside it.
_PROCESS_CACHE_TYPES = frozenset({"local"})

# What a module may say about a model need (manifest field `models`, architecture §
# manifest: `{needs: [{alias, features[], min_context, max_class}]}`).
_MODELS_FIELDS = frozenset({"needs"})
_NEED_FIELDS = frozenset({"alias", "features", "min_context", "max_class"})
_FEATURES = frozenset({"chat", "tools", "json_schema", "json_object", "stream", "embeddings",
                       *schema_supplement.MODEL_FEATURES})
_MIN_CONTEXT = 1024

_MODULE_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_TOKEN_RE = re.compile(r"[0-9a-f]{64}")
_PENDING_FIELDS = frozenset({"key_id", "module"})
_PLACEHOLDERS = frozenset({"", "CHANGE_ME", "__GENERATED__"})

SERVICE = "litellm"
# Key metadata: alias -> the data class the module declared (ADR 0031).
NEED_CLASSES_KEY = "papaia_need_classes"
JOURNAL_SOURCE = "model-gateway"
JOURNAL_LOCAL_DIR = Path("state") / "erasure-journal"
# How many keys one `/key/delete` takes and one page of `/key/list` holds.
_REPLAY_BATCH = 100
PENDING_FILE = Path("state") / "model-gateway" / "pending-revocations.json"
# The ids of the revoked keys of the operator's key file. Unlike the pending revocations it is
# never emptied, and `restore` leaves state/ as it is.
REVOKED_FILE = Path("state") / "model-gateway" / "revoked-keys.json"
# The shortest key LiteLLM makes: `sk-` and 16 random bytes. A shorter value in a module's
# key setting is no key where papaia-ctl makes the module keys.
_MADE_KEY = re.compile(r"sk-[A-Za-z0-9_-]{22,}")
# What `setup` leaves in the key setting of a core module: the marker of `.env.example`, or
# the value common.generate_secret puts in its place. The key sync of `start` takes it out
# (drop_foreign_key) and makes the key, after the render that finds it here.
_SETUP_VALUE = re.compile(r"GENERATE_\w+|[0-9a-f]{48}")
_LIFECYCLE = Path("src") / "infra" / "lifecycle" / "lifecycle.py"
EXEC_TIMEOUT_SECONDS = 60
DOCKER_TIMEOUT_SECONDS = 30

# The management paths the core calls; anything else is refused before it is sent.
_ADMIN_PATHS = (
    ("POST", "/key/generate"),
    ("POST", "/key/delete"),
    ("GET", "/key/list?"),
    ("GET", "/health/readiness"),
    # The models of LiteLLM's database, for `papaia-ctl model-gateway migrate-report`.
    ("GET", "/model/info"),
    # Usage per end user, for `papaia-ctl person export|erase` (lib/person_core.py).
    ("GET", "/customer/info?"),
    ("POST", "/customer/delete"),
)

# Runs inside the LiteLLM container with `python -I -c`; the request comes in on stdin
# and the master key from the container's own environment, so it never leaves the
# container. Prints one JSON line {"status", "body"}; status 0 when LiteLLM did not answer.
_ADMIN_SCRIPT = (
    "import json,os,sys,urllib.error,urllib.request\n"
    "r=json.load(sys.stdin)\n"
    "data=None if r['body'] is None else json.dumps(r['body']).encode()\n"
    "q=urllib.request.Request('http://127.0.0.1:4000'+r['path'],data=data,method=r['method'],"
    "headers={'Authorization':'Bearer '+os.environ['LITELLM_MASTER_KEY'],"
    "'Content-Type':'application/json'})\n"
    "o=urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
    "try:\n"
    "    with o.open(q,timeout=30) as s: st,b=s.status,s.read()\n"
    "except urllib.error.HTTPError as e: st,b=e.code,e.read()\n"
    "except OSError: st,b=0,b''\n"
    "print(json.dumps({'status':st,'body':b.decode('utf-8','replace')}))\n"
)

Runner = Callable[[list[str], "str | None", int], subprocess.CompletedProcess]


class ModelGatewayError(Exception):
    """A configuration or key operation that must not go ahead."""


class Unavailable(ModelGatewayError):
    """LiteLLM does not run here or does not answer."""


class ReservedNameError(ModelGatewayError):
    """A model need names one of model_routes.RESERVED_ALIASES."""


# ── render ─────────────────────────────────────────────────────────────────


def with_default_download(models_text: str, env: dict[str, str]) -> str:
    """LocalAI's download list with the lines of the shipped default models (the chat
    model and the reranker), when one is named and its file is not on the list yet."""
    for variable, shipped in ((DEFAULT_MODEL_VAR, LOCAL_DEFAULTS),
                              (DEFAULT_RERANK_VAR, LOCAL_RERANKERS)):
        url = shipped.get(env.get(variable, "").strip())
        if url is None:
            continue
        wanted = url.rsplit("/", 1)[-1]
        listed = any(
            line.strip() and not line.strip().startswith("#")
            and line.strip().rsplit("/", 1)[-1] == wanted
            for line in models_text.splitlines()
        )
        if listed:
            continue
        text = models_text if not models_text or models_text.endswith("\n") else (
            models_text + "\n")
        models_text = f"{text}\n# Default model ({variable}), added by the render\n{url}\n"
    return models_text


def _check_no_contents(config: dict) -> None:
    for section, key, value in NO_CONTENT_SETTINGS:
        part = config.get(section)
        if part is None:
            part = config[section] = {}
        if not isinstance(part, dict):
            raise ModelGatewayError(f"model gateway: {section} must be a mapping")
        if key not in part:
            part[key] = value
        elif part[key] is not value:
            raise ModelGatewayError(
                f"model gateway: {section}.{key} must stay {str(value).lower()}; the gateway "
                "stores no request or response contents (docs/model-gateway.md)"
            )
    settings = config["litellm_settings"]
    if settings.get("set_verbose") not in (None, False):
        raise ModelGatewayError(
            "model gateway: litellm_settings.set_verbose would log request contents"
        )
    _check_no_cache(settings)
    if config["general_settings"].get("alerting") not in (None, []):
        raise ModelGatewayError(
            "model gateway: general_settings.alerting would send request details to a "
            "third place (docs/model-gateway.md)"
        )
    for key in _CALLBACK_KEYS:
        if key not in settings:
            continue
        value = settings[key]
        names = value if isinstance(value, list) else [value]
        unknown = [n for n in names if not isinstance(n, str) or n not in ALLOWED_CALLBACKS]
        if unknown:
            raise ModelGatewayError(
                f"model gateway: litellm_settings.{key} may name only "
                f"{', '.join(sorted(ALLOWED_CALLBACKS))}, not {unknown!r}: a logging "
                "callback would ship request contents (docs/model-gateway.md)"
            )


def _check_no_cache(settings: dict) -> None:
    """Response caching keeps prompts and answers; only a cache inside the process (gone
    with it) is accepted."""
    params = settings.get("cache_params")
    if params is not None:
        # The proxy's default cache type is redis.
        kind = params.get("type", "redis") if isinstance(params, dict) else params
        if kind not in _PROCESS_CACHE_TYPES:
            raise ModelGatewayError(
                f"model gateway: litellm_settings.cache_params type {kind!r} would store "
                "prompts and answers (docs/model-gateway.md)"
            )
    elif settings.get("cache") not in (None, False):
        raise ModelGatewayError(
            "model gateway: litellm_settings.cache without cache_params type 'local' would "
            "store prompts and answers (docs/model-gateway.md)"
        )


# Log levels of LiteLLM that print request and response bodies.
_PAYLOAD_LOG_LEVELS = frozenset({"DEBUG"})


def check_gateway_env(env: dict[str, str]) -> None:
    """LiteLLM's own environment (ai/litellm/.env) must not raise the log level to one
    that prints request bodies."""
    level = env.get("LITELLM_LOG", "").strip().upper()
    if level in _PAYLOAD_LOG_LEVELS:
        raise ModelGatewayError(
            f"model gateway: LITELLM_LOG={level} in ai/litellm/.env would log request and "
            "response contents; use INFO or higher (docs/model-gateway.md)"
        )


def _alias_entries(model_list: list, env: dict[str, str]) -> tuple[list[dict], list[str]]:
    present = {e.get("model_name") for e in model_list if isinstance(e, dict)}
    added: list[dict] = []
    warnings: list[str] = []
    for alias, variable in ALIASES.items():
        if alias in present:
            continue  # the overlay (or a fragment) defines it itself
        target = env.get(variable, "").strip()
        if not target:
            continue
        sources = [
            e for e in model_list if isinstance(e, dict) and e.get("model_name") == target
        ]
        if not sources:
            warnings.append(
                f"{variable}={target} names no model of LiteLLM's model_list; "
                f"the alias {alias} is not registered"
            )
            continue
        for source in sources:
            entry = copy.deepcopy(source)
            entry["model_name"] = alias
            added.append(entry)
    return added, warnings


def register_callbacks(settings: dict) -> None:
    """Register the gateway's callbacks in `litellm_settings`, in their order."""
    settings["callbacks"] = list(GATEWAY_CALLBACKS)


def apply(config: dict, env: dict[str, str]) -> tuple[dict, list[str]]:
    """The merged LiteLLM configuration with the no-content settings checked and the
    callbacks and the aliases added; returns it and the warnings for the operator."""
    if not isinstance(config, dict):
        raise ModelGatewayError("model gateway: the configuration must be a mapping")
    _check_no_contents(config)
    register_callbacks(config["litellm_settings"])
    model_list = config.get("model_list")
    if model_list is None:
        model_list = []
    if not isinstance(model_list, list):
        raise ModelGatewayError("model gateway: model_list must be a list")
    added, warnings = _alias_entries(model_list, env)
    config["model_list"] = model_list + added
    return config, warnings


def ensure_outbox(config_dir: Path) -> bool:
    """The gateway's audit outbox and its counter, empty files of mode 0600, while the
    gateway profile is on; what is in them is kept. Returns whether the gateway is on."""
    if not model_routes.gateway_on(config_dir):
        return False
    folder = Path(config_dir) / "audit" / "outbox"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in OUTBOX_FILES:
        path = Path(config_dir) / name
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise ModelGatewayError(
                f"$PAPAIA_CONFIG_DIR/{name} cannot be made: {exc.strerror}"
            ) from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ModelGatewayError(f"$PAPAIA_CONFIG_DIR/{name} is not a file")
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    return True


def default_model_for(variant: str | None) -> str:
    """The shipped default model for the LocalAI image variant: Q8_0 for an accelerator,
    Q4_K_M otherwise (E-32)."""
    return CPU_DEFAULT if variant in (None, "", "cpu", "auto") else GPU_DEFAULT


# ── what a module needs ─────────────────────────────────────────────────────


def _unknown(found: dict, allowed: frozenset[str], where: str) -> None:
    extra = sorted(str(k) for k in found if k not in allowed)
    if extra:
        raise ModelGatewayError(
            f"{where}: unknown field {', '.join(map(repr, extra))} "
            f"(allowed: {', '.join(sorted(allowed))})"
        )


def _check_need(need: object) -> str:
    """One entry of `models.needs`; returns its alias."""
    if not isinstance(need, dict):
        raise ModelGatewayError(f"models.needs: {need!r} is not a mapping")
    _unknown(need, _NEED_FIELDS, "models.needs")
    alias = need.get("alias")
    if not model_routes.is_model_name(alias):
        reserved = isinstance(alias, str) and alias in model_routes.RESERVED_ALIASES
        error = ReservedNameError if reserved else ModelGatewayError
        raise error(f"models.needs: {alias!r} is not a model name of the gateway")
    if "features" in need:
        features = need["features"]
        if not isinstance(features, list) or not all(
            isinstance(f, str) and f in _FEATURES for f in features
        ):
            raise ModelGatewayError(
                f"models.needs[{alias}].features must list only {', '.join(sorted(_FEATURES))}"
            )
        if schema_supplement.TRANSCRIPTION in features and len(set(features)) > 1:
            # Such a model takes audio only.
            raise ModelGatewayError(
                f"models.needs[{alias}].features: {schema_supplement.TRANSCRIPTION} stands alone"
            )
    if "min_context" in need:
        context = need["min_context"]
        if isinstance(context, bool) or not isinstance(context, int) or context < _MIN_CONTEXT:
            raise ModelGatewayError(
                f"models.needs[{alias}].min_context must be an integer of at least {_MIN_CONTEXT}"
            )
    if "max_class" in need:
        # One class of the kit scale (ADR 0031); the start of the add-on is refused with it.
        try:
            model_routes.check_class(need["max_class"], f"models.needs[{alias}].max_class")
        except model_routes.ModelRoutesError as exc:
            raise ModelGatewayError(str(exc)) from None
    return alias


def _needs(manifest: dict) -> list[dict]:
    """Every entry of `exposes[].models.needs`, checked; a field the contract does not
    name is refused."""
    exposes = manifest.get("exposes") if isinstance(manifest, dict) else None
    if exposes is None:
        return []
    if not isinstance(exposes, list):
        raise ModelGatewayError("exposes must be a list")
    found: list[dict] = []
    for entry in exposes:
        models = entry.get("models") if isinstance(entry, dict) else None
        if models is None:
            continue
        if not isinstance(models, dict):
            raise ModelGatewayError("models must be a mapping")
        _unknown(models, _MODELS_FIELDS, "models")
        needs = models.get("needs")
        if not isinstance(needs, list):
            raise ModelGatewayError("models.needs must be a list")
        for need in needs:
            _check_need(need)
            found.append(need)
    return found


def module_aliases(manifest: dict) -> list[str]:
    """The aliases a module's manifest declares under `exposes[].models.needs`, sorted.
    Every need is checked; a field the contract does not name is refused."""
    return sorted({need["alias"] for need in _needs(manifest)})


def module_need_classes(manifest: dict) -> dict[str, str]:
    """Alias -> the data class the module declared for it (`max_class`; the highest of
    several needs of one alias), sorted. An alias with a need that declares no class is
    left out: the gateway then judges its requests as the highest class (ADR 0031)."""
    declared: dict[str, list[str | None]] = {}
    for need in _needs(manifest):
        declared.setdefault(need["alias"], []).append(need.get("max_class"))
    return {
        alias: model_routes.highest(classes)  # type: ignore[arg-type]
        for alias, classes in sorted(declared.items())
        if None not in classes
    }


def transcribes(manifest: dict) -> bool:
    """Whether a module declares a need with the feature `transcription`. That declaration,
    never the name of a model, opens the route for transcriptions on its key."""
    return any(
        schema_supplement.TRANSCRIPTION in need.get("features", ()) for need in _needs(manifest)
    )


def key_alias(module: str) -> str:
    return f"module-{module}"


def key_id(key: str) -> str:
    """The id LiteLLM stores for a key (its SHA-256), which names it without revealing it."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _check_module(module: object) -> str:
    if not isinstance(module, str) or len(module) > 64 or not _MODULE_RE.fullmatch(module):
        raise ModelGatewayError(f"{module!r} is not a module name")
    return module


# ── the management connection ─────────────────────────────────────────────


def _run(argv: list[str], stdin: str | None, timeout: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            argv, input=stdin, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Unavailable(f"docker did not answer: {exc}") from None


def check_call(method: str, path: str) -> None:
    """Refuses everything but the calls of `_ADMIN_PATHS`."""
    if not any(method == m and (path == p or (p.endswith("?") and path.startswith(p)))
               for m, p in _ADMIN_PATHS):
        raise ModelGatewayError(f"{method} {path} is not a key management call")


def _answer(stdout: str | None) -> tuple[int, object] | None:
    """(HTTP status, payload) from the last line of `_ADMIN_SCRIPT` or of the node verb
    `model-admin`; None when it is no answer of LiteLLM."""
    lines = (stdout or "").strip().splitlines()
    try:
        doc = json.loads(lines[-1]) if lines else None
    except ValueError:
        return None
    if not isinstance(doc, dict) or not doc.get("status"):
        return None
    try:
        payload = json.loads(doc.get("body") or "null")
    except ValueError:
        payload = None
    return int(doc["status"]), payload


class Admin:
    """LiteLLM's management API, called inside its container."""

    def __init__(self, container: str, runner: Runner) -> None:
        self.container = container
        self.runner = runner

    def call(self, method: str, path: str, body: object = None) -> tuple[int, object]:
        check_call(method, path)
        request = json.dumps({"method": method, "path": path, "body": body})
        argv = ["docker", "exec", "-i", self.container, "python", "-I", "-c", _ADMIN_SCRIPT]
        result = self.runner(argv, request, EXEC_TIMEOUT_SECONDS)
        answer = _answer(result.stdout) if result.returncode == 0 else None
        if answer is None:
            raise Unavailable("LiteLLM did not answer")
        return answer


class NodeAdmin:
    """LiteLLM's management API on the node it runs on, called through that node's shell
    (`model-admin`): the request travels on stdin, never in a command line that a log
    records."""

    def __init__(self, node_executor) -> None:
        self.executor = node_executor

    def call(self, method: str, path: str, body: object = None) -> tuple[int, object]:
        from . import executor

        check_call(method, path)
        node = self.executor.node.name
        request = json.dumps({"method": method, "path": path, "body": body}).encode()
        try:
            result = self.executor.run(
                ["model-admin"], stdin=request, capture=True,
                timeout=EXEC_TIMEOUT_SECONDS + DOCKER_TIMEOUT_SECONDS,
            )
        except executor.ExecutorError as exc:
            raise Unavailable(str(exc)) from None
        answer = _answer(result.stdout) if result.ok else None
        if answer is None:
            said = result.stderr.strip().splitlines()
            raise Unavailable(
                f"LiteLLM on node '{node}' did not answer: "
                + (said[-1] if said else f"exit {result.returncode}")
            )
        return answer


def _remote_node(config_dir: Path):
    """The executor of LiteLLM's node when that is not this controller; None otherwise."""
    from . import executor, topology

    if not topology.is_distributed(config_dir):
        return None
    try:
        topo = topology.load_config(config_dir)
    except topology.TopologyError as exc:
        raise Unavailable(f"the topology cannot be read: {exc}") from None
    name = topo.node_of(SERVICE)
    if name == topo.controller:
        return None
    return executor.for_node(
        topo, name, config_dir=config_dir, repo_root=Path(__file__).resolve().parents[2]
    )


def connect(config_dir: Path, *, runner: Runner | None = None) -> Admin | NodeAdmin:
    """The management connection of this installation's running LiteLLM, on this host or,
    from the controller of a distributed installation, on its node. Raises Unavailable
    when it does not run on this host."""
    node_executor = _remote_node(Path(config_dir))
    if node_executor is not None:
        return NodeAdmin(node_executor)
    return local_admin(config_dir, runner=runner)


def local_admin(config_dir: Path, *, runner: Runner | None = None) -> Admin:
    """The management connection to the LiteLLM container of this host."""
    runner = runner or _run
    env = common.parse_env_file(Path(config_dir) / ".env")
    project = env.get("COMPOSE_PROJECT_NAME") or "papaia"
    result = runner(
        [
            "docker", "ps", "-q",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", f"label=com.docker.compose.service={SERVICE}",
            "--filter", "status=running",
        ],
        None,
        DOCKER_TIMEOUT_SECONDS,
    )  # fmt: skip
    ids = (result.stdout or "").split() if result.returncode == 0 else []
    if len(ids) != 1:
        raise Unavailable("LiteLLM does not run on this host")
    return Admin(ids[0], runner)


class Offline:
    """Stands in for a LiteLLM that does not run here: every call is Unavailable."""

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def call(self, method: str, path: str, body: object = None) -> tuple[int, object]:
        raise Unavailable(self.reason)


def admin_for(config_dir: Path):
    """The management connection, or an Offline one when LiteLLM does not run here."""
    try:
        return connect(config_dir)
    except Unavailable as exc:
        return Offline(str(exc))


def issuer_for(config_dir: Path):
    """Who makes the module keys, as `admin` of the key functions: None when papaia-ctl
    does (model_routes.issues_own_keys), else the management connection of LiteLLM."""
    return None if model_routes.issues_own_keys(config_dir) else admin_for(config_dir)


def wait_ready(admin, timeout: int = 120) -> None:
    """Wait until LiteLLM answers its readiness check (database connected)."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            status, _ = admin.call("GET", "/health/readiness")
            if status == 200:
                return
        except Unavailable:
            pass
        if time.monotonic() >= deadline:
            raise Unavailable(f"LiteLLM was not ready within {timeout}s")
        time.sleep(2)


# ── journal and audit ───────────────────────────────────────────────────────


def _lifecycle_module(repo_root: Path):
    """The erasure journal writer of papaia-lifecycle, so both write one format. Taken
    from the checkout this tool runs from, which ships the service's code."""
    path = Path(__file__).resolve().parents[2] / _LIFECYCLE
    name = "papaia_lifecycle_journal"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ModelGatewayError(f"{path} cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    # No bytecode cache next to the service's code in the checkout.
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = module
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    finally:
        sys.dont_write_bytecode = keep
    return module


def _journal(config_dir: Path, repo_root: Path):
    """The writer of the journal `model-gateway`, or None without the lifecycle profile
    (no erasure journal at all). The local copy lives in the configuration directory."""
    env = common.parse_env_file(Path(config_dir) / ".env")
    if "lifecycle" not in common.cluster_profiles(env):
        return None
    backup = env.get("PAPAIA_BACKUP_DIR", "")
    if not backup or not Path(backup).is_absolute():
        raise ModelGatewayError("the erasure journal needs an absolute PAPAIA_BACKUP_DIR")
    lifecycle = _lifecycle_module(repo_root)
    try:
        key = lifecycle.read_erasure_key(Path(config_dir) / "security" / "erasure-hmac")
    except lifecycle.LifecycleError as exc:
        raise ModelGatewayError(f"erasure journal: {exc}") from None
    local = Path(config_dir) / JOURNAL_LOCAL_DIR
    local.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return lifecycle.ErasureJournal(
        JOURNAL_SOURCE,
        key=key,
        target_dir=Path(backup) / "erasure-journal",
        local_dir=local,
    )


def _journal_revocation(config_dir: Path, repo_root: Path, module: str, token: str,
                        reason: str) -> str | None:
    """Write `key_revoke` for one key; returns `model-gateway:<seq>` or None without a
    journal. A journal that cannot take the entry stops the revocation."""
    journal = _journal(config_dir, repo_root)
    if journal is None:
        return None
    lifecycle = _lifecycle_module(repo_root)
    try:
        entry = journal.record(
            "key_revoke", object_ref=token, sub=key_alias(module), reason=reason
        )
    except lifecycle.LifecycleError as exc:
        raise ModelGatewayError(f"erasure journal: {exc}") from None
    return f"{entry['module']}:{entry['seq']}"


def _audit(config_dir: Path, event: str, detail: dict, correlation: str) -> None:
    command = "addon-uninstall" if detail.get("reason") == "addon_uninstall" else "model-key"
    images.append_audit(config_dir, images._row(command, event, detail, correlation))


def audit_key(config_dir: Path, event: str, alias: str, key: str, models: list[str],
              correlation: str) -> None:
    """The audit row of a key that is no module's (the operator's keys of agentgateway)."""
    _audit(config_dir, event,
           {"key_alias": alias, "key_id": key_id(key), "models": sorted(models)}, correlation)


def new_correlation(value: str | None = None) -> str:
    """The correlation id of one command run (the given one, checked, or a new one), so
    every audit row of that run carries the same id."""
    try:
        return images.correlation_id(value)
    except images.ImageError as exc:
        raise ModelGatewayError(str(exc)) from None


# ── module keys ─────────────────────────────────────────────────────────────


def _env_path(config_dir: Path, module: str) -> Path:
    if module in CORE_MODULES:
        return Path(config_dir) / CORE_MODULES[module][2] / ".env"
    return Path(config_dir) / "addons" / module / ".env"


def _key_var(module: str) -> str:
    return CORE_MODULES[module][3] if module in CORE_MODULES else KEY_VAR


def _current_key(config_dir: Path, module: str) -> str | None:
    if module in KEY_FILES:
        try:
            text = (Path(config_dir) / KEY_FILES[module]).read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return None
        return text or None
    value = common.parse_env_file(_env_path(config_dir, module)).get(_key_var(module), "")
    value = value.strip()
    return None if value in _PLACEHOLDERS else value


def _write_key(config_dir: Path, module: str, key: str | None) -> None:
    memory_profile.note_module_key(Path(config_dir), module, key_id(key) if key else None)
    if module in KEY_FILES:
        target = Path(config_dir) / KEY_FILES[module]
        if key is None:
            target.unlink(missing_ok=True)
        else:
            # Readable for the service's own user; the folder above is the owner's alone.
            common.atomic_write(target, key, mode=0o644)
        return
    path = _env_path(config_dir, module)
    var = _key_var(module)
    values = common.parse_env_file(path)
    if key is None:
        if var not in values:
            return
        lines = [
            line for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip().partition("=")[0].strip() != var
        ]
        text = "\n".join(lines) + ("\n" if lines else "")
    else:
        values[var] = key
        common.write_env_file(path, values)
        text = path.read_text(encoding="utf-8")
    common.write_env_text(path, text)


def _names_setting(config_dir: Path, module: str, var: str) -> list[str]:
    """The model names of a comma-separated setting of a core module's .env, each once, in
    the order written."""
    value = common.parse_env_file(_env_path(config_dir, module)).get(var, "")
    return list(dict.fromkeys(n for n in (part.strip() for part in value.split(",")) if n))


def extra_models(config_dir: Path, module: str) -> list[str]:
    """The further models the operator gives a core module (EXTRA_MODEL_VARS); empty without
    the setting and for every other module."""
    if module not in EXTRA_MODEL_VARS:
        return []
    return _names_setting(config_dir, module, EXTRA_MODEL_VARS[module][0])


def key_extra_models(config_dir: Path, module: str) -> list[str]:
    """The named further models of a core module that go on its key: those the rendered
    gateway configuration offers (model_routes.chat_aliases). `start` refuses every other
    name before it renders (extra_model_problems); this judges what the key is made from, so
    that a value changed since then never reaches it, where `all-proxy-models` would open
    every model of the gateway."""
    named = extra_models(config_dir, module)
    if not named:
        return []
    try:
        offered = set(model_routes.chat_aliases(model_routes.load_rendered(config_dir)))
    except model_routes.ModelRoutesError as exc:
        logger.warning("%s: no further model goes on its key: %s", module, exc)
        return []
    left_out = [name for name in named if name not in offered]
    if left_out:
        logger.warning(
            "%s: not on its key, no chat model of the rendered gateway configuration: %s",
            module, ", ".join(model_routes.shown(name) for name in left_out),
        )
    return [name for name in named if name in offered]


def extra_model_problems(config_dir: Path, config: object) -> list[str]:
    """One message for each further model of an active core module that is no chat model of
    the rendered configuration `config` the module could offer."""
    named = [(module, name) for module in active_core_modules(config_dir)
             for name in extra_models(config_dir, module)]
    if not named:
        return []
    usable = set(model_routes.chat_aliases(config))
    models = config.get("model_list") if isinstance(config, dict) else None
    known = {e.get("model_name") for e in models or [] if isinstance(e, dict)}
    problems: list[str] = []
    for module, name in named:
        if name in usable:
            continue
        if not model_routes.CATALOG_ALIAS_RE.fullmatch(name):
            why = ("is not a name the workplace can offer: it starts with 'papaia-', "
                   "followed by 1 to 40 lowercase letters, digits or hyphens")
        elif name not in known:
            why = ("is not a model of the gateway: define it in "
                   f"$PAPAIA_CONFIG_DIR/overlay/{model_routes.LITELLM_CONFIG} (a model "
                   "added in LiteLLM's Admin UI does not count)")
        else:
            why = "is not a chat model the gateway lists"
        problems.append(
            f"{EXTRA_MODEL_VARS[module][0]} in $PAPAIA_CONFIG_DIR/{CORE_MODULES[module][2]}"
            f"/.env: {model_routes.shown(name)} {why} (docs/model-gateway.md)"
        )
    return problems


def hidden_extra_models(config_dir: Path, module: str) -> str | None:
    """A warning when the module's own list of offered models leaves out a further model,
    which persons then cannot choose; None otherwise."""
    extra = extra_models(config_dir, module)
    if not extra:
        return None
    var, offered_var = EXTRA_MODEL_VARS[module]
    offered = _names_setting(config_dir, module, offered_var)
    hidden = [name for name in extra if name not in offered]
    if not offered or not hidden:
        return None
    return (f"{offered_var} in $PAPAIA_CONFIG_DIR/{CORE_MODULES[module][2]}/.env does not name "
            f"{', '.join(hidden)} of {var}, so it is not offered; add it there or leave "
            f"{offered_var} empty")


def _listed(admin, module: str) -> list[dict]:
    path = f"/key/list?key_alias={quote(key_alias(module))}&return_full_object=true"
    status, body = admin.call("GET", path)
    if status != 200 or not isinstance(body, dict) or not isinstance(body.get("keys"), list):
        raise ModelGatewayError(f"LiteLLM refused to list the keys of {module} ({status})")
    rows = []
    for row in body["keys"]:
        if isinstance(row, dict) and isinstance(row.get("token"), str) and _TOKEN_RE.fullmatch(
            row["token"]
        ) and row.get("key_alias") == key_alias(module):
            rows.append(row)
    return rows


def _delete(admin, tokens: list[str]) -> None:
    status, _ = admin.call("POST", "/key/delete", {"keys": tokens})
    if status not in (200, 404):  # 404: none of them exists (any more)
        raise ModelGatewayError(f"LiteLLM refused to delete a key ({status})")


def _revoke_tokens(config_dir, repo_root, admin, module, tokens, reason, correlation) -> None:
    for token in tokens:
        place = _journal_revocation(config_dir, repo_root, module, token, reason)
        _delete(admin, [token])
        _audit(config_dir, "model_key_revoked",
               {"module": module, "key_alias": key_alias(module), "key_id": token,
                "reason": reason, "journal": place}, correlation)


def _check_need_classes(need_classes: dict[str, str] | None, aliases: list[str]
                        ) -> dict[str, str]:
    classes = dict(need_classes or {})
    for alias, data_class in classes.items():
        if alias not in aliases:
            raise ModelGatewayError(f"{alias!r} has a declared class but is not a need")
        try:
            model_routes.check_class(data_class, f"declared class of {alias}")
        except model_routes.ModelRoutesError as exc:
            raise ModelGatewayError(str(exc)) from None
    return dict(sorted(classes.items()))


def module_routes(module: str, aliases: list[str], transcription: bool = False
                  ) -> tuple[str, ...]:
    """The `allowed_routes` of the key of `module` with these models: MODULE_ROUTES, for
    the workplace with a speech route also AUDIO_ROUTES, and for an add-on that declares the
    need (`transcription`) also TRANSCRIPTION_ROUTES."""
    if module == VOICE_MODULE and set(aliases) & set(VOICE_MODELS.values()):
        return MODULE_ROUTES + AUDIO_ROUTES
    return MODULE_ROUTES + TRANSCRIPTION_ROUTES if transcription else MODULE_ROUTES


def _key_matches(row: dict, wanted: list[str], classes: dict[str, str],
                 routes: tuple[str, ...]) -> bool:
    """A key stays while its aliases and its stored need classes are the declaration and
    it reaches the judged routes only; a key without stored classes or without the route
    list was made before the class guard and is replaced."""
    metadata = row.get("metadata")
    return (
        sorted(row.get("models") or []) == wanted
        and isinstance(metadata, dict)
        and metadata.get(NEED_CLASSES_KEY) == classes
        and row.get("allowed_routes") == list(routes)
    )


def _revoked_ids(config_dir: Path, repo_root: Path) -> list[str]:
    """The ids of every key the journal `model-gateway` records as revoked, from the backup
    target and from the local copy, which a restore leaves as it is. Empty without the
    lifecycle profile (no journal). Raises ModelGatewayError when one of them is damaged."""
    journal = _journal(config_dir, repo_root)
    if journal is None:
        return []
    lifecycle = _lifecycle_module(repo_root)
    places = [
        lifecycle._Place(name, folder, JOURNAL_SOURCE)
        for name, folder in (("backup target", journal.target_dir),
                             ("local copy", journal.local_dir))
    ]
    for place in places:
        if place.state == "corrupt":
            raise ModelGatewayError(f"erasure journal: the {place.name} of {JOURNAL_SOURCE} "
                                    "is damaged")
    if places[0].state != "ok":
        logger.warning("erasure journal: the backup target is %s; only the revocations in the "
                       "local copy are applied", places[0].state)
    entries = [e for place in places for e in place.entries.values()]
    ids = {str(e["object_ref"]).removeprefix("key:") for e in entries if e["kind"] == "key_revoke"}
    return sorted(i for i in ids if _TOKEN_RE.fullmatch(i))


def revoked_key_ids(config_dir: Path, repo_root: Path) -> list[str]:
    """`_revoked_ids` for the manual check of `startgate open --unreplayed`."""
    return _revoked_ids(config_dir, repo_root)


def _known_ids(admin) -> set[str]:
    """The id of every key LiteLLM lists, page by page."""
    found: set[str] = set()
    page = pages = 1
    while page <= pages:
        status, body = admin.call(
            "GET", f"/key/list?page={page}&size={_REPLAY_BATCH}&return_full_object=true")
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("keys"), list):
            raise ModelGatewayError(f"LiteLLM refused to list its keys ({status})")
        found.update(str(row.get("token")) for row in body["keys"] if isinstance(row, dict))
        pages = body.get("total_pages") if isinstance(body.get("total_pages"), int) else 1
        page += 1
    return found


def replay_revocations(config_dir: Path, repo_root: Path, admin, correlation: str) -> list[str]:
    """Delete again every key the journal records as revoked, and return the ids LiteLLM
    still listed. A database from an older restore point or snapshot brings a revoked key
    back as a valid one, together with the `.env` that names it. An id is the SHA-256 of a
    random key and never comes back on purpose, so the whole journal applies at every
    start, whatever brought the key back. Every id is deleted, listed or not; the list
    only tells which keys were back, since LiteLLM answers a deletion with all ids asked
    for once one of them exists."""
    ids = _revoked_ids(config_dir, repo_root)
    if not ids:
        return []
    known = _known_ids(admin)
    for start in range(0, len(ids), _REPLAY_BATCH):
        _delete(admin, ids[start : start + _REPLAY_BATCH])
    back = [i for i in ids if i in known]
    for token in back:
        _audit(config_dir, "model_key_revoked",
               {"key_id": token, "reason": "journal_replay"}, correlation)
    if back:
        logger.warning("%d revoked model key(s) were back (an older database) and are deleted "
                       "again", len(back))
    return back


def ensure_module_key(config_dir: Path, repo_root: Path, module: str, aliases: list[str],
                      admin, *, correlation: str | None = None,
                      need_classes: dict[str, str] | None = None,
                      transcription: bool = False) -> str:
    """Give `module` a key for exactly `aliases`, with the data classes it declared
    (`need_classes`, alias -> class) in the key's metadata `papaia_need_classes`, where the
    gateway reads them (ADR 0031), and the route for transcriptions only with
    `transcription` (transcribes). Returns `none` (no need, no key),
    `unchanged`, `created`, `replaced`, `revoked` (the need is gone) or `unavailable`
    (LiteLLM does not answer). With `unavailable` the `.env` keeps its key, unless LiteLLM
    stopped after old keys were deleted: then the key leaves the `.env`, so no add-on
    starts with a deleted key (a key cannot be made before the old one goes, since LiteLLM
    keeps key aliases unique).

    With `admin` None papaia-ctl makes the key (issuer_for): the `.env` is the record of
    it, the models and classes of a key are read from the declaration at every render, so a
    key stays when the needs change."""
    module = _check_module(module)
    correlation = new_correlation(correlation)
    for alias in aliases:
        if not model_routes.is_model_name(alias):
            raise ModelGatewayError(f"{alias!r} is not a model name of the gateway")
    wanted = sorted(set(aliases))
    classes = _check_need_classes(need_classes, wanted)
    routes = module_routes(module, wanted, transcription)
    current = _current_key(config_dir, module)
    if not wanted:
        if current is None:
            return "none"
        return revoke_module_key(config_dir, repo_root, module, admin,
                                 reason="model_need_removed", correlation=correlation)
    if admin is None:
        return _ensure_own_key(config_dir, repo_root, module, wanted, current, correlation)
    stale: list[str] = []
    try:
        rows = _listed(admin, module)
        current_id = key_id(current) if current else None
        matching = [r for r in rows if r["token"] == current_id]
        if matching and len(rows) == 1 and _key_matches(matching[0], wanted, classes, routes):
            memory_profile.note_module_key(Path(config_dir), module, current_id)
            return "unchanged"
        stale = [r["token"] for r in rows]
        _revoke_tokens(config_dir, repo_root, admin, module, stale, "key_replaced", correlation)
        status, body = admin.call("POST", "/key/generate", {
            "key_alias": key_alias(module),
            "models": wanted,
            "metadata": {"tags": [f"module:{module}"], NEED_CLASSES_KEY: classes},
            "allowed_routes": list(routes),
        })
    except Unavailable:
        if stale and current is not None:
            _write_key(config_dir, module, None)
        return "unavailable"
    key = body.get("key") if isinstance(body, dict) else None
    if status != 200 or not isinstance(key, str) or not key.startswith("sk-"):
        raise ModelGatewayError(f"LiteLLM refused to make the key of {module} ({status})")
    _write_key(config_dir, module, key)
    _audit(config_dir, "model_key_created",
           {"module": module, "key_alias": key_alias(module), "key_id": key_id(key),
            "models": wanted}, correlation)
    return "replaced" if stale else "created"


def gone_ids(config_dir: Path, repo_root: Path) -> set[str]:
    """The ids of the keys that are revoked: those the journal records, those LiteLLM has
    still to delete and those of the operator's key file."""
    pending = {p["key_id"] for p in pending_revocations(config_dir)}
    return pending | set(_revoked_ids(config_dir, repo_root)) | _revoked_file_ids(config_dir)


def _revoked_file_ids(config_dir: Path) -> set[str]:
    path = Path(config_dir) / REVOKED_FILE
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return set()
    except (OSError, ValueError) as exc:
        raise ModelGatewayError(f"{path} cannot be read: {exc}") from None
    items = doc.get("key_ids") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not all(
            isinstance(i, str) and _TOKEN_RE.fullmatch(i) for i in items):
        raise ModelGatewayError(f"{path} is malformed")
    return set(items)


def revoke_file_key(config_dir: Path, repo_root: Path, label: str, path: Path, *,
                    reason: str, correlation: str) -> None:
    """Revoke the key that stands in the file `path` and remove the file. Its id is recorded
    first (journal and REVOKED_FILE), so the same value is never accepted again."""
    token = key_id(path.read_text(encoding="utf-8", errors="replace").strip())
    place = None
    known = _revoked_file_ids(config_dir)
    if token not in known:
        place = _journal_revocation(config_dir, repo_root, label, token, reason)
        record = Path(config_dir) / REVOKED_FILE
        # The next run without sudo reads it too.
        common.ensure_owned_dir(record.parent)
        common.restrict(record.parent, 0o700)
        common.write_env_text(record, json.dumps({"key_ids": sorted(known | {token})}) + "\n")
    path.unlink()
    _audit(config_dir, "model_key_revoked",
           {"key_alias": label, "key_id": token, "reason": reason, "journal": place},
           correlation)


def _virtual_key(config_dir: Path, value: str) -> bool:
    """Whether a value has the form of a key of a module: not the master key."""
    return value.startswith("sk-") and value != master_key(config_dir)


def _ensure_own_key(config_dir: Path, repo_root: Path, module: str, wanted: list[str],
                    current: str | None, correlation: str) -> str:
    """ensure_module_key without LiteLLM. A key LiteLLM made stays: agentgateway knows a
    key by its SHA-256 alone."""
    if (current is not None and _virtual_key(config_dir, current)
            and _MADE_KEY.fullmatch(current)
            and key_id(current) not in gone_ids(config_dir, repo_root)):
        memory_profile.note_module_key(Path(config_dir), module, key_id(current))
        return "unchanged"
    key = "sk-" + stdlib_secrets.token_urlsafe(32)
    _write_key(config_dir, module, key)
    _audit(config_dir, "model_key_created",
           {"module": module, "key_alias": key_alias(module), "key_id": key_id(key),
            "models": wanted}, correlation)
    return "replaced" if current else "created"


def _revoke_own_key(config_dir: Path, repo_root: Path, module: str, current: str | None,
                    reason: str, correlation: str) -> str:
    """revoke_module_key without LiteLLM. The id is kept for LiteLLM as well: its database
    still holds a key it made, and takes it again should the profile return."""
    if current is None:
        return "none"
    if _virtual_key(config_dir, current) and key_id(current) not in gone_ids(
            config_dir, repo_root):
        token = key_id(current)
        place = _journal_revocation(config_dir, repo_root, module, token, reason)
        _save_pending(
            config_dir, pending_revocations(config_dir) + [{"key_id": token, "module": module}]
        )
        _audit(config_dir, "model_key_revoked",
               {"module": module, "key_alias": key_alias(module), "key_id": token,
                "reason": reason, "journal": place}, correlation)
    _write_key(config_dir, module, None)
    return "revoked"


def _pending_item(item: object) -> bool:
    return (
        isinstance(item, dict)
        and set(item) == _PENDING_FIELDS
        and isinstance(item["key_id"], str)
        and bool(_TOKEN_RE.fullmatch(item["key_id"]))
        and isinstance(item["module"], str)
        and len(item["module"]) <= 64
        and bool(_MODULE_RE.fullmatch(item["module"]))
    )


def pending_revocations(config_dir: Path) -> list[dict[str, str]]:
    """The revocations LiteLLM has still to carry out, kept while it was down or switched
    off: `{key_id, module}` each."""
    path = Path(config_dir) / PENDING_FILE
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise ModelGatewayError(f"{path} cannot be read: {exc}") from None
    items = doc.get("tokens") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not all(_pending_item(t) for t in items):
        raise ModelGatewayError(f"{path} is malformed")
    return items


def _save_pending(config_dir: Path, items: list[dict[str, str]]) -> None:
    path = Path(config_dir) / PENDING_FILE
    if not items:
        path.unlink(missing_ok=True)
        return
    unique = {(i["key_id"], i["module"]) for i in items}
    doc = {"tokens": [{"key_id": t, "module": m} for t, m in sorted(unique)]}
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    common.atomic_write(path, json.dumps(doc) + "\n", mode=0o600)


def revoke_module_key(config_dir: Path, repo_root: Path, module: str, admin, *, reason: str,
                      correlation: str | None = None) -> str:
    """Revoke the key of `module` (journal entry first, then the deletion) and take it out
    of the `.env`. Returns `none` (it has none), `revoked`, or `pending` when LiteLLM does
    not answer: the entry is journaled and the deletion is done by the next `sync`. With
    `admin` None (issuer_for) the key goes at once."""
    module = _check_module(module)
    correlation = new_correlation(correlation)
    current = _current_key(config_dir, module)
    if admin is None:
        return _revoke_own_key(config_dir, repo_root, module, current, reason, correlation)
    tokens = [key_id(current)] if current else []
    try:
        rows = _listed(admin, module)
        tokens = sorted(set(tokens) | {r["token"] for r in rows})
    except Unavailable:
        if not tokens:
            return "none"
        token = tokens[0]
        place = _journal_revocation(config_dir, repo_root, module, token, reason)
        _save_pending(
            config_dir, pending_revocations(config_dir) + [{"key_id": token, "module": module}]
        )
        _write_key(config_dir, module, None)
        _audit(config_dir, "model_key_revocation_pending",
               {"module": module, "key_alias": key_alias(module), "key_id": token,
                "reason": reason, "journal": place}, correlation)
        return "pending"
    if not tokens:
        return "none"
    _revoke_tokens(config_dir, repo_root, admin, module, tokens, reason, correlation)
    _write_key(config_dir, module, None)
    return "revoked"


def sync(config_dir: Path, repo_root: Path, admin, *, correlation: str | None = None
         ) -> tuple[list[str], list[str]]:
    """Delete the revocations kept while LiteLLM was down and every key the erasure journal
    records as revoked (`replay_revocations`), then give every active module the key its
    needs call for. Returns the modules whose key changed (their containers
    must be recreated to see it; never a core module whose profile is off) and the modules
    whose key could not be checked (a
    malformed manifest or a refused key operation; logged, the others go on). Raises
    Unavailable when LiteLLM stops answering. One correlation id covers every row."""
    from . import deployment

    correlation = new_correlation(correlation)
    # Without LiteLLM (`admin` None) nothing is deleted: the lists stay for its return,
    # and a revoked key is left out of agentgateway's keys (module_grants).
    pending = pending_revocations(config_dir) if admin is not None else []
    if pending:
        _delete(admin, [p["key_id"] for p in pending])
        for item in pending:
            _audit(config_dir, "model_key_revoked",
                   {"module": item["module"], "key_alias": key_alias(item["module"]),
                    "key_id": item["key_id"], "reason": "pending_revocation"}, correlation)
        _save_pending(config_dir, [])
    if admin is not None:
        replay_revocations(config_dir, repo_root, admin, correlation)
    changed: list[str] = []
    failed: list[str] = []
    for addon in deployment.active_addons(deployment.load(config_dir) or {}):
        name = str(addon.get("name"))
        manifest, reason = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, Path(repo_root))
        )
        if manifest is None:
            logger.warning("add-on %s: %s", name, reason)
            continue
        try:
            try:
                aliases = module_aliases(manifest)
            except ReservedNameError as exc:
                # `addon start` refuses this add-on, so it holds no model key. `start` names
                # it among the add-ons that did not start, not as a key left unchecked. It
                # stays out of `changed`: starting it again would fail.
                logger.error("add-on %s: model key: %s", name, exc)
                revoke_module_key(config_dir, repo_root, name, admin,
                                  reason="model_need_refused", correlation=correlation)
                continue
            if not aliases and _current_key(config_dir, name) is None:
                continue
            outcome = ensure_module_key(config_dir, repo_root, name, aliases, admin,
                                        correlation=correlation,
                                        need_classes=module_need_classes(manifest),
                                        transcription=transcribes(manifest))
        except Unavailable:
            raise
        except ModelGatewayError as exc:
            logger.error("add-on %s: model key: %s", name, exc)
            failed.append(name)
            continue
        if outcome == "unavailable":
            raise Unavailable("LiteLLM stopped answering")
        if outcome in ("created", "replaced", "revoked"):
            changed.append(name)
    profiles = common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))
    for module, (profile, *_rest) in CORE_MODULES.items():
        try:
            # A value the core did not make for the module (the master key an older release
            # gave it, a value a setup generated) is no key of the module: it leaves the
            # `.env` before the key is made, and is never revoked in its name.
            # Its services still hold the value until they are started again.
            dropped = drop_foreign_key(config_dir, module) and profile in profiles
            if profile in profiles:
                aliases, classes = core_key_needs(config_dir, Path(repo_root), module)
                hidden = hidden_extra_models(config_dir, module)
                if hidden:
                    logger.warning("%s", hidden)
            else:
                aliases, classes = [], {}
            if profile in profiles and module in ROUTE_NEEDS and not aliases:
                logger.warning(
                    "%s gets no model key and cannot embed: the gateway configuration lists "
                    "no embedding route (a model added in LiteLLM's Admin UI is not on the "
                    "key, an overlay entry counts only with model_info.mode: embedding; "
                    "docs/rag.md#model-keys)", module,
                )
            if not aliases and _current_key(config_dir, module) is None:
                if dropped:
                    changed.append(module)
                continue
            outcome = ensure_module_key(config_dir, repo_root, module, aliases, admin,
                                        correlation=correlation, need_classes=classes)
        except Unavailable:
            raise
        except ModelGatewayError as exc:
            logger.error("core module %s: model key: %s", module, exc)
            failed.append(module)
            continue
        if outcome == "unavailable":
            raise Unavailable("LiteLLM stopped answering")
        # The key and the route names change together, so the workplace never offers
        # speech with a key that does not hold the routes.
        renamed = (
            module == VOICE_MODULE and profile in profiles and _name_voice_models(config_dir)
        )
        # A module whose profile is off has no containers to start again: naming it would
        # bring them back.
        if profile in profiles and (
            dropped or renamed or outcome in ("created", "replaced", "revoked")
        ):
            changed.append(module)
    return changed, failed


def core_key_needs(config_dir: Path, repo_root: Path, module: str
                   ) -> tuple[list[str], dict[str, str]]:
    """The models on the key of an active core module and its declared classes: the needs
    of its declaration and the operator's further models."""
    manifest = core_manifest_for(config_dir, repo_root, module)
    # The further models carry no declared class: a request that names none is judged as
    # the highest one, and the route decides.
    aliases = sorted({*module_aliases(manifest), *key_extra_models(config_dir, module)})
    return aliases, module_need_classes(manifest)


def module_grants(config_dir: Path, repo_root: Path
                  ) -> list[tuple[str, str, list[str], dict[str, str], bool]]:
    """(module, key, models, declared classes, whether it may transcribe) of every active
    add-on and core module that holds a key of its own, with the models `sync` puts on that
    key. The last is the declaration of an add-on; the workplace has its speech routes by its
    name (module_routes). A key that is to be
    revoked (kept while LiteLLM was down, or journaled as revoked) is left out, as are the
    master key and a value too short to be a key the gateway made. The last is named, unless
    `setup` left it in a core module: the key sync of the same start replaces it. A module
    whose declaration cannot be read is left out with a warning."""
    from . import deployment

    config_dir, repo_root = Path(config_dir), Path(repo_root)
    gone = gone_ids(config_dir, repo_root)
    master = master_key(config_dir)
    needs: list[tuple[str, list[str], dict[str, str], bool]] = []
    for addon in deployment.active_addons(deployment.load(config_dir) or {}):
        name = str(addon.get("name"))
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        if manifest is None:
            continue  # `sync` names it
        try:
            needs.append((name, module_aliases(manifest), module_need_classes(manifest),
                          transcribes(manifest)))
        except ModelGatewayError as exc:
            logger.warning("add-on %s: no key for agentgateway: %s", name, exc)
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    for module, (profile, *_rest) in CORE_MODULES.items():
        if profile not in profiles:
            continue
        try:
            needs.append((module, *core_key_needs(config_dir, repo_root, module), False))
        except ModelGatewayError as exc:
            logger.warning("core module %s: no key for agentgateway: %s", module, exc)
    found = []
    for module, aliases, classes, transcription in needs:
        key = _current_key(config_dir, module)
        if key is None or key == master:
            continue
        if not _MADE_KEY.fullmatch(key):
            if module in CORE_MODULES and _SETUP_VALUE.fullmatch(key):
                continue
            logger.warning(
                "%s: its key setting holds a value that is too short to be a key, so "
                "agentgateway does not accept it; empty the setting and run "
                "'papaia-ctl start'", module)
        elif key_id(key) not in gone:
            found.append((module, key, aliases, classes, transcription))
    return found


def voice_models(config_dir: Path) -> dict[str, str]:
    """Variable of the workplace's .env -> the speech route it names (VOICE_MODELS): the
    route while the profile voice is on and the rendered gateway configuration lists it,
    else empty."""
    root = common.parse_env_file(Path(config_dir) / ".env")
    listed: set[str] = set()
    path = Path(config_dir) / model_routes.LITELLM_CONFIG
    if VOICE_PROFILE in common.cluster_profiles(root) and path.is_file():
        try:
            listed = set(model_routes.routes_of(model_routes.load_rendered(Path(config_dir))))
        except model_routes.ModelRoutesError as exc:
            raise ModelGatewayError(str(exc)) from None
    return {var: alias if alias in listed else "" for var, alias in VOICE_MODELS.items()}


def _name_voice_models(config_dir: Path) -> bool:
    """Write the speech routes into the .env of the workplace; whether a value changed. Every
    other line of the file stays as it is."""
    path = _env_path(config_dir, VOICE_MODULE)
    wanted = voice_models(config_dir)
    values = common.parse_env_file(path)
    if all(values.get(var, "") == value for var, value in wanted.items()):
        return False
    common.write_env_file(path, wanted)
    return True


def core_manifest(repo_root: Path, directory: str) -> dict:
    """The `exposes` of a core profile (its exposes.yaml) in the form of a manifest, for its
    model needs."""
    path = Path(repo_root) / directory / "exposes.yaml"
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ModelGatewayError(f"{path} cannot be read: {exc}") from None
    if not isinstance(doc, dict) or set(doc) != {"exposes"}:
        raise ModelGatewayError(f"{path} must hold exactly exposes")
    return {"exposes": doc["exposes"]}


def _without_unrouted(config_dir: Path | None, module: str, manifest: dict) -> dict:
    """`manifest` without the module's optional need (OPTIONAL_EMBEDDING_NEEDS) where no
    configuration is given, the module's setting is `off` or the rendered configuration has
    no embedding route of that name."""
    if module not in OPTIONAL_EMBEDDING_NEEDS:
        return manifest
    optional, switch = OPTIONAL_EMBEDDING_NEEDS[module]
    if (
        config_dir is not None
        and common.parse_env_file(_env_path(Path(config_dir), module)).get(switch) != "off"
        and (Path(config_dir) / model_routes.LITELLM_CONFIG).is_file()
    ):
        try:
            config = model_routes.load_rendered(Path(config_dir))
            if optional in model_routes.embedding_aliases(config):
                return manifest
        except model_routes.ModelRoutesError as exc:
            raise ModelGatewayError(str(exc)) from None
    exposes = manifest["exposes"]
    for entry in exposes if isinstance(exposes, list) else []:
        models = entry.get("models") if isinstance(entry, dict) else None
        if isinstance(models, dict) and isinstance(models.get("needs"), list):
            models["needs"] = [
                need for need in models["needs"]
                if not (isinstance(need, dict) and need.get("alias") == optional)
            ]
    return manifest


def names_request_class(repo_root: Path, module: str) -> bool:
    """Whether the pinned release of a module of ROUTE_NEEDS names the class of each request
    (CLASS_HEADER_RELEASES)."""
    release = CLASS_HEADER_RELEASES.get(module)
    return release is not None and rag_images.at_least(Path(repo_root), *release)


def core_manifest_for(config_dir: Path, repo_root: Path, module: str, *,
                      judged: bool = False) -> dict:
    """The model needs of a core module in the form of a manifest: its exposes.yaml (without
    an optional need that has no route, OPTIONAL_EMBEDDING_NEEDS), for the workplace with the
    speech routes of the profile voice while they are there (voice_models, declared as the
    top of the scale: dictated text and answers take the class of what they are part of), or
    for a module of ROUTE_NEEDS one need per route of the rendered gateway configuration that
    offers the feature, with the declared class. Without a rendered configuration such a
    module needs nothing yet. A module that names the class of each request declares the
    top of the scale (CLASS_HEADER_RELEASES); `judged` gives the class it is judged by in
    the warnings instead."""
    if module not in ROUTE_NEEDS:
        manifest = core_manifest(Path(repo_root), CORE_MODULES[module][1])
        if module == VOICE_MODULE:
            speech = [
                {"alias": alias, "max_class": model_routes.scale()[-1]}
                for alias in voice_models(config_dir).values() if alias
            ]
            if speech:
                manifest["exposes"] = [*manifest["exposes"], {"models": {"needs": speech}}]
        return _without_unrouted(config_dir, module, manifest)
    feature, declared = ROUTE_NEEDS[module]
    path = Path(config_dir) / model_routes.LITELLM_CONFIG
    if not path.is_file():
        return {"exposes": []}
    try:
        config = model_routes.load_rendered(Path(config_dir))
        if feature != "embeddings":
            raise ModelGatewayError(f"{module}: no routes are listed for the feature {feature}")
        aliases = model_routes.embedding_aliases(config)
    except model_routes.ModelRoutesError as exc:
        raise ModelGatewayError(str(exc)) from None
    needs = [{"alias": alias, "features": [feature], "max_class": declared} for alias in aliases]
    if module in RERANK_NEEDS:
        # The reranker reads the texts of the hits, with the class of their collection in
        # `x-papaia-data-class`; the kit names no feature for it.
        try:
            rerankers = model_routes.rerank_aliases(config)
        except model_routes.ModelRoutesError as exc:
            raise ModelGatewayError(str(exc)) from None
        needs += [{"alias": alias, "max_class": declared} for alias in rerankers
                  if alias not in aliases]
    personal = PERSONAL_NEEDS.get(module)
    if personal is not None and rag_images.at_least(Path(repo_root), personal[2], personal[3]):
        # New personal collections record the model behind the alias, earlier ones the alias.
        names = {personal[0], personal_embedding_model(Path(config_dir))}
        for need in needs:
            if need["alias"] in names:
                need["max_class"] = model_routes.highest((need["max_class"], personal[1]))
    if not judged and names_request_class(Path(repo_root), module):
        top = model_routes.scale()[-1]
        for need in needs:
            need["max_class"] = top
    return {"exposes": [{"models": {"needs": needs}}]} if needs else {"exposes": []}


def search_reranker(config_dir: Path) -> str:
    """The reranker of the search server: `papaia-rerank` while the rendered gateway
    configuration has that route, else empty, so the search server never calls a route its
    key does not hold (the override of lib/rag_network.py sets it as `RERANK_MODEL`)."""
    try:
        aliases = model_routes.rerank_aliases(model_routes.load_rendered(Path(config_dir)))
    except model_routes.ModelRoutesError:
        return ""
    return RERANK_ALIAS if RERANK_ALIAS in aliases else ""


def _deployments(config: object, name: str) -> list[str]:
    """What LiteLLM calls for a model name: the parameters of its entries, comparable."""
    models = config.get("model_list") if isinstance(config, dict) else None
    return sorted(
        json.dumps(entry.get("litellm_params"), sort_keys=True, default=str)
        for entry in (models if isinstance(models, list) else [])
        if isinstance(entry, dict) and entry.get("model_name") == name
    )


def personal_embedding_model(config_dir: Path) -> str:
    """The model name new personal collections of the search server record: the model behind
    `papaia-embed`, so that another default model later does not mix vectors of two models in
    one collection (Fidonis/papaia#984); the override of lib/rag_network.py sets it as
    `PERSONAL_EMBEDDING_MODEL`. A model is the one behind the alias when it is an embedding
    route with the same deployments; of several, the one `PAPAIA_DEFAULT_EMBED_MODEL` names.

    The alias itself stays where no single model is known to be behind it, and where the
    route of the model takes a lower class than that of the alias, up to `personal`: an
    operator who raised the alias alone would else have personal documents refused."""
    alias = rag_images.PERSONAL_EMBEDDING_MODEL
    try:
        config = model_routes.load_rendered(Path(config_dir))
        names = model_routes.embedding_aliases(config)
        classes = model_routes.routes_of(config)
    except model_routes.ModelRoutesError:
        return alias
    if alias not in names:
        return alias
    behind = _deployments(config, alias)
    same = [name for name in names if name != alias and _deployments(config, name) == behind]
    default = common.parse_env_file(Path(config_dir) / ".env").get(DEFAULT_EMBED_VAR, "").strip()
    model = default if default in same else same[0] if len(same) == 1 else alias
    needed = model_routes.lowest((classes[alias], "personal"))
    if model_routes.rank(classes[model]) < model_routes.rank(needed):
        return alias
    return model


def master_key(config_dir: Path) -> str | None:
    """The gateway's master key from its `.env`, or None when it is not set."""
    from . import secrets  # it imports keycloak_role_sync, which needs this module loaded

    directory, name = secrets.GATEWAY_MASTER_KEY
    value = common.parse_env_file(Path(config_dir) / directory / ".env").get(name, "").strip()
    return None if value in _PLACEHOLDERS else value


def holds_master_key(config_dir: Path, module: str) -> bool:
    """Whether the key setting of a core module holds the gateway's master key."""
    current = _current_key(config_dir, module)
    master = master_key(config_dir)
    return current is not None and master is not None and current == master


def drop_foreign_key(config_dir: Path, module: str) -> bool:
    """Take a value out of a core module's key setting that is no key the gateway made: the
    master key, or anything that does not have the form of a virtual key (`sk-`). Returns
    whether it was taken out."""
    current = _current_key(config_dir, module)
    if current is None:
        return False
    if current.startswith("sk-") and not holds_master_key(config_dir, module):
        return False
    _write_key(config_dir, module, None)
    return True


def active_core_modules(config_dir: Path) -> list[str]:
    """The core modules whose profile is on in the root `.env` (CORE_MODULES), sorted."""
    profiles = common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))
    return sorted(m for m, (profile, *_rest) in CORE_MODULES.items() if profile in profiles)


def core_module_needs(repo_root: Path, module: str, config_dir: Path | None = None
                      ) -> tuple[list[str], dict[str, str]]:
    """The aliases and the declared classes of a core module's model needs (core_manifest_for;
    a module of ROUTE_NEEDS needs the configuration directory). Raises ModelGatewayError
    when its exposes.yaml cannot be read or declares a malformed need."""
    if config_dir is None:
        manifest = core_manifest(Path(repo_root), CORE_MODULES[module][1])
        manifest = _without_unrouted(None, module, manifest)
    else:
        manifest = core_manifest_for(config_dir, Path(repo_root), module)
    return module_aliases(manifest), module_need_classes(manifest)


# The settings of a core module that make each of its model requests name a class in
# `x-papaia-data-class` (papaia-work, Fidonis/papaia-work#5 and #56): module -> variable of
# its .env -> (the class the module takes while nothing sets it, None for the highest class
# of the scale, "" for a setting that is judged only where it is set; the variable that
# applies instead where this one is not set, or None). A
# request names the highest of the settings that apply to it, the classes of its tool results
# and the class its conversation already holds, so the highest setting is what the routes of
# the module have to take.
CORE_REQUEST_CLASSES: dict[str, dict[str, tuple[str | None, str | None]]] = {
    "papaia-work": {
        "WORK_TEXT_DATA_CLASS": ("internal", "WORK_INPUT_DATA_CLASS"),
        "WORK_FILE_DATA_CLASS": (None, "WORK_INPUT_DATA_CLASS"),
        # Passed on as well: a workplace before 0.6.0 names it in every request, a later one
        # in conversations without a class of their own. Set, it reaches the module whatever
        # the two above say.
        "WORK_INPUT_DATA_CLASS": ("", None),
        "WORK_MAIL_DATA_CLASS": (None, None),
    },
}


def core_request_classes(config_dir: Path, module: str) -> dict[str, str]:
    """The settings of a core module that name the class of its requests
    (CORE_REQUEST_CLASSES), variable -> class, as its compose file passes them: an empty value
    counts as not set, a setting not set takes its fallback's value and else the default.
    Each class is listed under the variable that supplies it, so a message names what the
    operator set. Empty for a module without such settings. Raises ModelGatewayError for a
    value off the scale that reaches the module, which stops its start."""
    settings = CORE_REQUEST_CLASSES.get(module)
    if not settings:
        return {}
    path = _env_path(config_dir, module)
    env = common.parse_env_file(path)
    found: dict[str, str] = {}
    for var, (default, fallback) in settings.items():
        source = fallback if fallback and not env.get(var) and env.get(fallback) else var
        value = env.get(source) or (model_routes.scale()[-1] if default is None else default)
        if not value:
            continue
        if value not in model_routes.scale():
            raise ModelGatewayError(
                f"{source}={value!r} in {path} is not a data class of the scale "
                f"({', '.join(model_routes.scale())})"
            )
        found[source] = value
    return found


def core_module_judged(config_dir: Path, repo_root: Path, module: str
                       ) -> tuple[list[str], dict[str, str], dict[str, str]]:
    """The aliases a core module needs, the class each is judged by against its route, and
    the module's request settings (core_request_classes). A module that names a class per
    request is judged by the highest class its settings make a request name, never above
    the declared class: a route below it refuses those requests before a tool result or a
    conversation raises them. Without such settings the declared class applies, as for an
    add-on. Raises ModelGatewayError like core_module_needs and core_request_classes."""
    aliases, declared = core_module_needs(repo_root, module, config_dir)
    settings = core_request_classes(config_dir, module)
    if not settings:
        if module in ROUTE_NEEDS:
            manifest = core_manifest_for(config_dir, Path(repo_root), module, judged=True)
            return aliases, module_need_classes(manifest), settings
        return aliases, declared, settings
    named = model_routes.highest(settings.values())
    judged = {alias: model_routes.lowest((cls, named)) for alias, cls in declared.items()}
    optional = OPTIONAL_EMBEDDING_NEEDS.get(module)
    if optional and optional[0] in judged:
        # It gets the content of files, sent with the class of files or with that of typed
        # text where that is higher, and never anything of a mailbox.
        sent = model_routes.highest(
            settings.get(var) or settings["WORK_INPUT_DATA_CLASS"]
            for var in ("WORK_TEXT_DATA_CLASS", "WORK_FILE_DATA_CLASS")
        )
        judged[optional[0]] = model_routes.lowest((declared[optional[0]], sent))
    return aliases, judged, settings


def optional_alias(module: str) -> str | None:
    """The alias of the module's optional need (OPTIONAL_EMBEDDING_NEEDS), if it has one."""
    optional = OPTIONAL_EMBEDDING_NEEDS.get(module)
    return optional[0] if optional else None


def core_services(module: str) -> tuple[str, ...]:
    """The core services started again when the key of a core module changes (CORE_MODULES)."""
    return CORE_MODULES[module][4] if module in CORE_MODULES else ()

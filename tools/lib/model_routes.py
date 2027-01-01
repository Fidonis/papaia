"""The data class of every model route (ADR 0031, docs/model-gateway.md).

Each alias of LiteLLM's rendered configuration carries the highest data class its route
may receive, as `model_info.papaia_max_class`, one class of the kit scale (the vendored
schema `platform-services.v1`, `$defs.DataClass`; this module keeps no list of its own):

* the value of the alias's entry in the operator overlay
  (`$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml`);
* otherwise `PAPAIA_MODEL_MAX_CLASS` of the root `.env`, for every alias;
* otherwise `internal`, so a route the operator decided nothing about stays low.

A route to one of the speech engines of the profile voice (LOCAL_SPEECH_ENGINES) is the
exception: they run inside the stack, so without a value of its own it takes the highest
class, whatever `PAPAIA_MODEL_MAX_CLASS` says.

A value outside the scale (another spelling, empty, surrounding text) stops the render with
the model and the value; it never falls back to the default. A value written by a layer
below the overlay (repo base, profile or add-on fragment) is dropped and reported, so an
add-on cannot raise the class of a route. A hosted test backend (`test_backend: true`,
lib/hosted_model.py) is capped at `internal`, and so is a route to a declared inference host
over plain http (`plain_http: true`): a higher class from the overlay or
`PAPAIA_MODEL_MAX_CLASS` is lowered with a report, never refused, as for the test backend,
and every render warns while such a route exists. An alias whose name has several deployments,
or that falls back to or is grouped onto other models, gets the lowest class of every
deployment it can reach.

The render writes the classes of the aliases into the route file
`$PAPAIA_CONFIG_DIR/ai/litellm/model-routes.json` (format, generation time, alias ->
class; no endpoint, no key), mode 0644, mounted read-only into the gateway. The file is
rewritten only when a class changes, and each alias whose class changed is one
`config_changed` row of `papaia.audit/1`. The platform catalog lists every alias with its
class, features, context and test flag in its `models` block (catalog_models).
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from functools import cache
from pathlib import Path

import yaml

from . import common, exposes, hosted_model

logger = logging.getLogger(__name__)

LITELLM_CONFIG = "ai/litellm/config.yaml"
ROUTES_FILE = "ai/litellm/model-routes.json"
FORMAT = "papaia.model-routes/1"
ROOT_VAR = "PAPAIA_MODEL_MAX_CLASS"
# Models the operator registered in LiteLLM's admin interface, as `name=class` pairs. The render
# does not see them, so the operator names their class here; without it the route file leaves
# them out and the class guard refuses every request to them.
DATABASE_VAR = "PAPAIA_MODEL_DATABASE_ROUTES"
# Neither the rules for hosts outside the stack nor papaia-egress were checked for such a
# model, so it receives no more than a hosted test backend.
DATABASE_CEILING = "internal"
CLASS_KEY = "papaia_max_class"
FEATURES_KEY = "papaia_features"
CONTEXT_KEY = "papaia_context"
# Set by the render on a model an add-on brings that names a variable as its key.
ADDON_KEY = "papaia_addon_model"
# Set on a model of the operator's model file (lib/model_file.py): DATABASE_VAR may name it
# too, and it then takes the lower of the two classes.
FILE_KEY = "papaia_model_file"
PROFILE = "litellm"
AGENTGATEWAY_PROFILE = "agentgateway"
DEFAULT_CLASS = "internal"
# A hosted test backend sees synthetic data only (M-04, docs/hosted-test-model.md).
TEST_BACKEND_CEILING = "internal"
# A route over plain http carries its requests unencrypted through the LAN (ADR 0031,
# amendment 3).
PLAIN_HTTP_CEILING = "internal"
# The speech engines of the profile voice (src/ai/voice), which run inside the stack: a route
# to one of them takes every class unless its entry names one, whatever
# PAPAIA_MODEL_MAX_CLASS says for the other routes, so dictated text and answers of the
# workplace reach them (ADR 0031, amendment 5).
LOCAL_SPEECH_ENGINES = frozenset({"http://speaches:8000/v1", "http://chatterbox:8004/v1"})
# The smallest context of a shipped model, for a route that names none.
DEFAULT_CONTEXT = 4096
MAX_CONTEXT = 16_777_216
# A model name of the gateway: any `model_name` of LiteLLM's model list, the shipped
# `papaia-<purpose>` aliases as well as names the operator adds (kit exposes.v1
# `models.needs[].alias`). No `*`: a wildcard route would reach any model of a provider.
# src/ai/litellm/papaia_hooks.py carries the same pattern.
ALIAS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
# Names LiteLLM reserves (its `SpecialModelNames`): they are not model names.
RESERVED_ALIASES = frozenset({"all-proxy-models", "all-team-models", "no-default-models"})
# The model names the catalog lists. A reader of kit 0.4.0 or older refuses the whole
# catalog when it meets a model name without the prefix, so the core lists only the
# prefixed names until every module of a suite reads the catalog with a kit that takes any
# model name. The route file, the class guard and the module needs take every name.
CATALOG_ALIAS_RE = re.compile(r"papaia-[a-z0-9-]{1,40}")
# The features of an alias the overlay names none for, by its purpose.
PURPOSE_FEATURES: dict[str, tuple[str, ...]] = {
    "papaia-chat": ("chat", "tools", "stream"),
    "papaia-structured": ("chat", "json_schema", "json_object", "stream"),
    "papaia-embed": ("embeddings",),
}
CHAT_ALIAS = "papaia-chat"
STRUCTURED_ALIAS = "papaia-structured"
# LiteLLM's `model_info.mode` of a reranking deployment (the `/rerank` route).
RERANK_MODE = "rerank"
# The values of `model_info.mode` that can hold a conversation; a deployment without one is
# a chat model.
CHAT_MODES = frozenset({"chat", "completion", "responses"})
# Where LiteLLM's configuration sends a request of one model to another.
_FALLBACK_SECTIONS = ("router_settings", "litellm_settings")
_FALLBACK_KEYS = ("fallbacks", "context_window_fallbacks", "content_policy_fallbacks")
_DEFAULT_FALLBACKS = "default_fallbacks"
_GROUP_ALIAS = "model_group_alias"
_SHIPPED_MODELS = Path("src") / "ai" / "localai" / "models"
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_FILE_FIELDS = frozenset({"format", "generated_at", "routes"})
MAX_FILE_BYTES = 256 * 1024
AUDIT_WRITER = "papaia-ctl"
AUDIT_OPERATION = "model_route.class"


class ModelRoutesError(ValueError):
    """A route class that cannot be rendered or read; nothing was written."""


# ── the scale ─────────────────────────────────────────────────────────────


@cache
def scale() -> tuple[str, ...]:
    """The data classes of the kit, lowest first."""
    schema = exposes.load_schema(exposes.SERVICES_SCHEMA)
    return tuple(schema["$defs"]["DataClass"]["enum"])


@cache
def features() -> tuple[str, ...]:
    """The model features the kit's `ModelAlias` names."""
    schema = exposes.load_schema(exposes.SERVICES_SCHEMA)
    return tuple(schema["$defs"]["ModelAlias"]["properties"]["features"]["items"]["enum"])


def rank(data_class: str) -> int:
    return scale().index(data_class)


def lowest(classes: Iterable[str]) -> str:
    return min(classes, key=rank)


def highest(classes: Iterable[str]) -> str:
    return max(classes, key=rank)


def shown(value: object) -> str:
    """A value for a message: its repr, cut short."""
    text = repr(value)
    return text if len(text) <= 48 else text[:45] + "..."


def is_model_name(value: object) -> bool:
    """Whether `value` can stand on a module key as a model: it has the form of ALIAS_RE
    and is none of RESERVED_ALIASES."""
    return (
        isinstance(value, str)
        and ALIAS_RE.fullmatch(value) is not None
        and value not in RESERVED_ALIASES
    )


def check_class(value: object, where: str) -> str:
    """`value` when it is exactly one class of the scale; otherwise ModelRoutesError."""
    if not isinstance(value, str) or value not in scale():
        raise ModelRoutesError(
            f"{where}: {shown(value)} is not a data class of the scale "
            f"({', '.join(scale())})"
        )
    return value


# ── render ─────────────────────────────────────────────────────────────────


def _entries(config: object) -> list[dict]:
    models = config.get("model_list") if isinstance(config, dict) else None
    if not isinstance(models, list):
        return []
    return [e for e in models if isinstance(e, dict) and isinstance(e.get("model_name"), str)]


def _info(entry: dict) -> dict:
    info = entry.get("model_info")
    if info is None:
        return {}
    if not isinstance(info, dict):
        raise ModelRoutesError(f"model '{entry['model_name']}': model_info must be a mapping")
    return info


def drop_layer_classes(config: object) -> list[str]:
    """Remove `model_info.papaia_max_class` from every entry of the layers below the overlay
    (call before the overlay is merged); returns one report per dropped value."""
    reports = []
    for entry in _entries(config):
        info = entry.get("model_info")
        if isinstance(info, dict) and CLASS_KEY in info:
            del info[CLASS_KEY]
            if not info:
                del entry["model_info"]
            reports.append(
                f"model '{entry['model_name']}': model_info.{CLASS_KEY} of a layer below the "
                f"overlay is ignored; only $PAPAIA_CONFIG_DIR/overlay/{LITELLM_CONFIG} sets "
                "the data class of a route"
            )
    return reports


def _names(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ModelRoutesError(f"{where} must be a list of model names")
    return value


def _matched(key: str, names: set[str]) -> set[str]:
    """The model names the key of a fallback rule applies to, as LiteLLM reads it: the name
    itself, every name for the generic `*`, and a name that differs from the key by a
    provider prefix only (`hosted_vllm/x` and `x`). Read wider than LiteLLM does (any prefix, and
    `*` also for a name with a rule of its own): a class is then lowered once too often,
    never once too seldom."""
    if key == "*":
        return set(names)
    return {key} | {n for n in names if n.endswith(f"/{key}") or key.endswith(f"/{n}")}


def _serves(pattern: str, name: str) -> bool:
    """Whether the wildcard route `pattern` matches the model name `name`."""
    return "*" in pattern and re.fullmatch(
        ".*".join(map(re.escape, pattern.split("*"))), name
    ) is not None


def _edges(config: dict, names: set[str], declared: Iterable[str] = ()) -> dict[str, set[str]]:
    """Model name -> the model names a request to it may end at besides itself. A model of
    `declared` (DATABASE_VAR) that LiteLLM does not hold is served by a wildcard entry that
    matches its name."""
    edges: dict[str, set[str]] = {name: set() for name in names}
    for name in declared:
        edges[name].update(p for p in names if _serves(p, name))
    for section in _FALLBACK_SECTIONS:
        part = config.get(section)
        if part is None:
            continue
        if not isinstance(part, dict):
            raise ModelRoutesError(f"{section} must be a mapping")
        for key in _FALLBACK_KEYS:
            rules = part.get(key)
            if rules is None:
                continue
            where = f"{section}.{key}"
            if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
                raise ModelRoutesError(f"{where} must be a list of {{model: [fallbacks]}}")
            for rule in rules:
                for rule_key, targets in rule.items():
                    found = _names(targets, f"{where}[{rule_key}]")
                    for source in _matched(str(rule_key), names):
                        edges.setdefault(source, set()).update(found)
        if part.get(_DEFAULT_FALLBACKS) is not None:
            targets = _names(part[_DEFAULT_FALLBACKS], f"{section}.{_DEFAULT_FALLBACKS}")
            for name in names:
                edges[name].update(targets)
        groups = part.get(_GROUP_ALIAS)
        if groups is not None:
            if not isinstance(groups, dict):
                raise ModelRoutesError(f"{section}.{_GROUP_ALIAS} must be a mapping")
            for source, target in groups.items():
                if isinstance(target, dict):
                    target = target.get("model")
                if not isinstance(target, str):
                    raise ModelRoutesError(f"{section}.{_GROUP_ALIAS}[{source}] names no model")
                edges.setdefault(str(source), set()).add(target)
    return edges


def targets(config: dict, names: set[str]) -> set[str]:
    """Every model name the routing settings send requests to, held by `names` or not."""
    return set().union(*_edges(config, names).values())


def group_aliases(config: object) -> set[str]:
    """Every name a `model_group_alias` of the routing settings sends to another model."""
    found: set[str] = set()
    for section in _FALLBACK_SECTIONS:
        part = config.get(section) if isinstance(config, dict) else None
        aliases = part.get(_GROUP_ALIAS) if isinstance(part, dict) else None
        if isinstance(aliases, dict):
            found.update(aliases)
    return found


def served_by(config: dict, name: str) -> str:
    """The model name whose deployments take a request for `name` first: `model_group_alias`
    may map it onto another. Call after `reach`, which refuses settings of another shape."""
    for section in _FALLBACK_SECTIONS:
        target = ((config.get(section) or {}).get(_GROUP_ALIAS) or {}).get(name)
        if isinstance(target, dict):
            target = target.get("model")
        if target:
            return target
    return name


def reach(
    config: dict, names: set[str], declared: Iterable[str] = ()
) -> dict[str, set[str]]:
    """Every model name of `names` a request to each name of `names` can end at."""
    edges = _edges(config, names, declared)
    found: dict[str, set[str]] = {}
    for start in names:
        seen = {start}
        todo = [start]
        while todo:
            for nxt in edges.get(todo.pop(), ()):
                if nxt not in seen:
                    seen.add(nxt)
                    todo.append(nxt)
        found[start] = seen & names
    return found


def _effective(
    config: dict, own: dict[str, list[str]], declared: dict[str, str]
) -> dict[str, str]:
    """Model name -> the lowest class of every model a request to it can end at, for the
    models of the configuration (`own`: their classes) and the `declared` ones of LiteLLM's
    database. A fallback or group counts both ways between the two."""
    classes = {name: list(values) for name, values in own.items()}
    for name, value in declared.items():
        classes.setdefault(name, []).append(value)
    reached = reach(config, set(classes), [name for name in declared if name not in own])
    return {
        name: lowest(c for target in reached[name] for c in classes[target]) for name in classes
    }


def _check_features(value: object, where: str) -> list[str]:
    allowed = features()
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(f, str) and f in allowed for f in value)
        or len(set(value)) != len(value)
    ):
        raise ModelRoutesError(
            f"{where}: {shown(value)} must list distinct features of {', '.join(allowed)}"
        )
    return list(value)


def _check_context(value: object, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (
        1024 <= value <= MAX_CONTEXT
    ):
        raise ModelRoutesError(
            f"{where}: {shown(value)} must be an integer from 1024 to {MAX_CONTEXT}"
        )
    return value


def apply(config: dict, env: dict[str, str]) -> tuple[dict, list[str]]:
    """The rendered configuration with `model_info.papaia_max_class` on every model entry;
    returns it and the reports for the operator. Runs after the aliases are added and the
    hosted routes are marked (model_gateway.apply, hosted_model.guard)."""
    if ROOT_VAR in env:
        default = check_class(env[ROOT_VAR], f"{ROOT_VAR} in $PAPAIA_CONFIG_DIR/.env")
    else:
        default = DEFAULT_CLASS
    reports: list[str] = []
    entries = _entries(config)
    own: dict[str, list[str]] = {}
    for entry in entries:
        name = entry["model_name"]
        info = _info(entry)
        where = f"model '{name}': model_info"
        params = entry.get("litellm_params")
        if CLASS_KEY in info:
            value = check_class(info[CLASS_KEY], f"{where}.{CLASS_KEY}")
        elif isinstance(params, dict) and params.get("api_base") in LOCAL_SPEECH_ENGINES:
            value = scale()[-1]
        else:
            value = default
        if FEATURES_KEY in info:
            _check_features(info[FEATURES_KEY], f"{where}.{FEATURES_KEY}")
        if CONTEXT_KEY in info:
            _check_context(info[CONTEXT_KEY], f"{where}.{CONTEXT_KEY}")
        if info.get(hosted_model.MARK) is True and rank(value) > rank(TEST_BACKEND_CEILING):
            reports.append(
                f"model '{name}': a hosted test model receives at most "
                f"'{TEST_BACKEND_CEILING}' (synthetic data only), not '{value}'"
            )
            value = TEST_BACKEND_CEILING
        if info.get(hosted_model.PLAIN_HTTP) is True:
            reports.append(plain_http_warning(name, value))
            value = lowest((value, PLAIN_HTTP_CEILING))
        own.setdefault(name, []).append(value)
    # Refused before anything is written.
    declared = database_routes(env, set(own) - _filed(config))
    if declared and database_unread(env):
        unlisted = sorted(set(declared) - set(own))
        if unlisted:
            reports.append(
                f"{DATABASE_VAR}: agentgateway does not read the models of LiteLLM's database, "
                f"so no route is listed for {', '.join(unlisted)} "
                "(docs/model-gateway.md#without-litellm)")
        declared = {}
    if not own:
        return config, reports
    if not isinstance(config, dict):
        raise ModelRoutesError("the configuration must be a mapping")
    final = _effective(config, own, declared)
    for entry in entries:
        info = entry.get("model_info")
        entry["model_info"] = {**(info or {}), CLASS_KEY: final[entry["model_name"]]}
    return config, reports


def _filed(config: object) -> set[str]:
    """The model names of a rendered configuration that the operator's model file brings."""
    return {e["model_name"] for e in _entries(config) if _info(e).get(FILE_KEY) is True}


def database_routes(env: dict[str, str], rendered: Iterable[str]) -> dict[str, str]:
    """Model name -> class of DATABASE_VAR. ModelRoutesError for a pair that is not
    `name=class`, a class above DATABASE_CEILING, a name twice, a name of the shipped aliases
    (`papaia-`) and one of the `rendered` configuration, whose class the overlay sets."""
    where = f"{DATABASE_VAR} in $PAPAIA_CONFIG_DIR/.env"
    listed = frozenset(rendered)
    found: dict[str, str] = {}
    for pair in (part.strip() for part in env.get(DATABASE_VAR, "").split(",")):
        if not pair:
            continue
        name, separator, value = (part.strip() for part in pair.partition("="))
        if not separator or not is_model_name(name):
            raise ModelRoutesError(f"{where}: {shown(pair)} is not '<model name>=<class>'")
        if name in found:
            raise ModelRoutesError(f"{where} names {shown(name)} twice")
        if name.startswith("papaia-") or name in listed:
            raise ModelRoutesError(
                f"{where}: {shown(name)} is a name of the rendered configuration or of the "
                f"shipped aliases; its class belongs in $PAPAIA_CONFIG_DIR/overlay/"
                f"{LITELLM_CONFIG} (model_info.{CLASS_KEY})"
            )
        check_class(value, f"{where}: {name}")
        if rank(value) > rank(DATABASE_CEILING):
            raise ModelRoutesError(
                f"{where}: {name} receives at most '{DATABASE_CEILING}', not '{value}': the "
                "render cannot check where a model of LiteLLM's database runs. Add it to the "
                "overlay for a higher class"
            )
        found[name] = value
    return found


def all_routes(config: object, env: dict[str, str]) -> dict[str, str]:
    """Model name -> class of a rendered configuration and of the models of LiteLLM's database
    the root `env` declares, sorted. A declared model receives no more than the routes of the
    configuration it can end at (fallbacks, groups, a wildcard entry matching its name)."""
    routes = routes_of(config)
    declared = database_routes(env, set(routes) - _filed(config))
    if not declared or database_unread(env):
        return routes
    own: dict[str, list[str]] = {}
    for entry in _entries(config):
        name = entry["model_name"]
        own.setdefault(name, []).append(
            check_class(_info(entry).get(CLASS_KEY), f"model '{name}': model_info.{CLASS_KEY}")
        )
    final = _effective(config, own, declared)
    return dict(sorted({**routes, **{name: final[name] for name in declared}}.items()))


def gateway_routes(config_dir: Path, config: object) -> dict[str, str]:
    """Every route of the route file (all_routes with the root `.env` of the installation)."""
    return all_routes(config, common.parse_env_file(Path(config_dir) / ".env"))


def plain_http_warning(name: str, value: str | None = None) -> str:
    """The warning for a route to a declared inference host over plain http; `value` is
    the class the route would have had, named when the cap lowered it."""
    text = (
        f"model '{name}': its route goes to a declared inference host over plain http; its"
        f" traffic crosses the LAN unencrypted and it receives at most '{PLAIN_HTTP_CEILING}'"
    )
    if value is not None and rank(value) > rank(PLAIN_HTTP_CEILING):
        text += f", not '{value}'"
    return text + " (docs/model-gateway.md#an-inference-host-of-your-own)"


def database_unread(env: dict[str, str]) -> bool:
    """Whether the installation runs agentgateway without LiteLLM: nothing then reads the
    models of LiteLLM's database, so DATABASE_VAR names no route."""
    profiles = set(common.cluster_profiles(env))
    return AGENTGATEWAY_PROFILE in profiles and PROFILE not in profiles


def routes_of(config: object) -> dict[str, str]:
    """Model name -> class of a rendered configuration, sorted; every entry with a model
    name must carry a class of the scale (the lowest counts when a name has several
    entries)."""
    found: dict[str, list[str]] = {}
    for entry in _entries(config):
        name = entry["model_name"]
        if not ALIAS_RE.fullmatch(name):
            continue
        value = _info(entry).get(CLASS_KEY)
        found.setdefault(name, []).append(
            check_class(value, f"model '{name}': model_info.{CLASS_KEY}")
        )
    return {name: lowest(found[name]) for name in sorted(found)}


def load_rendered(config_dir: Path) -> dict:
    """LiteLLM's rendered configuration; ModelRoutesError when it cannot be read."""
    path = Path(config_dir) / LITELLM_CONFIG
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ModelRoutesError(f"$PAPAIA_CONFIG_DIR/{LITELLM_CONFIG} is missing") from None
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ModelRoutesError(
            f"$PAPAIA_CONFIG_DIR/{LITELLM_CONFIG} cannot be read: {exc.__class__.__name__}"
        ) from None
    if not isinstance(config, dict):
        raise ModelRoutesError(f"$PAPAIA_CONFIG_DIR/{LITELLM_CONFIG} is not a mapping")
    return config


def _active(config_dir: Path) -> set[str]:
    return set(common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env")))


def gateway_on(config_dir: Path) -> bool:
    """Whether the installation runs a model gateway: the routes, their classes and the
    module keys then exist."""
    return bool(_active(config_dir) & {PROFILE, AGENTGATEWAY_PROFILE})


def litellm_on(config_dir: Path) -> bool:
    return PROFILE in _active(config_dir)


def issues_own_keys(config_dir: Path) -> bool:
    """Whether papaia-ctl makes the module keys itself: agentgateway runs without LiteLLM.
    While LiteLLM runs it makes them, and agentgateway takes the same ones."""
    active = _active(config_dir)
    return AGENTGATEWAY_PROFILE in active and PROFILE not in active


# ── route file ─────────────────────────────────────────────────────────────


def read_route_file(config_dir: Path) -> dict[str, str]:
    """The routes of the route file; ModelRoutesError when it is missing or malformed."""
    path = Path(config_dir) / ROUTES_FILE
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        raise ModelRoutesError(f"the route file $PAPAIA_CONFIG_DIR/{ROUTES_FILE} is missing"
                               ) from None
    except OSError as exc:
        raise ModelRoutesError(f"the route file cannot be read: {exc.strerror}") from None
    where = f"$PAPAIA_CONFIG_DIR/{ROUTES_FILE}"
    if len(data) > MAX_FILE_BYTES:
        raise ModelRoutesError(f"{where} is larger than {MAX_FILE_BYTES} bytes")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ModelRoutesError(f"{where} is not JSON") from None
    if not isinstance(doc, dict) or set(doc) != _FILE_FIELDS:
        raise ModelRoutesError(f"{where} must hold exactly {', '.join(sorted(_FILE_FIELDS))}")
    if doc["format"] != FORMAT:
        raise ModelRoutesError(f"{where}: format {shown(doc['format'])} is not {FORMAT}")
    if not isinstance(doc["generated_at"], str) or not _STAMP.fullmatch(doc["generated_at"]):
        raise ModelRoutesError(f"{where}: generated_at is not a UTC time")
    routes = doc["routes"]
    if not isinstance(routes, dict):
        raise ModelRoutesError(f"{where}: routes must be a mapping")
    for alias, value in routes.items():
        if not ALIAS_RE.fullmatch(alias):
            raise ModelRoutesError(f"{where}: {shown(alias)} is not a model name")
        check_class(value, f"{where}: routes[{alias}]")
    return dict(routes)


def _stamp(now: datetime | None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write(path: Path, data: bytes) -> None:
    """Beside the file, mode 0644 (the gateway reads it under its own uid), then renamed
    into place, so a reader sees the old or the new file, never a part."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o644)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _audit_log(config_dir: Path):
    from . import realm_sync as rs  # it imports the render path

    try:
        return rs.AuditLog(rs.audit_path(config_dir), rs.new_correlation_id(),
                           writer=AUDIT_WRITER)
    except (rs.RealmSyncError, OSError) as exc:
        raise ModelRoutesError(f"the audit outbox cannot be written: {exc}") from None


def audit_fields(alias: str, data_class: str, result: str = "allowed",
                 error_code: str | None = None) -> dict:
    """The fields of one `config_changed` row for a changed route class (ADR 0031, row 2)."""
    return {
        "role": None,
        "sub": None,
        "identity_kind": None,
        "catalog_id": None,
        "operation": AUDIT_OPERATION,
        "effect": "write",
        "object_ref": {"type": "model_alias", "id": alias},
        "data_class": data_class,
        "result": result,
        "error_code": error_code,
        "detail": None,
        "event": "config_changed",
    }


def render(config_dir: Path, now: datetime | None = None) -> list[str]:
    """Write the route file from the rendered configuration while the gateway profile is
    on; returns the aliases whose class changed (one audit row each). The file is left as
    it is when no class changed."""
    config_dir = Path(config_dir)
    if not gateway_on(config_dir):
        return []
    routes = gateway_routes(config_dir, load_rendered(config_dir))
    path = config_dir / ROUTES_FILE
    try:
        before: dict[str, str] | None = read_route_file(config_dir)
    except ModelRoutesError:
        before = None
    if before == routes:
        return []
    changed = sorted(a for a, c in routes.items() if (before or {}).get(a) != c)
    doc = {"format": FORMAT, "generated_at": _stamp(now), "routes": routes}
    data = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    with _audit_log(config_dir) as audit:
        try:
            _write(path, data)
        except OSError:
            for alias in changed:
                audit.append(audit_fields(alias, routes[alias], "error", "io"))
            raise
        for alias in changed:
            audit.append(audit_fields(alias, routes[alias]))
    return changed


# ── catalog ────────────────────────────────────────────────────────────────


@cache
def _shipped_contexts(models_dir: Path) -> dict[str, int]:
    """name -> context_size of the LocalAI model descriptions the repository ships."""
    found: dict[str, int] = {}
    if not models_dir.is_dir():
        return found
    for path in sorted(models_dir.glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            continue
        if not isinstance(doc, dict):
            continue
        name, size = doc.get("name"), doc.get("context_size")
        if isinstance(name, str) and isinstance(size, int) and not isinstance(size, bool):
            if 1024 <= size <= MAX_CONTEXT:
                found[name] = size
    return found


def _same_model(config: object, first: str, second: str) -> bool:
    """Whether both names lead to the same deployments with the same parameters."""
    def deployments(name: str) -> list[str]:
        return sorted(
            json.dumps(entry.get("litellm_params"), sort_keys=True, default=str)
            for entry in _entries(config) if entry["model_name"] == name
        )

    behind = deployments(first)
    return bool(behind) and behind == deployments(second)


def _entry_features(alias: str, info: dict) -> list[str]:
    if info.get("mode") == RERANK_MODE:
        return []  # no feature of the kit's ModelAlias; the catalog does not list it
    if FEATURES_KEY in info:
        return _check_features(info[FEATURES_KEY], f"model '{alias}': model_info.{FEATURES_KEY}")
    if alias in PURPOSE_FEATURES:
        return list(PURPOSE_FEATURES[alias])
    return ["embeddings"] if info.get("mode") == "embedding" else ["chat"]


def _entry_context(alias: str, entry: dict, info: dict, shipped: dict[str, int]) -> int:
    if CONTEXT_KEY in info:
        return _check_context(info[CONTEXT_KEY], f"model '{alias}': model_info.{CONTEXT_KEY}")
    params = entry.get("litellm_params")
    model = params.get("model") if isinstance(params, dict) else None
    if isinstance(model, str) and "/" in model:
        # `<provider>/<name>`: the name LocalAI serves the shipped model under.
        return shipped.get(model.split("/", 1)[1], DEFAULT_CONTEXT)
    return DEFAULT_CONTEXT


def rerank_aliases(config: object) -> list[str]:
    """The model names of a rendered configuration that rerank, sorted: a name with at least
    one deployment of LiteLLM's `model_info.mode: rerank` (a LocalAI model with
    `reranking: true`, `papaia-rerank`, or an entry of the overlay)."""
    found: set[str] = set()
    for entry in _entries(config):
        name = entry["model_name"]
        if is_model_name(name) and _info(entry).get("mode") == RERANK_MODE:
            found.add(name)
    return sorted(found)


def embedding_aliases(config: object) -> list[str]:
    """The model names of a rendered configuration that serve embeddings, sorted: a name with
    at least one deployment whose features name `embeddings` (`papaia-embed`, a LocalAI
    model with `embeddings: true`, an entry with `model_info.mode: embedding` or with
    `model_info.papaia_features` naming it). ModelRoutesError for malformed features."""
    found: set[str] = set()
    for entry in _entries(config):
        name = entry["model_name"]
        if is_model_name(name) and "embeddings" in _entry_features(name, _info(entry)):
            found.add(name)
    return sorted(found)


def chat_aliases(config: object) -> list[str]:
    """The model names of a rendered configuration a module can offer for conversations,
    sorted: names the catalog lists (CATALOG_ALIAS_RE, so their class is known in advance)
    of which every deployment serves `chat`, in a mode of CHAT_MODES, and is listed
    (`discoverable` not false)."""
    found: dict[str, bool] = {}
    for entry in _entries(config):
        name = entry["model_name"]
        info = _info(entry)
        chats = (
            str(info.get("mode") or "chat") in CHAT_MODES
            and info.get("discoverable") is not False
            and "chat" in _entry_features(name, info)
        )
        found[name] = found.get(name, True) and chats
    return sorted(n for n, ok in found.items() if ok and CATALOG_ALIAS_RE.fullmatch(n))


def catalog_models(config_dir: Path, repo_root: Path) -> list[dict]:
    """The `models` block of the platform catalog: one kit `ModelAlias` per model name of
    the rendered configuration the catalog lists (CATALOG_ALIAS_RE), sorted by name; empty
    without the gateway profile or before the first render. A name with several deployments
    shows what all of them offer: the common features, the smallest context and the lowest
    class."""
    config_dir = Path(config_dir)
    if not gateway_on(config_dir) or not (config_dir / LITELLM_CONFIG).is_file():
        return []
    config = load_rendered(config_dir)
    classes = routes_of(config)
    shipped = _shipped_contexts((Path(repo_root) / _SHIPPED_MODELS).resolve())
    grouped: dict[str, list[dict]] = {}
    for entry in _entries(config):
        # A reranker has no feature of the kit's ModelAlias: no module finds it in the
        # catalog; the search server reaches it by the alias papaia-ctl hands it.
        if _info(entry).get("mode") == RERANK_MODE:
            continue
        if CATALOG_ALIAS_RE.fullmatch(entry["model_name"]):
            grouped.setdefault(entry["model_name"], []).append(entry)
    models = []
    for alias in sorted(grouped):
        feature_sets = []
        contexts = []
        test_backend = False
        for entry in grouped[alias]:
            info = _info(entry)
            feature_sets.append(_entry_features(alias, info))
            contexts.append(_entry_context(alias, entry, info, shipped))
            test_backend = test_backend or info.get(hosted_model.MARK) is True
        common_features = [f for f in feature_sets[0] if all(f in s for s in feature_sets)]
        if alias == CHAT_ALIAS and not any(
            FEATURES_KEY in _info(e) for e in grouped[alias] + grouped.get(STRUCTURED_ALIAS, [])
        ) and _same_model(config, CHAT_ALIAS, STRUCTURED_ALIAS):
            # One model behind both: what the second alias declares holds for the first, so a
            # module needs papaia-chat alone.
            common_features += [
                f for f in PURPOSE_FEATURES[STRUCTURED_ALIAS] if f not in common_features
            ]
        models.append({
            "alias": alias,
            "features": common_features,
            "context": min(contexts),
            "max_class": classes[alias],
            "test_backend": test_backend,
        })
    return models


# ── start rule ─────────────────────────────────────────────────────────────


def above_route(need_classes: dict[str, str], aliases: Iterable[str],
                routes: dict[str, str]) -> tuple[list[dict], list[str], list[str]]:
    """What a module's needs say about the routes: the needs above their route
    ({alias, need_class, route_class}), the aliases it needs without a route, and the
    aliases it needs without a declared class (judged as the highest class)."""
    above = []
    missing = []
    undeclared = []
    for alias in sorted(set(aliases)):
        route = routes.get(alias)
        if route is None:
            missing.append(alias)
            continue
        need = need_classes.get(alias)
        if need is None:
            undeclared.append(alias)
        elif rank(need) > rank(route):
            above.append({"alias": alias, "need_class": need, "route_class": route})
    return above, missing, undeclared

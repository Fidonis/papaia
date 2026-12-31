"""The operator's models as papaia-manager reads and changes them (docs/model-gateway.md,
"Change the models in the browser"): `model-config-show`, `-check`, `-apply`, `-approve`,
`-reject` and `-revert`.

A change is a JSON document (`papaia.model-change/1`). It is applied to a private copy of the
files the render reads, and LiteLLM's configuration is rendered from that copy, so what
`check` accepts is what `papaia-ctl start` accepts. `apply` then writes models.yaml, the
default models and declared endpoints of the root `.env` and, from the variable
PAPAIA_MODEL_PROVIDER_KEY, a provider key into ai/litellm/.env. A stored key is only used
for the address it serves already; another address needs the key again. While
`approvals.four_eyes` is on, `apply` records the change and a second person approves it.
`revert` brings back what the last applied change replaced.

No answer, message or audit row holds a key.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import (
    agentgateway,
    common,
    config_owner,
    deployment,
    egress,
    gateway_address,
    hosted_model,
    model_file,
    model_gateway,
    model_prices,
    model_routes,
    render_core,
    subnet_pool,
)
from . import realm_sync as rs

SHOW_FORMAT = "papaia.model-config/1"
CHANGE_FORMAT = "papaia.model-change/1"
RESULT_FORMAT = "papaia.model-change-result/1"
# The new provider key of a change, in the environment of the command only.
KEY_ENV = "PAPAIA_MODEL_PROVIDER_KEY"
STATE = "state/model-gateway"
LOCK_FILE = f"{STATE}/model-config.lock"
PENDING_FILE = f"{STATE}/pending-change.json"
LAST_FILE = f"{STATE}/last-change.json"
MAX_REQUEST_BYTES = 64 * 1024
MAX_KEY = 4096
WRITER = "papaia-ctl/model-config"
# The person a command acts for, in the form of a subject of papaia.audit/1.
PERSON_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:@|+-]{0,127}\Z")
DEFAULTS = {
    "chat": model_gateway.DEFAULT_MODEL_VAR,
    "structured": model_gateway.DEFAULT_STRUCTURED_VAR,
    "embedding": model_gateway.DEFAULT_EMBED_VAR,
    "rerank": model_gateway.DEFAULT_RERANK_VAR,
}
# The type a default has to be of.
_DEFAULT_TYPES = {"chat": "chat", "structured": "chat", "embedding": "embedding",
                  "rerank": "rerank"}
_TYPE_OF_MODE = {mode: kind for kind, mode in model_file.TYPES.items() if mode}
# The order of the fields of an entry that is written.
_ORDER = ("name", "url", "model", "key", "type", "class", "context", "features", "price")
_REQUEST_FIELDS = frozenset(
    {"format", "revision", "set", "remove", "defaults", "trust", "provider_key_for"})
_PORTS = {"http": 80, "https": 443}
_HEADER = "# Models of your own (docs/model-gateway.md, \"Models and keys of your own\").\n"


class UsageError(Exception):
    """The command cannot be run as it was called (exit 2)."""


class Refused(Exception):
    """A change that is not made (exit 3); nothing was written."""

    def __init__(self, errors: list[dict]):
        super().__init__(errors[0]["message"])
        self.errors = errors


def _error(code: str, message: str, entry: str | None = None, field_: str | None = None,
           **extra: str) -> dict:
    return {"code": code, "entry": entry, "field": field_, "message": message, **extra}


def _refuse(code: str, message: str, **more) -> Refused:
    return Refused([_error(code, message, **more)])


@dataclass
class Plan:
    """What a change would write."""

    changes: list[dict] = field(default_factory=list)
    models_text: str | None = None  # None: models.yaml stays
    env: dict[str, str] = field(default_factory=dict)  # root .env
    keys: dict[str, str] = field(default_factory=dict)  # ai/litellm/.env
    key_models: list[str] = field(default_factory=list)
    defaults_changed: list[str] = field(default_factory=list)
    trust_added: list[str] = field(default_factory=list)
    reindex: bool = False
    comments_lost: list[str] = field(default_factory=list)
    warnings: list[dict] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return self.models_text is None and not self.env and not self.keys


# ── reading ────────────────────────────────────────────────────────────────


def _root_env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(config_dir / ".env")


def _models_bytes(config_dir: Path) -> bytes | None:
    try:
        return (config_dir / model_file.MODELS_FILE).read_bytes()
    except FileNotFoundError:
        return None


def _items(config_dir: Path) -> list[dict]:
    try:
        model_file.models(config_dir)  # checks every entry
        return model_file.raw_models(config_dir)
    except model_file.ModelFileError as exc:
        raise _refuse("render_refused", str(exc)) from None


def _digest(data: bytes | None) -> str | None:
    return None if data is None else hashlib.sha256(data).hexdigest()


def revision(config_dir: Path) -> str:
    """The state a change is made against: models.yaml and the settings `apply` writes."""
    env = _root_env(config_dir)
    state = {"models": _digest(_models_bytes(config_dir)),
             "env": {v: env.get(v, "") for v in (*DEFAULTS.values(), hosted_model.TRUSTED_VAR)}}
    return "sha256:" + hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


def _effective(config_dir: Path, repo_root: Path) -> dict:
    """LiteLLM's configuration as the next render would write it from these files."""
    try:
        text = render_core._effective_text(
            render_core.LITELLM_CONFIG, repo_root, config_dir,
            render_core._active_layers(config_dir), quiet=True)
        config = yaml.safe_load(text or "") or {}
    except (render_core.RenderError, hosted_model.HostedModelError, yaml.YAMLError,
            OSError) as exc:
        raise _refuse("render_refused", str(exc)) from None
    if not isinstance(config, dict):
        raise _refuse("render_refused", "the model configuration cannot be rendered")
    return config


def _entries(config: Mapping) -> list[dict]:
    return [e for e in config.get("model_list") or []
            if isinstance(e, dict) and isinstance(e.get("litellm_params"), dict)]


def _named(entries: list[dict]) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for entry in entries:
        name = entry.get("model_name")
        if isinstance(name, str):
            found.setdefault(name, entry)
    return found


def _fragment_names(path: Path) -> set[str]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return {e["model_name"] for e in data.get("model_list") or []
                if isinstance(e, dict) and isinstance(e.get("model_name"), str)}
    except (OSError, UnicodeDecodeError, yaml.YAMLError, AttributeError, TypeError):
        return set()


def _other_layers(config_dir: Path, repo_root: Path) -> tuple[set[str], set[str]]:
    """The names the operator's LiteLLM overlay and the add-ons define."""
    overlay = _fragment_names(config_dir / "overlay" / render_core.LITELLM_CONFIG)
    addons: set[str] = set()
    for addon in deployment.active_addons(deployment.load(config_dir)):
        addons |= _fragment_names(
            repo_root / addon["path"] / "integration" / render_core.LITELLM_CONFIG)
    return overlay, addons


def _kind(info: Mapping) -> str:
    return _TYPE_OF_MODE.get(info.get("mode"), "chat")


def _variable(value: object) -> str | None:
    if isinstance(value, str) and value.startswith("os.environ/"):
        return value.removeprefix("os.environ/")
    return None


def _key_values(config_dir: Path) -> dict[str, str]:
    found = agentgateway.provider_variables(config_dir)
    found.update(common.parse_env_file(config_dir / hosted_model.KEY_FILE))
    return {k: v for k, v in found.items() if v and not v.startswith("GENERATE_")}


def _shown_number(value: object) -> object:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _shown_entry(name: str, entry: dict, origin: str, item: dict | None,
                 config_dir: Path, names: frozenset[str], values: Mapping[str, str]) -> dict:
    params = entry["litellm_params"]
    info = entry.get("model_info") if isinstance(entry.get("model_info"), dict) else {}
    effective = info.get(model_routes.CLASS_KEY)
    if item is not None:
        variable = item.get("key")
        price = model_prices.shown(model_prices.parse(item.get("price")))
        shown = {"url": item.get("url"), "model": item.get("model", name),
                 "type": item.get("type", "chat"), "class": item.get("class"),
                 "context": item.get("context"), "features": item.get("features")}
    else:
        variable = _variable(params.get("api_key"))
        price = model_prices.of_entry(entry)
        upstream = str(params.get("model") or "")
        head, _, tail = upstream.partition("/")
        base = params.get("api_base")
        shown = {"url": base if isinstance(base, str) else None,
                 "model": tail if tail and head in hosted_model.LOCAL_PROVIDERS else upstream,
                 "type": _kind(info), "class": effective,
                 "context": _shown_number(info.get(model_routes.CONTEXT_KEY)),
                 "features": info.get(model_routes.FEATURES_KEY)}
    return {
        "name": name, "origin": origin, "editable": origin == "operator", **shown,
        "effective_class": effective,
        "key": {"variable": variable, "set": variable in values} if variable else None,
        "local": hosted_model.is_local(entry, config_dir, _root_env(config_dir), names),
        "price": price or None,
    }


def _pending(config_dir: Path) -> dict | None:
    try:
        data = json.loads((config_dir / PENDING_FILE).read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise _refuse("render_refused",
                      f"{PENDING_FILE} cannot be read ({type(exc).__name__})") from None
    return data


def _proposed(item: dict, old: dict) -> dict:
    """An entry of a waiting request as the request names it, so that the second person sees
    what is to be applied: never its `key`, and the price as `show` writes one. `old` is the
    entry it replaces; `key_removed` says that its key goes, which leaving `key` out does
    not."""
    shown = {k: item[k] for k in _ORDER if k != "key" and item.get(k) is not None}
    if "price" in shown:
        shown["price"] = model_prices.shown(model_prices.parse(shown["price"], written=True))
    if "key" in item and item["key"] is None and old.get("key") is not None:
        shown["key_removed"] = True
    return shown


def _pending_shown(pending: dict | None, items: dict[str, dict]) -> dict | None:
    if pending is None:
        return None
    shown = {k: pending.get(k) for k in
             ("id", "requested_by", "requested_at", "changes", "defaults", "trust", "new_key")}
    shown["set"] = [_proposed(item, items.get(item.get("name"), {}))
                    for item in (pending.get("request") or {}).get("set", [])]
    return shown


def show(config_dir: Path, repo_root: Path) -> dict:
    env = _root_env(config_dir)
    items = {i["name"]: i for i in _items(config_dir)}
    config = _effective(config_dir, repo_root)
    overlay, addons = _other_layers(config_dir, repo_root)
    names = hosted_model.stack_names(
        repo_root, config_dir, render_core._active_layers(config_dir))
    values = _key_values(config_dir)
    models = []
    for name, entry in _named(_entries(config)).items():
        if name.startswith(model_file.ALIAS_PREFIX):
            continue
        origin = ("operator" if name in items else "overlay" if name in overlay
                  else "addon" if name in addons else "papaia")
        models.append(_shown_entry(
            name, entry, origin, items.get(name), config_dir, names, values))
    try:
        currency = model_prices.currency(config_dir)
    except model_prices.PriceError as exc:
        raise _refuse("render_refused", str(exc)) from None
    raw = _models_bytes(config_dir)
    return {
        "format": SHOW_FORMAT,
        "gateway": gateway_address.active(env),
        "revision": revision(config_dir),
        "four_eyes": not rs.self_approval_allowed(config_dir),
        "currency": currency,
        "types": list(model_file.TYPES),
        "classes": list(model_routes.scale()),
        "features": list(model_routes.features()),
        "defaults": {key: env.get(var, "").strip() for key, var in DEFAULTS.items()},
        "trusted_endpoints": env.get(hosted_model.TRUSTED_VAR, "").replace(",", " ").split(),
        "has_comments": raw is not None and _has_comment(raw.decode("utf-8", "replace")),
        "models": sorted(models, key=lambda m: m["name"]),
        "pending": _pending_shown(_pending(config_dir), items),
    }


# ── the request ────────────────────────────────────────────────────────────


def load_request(path: Path) -> dict:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise UsageError("the request file is larger than 64 KiB")
        # Decimals keep what the person typed: no binary rounding of a price.
        data = json.loads(raw.decode("utf-8"), parse_float=Decimal)
    except OSError as exc:
        raise UsageError(f"the request file cannot be read ({type(exc).__name__})") from None
    except ValueError:
        raise UsageError("the request file holds no JSON") from None
    return checked_request(data)


def checked_request(data: object) -> dict:
    """The request with every member in its type; Refused otherwise."""
    def bad(member: str, message: str) -> Refused:
        return _refuse("bad_request", message, field_=member)

    if not isinstance(data, dict) or data.get("format") != CHANGE_FORMAT:
        raise bad("format", f"the request is no {CHANGE_FORMAT} document")
    unknown = sorted(str(k) for k in set(data) - _REQUEST_FIELDS)
    if unknown:
        raise bad(unknown[0], f"unknown member {unknown[0]}")
    if not isinstance(data.get("revision"), str):
        raise bad("revision", "revision is missing")
    for member, kind, what in (("set", list, "a list"), ("remove", list, "a list"),
                               ("trust", list, "a list"), ("defaults", dict, "an object"),
                               ("provider_key_for", str, "a model name")):
        if member in data and not isinstance(data[member], kind):
            raise bad(member, f"{member} must be {what}")
    for member in ("remove", "trust"):
        if not all(isinstance(v, str) for v in data.get(member, [])):
            raise bad(member, f"{member} must hold texts")
    defaults = data.get("defaults", {})
    if set(defaults) - set(DEFAULTS) or not all(isinstance(v, str) for v in defaults.values()):
        raise bad("defaults", f"defaults takes {', '.join(DEFAULTS)}, each a model name or \"\"")
    if not all(isinstance(e, dict) for e in data.get("set", [])):
        raise bad("set", "set must hold objects")
    names = [str(e.get("name")) for e in data.get("set", [])]
    repeated = sorted({n for n in names if names.count(n) > 1})
    if repeated:
        raise _refuse("duplicate_name", f"set names {repeated[0]} twice",
                      entry=repeated[0], field_="name")
    both = sorted(set(names) & set(data.get("remove", [])))
    if both:
        raise _refuse("bad_request", f"{both[0]} is in set and in remove; a rename removes the "
                      "old name and sets the new one", entry=both[0])
    return data


def _field_errors(item: dict) -> list[dict]:
    name = item.get("name")
    if not model_routes.is_model_name(name):
        return [_error("invalid_field", "`name` is no model name", field_="name")]
    errors = []

    def invalid(field_: str, message: str) -> None:
        errors.append(_error("invalid_field", message, entry=name, field_=field_))

    for unknown in sorted(str(k) for k in set(item) - model_file.MODEL_FIELDS):
        invalid(unknown, f"`{unknown}` is no field of a model")
    if name.startswith(model_file.ALIAS_PREFIX):
        invalid("name", f"names starting with '{model_file.ALIAS_PREFIX}' are the shipped "
                        "aliases")
    if not model_file.address(item.get("url")):
        invalid("url", "`url` must be an http(s) address without user, query or fragment")
    if "model" in item and not model_file.is_text(item["model"]):
        invalid("model", "`model` is not a name the server can be asked for")
    if "type" in item and item["type"] not in tuple(model_file.TYPES):
        invalid("type", f"`type` must be one of {', '.join(model_file.TYPES)}")
    key = item.get("key")
    if key is not None and not model_file.is_key_variable(key):
        invalid("key", "`key` names a variable, never a value")
    for field_, check in (("class", model_routes.check_class),
                          ("context", model_routes._check_context),
                          ("features", model_routes._check_features)):
        if field_ in item:
            try:
                check(item[field_], f"`{field_}`")
            except model_routes.ModelRoutesError as exc:
                invalid(field_, str(exc))
    try:
        model_prices.parse(item.get("price"), written=True)
    except model_prices.PriceError as exc:
        invalid(exc.field, str(exc))
    return errors


def _number(value: Decimal) -> int | float:
    return int(value) if value == value.to_integral_value() else float(value)


def _written_item(new: dict, old: dict | None) -> dict:
    """The entry as models.yaml holds it: the fields of the request, the key kept when the
    request names none, and nothing added that the entry it replaces left to its default."""
    item = {k: v for k, v in new.items() if k != "price"}
    if "key" not in new and old is not None and "key" in old:
        item["key"] = old["key"]
    if item.get("key") is None:
        item.pop("key", None)
    if old is not None:
        if "type" not in old and item.get("type") == "chat":
            del item["type"]
        if "model" not in old and item.get("model") == item["name"]:
            del item["model"]
    price = model_prices.parse(new.get("price"), written=True)
    if price:
        item["price"] = {side: _number(value) for side, value in price.items()}
    return {k: item[k] for k in _ORDER if k in item}


def _same(first: dict, second: dict) -> bool:
    def comparable(item: dict) -> dict:
        return {**item, "price": model_prices.parse(item.get("price"))}

    return comparable(first) == comparable(second)


# ── models.yaml ────────────────────────────────────────────────────────────


def _has_comment(text: str) -> bool:
    return any(line.lstrip().startswith("#") or " #" in line for line in text.splitlines())


def _dumped(item: dict, indent: str) -> list[str]:
    text = yaml.safe_dump([item], sort_keys=False, allow_unicode=True,
                          default_flow_style=False, width=4096)
    return [indent + line for line in text.splitlines()]


def _blocks(text: str) -> tuple[list[str], list[tuple[str, int, int]]] | None:
    """The lines of models.yaml and, for each entry of a block list, (name, first line, line
    after its last one), comments and blank lines below an entry left to what follows. None
    for a file laid out in another way."""
    lines = text.splitlines()
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError:
        return None
    if not (isinstance(root, yaml.MappingNode) and len(root.value) == 1):
        return None
    sequence = root.value[0][1]
    if not isinstance(sequence, yaml.SequenceNode) or sequence.flow_style:
        return None
    starts = []
    for node in sequence.value:
        if not isinstance(node, yaml.MappingNode) or node.flow_style:
            return None
        line = node.start_mark.line
        while line >= 0 and not lines[line].lstrip().startswith("-"):
            line -= 1
        names = [v.value for k, v in node.value
                 if isinstance(k, yaml.ScalarNode) and k.value == "name"]
        if line < 0 or not names:
            return None
        starts.append((str(names[0]), line))
    found = []
    for index, (name, start) in enumerate(starts):
        end = starts[index + 1][1] if index + 1 < len(starts) else len(lines)
        indent = len(lines[start]) - len(lines[start].lstrip())
        while end > start + 1:
            last = lines[end - 1]
            stripped = last.lstrip()
            if stripped and not (stripped.startswith("#")
                                 and len(last) - len(stripped) <= indent):
                break
            end -= 1
        found.append((name, start, end))
    return lines, found


def edited_models(text: str | None, items: list[dict], changed: set[str]
                  ) -> tuple[str, list[str]]:
    """models.yaml with the list `items`: an entry that stays keeps its text, comments
    included; one of `changed` is written anew and one that is gone is cut out. Returns the
    text and the names whose comments are dropped. A file in another layout is written anew
    as a whole."""
    keep = {i["name"]: i for i in items}
    parsed = None if text is None else _blocks(text)
    if parsed is not None and parsed[1] and keep:
        lines, blocks = parsed
        lost = [name for name, start, end in blocks
                if (name in changed or name not in keep) and _has_comment(
                    "\n".join(lines[start:end]))]
        first = blocks[0][1]
        indent = lines[first][:len(lines[first]) - len(lines[first].lstrip())]
        out = lines[:first]
        listed = {name for name, _, _ in blocks}
        for index, (name, start, end) in enumerate(blocks):
            if name in keep:
                out += _dumped(keep[name], indent) if name in changed else lines[start:end]
            if index + 1 == len(blocks):
                for item in items:
                    if item["name"] not in listed:
                        out += _dumped(item, indent)
                out += lines[end:]
            else:
                out += lines[end:blocks[index + 1][1]]
        result = "\n".join(out) + "\n"
        with contextlib.suppress(yaml.YAMLError):
            if yaml.safe_load(result) == {"models": items}:
                return result, lost
    lost = []
    header = _HEADER
    if text is not None and _has_comment(text):
        lost = sorted(changed | set(keep) | {n for n, _, _ in (parsed or ([], []))[1]})
    body = yaml.safe_dump({"models": items}, sort_keys=False, allow_unicode=True,
                          default_flow_style=False, width=4096)
    return header + body, lost


# ── addresses inside the installation ──────────────────────────────────────

# The model servers the core runs. A change in the browser reaches these and those the
# shipped configuration and the add-ons use, no other service of the installation.
MODEL_SERVERS = frozenset({"localai", "speaches", "chatterbox", "jina-reranker-api"})
# A last label that is a number is an address in another writing, which resolvers read.
_NUMBER = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)")


def _installation_networks(config_dir: Path, repo_root: Path, env: dict[str, str]) -> list:
    """The address ranges of the installation: the pool its networks are made of
    (lib/subnet_pool.py) and the Docker networks of its projects, as far as Docker answers."""
    try:
        pool = subnet_pool.settings(env)
    except subnet_pool.SubnetPoolError as exc:
        raise _refuse("render_refused", str(exc)) from None
    found = [] if pool is None else [pool[0]]
    live = subnet_pool.host_networks()
    if live:
        projects = subnet_pool.installation_projects(config_dir, repo_root, env)
        found += [net for row in live if row["project"] in projects for net in row["subnets"]]
    return found


def _inside(url: str, config_dir: Path, repo_root: Path, env: dict[str, str],
            stack: frozenset[str], servers: set[str]) -> str | None:
    """Why the address of `url` points into the installation, None when it does not or is one
    of its model servers. A person in the browser may name a server of the LAN after the
    confirmed step, but nothing that reaches the installation itself."""
    native = hosted_model._native_api_base(env)
    if native is not None and url.rstrip("/") == native:
        return None
    _, host, _ = _origin(url)
    address = hosted_model._address(host)
    if address is None:
        if host in servers:
            return None
        if "." not in host or host.endswith((".localhost", ".docker.internal")):
            return ("names a service of the installation or of its host, which is no model "
                    "server")
        if _NUMBER.fullmatch(host.rsplit(".", 1)[1]):
            return "is no host name"
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    for form in (address, *([mapped] if mapped else [])):
        if (form.is_loopback or form.is_link_local or form.is_unspecified or form.is_multicast
                or form in hosted_model._METADATA_ADDRESSES):
            return "is a loopback, link-local or metadata address"
        if any(form.version == n.version and form in n
               for n in _installation_networks(config_dir, repo_root, env)):
            return "lies in a network of the installation"
    return None


# ── planning ───────────────────────────────────────────────────────────────


def _origin(url: object) -> tuple[str, str, int] | None:
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port or _PORTS.get(parts.scheme)
    except ValueError:
        return None
    if parts.scheme not in _PORTS or not parts.hostname:
        return None
    try:
        host = egress.allowed_host(parts.hostname)
    except ValueError:
        host = parts.hostname.lower()
    return parts.scheme, host, port


def _origin_text(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}" + ("" if port == _PORTS[scheme] else f":{port}")


def _key_uses(entries: list[dict]) -> dict[str, set]:
    """For each variable a model takes from the environment, the addresses it goes to."""
    uses: dict[str, set] = {}
    for entry in entries:
        params = entry["litellm_params"]
        for reference in hosted_model._env_references(params):
            uses.setdefault(_variable(reference), set()).add(_origin(params.get("api_base")))
    return uses


def _route(item: dict) -> dict:
    """The entry as far as hosted_model needs it to tell where it goes."""
    return {"model_name": item["name"], "litellm_params": {
        "model": f"{model_file.PROVIDER}/{item.get('model', item['name'])}",
        "api_base": item["url"]}}


def _key_value_problem(value: str) -> str | None:
    if not value or len(value) > MAX_KEY or not value.isprintable() or "$" in value \
            or any(c.isspace() for c in value) or value[0] in "\"'" or value[-1] in "\"'":
        return ("the key must be one word of printable characters, without quotes at its "
                "ends and without $")
    return None


def _new_variable(prefix: str, name: str, origin, uses: Mapping[str, set],
                  values: Mapping[str, str]) -> str:
    stem = prefix + re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")[:40]
    number = 1
    while True:
        variable = stem if number == 1 else f"{stem}_{number}"
        if variable not in values and not uses.get(variable, set()) - {origin}:
            return variable
        number += 1


def _keys(request: dict, final: dict[str, dict], explicit: set[str], targets: list[str],
          provider_key: str | None, is_local, entries: list[dict],
          values: Mapping[str, str], env: Mapping[str, str]
          ) -> tuple[dict[str, str], list[dict]]:
    """The keys to store and why a key cannot be used; sets `key` of the entry a new value is
    for. `explicit` are the entries whose variable the request names."""
    errors: list[dict] = []
    writes: dict[str, str] = {}
    uses = _key_uses(entries)
    holder = request.get("provider_key_for")

    def refuse(code: str, name: str, message: str) -> None:
        errors.append(_error(code, message, entry=name, field_="key"))

    if holder is not None:
        item = final.get(holder)
        if item is None:
            refuse("not_found", holder, f"provider_key_for names no entry of yours: {holder}")
        elif provider_key is None:
            refuse("key_missing", holder, f"{KEY_ENV} holds no key")
        elif _key_value_problem(provider_key):
            refuse("invalid_key", holder, _key_value_problem(provider_key))
        else:
            origin, local = _origin(item["url"]), is_local(item)
            prefix = "MODEL_KEY_" if local else "INFERENCE_HOST_"
            variable = item.get("key")
            if variable is not None and (not variable.startswith(prefix)
                                         or uses.get(variable, set()) - {origin}):
                if holder in explicit:
                    refuse("key_not_allowed", holder,
                           f"{variable} takes no key for this address")
                variable = None
            if variable is None:
                variable = _new_variable(prefix, holder, origin, uses, values)
            item["key"] = variable
            writes[variable] = provider_key
    elif provider_key is not None:
        errors.append(_error("bad_request", f"{KEY_ENV} is set and provider_key_for names no "
                             "entry", field_="provider_key_for"))
    for name in targets:
        item = final[name]
        variable = item.get("key")
        if variable is None:
            continue
        origin = _origin(item["url"])
        if not hosted_model.may_take_key(variable, item["url"], is_local(item), env):
            refuse("key_not_allowed", name, f"{variable} is not a key for the address of {name}")
        elif variable in writes:
            if origin != _origin(final[holder]["url"]):
                refuse("key_not_allowed", name,
                       f"{variable} takes the new key of another address")
        elif variable in ("LOCALAI_API_KEY", "VOICE_API_KEY"):
            continue  # may_take_key binds it to the stack's own server
        elif variable not in values:
            refuse("key_missing", name, f"{variable} holds no key; enter the key")
        elif origin not in uses.get(variable, set()):
            refuse("key_required", name,
                   f"the stored key {variable} serves another address; enter the key again to "
                   "send it to this one")
    return writes, errors


def _trust(request: dict, env: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """The root .env with the origins of `trust` declared, and those that are new."""
    current = env.get(hosted_model.TRUSTED_VAR, "").replace(",", " ").split()
    wanted = [v.strip().rstrip("/") for v in request.get("trust", [])]
    added: list[str] = []
    for value in wanted:
        origin = _origin(value)
        known = {_origin(v) for v in [*current, *added]}
        if (origin is None or "," in value or len(value.split()) != 1
                or urlsplit(value).path not in ("", "/")):
            raise _refuse("invalid_field", "trust takes https://host[:port] or "
                          "http://address[:port]", field_="trust")
        if origin not in known:
            added.append(value)
    if not added:
        return env, []
    if len(current) + len(added) > hosted_model.MAX_TRUSTED:
        raise _refuse("too_many_endpoints", f"at most {hosted_model.MAX_TRUSTED} servers can "
                      "be declared", field_="trust")
    draft = {**env, hosted_model.TRUSTED_VAR: ",".join([*current, *added])}
    try:
        hosted_model.declared_endpoints(draft)
    except hosted_model.HostedModelError as exc:
        raise _refuse("invalid_field", str(exc), field_="trust") from None
    return draft, added


@contextlib.contextmanager
def _draft_dir(config_dir: Path) -> Iterator[Path]:
    """A private copy of what the render of the model configuration reads."""
    with tempfile.TemporaryDirectory(prefix="papaia-models-") as name:
        draft = Path(name)
        for rel in (".env", "deployment.yaml", "overlay", hosted_model.LITELLM_ENV,
                    hosted_model.KEY_FILE, *agentgateway.SERVER_KEY_FILES.values()):
            source = config_dir / rel
            if source.is_dir():
                shutil.copytree(source, draft / rel)
            elif source.is_file():
                (draft / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, draft / rel)
        yield draft


def _write_draft(draft: Path, plan: Plan) -> None:
    if plan.models_text is not None:
        path = draft / model_file.MODELS_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(plan.models_text.encode("utf-8"))
    if plan.env:
        common.write_env_file(draft / ".env", plan.env)
    if plan.keys:
        common.write_env_file(draft / hosted_model.LITELLM_ENV, plan.keys)


def _embedder(config: Mapping) -> tuple | None:
    entry = _named(_entries(config)).get(model_gateway.EMBED_ALIAS)
    if entry is None:
        return None
    params = entry["litellm_params"]
    return params.get("api_base"), params.get("model")


def _gateway_problems(draft: Path, repo_root: Path, config: dict, names: list[str]
                      ) -> list[dict]:
    """The entries of `names` that agentgateway, when it serves, would leave out."""
    env = _root_env(draft)
    if gateway_address.active(env) != gateway_address.AGENTGATEWAY:
        return []
    stack = hosted_model.stack_names(repo_root, draft, render_core._active_layers(draft))
    served, _, warnings = agentgateway.translate(
        config, agentgateway.provider_variables(draft),
        lambda entry: hosted_model.is_local(entry, draft, env, stack),
        lambda entry: True,  # the render refused every other route that leaves the stack
        common.parse_env_file(draft / hosted_model.KEY_FILE), env)
    found = {m["name"] for m in served}
    return [_error("not_served", next((w for w in warnings if w.startswith(f"model {n}:")),
                                      f"model {n}: agentgateway does not serve it"),
                   entry=n)
            for n in names if n not in found]


def _class_problems(items: Mapping[str, dict], changed: set[str], config: dict) -> list[dict]:
    """The entries of `changed` whose class the render would not grant in full: a route over
    plain http or to a hosted test model takes at most a lower one (lib/model_routes.py). The
    render cuts such a class of a file written by hand with a warning; a change is refused."""
    entries = _named(_entries(config))
    found = []
    for name in sorted(changed):
        wanted = items[name].get("class")
        granted = (entries.get(name, {}).get("model_info") or {}).get(model_routes.CLASS_KEY)
        if wanted and granted and model_routes.rank(granted) < model_routes.rank(wanted):
            found.append(_error(
                "class_not_allowed",
                f"the route of {name} takes at most '{granted}', not '{wanted}': plain http, "
                f"a hosted test model and a name {model_routes.DATABASE_VAR} declares carry no "
                "higher class", entry=name, field_="class"))
    return found


def _default_problems(plan: Plan, request: dict, env: Mapping[str, str], config: dict
                      ) -> list[dict]:
    entries = {n: e for n, e in _named(_entries(config)).items()
               if not n.startswith(model_file.ALIAS_PREFIX)}
    errors = []
    for key, variable in DEFAULTS.items():
        target = env.get(variable, "").strip()
        if not target:
            continue
        entry = entries.get(target)
        info = entry.get("model_info") if entry and isinstance(
            entry.get("model_info"), dict) else {}
        fits = entry is not None and _kind(info) == _DEFAULT_TYPES[key]
        if fits:
            continue
        message = (f"{target} is no {_DEFAULT_TYPES[key]} model of the gateway"
                   if entry is not None else f"{target} names no model of the gateway")
        if key in request.get("defaults", {}):
            errors.append(_error("invalid_field", message, entry=target,
                                 field_=f"defaults.{key}"))
        else:
            plan.warnings.append(_error("default_missing", message, entry=target,
                                        field_=f"defaults.{key}"))
    return errors


def plan_change(config_dir: Path, repo_root: Path, request: dict,
                provider_key: str | None, *, take_over: bool = False) -> Plan:
    """What `request` would write, checked with the rules of the render. Raises Refused with
    every problem found; writes nothing into the configuration directory. `take_over` is for
    models that are taken over from LiteLLM's database (lib/model_migration.py) alone."""
    if request["revision"] != revision(config_dir):
        raise _refuse("revision_conflict", "the models were changed meanwhile; load them again")
    plan = Plan()
    env = _root_env(config_dir)
    old = {i["name"]: i for i in _items(config_dir)}
    before = _effective(config_dir, repo_root)
    overlay, addons = _other_layers(config_dir, repo_root)
    present = set(_named(_entries(before)))

    errors = [e for item in request.get("set", []) for e in _field_errors(item)]
    for item in request.get("set", []):
        name = item.get("name")
        if isinstance(name, str) and name not in old and name in present | overlay | addons \
                and name not in request.get("remove", []):
            errors.append(_error("name_taken", f"{name} is a model of another layer already",
                                 entry=name, field_="name"))
    for name in request.get("remove", []):
        if name not in old:
            code = "not_editable" if name in present else "not_found"
            errors.append(_error(code, f"{name} is no entry of your own", entry=name,
                                 field_="name"))
    if errors:
        raise Refused(errors)

    final = {n: i for n, i in old.items() if n not in request.get("remove", [])}
    targets, explicit = [], set()
    for item in request.get("set", []):
        name = item["name"]
        final[name] = _written_item(item, old.get(name))
        targets.append(name)
        if item.get("key") is not None:
            explicit.add(name)
    holder = request.get("provider_key_for")
    if holder is not None and holder in final and holder not in targets:
        final[holder] = dict(final[holder])
        targets.append(holder)

    draft_env, plan.trust_added = _trust(request, env)
    stack = hosted_model.stack_names(
        repo_root, config_dir, render_core._active_layers(config_dir))

    def is_local(item: dict) -> bool:
        return hosted_model.is_local(_route(item), config_dir, draft_env, stack)

    plan.keys, errors = _keys(request, final, explicit, targets, provider_key, is_local,
                              _entries(before), _key_values(config_dir), draft_env)
    if plan.keys:
        plan.key_models = [holder]
    try:
        declared = hosted_model.declared_endpoints(draft_env)
    except hosted_model.HostedModelError as exc:
        raise _refuse("render_refused", str(exc)) from None
    servers = set(MODEL_SERVERS)
    for entry in _entries(before):
        origin = _origin(entry["litellm_params"].get("api_base"))
        if origin and entry.get("model_name") not in old:
            servers.add(origin[1])

    def inside(url: str) -> str | None:
        return _inside(url, config_dir, repo_root, env, stack, servers)

    for value in plan.trust_added:
        why = inside(value)
        if why:
            errors.append(_error("inside_installation", f"{_origin_text(_origin(value))} {why}",
                                 field_="trust", origin=_origin_text(_origin(value))))
    for name in targets:
        item = final[name]
        origin = _origin(item["url"])
        # An entry written by hand stays editable while the change leaves its address be.
        if name not in old or old[name]["url"] != item["url"] or name == holder:
            why = inside(item["url"])
            if why:
                errors.append(_error("inside_installation", f"{_origin_text(origin)} {why}",
                                     entry=name, field_="url", origin=_origin_text(origin)))
                continue
        if not is_local(item) and origin not in declared \
                and not str(item.get("key", "")).startswith("TEST_HOSTED_"):
            errors.append(_error(
                "untrusted_endpoint",
                f"{_origin_text(origin)} is outside the installation and not declared",
                entry=name, field_="url", origin=_origin_text(origin)))
    if errors:
        raise Refused(errors)

    changed: set[str] = set()
    for name in [*targets, *request.get("remove", [])]:
        if name not in final:
            plan.changes.append({"name": name, "action": "remove"})
        elif name not in old:
            plan.changes.append({"name": name, "action": "add"})
            changed.add(name)
        elif not _same(old[name], final[name]):
            plan.changes.append({"name": name, "action": "change"})
            changed.add(name)
    if plan.changes:
        raw = _models_bytes(config_dir)
        items = [final[n] if n in changed else old[n] for n in old if n in final]
        items += [final[n] for n in final if n not in old]
        plan.models_text, plan.comments_lost = edited_models(
            None if raw is None else raw.decode("utf-8"), items, changed)

    pairs = [p.strip() for p in env.get(model_routes.DATABASE_VAR, "").split(",") if p.strip()]
    listed = {p.partition("=")[0].strip() for p in pairs}
    added_names = [c["name"] for c in plan.changes if c["action"] == "add"]
    if not take_over and listed.intersection(added_names):
        raise Refused([_error(
            "name_taken", f"{model_routes.DATABASE_VAR} in the root .env names {n} as a model "
            "of LiteLLM's database; 'papaia-ctl model-gateway migrate-report --write' takes it "
            "over", entry=n, field_="name") for n in added_names if n in listed])
    if take_over:
        # Declared as well, with the highest class a database model takes, until the operator
        # has deleted the model in LiteLLM and removes the name.
        new = [f"{n}={model_routes.DATABASE_CEILING}" for n in added_names if n not in listed]
        if new:
            plan.env[model_routes.DATABASE_VAR] = ",".join([*pairs, *new])

    for key, value in request.get("defaults", {}).items():
        if env.get(DEFAULTS[key], "").strip() != value.strip():
            plan.env[DEFAULTS[key]] = value.strip()
            plan.defaults_changed.append(key)
    if plan.trust_added:
        plan.env[hosted_model.TRUSTED_VAR] = draft_env[hosted_model.TRUSTED_VAR]
    # A stored key that is entered again is no change.
    values = _key_values(config_dir)
    plan.keys = {k: v for k, v in plan.keys.items() if values.get(k) != v}
    if not plan.keys:
        plan.key_models = []
    for name in plan.key_models:
        if not any(c["name"] == name for c in plan.changes):
            plan.changes.append({"name": name, "action": "change"})
    if plan.empty:
        return plan

    with _draft_dir(config_dir) as draft:
        _write_draft(draft, plan)
        config = _effective(draft, repo_root)
        kept = [c["name"] for c in plan.changes if c["action"] != "remove"]
        errors = _class_problems(final, changed, config)
        errors += _gateway_problems(draft, repo_root, config, kept)
        errors += _default_problems(plan, request, _root_env(draft), config)
    try:
        used = model_gateway.extra_model_problems(config_dir, config)
    except model_routes.ModelRoutesError as exc:
        raise _refuse("render_refused", str(exc)) from None
    errors += [_error("used_by_module", message) for message in used]
    if errors:
        raise Refused(errors)

    embedder = _embedder(before)
    plan.reindex = embedder is not None and embedder != _embedder(config)
    for name in sorted(changed):
        price = model_prices.parse(final[name].get("price"))
        if len(price) == 1 and final[name].get("type", "chat") == "chat":
            other = "output" if "input" in price else "input"
            plan.warnings.append(_error(
                "price_one_sided", f"no {other} price: these tokens are counted as free",
                entry=name, field_=f"price.{other}"))
    if plan.comments_lost:
        plan.warnings.append(_error("comments_lost", "comments of these entries are dropped: "
                                    + ", ".join(plan.comments_lost)))
    return plan


def result(status: str, plan: Plan | None = None, change: str | None = None,
           errors: list[dict] | None = None) -> dict:
    plan = plan or Plan()
    return {
        "format": RESULT_FORMAT, "status": status, "id": change,
        "changes": plan.changes, "defaults_changed": plan.defaults_changed,
        "trust_added": plan.trust_added, "reindex": plan.reindex,
        "comments_lost": plan.comments_lost, "warnings": plan.warnings,
        "errors": errors or [],
    }


# ── writing ────────────────────────────────────────────────────────────────


def check_person(person: str) -> str:
    if not PERSON_RE.match(person):
        raise UsageError("the person must be a subject: letters, digits and . _ : @ | + -")
    return person


@contextlib.contextmanager
def _locked(config_dir: Path) -> Iterator[None]:
    path = config_dir / LOCK_FILE
    common.ensure_owned_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)
        config_owner.give_back(config_dir, (STATE,))


@contextlib.contextmanager
def _audit(config_dir: Path, person: str, correlation: str) -> Iterator[rs.AuditLog]:
    """Opened before anything is changed: a change that cannot be recorded is not made."""
    try:
        log = rs.AuditLog(rs.audit_path(config_dir), correlation, writer=WRITER,
                          host_account=person)
    except (rs.RealmSyncError, OSError) as exc:
        raise _refuse("audit_failed", f"the audit outbox cannot be written: {exc}") from None
    with log:
        yield log


def _record(log: rs.AuditLog, operation: str, kind: str, name: str, *, effect: str = "write",
            refused: str | None = None) -> None:
    log.write(rs.Change(kind, name, operation, operation, effect=effect),
              "denied" if refused else "allowed", refused, host=True)


def _record_plan(log: rs.AuditLog, plan: Plan, operation: str) -> None:
    for change in plan.changes:
        removed = change["action"] == "remove"
        _record(log, f"{operation}_{change['action']}", "model", change["name"],
                effect="delete" if removed else "write")
    for name in plan.key_models:
        _record(log, f"{operation}_key_write", "model", name)
    for variable in sorted(plan.env):
        _record(log, f"{operation}_setting_write", "setting", variable)


def _env_value(path: Path, variable: str) -> str | None:
    return common.parse_env_file(path).get(variable)


def _value_digest(value: str | None) -> str:
    return hashlib.sha256((value or "").encode()).hexdigest()


def _put_models(config_dir: Path, data: bytes | None) -> None:
    path = config_dir / model_file.MODELS_FILE
    if data is None:
        path.unlink(missing_ok=True)
        return
    mode = path.stat().st_mode & 0o777 if path.is_file() else 0o644
    common.ensure_owned_dir(path.parent)
    common.atomic_write(path, data.decode("utf-8"), mode=mode)


def _write(config_dir: Path, plan: Plan, change: str) -> None:
    """Write the plan and keep what it replaces, for `revert`."""
    before = _models_bytes(config_dir)
    replaced = []
    for rel, values in ((hosted_model.LITELLM_ENV, plan.keys), (".env", plan.env)):
        for variable, value in values.items():
            replaced.append({"file": rel, "variable": variable,
                             "before": _env_value(config_dir / rel, variable),
                             "after": _value_digest(value)})
    after = None if plan.models_text is None else plan.models_text.encode("utf-8")
    common.atomic_write_private(config_dir / LAST_FILE, json.dumps({
        "id": change,
        "models": None if after is None else {
            "before": None if before is None else before.decode("utf-8"),
            "after": _digest(after)},
        "env": replaced,
    }))
    # The model file comes after the server and the key it names, the defaults after the
    # model they name.
    defaults = {k: v for k, v in plan.env.items() if k in DEFAULTS.values()}
    first = {k: v for k, v in plan.env.items() if k not in defaults}
    if first:
        common.write_env_file(config_dir / ".env", first)
    if plan.keys:
        common.write_env_file(config_dir / hosted_model.LITELLM_ENV, plan.keys)
    if after is not None:
        _put_models(config_dir, after)
    if defaults:
        common.write_env_file(config_dir / ".env", defaults)
    config_owner.give_back(config_dir, (model_file.FOLDER,))


def check(config_dir: Path, repo_root: Path, request: dict, provider_key: str | None, *,
          take_over: bool = False) -> dict:
    return result("checked", plan_change(
        config_dir, repo_root, request, provider_key, take_over=take_over))


def apply(config_dir: Path, repo_root: Path, request: dict, person: str,
          provider_key: str | None, *, take_over: bool = False) -> dict:
    check_person(person)
    with _locked(config_dir):
        if _pending(config_dir) is not None:
            raise _refuse("change_pending", "a change waits for a second person; approve or "
                          "reject it first")
        plan = plan_change(config_dir, repo_root, request, provider_key, take_over=take_over)
        if plan.empty:
            return result("unchanged", plan)
        change = rs.new_correlation_id()
        with _audit(config_dir, person, change) as log:
            if rs.self_approval_allowed(config_dir):
                _write(config_dir, plan, change)
                _record_plan(log, plan, "model")
                return result("applied", plan, change)
            common.atomic_write_private(config_dir / PENDING_FILE, json.dumps({
                "id": change, "requested_by": person,
                "requested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "changes": plan.changes, "defaults": request.get("defaults", {}),
                "trust": plan.trust_added, "new_key": bool(plan.keys),
                "request": request, "key": provider_key, "take_over": take_over,
            }, default=_json_number))
            _record(log, "model_request", "model_change", change)
        return result("pending", plan, change)


def _json_number(value: object) -> object:
    if isinstance(value, Decimal):
        return format(value.normalize(), "f")  # as a price is read back: no exponent
    raise TypeError(type(value).__name__)


def _waiting(config_dir: Path, change: str) -> dict:
    pending = _pending(config_dir)
    if pending is None or pending.get("id") != change:
        raise _refuse("no_pending_change", "no change with this id waits for approval")
    return pending


def approve(config_dir: Path, repo_root: Path, change: str, person: str) -> dict:
    check_person(person)
    with _locked(config_dir):
        pending = _waiting(config_dir, change)
        with _audit(config_dir, person, change) as log:
            if pending["requested_by"] == person and not rs.self_approval_allowed(config_dir):
                _record(log, "model_approve", "model_change", change, refused="same_person")
                raise _refuse("same_person", "a second person has to approve this change")
            if pending["request"]["revision"] != revision(config_dir):
                (config_dir / PENDING_FILE).unlink()
                _record(log, "model_reject", "model_change", change)
                raise _refuse("revision_conflict", "the models were changed meanwhile; the "
                              "waiting change was dropped, enter it again")
            plan = plan_change(config_dir, repo_root, pending["request"], pending.get("key"),
                               take_over=pending.get("take_over") is True)
            _record(log, "model_approve", "model_change", change)
            _write(config_dir, plan, change)
            (config_dir / PENDING_FILE).unlink()
            _record_plan(log, plan, "model")
    return result("applied", plan, change)


def reject(config_dir: Path, change: str, person: str) -> dict:
    check_person(person)
    with _locked(config_dir):
        _waiting(config_dir, change)
        with _audit(config_dir, person, change) as log:
            (config_dir / PENDING_FILE).unlink()
            _record(log, "model_reject", "model_change", change)
    return result("rejected", change=change)


def revert(config_dir: Path, change: str, person: str) -> dict:
    check_person(person)
    with _locked(config_dir):
        try:
            last = json.loads((config_dir / LAST_FILE).read_bytes())
        except (OSError, ValueError):
            last = {}
        models = last.get("models")
        if last.get("id") != change \
                or models is not None and _digest(_models_bytes(config_dir)) != models["after"] \
                or any(_value_digest(_env_value(config_dir / e["file"], e["variable"]))
                       != e["after"] for e in last.get("env", [])):
            raise _refuse("not_revertible", "only the last change can be taken back, while the "
                          "files still hold what it wrote")
        with _audit(config_dir, person, rs.new_correlation_id()) as log:
            if models is not None:
                text = models["before"]
                _put_models(config_dir, None if text is None else text.encode("utf-8"))
            for entry in last["env"]:
                common.write_env_file(config_dir / entry["file"],
                                      {entry["variable"]: entry["before"] or ""})
            (config_dir / LAST_FILE).unlink()
            config_owner.give_back(config_dir, (model_file.FOLDER,))
            _record(log, "model_revert", "model_change", change)
    return result("reverted", change=change)

"""The operator's own files for the model gateways (docs/model-gateway.md, "Models and keys
of your own"), in $PAPAIA_CONFIG_DIR/overlay/ai/model-gateway/:

  models.yaml  models with a fixed set of fields. The render takes each as an entry of the
               LiteLLM overlay, so aliases, data classes and the guard of outside routes
               apply to it as to any other model, and both gateways serve it.
  keys.yaml    keys of agentgateway for tools of one's own, besides those of the modules.

A backup carries the folder. Neither file holds a key: a model names the variable of its key,
and papaia-ctl makes the keys of keys.yaml.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import gateway_address, model_prices, model_routes

FOLDER = f"overlay/ai/{gateway_address.NAME}"
MODELS_FILE = f"{FOLDER}/models.yaml"
KEYS_FILE = f"{FOLDER}/keys.yaml"

# The provider of LiteLLM that sends every type to `url` as it is.
PROVIDER = "hosted_vllm"
# type -> model_info.mode
TYPES = {
    "chat": None,
    "embedding": "embedding",
    "rerank": model_routes.RERANK_MODE,
    "transcription": "audio_transcription",
    "speech": "audio_speech",
}
MODEL_FIELDS = frozenset(
    {"name", "url", "model", "key", "type", "class", "features", "context", "price"})
KEY_FIELDS = frozenset({"name", "models", "class"})
# The variables a model's key may be named from (hosted_model.may_take_key binds each to
# where it may go).
_KEY_VARIABLE = re.compile(
    r"^(?:(?:MODEL_KEY|INFERENCE_HOST|TEST_HOSTED)_[A-Z0-9_]{1,48}"
    r"|LOCALAI_API_KEY|VOICE_API_KEY)$")
# The label of a key is a module name to model-guard: no doubled or trailing hyphen.
_KEY_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_KEY_NAME_MAX = 40
# Names of the shipped aliases; PAPAIA_DEFAULT_* in the root .env says where they lead.
ALIAS_PREFIX = "papaia-"


class ModelFileError(ValueError):
    """A file of the operator that cannot be taken; the message never carries a value."""


class _Repeated(Exception):
    """A mapping that names a key twice; `line` is the line of the second one."""

    def __init__(self, line: int):
        super().__init__(line)
        self.line = line


class _Loader(yaml.SafeLoader):
    """SafeLoader that refuses a key named twice in one mapping: the last one would count
    and the others would be dropped without a word."""

    def construct_mapping(self, node, deep=False):
        seen: set[tuple[str, str]] = set()
        for key, _ in node.value:
            if isinstance(key, yaml.ScalarNode) and key.tag != "tag:yaml.org,2002:merge":
                if (key.tag, key.value) in seen:
                    raise _Repeated(key.start_mark.line + 1)
                seen.add((key.tag, key.value))
        return super().construct_mapping(node, deep)


def _items(config_dir: Path, rel: str, field: str, allowed: frozenset[str]) -> list[dict]:
    """The list `field` of the file `rel`, each item a mapping of known fields; empty without
    the file."""
    path = Path(config_dir) / rel
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)
    except FileNotFoundError:
        return []
    except _Repeated as exc:
        raise ModelFileError(
            f"{rel}: line {exc.line} names a key its mapping already has") from None
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        raise ModelFileError(f"{rel} cannot be read as YAML") from None
    if data is None:
        return []
    if not isinstance(data, dict) or set(data) - {field} or not isinstance(
            data.get(field) or [], list):
        raise ModelFileError(f"{rel} must hold the list `{field}` and nothing else")
    items = data.get(field) or []
    for number, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ModelFileError(f"{rel}: item {number} is not a mapping")
        unknown = sorted(str(k) for k in set(item) - allowed)
        if unknown:
            raise ModelFileError(
                f"{rel}: item {number} has unknown field(s) {', '.join(unknown)}; known are "
                f"{', '.join(sorted(allowed))}")
    return items


def keys_listed(config_dir: Path) -> bool:
    """Whether the key file holds the list `keys`. Only then does a name that is not in it
    lose its key for good: an empty file, one of comments alone or one with `keys:` and
    nothing after it says nothing about the keys. Call after `keys`, which checks the file."""
    try:
        data = yaml.load((Path(config_dir) / KEYS_FILE).read_text(encoding="utf-8"),
                         Loader=_Loader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return False
    return isinstance(data, dict) and isinstance(data.get("keys"), list)


def _text(value: object) -> bool:
    """Whether a value can be written into a gateway's configuration as it is: agentgateway
    replaces `$NAME` by a variable of its environment, LiteLLM `os.environ/NAME`."""
    return (isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable()
            and value == value.strip() and "$" not in value
            and not value.startswith("os.environ/"))


def is_text(value: object) -> bool:
    """Whether `value` can stand for the model name a server is asked for."""
    return _text(value)


def is_key_variable(value: object) -> bool:
    """Whether `value` can name the variable of a model's key."""
    return isinstance(value, str) and _KEY_VARIABLE.fullmatch(value) is not None


def address(value: object) -> bool:
    """Whether `value` is an address the file takes for `url`."""
    if not _text(value):
        return False
    try:
        parts = urlsplit(value)
        _ = parts.port  # a port that is no number raises
    except ValueError:
        return False
    # "?" and "#" also without anything behind them: what is appended to the address
    # would become part of the query or the fragment.
    return (parts.scheme in ("http", "https") and bool(parts.hostname)
            and not (parts.username or parts.password or "?" in value or "#" in value))


def _unique(rel: str, names: list[str]) -> None:
    repeated = sorted({n for n in names if names.count(n) > 1})
    if repeated:
        raise ModelFileError(f"{rel}: defined more than once: {', '.join(repeated)}")


def raw_models(config_dir: Path) -> list[dict]:
    """The entries of models.yaml as written. Raises ModelFileError."""
    return _items(config_dir, MODELS_FILE, "models", MODEL_FIELDS)


def models(config_dir: Path) -> list[dict]:
    """The entries of models.yaml in the form of LiteLLM's model_list. Raises ModelFileError."""
    entries = []
    for number, item in enumerate(raw_models(config_dir), 1):
        name = item.get("name")
        if not model_routes.is_model_name(name):
            raise ModelFileError(f"{MODELS_FILE}: item {number}: `name` is no model name")
        where = f"{MODELS_FILE}: model {name}"
        if name.startswith(ALIAS_PREFIX):
            raise ModelFileError(
                f"{where}: names starting with '{ALIAS_PREFIX}' are the shipped aliases; "
                "PAPAIA_DEFAULT_* in $PAPAIA_CONFIG_DIR/.env says which model serves one")
        url = item.get("url")
        if not address(url):
            raise ModelFileError(f"{where}: `url` must be an http(s) address without user, "
                                 "query or fragment")
        upstream = item.get("model", name)
        if not _text(upstream):
            raise ModelFileError(f"{where}: `model` is not a name the server can be asked for")
        kind = item.get("type", "chat")
        if not isinstance(kind, str) or kind not in TYPES:
            raise ModelFileError(f"{where}: `type` must be one of {', '.join(TYPES)}")
        key = item.get("key")
        if key is not None and not (isinstance(key, str) and _KEY_VARIABLE.fullmatch(key)):
            raise ModelFileError(
                f"{where}: `key` names a variable, never a value: MODEL_KEY_<NAME>, "
                "INFERENCE_HOST_<NAME>, TEST_HOSTED_<NAME>, LOCALAI_API_KEY or VOICE_API_KEY")
        try:
            price = model_prices.parse(item.get("price"))
        except model_prices.PriceError as exc:
            raise ModelFileError(f"{where}: {exc}") from None
        mode = TYPES[kind]
        entry: dict = {
            "model_name": name,
            "litellm_params": {
                "model": f"{PROVIDER}/{upstream}",
                "api_base": url,
                "api_key": f"os.environ/{key}" if key else "none",
                **model_prices.litellm_params(price),
            },
        }
        info: dict = {model_routes.FILE_KEY: True}
        if mode is not None:
            info["mode"] = mode
        for field, target in (("class", model_routes.CLASS_KEY),
                              ("features", model_routes.FEATURES_KEY),
                              ("context", model_routes.CONTEXT_KEY)):
            if field in item:
                info[target] = item[field]  # checked with every entry (model_routes.apply)
        entry["model_info"] = info
        entries.append(entry)
    _unique(MODELS_FILE, [e["model_name"] for e in entries])
    return entries


def keys(config_dir: Path) -> list[tuple[str, list[str], dict[str, str]]]:
    """(name, models, declared classes) of every key of keys.yaml. Raises ModelFileError."""
    found = []
    for number, item in enumerate(_items(config_dir, KEYS_FILE, "keys", KEY_FIELDS), 1):
        name = item.get("name")
        if not (isinstance(name, str) and len(name) <= _KEY_NAME_MAX
                and _KEY_NAME.fullmatch(name)):
            raise ModelFileError(f"{KEYS_FILE}: item {number}: `name` takes lower-case "
                                 "letters, digits and hyphens, at most 40")
        allowed = item.get("models")
        if not isinstance(allowed, list) or not allowed or not all(
                model_routes.is_model_name(m) for m in allowed):
            raise ModelFileError(f"{KEYS_FILE}: key {name}: `models` must name at least one "
                                 "model")
        classes: dict[str, str] = {}
        if "class" in item:
            try:
                model_routes.check_class(item["class"], f"{KEYS_FILE}: key {name}: class")
            except model_routes.ModelRoutesError as exc:
                raise ModelFileError(str(exc)) from None
            classes = dict.fromkeys(allowed, item["class"])
        found.append((name, list(dict.fromkeys(allowed)), classes))
    _unique(KEYS_FILE, [name for name, _, _ in found])
    return found

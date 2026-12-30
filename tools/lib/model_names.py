"""The models behind the shipped aliases: `$PAPAIA_CONFIG_DIR/platform/model-names.json`.

Modules name an alias (`papaia-chat`), so that a change of the default model changes no
module. A person should read the name of the model that answers. A module cannot ask the
gateway for it: a module key opens no information route (ADR 0031), because their answers
carry the addresses of the model servers. The platform catalog cannot carry it either: a
reader of an older kit refuses a catalog with a field it does not know. So the core writes
it into a file of its own beside the catalog:

    {"format": "papaia.model-names/1",
     "models": {"papaia-chat": {"models": ["qwen2.5-7b-instruct-q4"], "vision": false,
                                "target": "<64 hex digits>"}}}

`models` names what the deployments of the alias call, and those of the models its requests
can fall back to (model_routes.reach), without LiteLLM's provider prefix, sorted; more than
one name: which of them answers is not known in advance. It is empty where one of these
deployments calls a URL or an ARN. `vision` is true when every one of these deployments
declares `model_info.supports_vision`.

`target` is a digest of what answers behind the alias, so that a module notices another
model or another endpoint also where the names stay the same: provider, model, address and
order of the same deployments (_answers), those of the alias's own told apart from the rest.
It is an HMAC-SHA256 under a key of the installation (KEY_FILE), since the addresses of
model servers are easy to guess from a plain hash. Where that key cannot be used, the
entries have no `target`: what answers is then not known to a module, and nothing else
stops.

An alias for which the configuration does not say what answers is left out: a request can
reach a model the model list does not hold, or a deployment with no model, a wildcard or an
`os.environ/` reference. The file holds the names the catalog lists
(model_routes.CATALOG_ALIAS_RE) and neither addresses nor keys. It is for display and for
noticing that another model stands behind an alias; requests go on naming the alias, and the
class of a route comes from the catalog alone.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import tempfile
from collections.abc import Callable
from functools import cache
from pathlib import Path

from . import catalog, common, model_routes

logger = logging.getLogger(__name__)

NAMES_FILE = "model-names.json"
FORMAT = "papaia.model-names/1"
# Outside platform/, which modules mount. Part of the configuration directory and so of its
# backup: with a new key every digest changes.
KEY_FILE = Path("security") / "model-names-hmac.key"
_KEY_TEXT = re.compile(r"[0-9a-f]{64}\n?")
# The litellm_params a digest is made of. Every other one stays out, keys above all.
_TARGET_PARAMS = ("custom_llm_provider", "model", "api_base", "order")


def _called(entry: dict) -> str | None:
    """`<provider>/<name>` of a deployment without the provider; a name alone as it is. None
    for no model and for a value that is no model name: an `os.environ/` reference names a
    variable, and a URL or an ARN is an address (with a host or an account)."""
    params = entry.get("litellm_params")
    model = params.get("model") if isinstance(params, dict) else None
    if not isinstance(model, str):
        return None
    model = model.strip()
    # Judged on the whole value: the provider prefix of `https://host/x` is `https:`.
    if (
        model.startswith("os.environ/")
        or "://" in model
        or any(part.startswith("arn:") for part in model.split("/"))
    ):
        return None
    return model.split("/", 1)[-1] or None


def _bare(value: object) -> object:
    """`value` without the user info, query and fragment of a URL in it: a password or a key
    may stand in each."""
    if not isinstance(value, str) or "://" not in value:
        return value
    head, _, rest = value.partition("://")
    authority, slash, path = rest.partition("/")
    rest = authority.rsplit("@", 1)[-1] + slash + path
    return f"{head}://{re.split('[?#]', rest, maxsplit=1)[0]}"


def _answers(entry: dict) -> str | None:
    """What of a deployment says what answers it (_TARGET_PARAMS). None where the
    configuration does not say which model it calls: no model, a wildcard, or a value taken
    from the environment."""
    params = entry.get("litellm_params")
    params = params if isinstance(params, dict) else {}
    model = params.get("model")
    values = [params.get(name) for name in _TARGET_PARAMS]
    if (
        not isinstance(model, str)
        or not model.strip()
        or "*" in model
        or any(isinstance(v, str) and v.startswith("os.environ/") for v in values)
    ):
        return None
    return json.dumps([_bare(v) for v in values], default=str)


def _digest(key: bytes, own: list[str], reached: list[str]) -> str:
    """Of the deployments as sets: neither their order in the list nor a second one that
    differs in its key alone changes it."""
    text = json.dumps({"own": sorted(set(own)), "reached": sorted(set(reached))})
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def collect(config: object, key: Callable[[], bytes | None]) -> dict[str, dict]:
    """Alias -> the models that can answer it, whether they all see pictures and the digest
    under `key` of what answers, from a rendered configuration; without a key, no digest.
    An alias for which the configuration does not say what answers is left out.
    ModelRoutesError for routing settings that cannot be read."""
    models = config.get("model_list") if isinstance(config, dict) else None
    grouped: dict[str, list[dict]] = {}
    for entry in models if isinstance(models, list) else []:
        name = entry.get("model_name") if isinstance(entry, dict) else None
        if isinstance(name, str):
            grouped.setdefault(name, []).append(entry)
    if not grouped:
        return {}
    names = set(grouped)
    reached = model_routes.reach(config, names | model_routes.targets(config, names))
    found = {}
    for alias in sorted(n for n in names if model_routes.CATALOG_ALIAS_RE.fullmatch(n)):
        # Each name stands for deployments of the list: its own, or those of the name
        # `model_group_alias` maps it onto. Else a model of the database or one a wildcard
        # serves may answer.
        if any(model_routes.served_by(config, n) not in grouped for n in reached[alias]):
            continue
        entries = [entry for target in reached[alias] for entry in grouped.get(target, [])]
        answering = [_answers(entry) for entry in entries]
        if None in answering:
            continue
        called = [_called(entry) for entry in entries]
        infos = [entry.get("model_info") for entry in entries]
        own = grouped[model_routes.served_by(config, alias)]
        found[alias] = {
            "models": [] if None in called else sorted(set(called)),
            "vision": all(
                isinstance(info, dict) and info.get("supports_vision") is True for info in infos
            ),
        }
        secret = key()
        if secret is not None:
            found[alias]["target"] = _digest(secret, [_answers(e) for e in own], answering)
    return found


def _make_key(path: Path) -> None:
    """A new key as `path`, unless one is there by now. It is written in full beside the name
    first, so an interrupted run leaves no half-made key, and then linked to it, so of two
    runs at once the key of the first one stays."""
    fd, made = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)  # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(secrets.token_hex(32) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(made, path)
        except FileExistsError:
            pass
        except OSError:  # a file system without hard links
            os.replace(made, path)
    finally:
        Path(made).unlink(missing_ok=True)


def _digest_key(config_dir: Path) -> bytes | None:
    """The key of KEY_FILE, made on first use (mode 0600) and kept. None, with a warning, for
    a file that cannot be used: the names are then written without digests, since no start
    depends on them. Such a file is not replaced: restored, it brings the digests back."""
    path = config_dir / KEY_FILE
    try:
        common.ensure_owned_dir(path.parent)
        if not os.path.lexists(path):
            _make_key(path)
        common.restrict(path, 0o600)  # a root run hands it to the owner of its folder
        text = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        problem = f"cannot be used ({exc})"
    else:
        if _KEY_TEXT.fullmatch(text):
            return bytes.fromhex(text.strip())
        problem = "is not a key papaia-ctl made"
    logger.warning(
        "model names: %s %s; the names are written without digests. Restore the file from "
        "the backup, or delete it for a new key (every digest then changes).", path, problem,
    )
    return None


def render(config_dir: Path) -> bool:
    """Write the file if its content changed; returns whether it was written. An
    installation without the gateway that never had the file gets none."""
    config_dir = Path(config_dir)
    found: dict[str, dict] = {}
    if (
        model_routes.gateway_on(config_dir)
        and (config_dir / model_routes.LITELLM_CONFIG).is_file()
    ):
        try:
            found = collect(
                model_routes.load_rendered(config_dir),
                cache(lambda: _digest_key(config_dir)),
            )
        except model_routes.ModelRoutesError as exc:
            raise catalog.CatalogError(f"model names: {exc}") from None
    path = catalog.platform_dir(config_dir, create=False) / NAMES_FILE
    if not found and not path.is_file():
        return False
    data = (json.dumps({"format": FORMAT, "models": found}, indent=2, ensure_ascii=False)
            + "\n").encode("utf-8")
    if path.is_file() and path.read_bytes() == data:
        return False
    catalog.write_platform_file(
        config_dir, NAMES_FILE, data,
        f"model names written ({len(found)} aliases)", "model_names_write",
    )
    return True

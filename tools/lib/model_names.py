"""The models behind the shipped aliases: `$PAPAIA_CONFIG_DIR/platform/model-names.json`.

Modules name an alias (`papaia-chat`), so that a change of the default model changes no
module. A person should read the name of the model that answers. A module cannot ask the
gateway for it: a module key opens no information route (ADR 0031), because their answers
carry the addresses of the model servers. The platform catalog cannot carry it either: a
reader of an older kit refuses a catalog with a field it does not know. So the core writes
it into a file of its own beside the catalog:

    {"format": "papaia.model-names/1",
     "models": {"papaia-chat": {"models": ["qwen2.5-7b-instruct-q4"], "vision": false}}}

`models` names what the deployments of the alias call, without LiteLLM's provider prefix,
sorted; more than one name: the gateway chooses among them. `vision` is true when every
deployment declares `model_info.supports_vision`. The file holds the names the catalog lists
(model_routes.CATALOG_ALIAS_RE) and neither addresses nor keys. It is for display and for
noticing that another model stands behind an alias; requests go on naming the alias, and the
class of a route comes from the catalog alone.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import catalog, model_routes

NAMES_FILE = "model-names.json"
FORMAT = "papaia.model-names/1"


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


def collect(config: object) -> dict[str, dict]:
    """Alias -> its models and whether they see pictures, from a rendered configuration. An
    alias with a deployment that names no model (_called) is left out."""
    models = config.get("model_list") if isinstance(config, dict) else None
    grouped: dict[str, list[dict]] = {}
    for entry in models if isinstance(models, list) else []:
        name = entry.get("model_name") if isinstance(entry, dict) else None
        if isinstance(name, str) and model_routes.CATALOG_ALIAS_RE.fullmatch(name):
            grouped.setdefault(name, []).append(entry)
    found = {}
    for alias in sorted(grouped):
        called = [_called(entry) for entry in grouped[alias]]
        if None in called:
            continue
        infos = [entry.get("model_info") for entry in grouped[alias]]
        found[alias] = {
            "models": sorted(set(called)),
            "vision": all(
                isinstance(info, dict) and info.get("supports_vision") is True for info in infos
            ),
        }
    return found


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
            found = collect(model_routes.load_rendered(config_dir))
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

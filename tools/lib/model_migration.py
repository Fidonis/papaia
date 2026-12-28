"""What an installation holds in LiteLLM's database that agentgateway does not read
(`papaia-ctl model-gateway migrate-report`, docs/model-gateway.md): the models added in
LiteLLM's Admin UI, as a proposal for the operator's model file where they can be taken,
and the keys made there.

Read from the running LiteLLM. Only the fields named here are written: parameters of a
model can hold credentials.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import common, hosted_model, model_file, model_gateway, model_routes

# The providers whose endpoint takes the requests agentgateway sends (lib/agentgateway.py).
_PROVIDERS = hosted_model.LOCAL_PROVIDERS - {"ollama", "ollama_chat"}
_TYPES = {mode: kind for kind, mode in model_file.TYPES.items() if mode} | {
    None: "chat", "chat": "chat"}
_MOVED = frozenset({"model", "api_base", "custom_llm_provider"})
_PAGE = 100
# Stands for a part the report does not write; the render takes no file that holds it.
_LEFT_OUT = "$LEFT-OUT"
# The paths of an address that are written: the usual ones of a model API. Any other may carry
# a key.
_API_PATH = re.compile(
    r"(?:/(?:api|inference|engines|compatible-mode|llm|v[0-9]{1,2}(?:beta)?))*/?")
# A model name in the form of a key or of an address.
_KEY_LIKE = re.compile(
    r"(?:^|[/:=])(?:sk|hf|gsk)[-_][A-Za-z0-9_-]{16,}|[A-Za-z0-9]{32,}|://")


def _shown(value: object) -> str:
    return model_routes.shown(value)


def _database_models(admin) -> list[dict]:
    status, body = admin.call("GET", "/model/info")
    data = body.get("data") if isinstance(body, dict) else None
    if status != 200 or not isinstance(data, list):
        raise model_gateway.ModelGatewayError(f"LiteLLM refused to list its models ({status})")
    return [
        e for e in data
        if isinstance(e, dict) and isinstance(e.get("model_info"), dict)
        and e["model_info"].get("db_model") is True
    ]


def _proposal(entry: dict, classes: dict[str, str],
              maximum: str = "") -> tuple[dict | None, list[str]]:
    """(item of the model file, notes) of one database model; no item when the notes say
    why."""
    name = entry.get("model_name")
    params = entry.get("litellm_params")
    if not model_routes.is_model_name(name):
        return None, ["its name is not one a module or agentgateway can use"]
    if not isinstance(params, dict) or not isinstance(params.get("model"), str):
        return None, ["it names no model"]
    provider = params.get("custom_llm_provider")
    if provider is None:
        provider, separator, upstream = params["model"].partition("/")
        if not separator:  # the whole value would be quoted as the provider
            return None, ["it names no provider"]
    else:
        upstream = params["model"].removeprefix(f"{provider}/")
    if not isinstance(provider, str) or provider not in _PROVIDERS:
        quoted = "" if _KEY_LIKE.search(str(provider)) else f" {_shown(provider)}"
        return None, [f"the provider{quoted} is not one agentgateway is given"]
    mode = entry["model_info"].get("mode")
    if not (mode is None or isinstance(mode, str)) or mode not in _TYPES:
        return None, [f"the mode {_shown(mode)} is not one of the model file"]
    url = params.get("api_base")
    if not model_file.address(url) or not model_file.is_text(upstream):
        return None, ["its address or model name cannot be written into the file"]
    host = urlsplit(url).hostname
    if name.startswith("papaia-"):
        return None, ["names starting with 'papaia-' are the shipped aliases"]
    notes = []
    parts = urlsplit(url)
    if not _API_PATH.fullmatch(parts.path):
        url = f"{parts.scheme}://{parts.netloc}/{_LEFT_OUT}"
        notes.append(f"the path of its address is left out ({_LEFT_OUT}): put it in; the "
                     "render does not take the file before")
    if _KEY_LIKE.search(upstream):
        upstream = _LEFT_OUT
        notes.append(f"the name the server is asked for has the form of a key and is left out "
                     f"({_LEFT_OUT}): put it in; the render does not take the file before")
    item: dict = {"name": name, "url": url, "model": upstream, "type": _TYPES[mode]}
    # A database model takes no class above the ceiling, and the file states what it takes.
    ceiling = model_routes.DATABASE_CEILING
    declared = classes.get(name)
    if (declared in model_routes.scale()
            and model_routes.rank(declared) <= model_routes.rank(ceiling)):
        item["class"] = declared
    else:
        # Never above what the installation gives its other routes.
        if maximum in model_routes.scale() and (
                model_routes.rank(maximum) < model_routes.rank(ceiling)):
            ceiling = maximum
        item["class"] = ceiling
        notes.append(f"it has no class a database model takes in {model_routes.DATABASE_VAR}; "
                     f"the list says '{ceiling}': check that")
    if "." in host or ":" in host:
        notes.append("if its address is outside the installation, declare the host in "
                     f"{hosted_model.TRUSTED_VAR}; its key is then INFERENCE_HOST_<NAME>")
    others = sorted(_shown(str(p)) for p in set(params) - _MOVED)
    if others:
        notes.append(f"not moved: {', '.join(others)}")
    return item, notes


def _own_keys(admin) -> list[str]:
    """One line for each key of LiteLLM that is no module's: alias, models, budget."""
    lines: list[str] = []
    page = pages = 1
    while page <= pages:
        status, body = admin.call(
            "GET", f"/key/list?page={page}&size={_PAGE}&return_full_object=true")
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("keys"), list):
            raise model_gateway.ModelGatewayError(f"LiteLLM refused to list its keys ({status})")
        for row in body["keys"]:
            if not isinstance(row, dict):
                continue
            alias = row.get("key_alias")
            if isinstance(alias, str) and alias.startswith(model_gateway.key_alias("")):
                continue
            models = row.get("models") if isinstance(row.get("models"), list) else []
            budget = row.get("max_budget")
            lines.append(
                f"{_shown(alias) if alias else '(without a name)'}: models "
                f"{', '.join(_shown(m) for m in models) or 'all'}"
                + (f", budget {budget}" if isinstance(budget, int | float) else "")
            )
        pages = body.get("total_pages") if isinstance(body.get("total_pages"), int) else 1
        page += 1
    return lines


def report(config_dir: Path, admin) -> str:
    """The report as a YAML document: the proposal for the model file, everything else in
    comments."""
    config_dir = Path(config_dir)
    env = common.parse_env_file(config_dir / ".env")
    classes: dict[str, str] = {}
    for pair in env.get(model_routes.DATABASE_VAR, "").split(","):
        name, _, value = (part.strip() for part in pair.partition("="))
        if name and value:
            classes[name] = value
    items: list[dict] = []
    comments = [
        "What LiteLLM holds in its database and agentgateway does not read.",
        f"Models: put the list below into $PAPAIA_CONFIG_DIR/{model_file.MODELS_FILE}, take",
        f"the moved names out of {model_routes.DATABASE_VAR}, delete the models in LiteLLM's",
        "Admin UI and run 'papaia-ctl start'. LiteLLM does not give out a model's key: where",
        "a server needs one, set it in ai/litellm/.env and name the variable under `key`.",
    ]
    taken: set[str] = set()
    for entry in _database_models(admin):
        name = _shown(entry.get("model_name"))
        item, notes = _proposal(entry, classes, env.get(model_routes.ROOT_VAR, "").strip())
        if item is not None and item["name"] in taken:
            item, notes = None, ["a further deployment under the same name; the file takes one"]
        if item is None:
            comments.append(f"NOT MOVED {name}: {'; '.join(notes)}")
            continue
        taken.add(item["name"])
        items.append(item)
        comments += [f"{name}: {note}" for note in notes]
    keys = _own_keys(admin)
    comments.append("")
    if keys:
        comments.append("Keys made in LiteLLM. Their values cannot be moved; for a tool that")
        comments.append(f"is to use agentgateway, add one to {model_file.KEYS_FILE}:")
        comments += [f"  {line}" for line in keys]
    else:
        comments.append("No keys besides those of the modules.")
    comments.append("Teams, users, their budgets and the usage history are not listed; "
                    "agentgateway has none of them.")
    head = "".join(f"# {line}".rstrip() + "\n" for line in comments)
    return head + yaml.safe_dump({"models": items}, sort_keys=False, width=4096)

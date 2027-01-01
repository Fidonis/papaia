"""What an installation holds in LiteLLM's database that agentgateway does not read
(`papaia-ctl model-gateway migrate-report`, docs/model-gateway.md): the models added in
LiteLLM's Admin UI, the keys and teams made there, and the routes of LiteLLM's configuration
agentgateway does not serve. `--write` puts what can be taken over into the operator's model
and key files. `upgrade` moves an installation that has nothing left behind (ADR 0057).

Read from the running LiteLLM. Only the fields named here are written: parameters of a
model can hold credentials.
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import (
    common,
    config_owner,
    gateway_address,
    hosted_model,
    model_file,
    model_gateway,
    model_prices,
    model_routes,
    semver,
    topology,
)

# The providers whose endpoint takes the requests agentgateway sends (lib/agentgateway.py).
_PROVIDERS = hosted_model.LOCAL_PROVIDERS - {"ollama", "ollama_chat"}
_TYPES = {mode: kind for kind, mode in model_file.TYPES.items() if mode} | {
    None: "chat", "chat": "chat"}
_MOVED = frozenset({"model", "api_base", "custom_llm_provider",
                    *model_prices.LITELLM_KEYS.values()})
_PAGE = 100
# `upgrade` moves an installation that comes from 1.16 (ADR 0057). An upgrade from an older
# release asks the question of 1.16.0 (changes/1.16.0.yaml) and keeps its answer.
MOVE_SINCE, MOVE_BEFORE = "1.16.0", "1.17.0"
_MOVE_LATER = ("To move later: 'papaia-ctl model-gateway migrate-report --write', check what it "
               "wrote, then 'papaia-ctl setup --model-gateway=agentgateway' and 'papaia-ctl "
               "start' (docs/model-gateway.md).")
_NO_COUNTERPART = ("agentgateway has no budgets, users or teams, does not take over LiteLLM's "
                   "usage history, generates no images and serves no Ollama API.")
# The team LiteLLM files the sessions of its own Admin UI under: no key anybody made.
_UI_TEAM = "litellm-dashboard"
# What LiteLLM writes in a list of models for "no restriction" and for "none of its own".
_ANY_MODEL = frozenset({"all-proxy-models", "all-team-models"})
_NO_DEFAULT_MODELS = "no-default-models"
# Written by `--write` into the audit log as who changed the model file.
_PERSON = "papaia-ctl"
_KEYS_HEADER = ("# Keys for tools of your own (docs/model-gateway.md, \"Models and keys of "
                "your own\").\n")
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
    price = model_prices.of_entry({"litellm_params": params})
    if price:
        item["price"] = {side: float(value) for side, value in price.items()}
    others = sorted(_shown(str(p)) for p in set(params) - _MOVED)
    if others:
        notes.append(f"not moved: {', '.join(others)}")
    return item, notes


def _limits(row: dict) -> tuple[str, ...]:
    """What LiteLLM holds a key to and agentgateway does not know."""
    found = ["blocked"] if row.get("blocked") is True else []
    for column, label in (("max_budget", "budget"), ("rpm_limit", "requests per minute"),
                          ("tpm_limit", "tokens per minute"),
                          ("max_parallel_requests", "parallel requests")):
        value = row.get(column)
        if isinstance(value, int | float) and not isinstance(value, bool):
            found.append(f"{label} {value}")
    metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    if (row.get("model_max_budget") or metadata.get("model_rpm_limit")
            or metadata.get("model_tpm_limit")):
        found.append("limits per model")
    if isinstance(row.get("expires"), str):
        found.append(f"expiry {_shown(row['expires'])}")
    return tuple(found)


@dataclass(frozen=True)
class Key:
    alias: str | None
    models: tuple[str, ...]  # empty: every model
    limits: tuple[str, ...] = ()
    team: str | None = None
    user: str | None = None
    # The models the key's team or, without one, its user allows; None: no restriction.
    allowed: tuple[str, ...] | None = None

    @property
    def holder(self) -> str:
        return "team" if self.team else "user"

    @property
    def name(self) -> str:
        """The name the key has in keys.yaml, empty when the alias gives none."""
        return re.sub(r"[^a-z0-9]+", "-", (self.alias or "").lower()).strip("-")[:40].strip("-")

    def line(self) -> str:
        return (f"{_shown(self.alias) if self.alias else '(without a name)'}: models "
                f"{', '.join(_shown(m) for m in self.models) or 'all'}"
                + "".join(f", {limit}" for limit in self.limits))


def _expired(value: object) -> bool:
    try:
        until = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return False
    return until.replace(tzinfo=until.tzinfo or timezone.utc) < datetime.now(timezone.utc)


def _own_keys(admin) -> tuple[list[Key], list[str]]:
    """The keys of LiteLLM that are no module's and no session of its Admin UI, and the
    limits somebody set on the keys of modules."""
    found: list[Key] = []
    held: list[str] = []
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
                if _limits(row):  # the core sets none
                    module = alias.removeprefix(model_gateway.key_alias(""))
                    held.append(f"key of module {_shown(module)}: agentgateway does not apply "
                                f"its {', '.join(_limits(row))}")
                continue
            if (row.get("team_id") == _UI_TEAM or row.get("blocked") is True
                    or _expired(row.get("expires"))):
                continue
            models = row.get("models") if isinstance(row.get("models"), list) else []
            found.append(Key(
                alias if isinstance(alias, str) else None,
                tuple(m for m in models if isinstance(m, str) and m not in _ANY_MODEL),
                _limits(row),
                row["team_id"] if isinstance(row.get("team_id"), str) else None,
                row["user_id"] if isinstance(row.get("user_id"), str) else None,
            ))
        pages = body.get("total_pages") if isinstance(body.get("total_pages"), int) else 1
        page += 1
    return found, held


def _teams(admin) -> list[dict]:
    status, body = admin.call("GET", "/team/list")
    rows = body.get("teams") if isinstance(body, dict) else body
    if status != 200 or not isinstance(rows, list):
        raise model_gateway.ModelGatewayError(f"LiteLLM refused to list its teams ({status})")
    return [r for r in rows if isinstance(r, dict) and r.get("team_id") != _UI_TEAM]


def _allowed(row: dict) -> tuple[str, ...] | None:
    """The models a team or a user of LiteLLM is held to; None: any model."""
    models = [m for m in row.get("models") or [] if isinstance(m, str)]
    if _NO_DEFAULT_MODELS in models:
        return ()
    if not models or _ANY_MODEL.intersection(models):
        return None
    return tuple(models)


def _users(admin) -> dict[str, tuple[str, ...]]:
    """The users of LiteLLM that are held to some models, with these."""
    found: dict[str, tuple[str, ...]] = {}
    page = pages = 1
    while page <= pages:
        status, body = admin.call("GET", f"/user/list?page={page}&page_size={_PAGE}")
        rows = body.get("users") if isinstance(body, dict) else None
        if status != 200 or not isinstance(rows, list):
            raise model_gateway.ModelGatewayError(f"LiteLLM refused to list its users ({status})")
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("user_id"), str):
                continue
            allowed = _allowed(row)
            if allowed is not None:
                found[row["user_id"]] = allowed
        pages = body.get("total_pages") if isinstance(body.get("total_pages"), int) else 1
        page += 1
    return found


def _restricted(key: Key, teams: list[dict], users: dict[str, tuple[str, ...]]) -> Key:
    """`key` with what LiteLLM holds it to: its team, or the user it belongs to. A team that
    is not listed allows nothing: what it would allow cannot be told."""
    if key.team is None:
        return replace(key, allowed=users[key.user]) if key.user in users else key
    team = next((t for t in teams if t.get("team_id") == key.team), None)
    return replace(key, allowed=() if team is None else _allowed(team))


@dataclass
class Inventory:
    """What LiteLLM holds and agentgateway does not read."""

    # (name, the entry for models.yaml or None, notes), in the order LiteLLM lists them.
    models: list[tuple[str, dict | None, list[str]]] = field(default_factory=list)
    keys: list[Key] = field(default_factory=list)
    teams: list[str] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)  # of the keys of modules
    routes: list[str] = field(default_factory=list)

    def outstanding(self, config_dir: Path) -> list[str]:
        """One line for everything that would be left behind by a move, empty when nothing
        would. A model counts as long as LiteLLM's database holds it, whether the operator's
        file names it or not: only the database may have its server key. A key the file names
        is taken over, its limits are not."""
        declared = _declared_models(config_dir)
        named = {name for name, _, _ in model_file.keys(config_dir)}
        names = [n for n, _, _ in self.models]
        found = []
        for name in dict.fromkeys(names):
            count = names.count(name)
            found.append(
                f"model {_shown(name)}" + (f" ({count} deployments)" if count > 1 else "")
                + (f": {model_file.MODELS_FILE} names it and LiteLLM's database still holds it; "
                   "delete it there once the entry works" if name in declared else ""))
        taken: set[str] = set()
        for key in self.keys:  # an entry of the file takes over one key, not two of its name
            if key.name in named and key.name not in taken:
                taken.add(key.name)
                if key.limits:
                    found.append(f"key {_shown(key.alias)}: agentgateway does not apply its "
                                 f"{', '.join(key.limits)}")
            else:
                found.append(f"key {key.line()}")
        found += [f"team {team}" for team in self.teams]
        found += self.limits
        found += self.routes
        return found


def _declared_models(config_dir: Path) -> set[str]:
    return {str(item.get("name")) for item in model_file.raw_models(config_dir)}


def inventory(config_dir: Path, admin, repo_root: Path | None = None) -> Inventory:
    """What LiteLLM holds, from the running LiteLLM and, with `repo_root`, from its
    configuration."""
    config_dir = Path(config_dir)
    env = common.parse_env_file(config_dir / ".env")
    classes: dict[str, str] = {}
    for pair in env.get(model_routes.DATABASE_VAR, "").split(","):
        name, _, value = (part.strip() for part in pair.partition("="))
        if name and value:
            classes[name] = value
    found = Inventory()
    taken: set[str] = set()
    for entry in _database_models(admin):
        name = str(entry.get("model_name"))
        item, notes = _proposal(entry, classes, env.get(model_routes.ROOT_VAR, "").strip())
        if item is not None and item["name"] in taken:
            item, notes = None, ["a further deployment under the same name; the file takes one"]
        if item is not None:
            taken.add(item["name"])
        found.models.append((name, item, notes))
    keys, found.limits = _own_keys(admin)
    teams = _teams(admin)
    users = _users(admin)
    found.keys = [_restricted(key, teams, users) for key in keys]
    found.teams = sorted(_shown(str(t.get("team_alias") or t.get("team_id"))) for t in teams)
    if repo_root is not None:
        from . import agentgateway  # it imports the render, which this module does not need

        try:
            lost, left_out = agentgateway.switch_check(config_dir, repo_root)
        except agentgateway.AgentGatewayError as exc:
            raise model_gateway.ModelGatewayError(str(exc)) from None
        found.routes = [f"model {name}: a module uses it and agentgateway would not serve it"
                        for name in lost] + list(left_out)
    return found


def report(config_dir: Path, admin, repo_root: Path | None = None) -> str:
    """The report as a YAML document: the proposal for the model file, everything else in
    comments."""
    found = inventory(Path(config_dir), admin, repo_root)
    comments = [
        "What LiteLLM holds and agentgateway does not read.",
        "'papaia-ctl model-gateway migrate-report --write' puts the models and keys below into",
        f"$PAPAIA_CONFIG_DIR/{model_file.MODELS_FILE} and {model_file.KEYS_FILE};",
        "check them, then delete the models in LiteLLM's Admin UI. LiteLLM gives out no key:",
        "a model's server key and the key of every tool have to be set anew.",
    ]
    items = []
    for name, item, notes in found.models:
        if item is None:
            comments.append(f"NOT MOVED {_shown(name)}: {'; '.join(notes)}")
            continue
        items.append(item)
        comments += [f"{_shown(name)}: {note}" for note in notes]
    comments.append("")
    if found.keys:
        comments.append("Keys made in LiteLLM. Their values cannot be moved; whoever holds one")
        comments.append(f"needs the new key of its entry in {model_file.KEYS_FILE}:")
        comments += [f"  {key.line()}" for key in found.keys]
    else:
        comments.append("No keys besides those of the modules.")
    for title, lines in (("Teams, which agentgateway has not:", found.teams),
                         ("Limits on keys of modules:", found.limits),
                         ("What agentgateway does otherwise with LiteLLM's configuration:",
                          found.routes)):
        if lines:
            comments += [title, *(f"  {line}" for line in lines)]
    comments.append("Budgets, users, the usage history and Ollama's own API have no "
                    "counterpart;")
    comments.append("agentgateway generates no images.")
    head = "".join(f"# {line}".rstrip() + "\n" for line in comments)
    return head + yaml.safe_dump({"models": items}, sort_keys=False, width=4096)


# ── writing the operator's files ───────────────────────────────────────────


def _write_models(config_dir: Path, repo_root: Path, items: list[dict], *, declare: bool
                  ) -> tuple[list[str], list[str], list[str]]:
    """(names written, names that wait for a second person, what to say). Checked with the
    rules of a change in the browser (lib/model_config.py): each model on its own first, so
    that one that cannot be taken stops no other, then all of them as one change."""
    from . import model_config

    def request(set_: list[dict], trust: list[str]) -> dict:
        return model_config.checked_request({
            "format": model_config.CHANGE_FORMAT,
            "revision": model_config.revision(config_dir), "set": set_, "trust": trust})

    def check(item: dict, trust: list[str]) -> None:
        model_config.check(
            config_dir, repo_root, request([item], trust), None, take_over=True)

    def reason(error: dict) -> str:
        return error["message"] + ("; --declare-servers declares it"
                                   if error["code"] == "untrusted_endpoint" else "")

    lines: list[str] = []
    taken: list[dict] = []
    trust: list[str] = []
    for item in items:
        wanted = list(trust)  # with the servers of the models before: their number is limited
        try:
            try:
                check(item, wanted)
            except model_config.Refused as exc:
                outside = [e["origin"] for e in exc.errors if e["code"] == "untrusted_endpoint"]
                if not (declare and outside):
                    raise
                wanted += [origin for origin in outside if origin not in wanted]
                check(item, wanted)
        except model_config.Refused as exc:
            lines.append(f"NOT WRITTEN {_shown(item['name'])}: "
                         + "; ".join(reason(e) for e in exc.errors))
            continue
        taken.append(item)
        trust = wanted
    if not taken:
        return [], [], lines
    names = [item["name"] for item in taken]
    try:
        answer = model_config.apply(
            config_dir, repo_root, request(taken, trust), _PERSON, None, take_over=True)
    except model_config.Refused as exc:
        waiting = names if any(e["code"] == "change_pending" for e in exc.errors) else []
        return [], waiting, lines + [f"NOT WRITTEN: {e['message']}" for e in exc.errors]
    lines += [f"declared as a server of yours, requests and keys go there: {origin}"
              for origin in answer["trust_added"]]
    if answer["status"] == "pending":
        lines.append(f"change {answer['id']} waits for a second person (four-eyes rule): "
                     f"{', '.join(map(_shown, names))}. Approve it in papaia-manager.")
        return [], names, lines
    lines += [f"model {_shown(name)}: written to {model_file.MODELS_FILE}" for name in names]
    return names, [], lines


def _served(config_dir: Path, repo_root: Path) -> list[str]:
    """The model names of the files as they are now that agentgateway serves."""
    from . import agentgateway, model_config

    try:
        config = model_config._effective(config_dir, repo_root)
        missing = agentgateway.not_served(config_dir, repo_root)
    except model_config.Refused as exc:
        raise model_gateway.ModelGatewayError(exc.errors[0]["message"]) from None
    except agentgateway.AgentGatewayError as exc:
        raise model_gateway.ModelGatewayError(str(exc)) from None
    return [name for name in model_config._named(model_config._entries(config))
            if model_routes.is_model_name(name) and name not in missing]


def _checked_keys(config_dir: Path, text: str, added: list[dict]) -> None:
    """Raise unless `text` is a key file that holds what is there and `added`."""
    with tempfile.TemporaryDirectory() as draft:
        path = Path(draft) / model_file.KEYS_FILE
        path.parent.mkdir(parents=True)
        path.write_text(text, encoding="utf-8")
        found = [name for name, _, _ in model_file.keys(Path(draft))]
    wanted = [name for name, _, _ in model_file.keys(config_dir)]
    if found != wanted + [item["name"] for item in added]:
        raise model_gateway.ModelGatewayError(
            f"{model_file.KEYS_FILE} cannot be extended as it is written: add the keys by hand")


def _write_keys(config_dir: Path, keys: Iterable[Key], served: list[str],
                waiting: Iterable[str]) -> list[str]:
    path = config_dir / model_file.KEYS_FILE
    named = {name for name, _, _ in model_file.keys(config_dir)}
    lines: list[str] = []
    added: list[dict] = []
    claimed: set[str] = set()
    for key in keys:
        if not key.name:
            lines.append(f"NOT WRITTEN key {key.line()}: it has no name")
            continue
        if key.name in claimed:
            lines.append(f"NOT WRITTEN key {key.line()}: another key has the name {key.name} "
                         "in the file; add it by hand under another one")
            continue
        claimed.add(key.name)
        if key.name in named:
            continue
        wanted = list(key.models)
        if key.allowed is not None:  # never more than its team or user allows
            wanted = [m for m in (wanted or key.allowed) if m in key.allowed]
            if not wanted:
                lines.append(
                    f"NOT WRITTEN key {key.line()}: its {key.holder} allows none of its models")
                continue
        if set(waiting) and (not wanted or set(wanted) & set(waiting)):
            lines.append(f"NOT WRITTEN key {key.line()}: a model of it is not written yet; "
                         "run this again once it is")
            continue
        models = [m for m in wanted if m in served] if wanted else served
        if not models:
            lines.append(f"NOT WRITTEN key {key.line()}: none of its models is served")
            continue
        added.append({"name": key.name, "models": models})
        dropped = sorted(set(wanted) - set(models))
        lines.append(
            f"key {key.name}: written to {model_file.KEYS_FILE}; after the next start "
            f"agentgateway's key is in $PAPAIA_CONFIG_DIR/ai/agentgateway/secrets/operator/"
            f"{key.name}" + (f"; not served: {', '.join(map(_shown, dropped))}" if dropped else "")
            + (f"; limited to what its {key.holder} allows" if key.allowed is not None else "")
            + (f"; not carried over: {', '.join(key.limits)}" if key.limits else ""))
    if added:
        try:
            _extend_keys(config_dir, path, added)
        except (model_gateway.ModelGatewayError, model_file.ModelFileError, OSError) as exc:
            # What was said about the models stays said.
            return [line for line in lines if line.startswith("NOT WRITTEN")] + [
                f"NOT WRITTEN key {item['name']}: {exc}" for item in added]
    return lines


def _extend_keys(config_dir: Path, path: Path, added: list[dict]) -> None:
    text = path.read_text(encoding="utf-8") if path.is_file() else _KEYS_HEADER
    # Added to the end of the list, indented as its entries are: what is there stays as typed.
    indent = next((m.group(1) for m in re.finditer(r"(?m)^([ ]*)- ", text)), "  ")
    if not re.search(r"(?m)^keys:[ \t]*(#.*)?$", text):
        if model_file.keys(config_dir):
            raise model_gateway.ModelGatewayError(
                f"{model_file.KEYS_FILE} holds its list in one line: add the keys by hand")
        text = re.sub(r"(?m)^keys:[ \t]*\[\][ \t]*\n?", "", text)
        text = f"{text.rstrip()}\nkeys:\n" if text.strip() else "keys:\n"
    block = yaml.safe_dump(added, sort_keys=False, width=4096, default_flow_style=None)
    text = text.rstrip("\n") + "\n" + "".join(f"{indent}{line}\n" for line in block.splitlines())
    _checked_keys(config_dir, text, added)
    common.ensure_owned_dir(path.parent)
    common.atomic_write(path, text, mode=0o644)
    config_owner.give_back(config_dir, (model_file.KEYS_FILE,))


def _after_write(config_dir: Path, names: list[str], waiting: list[str]) -> list[str]:
    """What is left to do for each model of LiteLLM's database that the files name."""
    entries = {str(item.get("name")): item for item in model_file.raw_models(config_dir)}
    env = common.parse_env_file(config_dir / ".env")
    listed = {p.partition("=")[0].strip()
              for p in env.get(model_routes.DATABASE_VAR, "").split(",")}
    lines = []
    for name in dict.fromkeys(names):
        if name in waiting or (name in entries and "key" not in entries[name]):
            lines.append(
                f"model {_shown(name)}: its server key is not taken over (LiteLLM gives none "
                "out); if its server asks for one, enter it for the model before you delete "
                "the model in LiteLLM")
        if name in entries and name in listed:
            lines.append(
                f"model {_shown(name)}: {model_routes.DATABASE_VAR} names it and limits its "
                "class; remove it there once you have deleted the model in LiteLLM")
    return lines


def write(config_dir: Path, repo_root: Path, admin, *, declare: bool = False) -> list[str]:
    """Put the models and keys of LiteLLM's database that can be taken over into the
    operator's files, and say what became of each. An entry that is there already stays as it
    is. `declare` adds a server outside the installation to the declared servers."""
    config_dir, repo_root = Path(config_dir), Path(repo_root)
    found = inventory(config_dir, admin, repo_root)
    declared = _declared_models(config_dir)
    lines: list[str] = []
    items = []
    for name, item, notes in found.models:
        if name in declared:
            continue
        if item is None or _LEFT_OUT in f"{item['url']} {item['model']}":
            lines.append(f"NOT WRITTEN {_shown(name)}: {'; '.join(notes)}")
            continue
        items.append(item)
    written, waiting, said = _write_models(config_dir, repo_root, items, declare=declare)
    lines += said
    for name, item, notes in found.models:
        if name in (*written, *waiting) and item is not None and item["name"] == name:
            lines += [f"model {_shown(name)}: {note}" for note in notes]
    lines += _after_write(config_dir, [n for n, _, _ in found.models], waiting)
    lines += _write_keys(config_dir, found.keys, _served(config_dir, repo_root), waiting)
    lines += [f"team {team}: has no counterpart" for team in found.teams]
    lines += found.limits
    lines += found.routes
    return lines or ["Nothing to take over: LiteLLM holds no model or key of its own."]


# ── the move at the upgrade ────────────────────────────────────────────────


def move(config_dir: Path, repo_root: Path, from_version: str,
         connect: Callable[[], object], *, ask: Callable[[str, bool], bool] | None,
         say: Callable[[str], None]) -> list[str] | None:
    """The `setup` options that move an installation that just came from `from_version` to
    agentgateway, or None when it stays (ADR 0057). `ask(question, default)` asks a person,
    None without a terminal. An installation that leaves nothing behind moves unless the
    answer is no; one that would, and one whose operator named LiteLLM, only on a yes."""
    config_dir = Path(config_dir)
    env = common.parse_env_file(config_dir / ".env")
    if (gateway_address.active(env) != gateway_address.LITELLM
            or semver.compare(from_version, MOVE_BEFORE) >= 0):
        return None
    stays = f"The model gateway stays LiteLLM. {_MOVE_LATER}"
    if semver.compare(from_version, MOVE_SINCE) < 0:
        say(stays)  # its upgrade asked the question of 1.16.0 and keeps the answer
        return None
    distributed = topology.is_distributed(config_dir)
    # On one host the value stands there only when a person or a refused switch wrote it; a
    # distributed installation always holds one.
    named = not distributed and bool(str(env.get(gateway_address.SETTING) or "").strip())
    own_proxy = gateway_address.forwards_unconfirmed(env)
    try:
        left = inventory(config_dir, connect(), repo_root).outstanding(config_dir)
    except (model_gateway.ModelGatewayError, model_routes.ModelRoutesError,
            model_file.ModelFileError) as exc:
        say(f"What LiteLLM holds cannot be read: {exc}")
        say(stays)
        return None
    say(_NO_COUNTERPART + (" On a distributed installation LiteLLM stops and its own address "
                           "goes away." if distributed else ""))
    if left:
        say("LiteLLM holds or serves what agentgateway would not:")
        for line in left:
            say(f"  {line}")
    if ask is None:
        if left or named or own_proxy:
            if named:
                say("LiteLLM is named as this installation's gateway.")
            if own_proxy:
                say("Behind your own reverse proxy the move needs your word that no forward to "
                    "port 4000 of the gateway is left.")
            say(stays)
            return None
    else:
        proxy = (" This also confirms that no forward of your reverse proxy reaches port 4000 "
                 "of the gateway (docs/model-gateway.md)." if own_proxy else "")
        question = ("Move to agentgateway all the same? What is listed stays behind." if left
                    else "This release moves the model gateway to agentgateway. Move now?")
        # What is left behind, a named LiteLLM and a confirmation are never the default.
        if not ask(question + proxy, not (left or named or own_proxy)):
            say(stays)
            return None
    options = ["--model-gateway=agentgateway"]
    if own_proxy:
        options.append(gateway_address.FORWARDS_FLAG)
    return options

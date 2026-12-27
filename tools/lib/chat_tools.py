"""What a new chat in LibreChat starts with: the installation settings `chat.default_tools`
(built-in tools) and `chat.default_mcp_servers` (tool servers).

LibreChat switches a tool on in every new chat of a model spec when the spec carries the
tool's flag (`webSearch: true`, ...) or names the server in `mcpServers`. Without them a user
has to tick each tool in each new chat, and a question that needs one is answered without
it. The render gives every spec of the merged librechat.yaml

- the built-in tools of `chat.default_tools`, unless the spec sets the flag itself
  (`webSearch: false` in the overlay keeps web search off for that spec). A tool whose
  service is a profile of its own (web search) is only set while that profile is on for the
  installation: it would fail in every chat it is preselected in. The default holds no web
  search where the security profile says so (lib/security_profile.py, `kritis`); a value
  the operator sets does;
- the tool servers of `chat.default_mcp_servers`, after the servers the spec names itself,
  but only where the spec's model may receive what the server returns: the highest data
  class of the server's operations (platform catalog, after the operator's ceilings) must
  not be above the class of the model's route in the gateway configuration this render
  writes. LibreChat sends no class with a request, so the gateway cannot tell a tool
  result from what a person typed; the preselection is where the rule can hold. A server
  the catalog does not describe counts as `professional_secret`. A model without a route,
  and a spec whose endpoint does not lead to the gateway, count as the lowest class. A
  named server the merged file does not define (its add-on was removed) is left out and
  reported; it is preselected again once it is back.

Both settings are kept in `overlay/platform/chat.yaml` and changed with `papaia-ctl settings
set|unset` (lib/settings.py), which the manager's Installation tab calls. Without a value the
default applies: web search (see above) and file search, no tool server.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import catalog, common, memory_profile, model_routes, rag_chat, security_profile

logger = logging.getLogger(__name__)

SETTING_KEY = "chat.default_tools"
SERVERS_KEY = "chat.default_mcp_servers"
OVERLAY = "overlay/platform/chat.yaml"
FIELD = "default_tools"
SERVERS_FIELD = "default_mcp_servers"
FIELDS = {SETTING_KEY: FIELD, SERVERS_KEY: SERVERS_FIELD}
DEFAULT = ("webSearch", "fileSearch")
# The tool flags of a LibreChat 0.8 model spec.
FLAGS = ("webSearch", "fileSearch", "executeCode", "memory", "artifacts")
NONE = "none"
# A tool whose service is a profile of its own; the others are part of LibreChat itself
# (file search runs on its RAG API, which the `librechat` profile brings up).
PROFILES = {"webSearch": "librechat-websearch"}
WEB_SEARCH = "webSearch"
LIBRECHAT_CONFIG = "ai/librechat/librechat.yaml"
# A key of librechat.yaml's mcpServers, as LibreChat and the catalog name servers.
SERVER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,79}")
# What a server the catalog does not describe may return.
UNKNOWN_CLASS = "professional_secret"


class ChatToolsError(Exception):
    """The value or the stored file is not a list of known tools or servers."""


# ── stored values ─────────────────────────────────────────────────────────


def _checked_tools(tools: list) -> list[str]:
    if not all(isinstance(t, str) for t in tools):
        raise ChatToolsError(f"{SETTING_KEY}: every tool must be a name")
    unknown = [t for t in tools if t not in FLAGS]
    if unknown:
        raise ChatToolsError(
            f"{SETTING_KEY}: unknown tool(s) {', '.join(unknown)} "
            f"(known: {', '.join(FLAGS)}, or {NONE})"
        )
    # Each tool once, in the order given.
    return list(dict.fromkeys(tools))


def _checked_servers(servers: list) -> list[str]:
    if not all(isinstance(s, str) and SERVER_NAME.fullmatch(s) for s in servers):
        raise ChatToolsError(
            f"{SERVERS_KEY}: every server must be the name of an MCP server of the chat"
        )
    return list(dict.fromkeys(servers))


def _split(key: str, value: str) -> list[str]:
    if value.strip().lower() == NONE:
        return []
    names = [t.strip() for t in value.split(",") if t.strip()]
    if not names:
        raise ChatToolsError(f"{key}: name at least one, or {NONE}")
    return names


def parse(value: str) -> list[str]:
    """The tools of a command-line value: a comma-separated list, or `none`."""
    return _checked_tools(_split(SETTING_KEY, value))


def parse_servers(value: str, available: list[str] | None) -> list[str]:
    """The servers of a command-line value; with `available` (the servers the rendered
    file defines) each must be one of them."""
    servers = _checked_servers(_split(SERVERS_KEY, value))
    if available is not None:
        unknown = [s for s in servers if s not in available]
        if unknown:
            raise ChatToolsError(
                f"{SERVERS_KEY}: the chat has no MCP server {', '.join(unknown)} "
                f"(it has: {', '.join(available) or 'none'})"
            )
    return servers


def _stored_file(config_dir: Path) -> dict:
    path = config_dir / OVERLAY
    if not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ChatToolsError(f"{OVERLAY} cannot be read: {exc}") from None
    if data is None:
        return {}
    if not isinstance(data, dict) or set(data) - set(FIELDS.values()):
        raise ChatToolsError(f"{OVERLAY}: only {FIELD} and {SERVERS_FIELD} may be set")
    for field, value in data.items():
        if not isinstance(value, list):
            raise ChatToolsError(f"{OVERLAY}: {field} must be a list")
    return data


def stored(config_dir: Path) -> list[str] | None:
    """The tools the operator chose, or None while the default applies."""
    data = _stored_file(config_dir)
    return None if FIELD not in data else _checked_tools(data[FIELD])


def stored_servers(config_dir: Path) -> list[str] | None:
    """The tool servers the operator chose, or None while the default (none) applies."""
    data = _stored_file(config_dir)
    return None if SERVERS_FIELD not in data else _checked_servers(data[SERVERS_FIELD])


def web_search_by_default(config_dir: Path) -> bool:
    """Whether the default holds web search. An unknown security profile reads as no: the
    render and `settings` report the value itself."""
    try:
        profile = security_profile.load(common.parse_env_file(config_dir / ".env"))
    except security_profile.ProfileError:
        return False
    return profile.chat_web_search_default


def default_tools(config_dir: Path) -> list[str]:
    """The tools in effect while the operator chose none."""
    web = web_search_by_default(config_dir)
    return [t for t in DEFAULT if web or t != "webSearch"]


def in_effect(config_dir: Path) -> list[str]:
    chosen = stored(config_dir)
    return default_tools(config_dir) if chosen is None else chosen


def web_search_notice(config_dir: Path) -> str | None:
    """A note for the operator whose setting preselects web search where the security
    profile's default does not."""
    if "webSearch" not in (stored(config_dir) or []) or web_search_by_default(config_dir):
        return None
    return (
        f"{SETTING_KEY} preselects web search, which this security profile leaves out by "
        "default: queries the model builds from a chat leave the installation. "
        f"'papaia-ctl settings unset {SETTING_KEY}' returns to the default."
    )


def updated(config_dir: Path, key: str, values: list[str] | None) -> bytes | None:
    """The file with `key` set to `values` (None: removed); None when nothing is left."""
    data = dict(_stored_file(config_dir))
    if values is None:
        data.pop(FIELDS[key], None)
    else:
        data[FIELDS[key]] = values
    if not data:
        return None
    ordered = {f: data[f] for f in (FIELD, SERVERS_FIELD) if f in data}
    return yaml.safe_dump(ordered, sort_keys=False).encode("utf-8")


def dump(tools: list[str]) -> bytes:
    return yaml.safe_dump({FIELD: tools}, sort_keys=False).encode("utf-8")


# ── what the installation offers ──────────────────────────────────────────


@dataclass(frozen=True)
class Server:
    name: str
    title: str
    data_class: str
    described: bool  # False: the catalog does not describe it (counts as UNKNOWN_CLASS)
    outside: bool = False  # carries what it is told out of the installation


def _entry_class(entry: dict) -> str | None:
    classes = [
        c
        for op in entry.get("operations") or []
        if isinstance(op, dict)
        for c in (op.get("data_class_max"), op.get("data_class"))
        if isinstance(c, str) and c in model_routes.scale()
    ]
    return model_routes.highest(classes) if classes else None


def _norm(url: object) -> str:
    return str(url).rstrip("/") if isinstance(url, str) else ""


def _raise_to(classes: dict[str, str], key: str, cls: str) -> None:
    classes[key] = model_routes.highest([cls, classes.get(key, cls)])


def _classes(doc: dict | None) -> tuple[dict[str, str], dict[str, str]]:
    """From the catalog: class by audience and class by address, the highest of several
    entries."""
    by_audience: dict[str, str] = {}
    by_address: dict[str, str] = {}
    if doc is None:
        return by_audience, by_address
    for entry in doc.get("services") or []:
        if not isinstance(entry, dict) or entry.get("kind") != "mcp":
            continue
        cls = _entry_class(entry)
        if cls is None:
            continue
        if entry.get("audience"):
            _raise_to(by_audience, str(entry["audience"]), cls)
        if entry.get("address"):
            _raise_to(by_address, _norm(entry["address"]), cls)
    return by_audience, by_address


def _servers_of(merged: dict, doc: dict | None) -> list[Server]:
    by_audience, by_address = _classes(doc)
    outside = {_norm(e.get("address")) for e in (doc or {}).get("services") or []
               if isinstance(e, dict) and e.get("audience") in memory_profile.OUTSIDE_AUDIENCES}
    servers = merged.get("mcpServers")
    if not isinstance(servers, dict):
        return []
    found = []
    for name, body in servers.items():
        body = body if isinstance(body, dict) else {}
        cls = by_audience.get(str(name)) or by_address.get(_norm(body.get("url")))
        title = body.get("title") if isinstance(body.get("title"), str) else str(name)
        found.append(Server(
            str(name), title, cls or UNKNOWN_CLASS, cls is not None,
            str(name) in memory_profile.OUTSIDE_AUDIENCES or _norm(body.get("url")) in outside))
    return found


def _catalog(config_dir: Path, repo_root: Path) -> dict | None:
    try:
        return catalog.build(config_dir, repo_root)
    except catalog.CatalogError as exc:
        logger.warning("chat tool servers: no data classes from the platform catalog (%s)", exc)
        return None


def catalog_servers(config_dir: Path, repo_root: Path) -> dict[str, str]:
    """Every tool server of the platform catalog with its data class, by the id of its entry,
    without those that carry what they are told out of the installation (the web search).
    Two entries that lead to one name of the workplace are left out: which is which is
    known there alone."""
    found: dict[str, str] = {}
    twice: set[str] = set()
    for entry in (_catalog(config_dir, repo_root) or {}).get("services") or []:
        if not isinstance(entry, dict) or entry.get("kind") != "mcp":
            continue
        name, cls = memory_profile.work_slug(str(entry.get("id") or "")), _entry_class(entry)
        if name in found:
            twice.add(name)
        found[name] = cls or UNKNOWN_CLASS
        if cls is None or entry.get("audience") in memory_profile.OUTSIDE_AUDIENCES:
            twice.add(name)
    return {name: cls for name, cls in found.items() if name not in twice}


def available_servers(config_dir: Path, repo_root: Path) -> list[Server] | None:
    """The tool servers of the rendered librechat.yaml with their data class; None while
    there is no rendered file."""
    path = config_dir / LIBRECHAT_CONFIG
    try:
        merged = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, yaml.YAMLError) as exc:
        raise ChatToolsError(f"{LIBRECHAT_CONFIG} cannot be read: {exc}") from None
    if not isinstance(merged, dict):
        return []
    return _servers_of(merged, _catalog(config_dir, repo_root))


# ── the render ────────────────────────────────────────────────────────────


def for_specs(config_dir: Path) -> list[str]:
    """The tools in effect whose service the installation runs."""
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    return [t for t in in_effect(config_dir) if PROFILES.get(t, "librechat") in profiles]


def _specs(merged: object) -> list[dict]:
    if not isinstance(merged, dict):
        return []
    specs = merged.get("modelSpecs")
    items = specs.get("list") if isinstance(specs, dict) else None
    return [s for s in items if isinstance(s, dict)] if isinstance(items, list) else []


def has_specs(merged: object) -> bool:
    return bool(_specs(merged))


@dataclass(frozen=True)
class Own:
    """What a model spec sets itself, before the render adds the defaults."""
    web_search: bool  # the spec carries `webSearch` (true or false) itself
    servers: frozenset[str]


def own_settings(merged: object) -> list[Own]:
    """Per model spec, in order: what it sets itself. Read before `apply`."""
    found = []
    for spec in _specs(merged):
        servers = spec.get("mcpServers")
        names = frozenset(str(n) for n in servers) if isinstance(servers, list) else frozenset()
        found.append(Own(WEB_SEARCH in spec, names))
    return found


def separate_web(merged: object, own: list[Own]) -> list[str]:
    """Keep the web tools out of a model spec that starts with the RAG search server, of
    the profile rag or of an add-on (Fidonis/papaia#862, lib/rag_chat.py). A spec that
    names the search server, itself or by `chat.default_mcp_servers`, gets no web search
    and no scraper by default while that entry returns collections above `public` (its
    route class header; a missing header counts as the search server's default class).
    What the spec sets itself stays: `webSearch: true` in the spec, or the scraper among
    its own servers, keeps the combination, and `doctor rag` reports it. Returns the names
    of the specs it changed."""
    wide = {
        name
        for name in rag_chat.search_servers(merged)
        if model_routes.rank(
            rag_chat.rendered_class(merged, name) or rag_chat.SERVER_DEFAULT_CLASS
        )
        > model_routes.rank("public")
    }
    if not wide:
        # No search server, or none that returns more than `public` collections.
        return []
    changed = []
    for index, spec in enumerate(_specs(merged)):
        servers = spec.get("mcpServers")
        names = [str(n) for n in servers] if isinstance(servers, list) else []
        if wide.isdisjoint(names):
            continue
        mine = own[index] if index < len(own) else Own(False, frozenset())
        kept = [n for n in names if n not in rag_chat.WEB_TOOL_SERVERS or n in mine.servers]
        touched = kept != names
        if touched:
            spec["mcpServers"] = kept
        if spec.get(WEB_SEARCH) is True and not mine.web_search:
            spec[WEB_SEARCH] = False
            touched = True
        if touched:
            changed.append(str(spec.get("name") or f"#{index}"))
    return changed


def apply(merged: object, tools: list[str]) -> object:
    """Every model spec with the tools it does not set itself. A spec that sets a flag keeps
    it, `false` included; a file without model specs stays as it is."""
    for spec in _specs(merged):
        for tool in tools:
            spec.setdefault(tool, True)
    return merged


def apply_servers(
    merged: object, config_dir: Path, repo_root: Path, routes: Callable[[], dict[str, str]]
) -> object:
    """Every model spec with the chosen tool servers its model may receive (see above).
    `routes` gives model name -> class of the gateway configuration this render writes;
    it is only asked while servers are chosen."""
    chosen = stored_servers(config_dir)
    specs = _specs(merged)
    if not chosen or not specs or not isinstance(merged, dict):
        return merged
    doc = _catalog(config_dir, repo_root)
    servers = {s.name: s for s in _servers_of(merged, doc)}
    missing = [name for name in chosen if name not in servers]
    if missing:
        logger.warning(
            "%s: the chat has no MCP server %s; left out until it is back",
            SERVERS_KEY, ", ".join(missing),
        )
    models = routes()
    gateway = rag_chat.gateway_endpoints(merged)
    lowest = model_routes.scale()[0]
    for spec in specs:
        preset = spec.get("preset") if isinstance(spec.get("preset"), dict) else {}
        # The route's class holds only where the spec's requests reach that route.
        inside = str(preset.get("endpoint")) in gateway
        route = models.get(str(preset.get("model")), lowest) if inside else lowest
        own = spec.get("mcpServers")
        names = list(own) if isinstance(own, list) else []
        for name in chosen:
            server = servers.get(name)
            if server is None or name in names:
                continue
            if model_routes.rank(server.data_class) <= model_routes.rank(route):
                names.append(name)
        if names:
            spec["mcpServers"] = names
    return merged

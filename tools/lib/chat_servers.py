"""The chat's tool servers from the platform catalog (V-10 step 13).

A tool server that a module declares in `exposes:` with `kind: mcp` reaches LibreChat
without a description of its own: the core derives the `mcpServers` entry and the
audience mapper on the `librechat` client from the catalog entry, so address, audience
and title are the ones the catalog lists.

Only entries the chat may call qualify: `trust: platform` (a module of the suite; the
core sets it, never the add-on), identity `person` (LibreChat sends the person's own
token) and an internal address and audience. LibreChat passes one token that carries the
audience of every such server; a server outside the suite must not receive it.

- The `mcpServers` entry is generated only where the module's own chat fragment
  (`integration/ai/librechat/librechat.yaml` of an add-on or of a core profile) does not
  name the server's address: a shipped fragment stays the description of the servers it
  names until the module drops it.
- The audience mapper is generated for every qualifying entry. It is named
  `<audience>-audience` and is left out where the rendered realm's `librechat` client
  already maps that audience (the template's mappers of the core profiles).

The server is named after its audience (`mcp-<system>`, V-12), which is unique in the
catalog's view of one installation.

LibreChat refuses its whole configuration, and with it the chat, when a server title
holds a character outside letters, digits, combining marks, spaces, hyphens and
apostrophes, or does not begin with a letter or digit (`MCP_SERVER_TITLE_PATTERN`,
LibreChat v0.8.9). The catalog title is a module's own wording ("Workflows in the chat
(Flow)"), so every generated title is reduced to what LibreChat accepts (`chat_title`).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import catalog, common, deployment

LIBRECHAT_CLIENT = "librechat"
# Catalog addresses the chat reaches under another one: the catalog names the TLS bridges in
# front of qdrant-mcp and of the ingester's tool server for other modules (ADR 0048
# decision 14), the chat and the fragment of the profile rag call the servers themselves.
_CHAT_ADDRESSES = {
    "https://qdrant-mcp-tls:8443/mcp": "http://qdrant-mcp:8000/mcp",
    "https://qdrant-ingest-tls:8443/mcp": "http://qdrant-ingest:8300/mcp",
}
LIBRECHAT_PROFILE = "librechat"
LIBRECHAT_FRAGMENT = "ai/librechat/librechat.yaml"
# LibreChat replaces the placeholder with the signed-in person's access token.
_BEARER = "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}"
_AUDIENCE_MAPPER = "oidc-audience-mapper"
# Servers of the core for the workplace alone. The chat has its own web search, and its
# token is not one the caller list of `mcp-websearch` names (docs/web-search.md).
_WORKPLACE_ONLY = frozenset({"mcp-websearch", "mcp-sandbox"})
# Beyond letters (L), digits (N) and, after the first character, combining marks (M).
_TITLE_EXTRA = frozenset("'’ -")


def _title_char(char: str, first: bool) -> bool:
    kind = unicodedata.category(char)[0]
    return kind in "LN" or (not first and (kind == "M" or char in _TITLE_EXTRA))


def chat_title(title: str, fallback: str) -> str:
    """`title` as LibreChat accepts it: every other character becomes a space, spaces
    are collapsed, and whatever precedes the first letter or digit is dropped. `fallback`
    (the audience) the same way when nothing is left."""
    for text in (title, fallback):
        kept = "".join(char if _title_char(char, False) else " " for char in text)
        kept = re.sub(r" {2,}", " ", kept).strip()
        while kept and not _title_char(kept[0], True):
            kept = kept[1:]
        if kept:
            return kept
    return "MCP server"


@dataclass(frozen=True)
class ChatServer:
    provider: str
    catalog_id: str
    audience: str
    url: str
    title: str
    description: str


def servers(config_dir: Path, repo_root: Path) -> list[ChatServer]:
    """The catalog entries LibreChat may call, sorted by audience; empty while the
    installation has no catalog. Raises catalog.CatalogError for a declaration the
    catalog refuses."""
    doc = catalog.build(config_dir, repo_root)
    if doc is None:
        return []
    found: dict[str, ChatServer] = {}
    for entry in doc["services"]:
        if (
            entry.get("kind") != "mcp"
            or entry.get("trust") != "platform"
            or "person" not in (entry.get("identity") or ())
            or not entry.get("audience")
            or not entry.get("address")
            or entry["audience"] in _WORKPLACE_ONLY
        ):
            continue
        server = ChatServer(
            provider=entry["provider"],
            catalog_id=entry["id"],
            audience=entry["audience"],
            url=_CHAT_ADDRESSES.get(entry["address"], entry["address"]),
            title=entry["title"]["en"],
            description=(entry.get("description") or entry["title"])["en"],
        )
        other = found.get(server.audience)
        if other is not None and other.url != server.url:
            raise catalog.CatalogError(
                f"audience '{server.audience}' is served by '{other.catalog_id}' "
                f"({other.url}) and '{server.catalog_id}' ({server.url}); the chat can "
                "reach one address per audience"
            )
        found.setdefault(server.audience, server)
    return [found[key] for key in sorted(found)]


def _fragment_urls(path: Path) -> set[str]:
    """The server addresses a shipped chat fragment names."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return set()
    servers = doc.get("mcpServers") if isinstance(doc, dict) else None
    return {
        str(body["url"])
        for body in (servers.values() if isinstance(servers, dict) else ())
        if isinstance(body, dict) and isinstance(body.get("url"), str)
    }


def shipping_fragments(
    config_dir: Path, repo_root: Path, profile_fragments: dict[str, str]
) -> dict[str, set[str]]:
    """The catalog providers (add-on name, `core:<profile>`) whose module ships a chat
    fragment of its own, with the server addresses it names. A catalog server of such a
    provider at another address is still generated: the profile rag describes its search
    server in its fragment, and its ingester only in the catalog."""
    shipped = {
        f"core:{profile}": _fragment_urls(repo_root / path / "integration" / LIBRECHAT_FRAGMENT)
        for profile, path in profile_fragments.items()
        if (repo_root / path / "integration" / LIBRECHAT_FRAGMENT).is_file()
    }
    for addon in deployment.active_addons(deployment.load(config_dir)):
        if not addon.get("name"):
            continue
        path = deployment.resolve_addon_path(addon, repo_root)
        if (path / "integration" / LIBRECHAT_FRAGMENT).is_file():
            shipped[str(addon["name"])] = _fragment_urls(
                path / "integration" / LIBRECHAT_FRAGMENT
            )
    return shipped


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def fragment(
    chat: list[ChatServer],
    shipped: set[str] | dict[str, set[str]],
    relayed: list[ChatServer] | None = None,
) -> dict:
    """The generated layer of librechat.yaml: one entry per server whose module's fragment
    does not describe it (no fragment, or one without its address; `shipped` as
    `shipping_fragments` gives it, a plain set counts every server of the provider), one
    per add-on outside the suite the operator allowed (`relayed`, pointing to the chat
    relay, lib/chat_optin.py), and their origins among the allowed domains. Empty when
    there is none."""

    def described(server: ChatServer) -> bool:
        if server.provider not in shipped:
            return False
        if not isinstance(shipped, dict):
            return True
        named = shipped[server.provider]
        return server.url in named or _CHAT_ADDRESSES.get(server.url) in named

    entries = [server for server in chat if not described(server)]
    direct = {server.audience for server in chat}
    entries += [server for server in relayed or [] if server.audience not in direct]
    if not entries:
        return {}
    origins: list[str] = []
    for server in entries:
        if _origin(server.url) not in origins:
            origins.append(_origin(server.url))
    return {
        "mcpServers": {
            server.audience: {
                "title": chat_title(server.title, server.audience),
                "description": server.description,
                "type": "streamable-http",
                "url": server.url,
                "headers": {"Authorization": _BEARER},
                # The server checks a real person token; LibreChat connects on first
                # use, when it has one, instead of at its start without any.
                "startup": False,
            }
            for server in entries
        },
        "mcpSettings": {"allowedDomains": origins},
    }


def audience_mapper(audience: str) -> dict:
    """The mapper that puts `audience` into the access tokens of the `librechat` client."""
    return {
        "name": f"{audience}-audience",
        "protocol": "openid-connect",
        "protocolMapper": _AUDIENCE_MAPPER,
        "consentRequired": False,
        "config": {
            "included.client.audience": audience,
            "id.token.claim": "false",
            "access.token.claim": "true",
            "introspection.token.claim": "true",
        },
    }


def add_audience_mappers(realm: dict, chat: list[ChatServer]) -> list[str]:
    """Add the audience mapper of every server to the `librechat` client of the realm
    representation `realm` where that client does not map the audience yet. Returns the
    audiences added."""
    client = next(
        (c for c in realm.get("clients") or [] if c.get("clientId") == LIBRECHAT_CLIENT), None
    )
    if client is None:
        return []
    mappers = client.setdefault("protocolMappers", [])
    names = {m.get("name") for m in mappers}
    mapped = {
        (m.get("config") or {}).get("included.client.audience")
        for m in mappers
        if m.get("protocolMapper") == _AUDIENCE_MAPPER
    }
    added = []
    for server in chat:
        mapper = audience_mapper(server.audience)
        if server.audience in mapped or mapper["name"] in names:
            continue
        mappers.append(mapper)
        added.append(server.audience)
    return added


def generated_audiences(config_dir: Path, repo_root: Path) -> set[str]:
    """The audiences whose `librechat` mapper the core generates; empty when the catalog
    cannot be built (the render reports why)."""
    try:
        return {server.audience for server in servers(config_dir, repo_root)}
    except catalog.CatalogError:
        return set()


def chat_on(root_env: dict[str, str]) -> bool:
    """Whether the chat's profile is on for the installation, on any of its nodes
    (common.cluster_profiles of the root .env). The chat is optional (addon_api 21):
    while it is off, the steps an add-on needs only for the chat are no manual step and
    the chat's client signs nobody in. Without a profile list (before the first setup)
    it counts as on, as by default."""
    if "COMPOSE_PROFILES" not in root_env and common.ACTIVE_MODULES_KEY not in root_env:
        return True
    return LIBRECHAT_PROFILE in common.cluster_profiles(root_env)

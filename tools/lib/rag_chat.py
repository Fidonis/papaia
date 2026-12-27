"""The route class the chat hands to the RAG search server (docs/rag.md, ADR 0048).

The chat (LibreChat) calls the model gateway with its master key and offers every model the
gateway routes (`fetch: true`), so content the search server returns can reach any of them.
Until the chat has a key of its own and binds the RAG tools to the models a collection
allows, the render gives the chat's MCP entry of the search server one static header,
`X-Papaia-Route-Class`, with the lowest route class among the models the chat offers
(ADR 0031). The search server returns hits only from collections whose data class is at
most that class.

* The entry is `Qdrant` of the profile rag, or, where an add-on brings the search server, the
  entry the render generates from the platform catalog, named after the audience
  `mcp-qdrant`. Both follow the same rules; no other tool server gets the header.
* The classes come from the gateway configuration of the same render (lib/model_routes.py),
  never from a file of an earlier one.
* An endpoint of the chat that does not lead to the gateway has no route class: the chat's
  class is then `public`. So is a chat without the gateway or without any route.
* One hosted model at `public` lowers the class for the whole chat: the header is static and
  LibreChat 0.8.9 sends the same one whichever model a conversation uses.
* The operator may set the header in the overlay of `ai/librechat/librechat.yaml`; a value
  above the computed one is reported by the render and by `doctor rag`. A value off the scale
  stops the render.
"""

from __future__ import annotations

from collections.abc import Iterable

from . import gateway_address, model_routes

HEADER = "X-Papaia-Route-Class"
# The MCP entry of the search server in the fragment of the profile rag.
SERVER = "Qdrant"
# The audience of the search server, whoever runs it. The entry the render generates from the
# platform catalog is named after it (lib/chat_servers.py), so an add-on's search server is
# found by what it serves, not by the add-on's name.
AUDIENCE = "mcp-qdrant"
# Every name under which the chat reaches the search server.
SERVERS = (SERVER, AUDIENCE)
PROFILE = "rag"
# The class the search server applies to a request without the header
# (RBAC_DEFAULT_ROUTE_CLASS of qdrant-mcp in src/ai/rag/docker-compose.yml): a missing
# header does not mean `public`.
SERVER_DEFAULT_CLASS = "internal"
# A section of `endpoints` other than `custom` is a model provider of its own when it names
# a key, an address or models; sections that only configure the chat name none of these.
# `custom` entries are judged by their address.
_PROVIDER_FIELDS = ("apiKey", "baseURL", "models")
# The web search of the chat and the MCP entry of its scraper. Both are in the shipped
# librechat.yaml and work while the profile librechat-websearch runs their services
# (src/services/searxng, src/services/firecrawl, src/ai/mcp-firecrawl).
WEB_SEARCH_KEY = "webSearch"
WEB_TOOL_SERVERS = ("FirecrawlMCP",)
WEB_PROFILE = "librechat-websearch"


class RagChatError(ValueError):
    """A route class header the render cannot use."""


def _gateway_endpoint(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    base = entry.get("baseURL")
    # The two names of the gateway, never a setting: whatever a variable holds is not
    # inside the installation.
    return isinstance(base, str) and any(
        base == url or base.startswith(url + "/") for url in gateway_address.URLS
    )


def gateway_endpoints(librechat: object) -> set[str]:
    """The custom endpoints of the chat configuration that lead to the gateway, by name; a
    name with an entry that leads elsewhere is left out."""
    endpoints = librechat.get("endpoints") if isinstance(librechat, dict) else None
    custom = endpoints.get("custom") if isinstance(endpoints, dict) else None
    inside: set[str] = set()
    outside: set[str] = set()
    for entry in custom if isinstance(custom, list) else ():
        name = entry.get("name") if isinstance(entry, dict) else None
        if isinstance(name, str):
            (inside if _gateway_endpoint(entry) else outside).add(name)
    return inside - outside


def outside_endpoints(librechat: object) -> list[str]:
    """The endpoints of the chat configuration that do not lead to the gateway, by name."""
    endpoints = librechat.get("endpoints") if isinstance(librechat, dict) else None
    if not isinstance(endpoints, dict):
        return []
    found = sorted(
        name for name, section in endpoints.items()
        if isinstance(name, str) and name != "custom" and isinstance(section, dict)
        and any(field in section for field in _PROVIDER_FIELDS)
    )
    custom = endpoints.get("custom")
    for index, entry in enumerate(custom if isinstance(custom, list) else ()):
        if not _gateway_endpoint(entry):
            name = entry.get("name") if isinstance(entry, dict) else None
            found.append(f"custom:{name}" if isinstance(name, str) and name else f"custom#{index}")
    return found


def chat_route_class(librechat: object, gateway_config: object | None,
                     env: dict[str, str] | None = None) -> str:
    """The lowest route class among the models the chat offers, those of LiteLLM's database
    the root `env` declares (model_routes.DATABASE_VAR) included; `public` when the chat has
    an endpoint outside the gateway, no gateway configuration or no route."""
    if outside_endpoints(librechat) or gateway_config is None:
        return "public"
    try:
        routes = model_routes.all_routes(gateway_config, env or {})
    except model_routes.ModelRoutesError:
        return "public"
    if not routes:
        return "public"
    return model_routes.lowest(routes.values())


def server_entry(librechat: object, name: str = SERVER) -> dict | None:
    servers = librechat.get("mcpServers") if isinstance(librechat, dict) else None
    entry = servers.get(name) if isinstance(servers, dict) else None
    return entry if isinstance(entry, dict) else None


def search_servers(librechat: object) -> list[str]:
    """The names of the search server's entries that the configuration holds (SERVERS)."""
    return [name for name in SERVERS if server_entry(librechat, name) is not None]


def header_layer(route_class: str, names: Iterable[str]) -> dict:
    """The generated layer that sets the header on the search server's entries `names`."""
    return {"mcpServers": {name: {"headers": {HEADER: route_class}} for name in names}}


def rendered_class(librechat: object, name: str = SERVER) -> str | None:
    """The header of the search server's entry `name` in a merged configuration, or None."""
    entry = server_entry(librechat, name)
    headers = entry.get("headers") if entry else None
    return headers.get(HEADER) if isinstance(headers, dict) else None


def check_rendered(librechat: object, name: str = SERVER) -> str | None:
    """The header's value, checked against the scale; RagChatError otherwise."""
    value = rendered_class(librechat, name)
    if value is None:
        return None
    try:
        return model_routes.check_class(value, f"mcpServers.{name}.headers.{HEADER}")
    except model_routes.ModelRoutesError as exc:
        raise RagChatError(str(exc)) from None


def raised_by_overlay(rendered: str | None, computed: str) -> bool:
    return rendered is not None and model_routes.rank(rendered) > model_routes.rank(computed)


def web_tools(librechat: object, profiles: Iterable[str]) -> list[str]:
    """The tools of the chat that fetch from outside while the profile librechat-websearch
    runs them: its web search (`webSearch`) and the MCP entry of the scraper."""
    if WEB_PROFILE not in set(profiles) or not isinstance(librechat, dict):
        return []
    found = [WEB_SEARCH_KEY] if librechat.get(WEB_SEARCH_KEY) else []
    servers = librechat.get("mcpServers")
    if isinstance(servers, dict):
        found += [name for name in WEB_TOOL_SERVERS if name in servers]
    return found

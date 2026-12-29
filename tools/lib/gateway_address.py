"""The neutral name of the model gateway (add-on contract generation 32).

A consumer of model calls names the gateway `model-gateway`, never the product behind it.
The name is a network alias of the gateway that serves the consumers, so it resolves only on
the networks where the core gives it: `papaia-net`, the chat's and the add-ons' networks the
gateway joins and the network of the profile `rag`. An alias does not reach another host: in
a distributed installation the consumers keep the address of the service itself.

Which gateway serves the consumers is PAPAIA_MODEL_GATEWAY of the root `.env`: `agentgateway`
on a new installation, `litellm` where nothing is set (an installation from before, and every
distributed one). The other gateway may run beside it and keeps its own name only. While
LiteLLM is off, agentgateway also answers to `litellm`, so that what was written for LiteLLM's
name keeps working.

What stays on the service's own name: the gateway's management API (module keys, replay,
the manager's usage page), its metrics and the public route of its admin UI. They belong to
that product, not to "the model gateway".
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from . import common

NAME = "model-gateway"
# The two gateways, by their Compose service and profile.
LITELLM = "litellm"
AGENTGATEWAY = "agentgateway"
GATEWAYS = (AGENTGATEWAY, LITELLM)
# The setting of the root `.env` that says which of them serves the consumers.
SETTING = "PAPAIA_MODEL_GATEWAY"
# The alias of LiteLLM's service on papaia-net (src/ai/litellm/docker-compose.yml), derived
# from SETTING by `setup` and `render`: the neutral name while LiteLLM serves the consumers,
# else a name nobody calls. Compose cannot drop an alias, only rename it.
ALIAS_KEY = "PAPAIA_LITELLM_ALIAS"
STANDBY_ALIAS = "model-gateway-standby"
# The operator's word that no forward of an own reverse proxy (external_proxy) to the gateway
# inside the installation is left. Some forwards look like a caller inside to the gateway.
FORWARDS_KEY = "PAPAIA_GATEWAY_FORWARDS_REMOVED"
FORWARDS_FLAG = "--gateway-forwards-removed"
FORWARDS = (
    "a plain proxy_pass to litellm:4000, model-gateway:4000 or agentgateway:4000, an "
    "`upstream litellm {}` block, a proxy that adds only Via or X-Forwarded-Port, -Scheme or "
    "-Server, one that only sets `proxy_set_header Host $host;` while a client sends one of "
    "these three host names, and one that passes the client's `Connection` header on and "
    "sends one of them"
)

def forwards_unconfirmed(root: Mapping[str, str]) -> bool:
    """Whether an own reverse proxy is in front and nobody has said that no forward to the
    gateway inside is left."""
    return (root.get("REVERSE_PROXY_PROVIDER") == "external_proxy"
            and not root.get(FORWARDS_KEY))
PORT = 4000
# The setting every consumer reads; the root `.env` may set it (src/.env.example).
KEY = "PAPAIA_MODEL_GATEWAY_URL"
URL = f"http://{NAME}:{PORT}"
ACROSS_NODES_URL = f"http://{LITELLM}:{PORT}"
# The gateway as a configuration may name it.
URLS = (URL, ACROSS_NODES_URL)


def active(root: Mapping[str, str]) -> str:
    """The gateway that serves the consumers, by the root `.env`."""
    value = str(root.get(SETTING) or "").strip()
    return AGENTGATEWAY if value == AGENTGATEWAY else LITELLM


def litellm_alias(root: Mapping[str, str]) -> str:
    """The value of ALIAS_KEY."""
    return STANDBY_ALIAS if active(root) == AGENTGATEWAY else NAME


def running(root: Mapping[str, str]) -> list[str]:
    """The gateway services that join a network on which the gateway is called: the one that
    serves the consumers, and LiteLLM beside agentgateway while its profile is on, for what
    calls it by its own name."""
    if active(root) == LITELLM:
        return [LITELLM]
    both = LITELLM in common.cluster_profiles(dict(root))
    return [AGENTGATEWAY, LITELLM] if both else [AGENTGATEWAY]


def aliases(service: str, root: Mapping[str, str]) -> list[str]:
    """The further names of the gateway service `service` on such a network."""
    if service != active(root):
        return []
    if service == AGENTGATEWAY and LITELLM not in common.cluster_profiles(dict(root)):
        return [NAME, LITELLM]
    return [NAME]


def answering(service: str, root: Mapping[str, str]) -> str:
    """The Compose service that answers to the name of the core service `service`:
    agentgateway for `litellm` while it has that name (`aliases`), else `service` itself."""
    if service == LITELLM and LITELLM in aliases(AGENTGATEWAY, root):
        return AGENTGATEWAY
    return service


def on_networks(service: str, root: Mapping[str, str], networks: Iterable[str]) -> object:
    """The `networks` of the gateway service `service` in an override."""
    names = aliases(service, root)
    if not names:
        return list(networks)
    return {network: {"aliases": list(names)} for network in networks}


def service_of(name: object) -> object:
    """The Compose service an entry of `networks.attach` stands for in a manifest: both
    names of the gateway are one. Which service joins is decided by `running`."""
    return LITELLM if name == NAME else name


def services_of(names: Iterable) -> list:
    """`names` with the neutral name resolved, each service once, in their order."""
    found: list = []
    for name in names:
        service = service_of(name)
        if service not in found:
            found.append(service)
    return found


def across_nodes(document: object) -> object:
    """A configuration of a distributed installation: every address of the neutral name is
    the address of the service."""
    if isinstance(document, dict):
        return {key: across_nodes(value) for key, value in document.items()}
    if isinstance(document, list):
        return [across_nodes(value) for value in document]
    if not isinstance(document, str):
        return document
    if document == f"{NAME}:{PORT}":
        return f"{LITELLM}:{PORT}"
    if document == URL or document.startswith(URL + "/"):
        return ACROSS_NODES_URL + document[len(URL):]
    return document

"""The neutral name of the model gateway (add-on contract generation 32).

A consumer of model calls names the gateway `model-gateway`, never the product behind it.
The name is a network alias of the service that answers it, so it resolves only on the
networks where the core gives it: `papaia-net`, the core's own internal networks and every
add-on network the gateway joins. An alias does not reach another host: in a distributed
installation the consumers keep the address of the service itself.

What stays on the service's own name: the gateway's management API (module keys, replay,
the manager's usage page), its metrics and the public route of its admin UI. They belong to
that product, not to "the model gateway".
"""

from __future__ import annotations

from collections.abc import Iterable

NAME = "model-gateway"
# The Compose service that answers the name.
SERVICE = "litellm"
PORT = 4000
# The setting every consumer reads; the root `.env` may set it (src/.env.example).
KEY = "PAPAIA_MODEL_GATEWAY_URL"
URL = f"http://{NAME}:{PORT}"
ACROSS_NODES_URL = f"http://{SERVICE}:{PORT}"
# The gateway as a configuration may name it.
URLS = (URL, ACROSS_NODES_URL)


def service_of(name: object) -> object:
    """The Compose service behind an entry of `networks.attach`."""
    return SERVICE if name == NAME else name


def services_of(names: Iterable) -> list:
    """`names` with the neutral name resolved, each service once, in their order."""
    found: list = []
    for name in names:
        service = service_of(name)
        if service not in found:
            found.append(service)
    return found


def aliased(networks: Iterable[str]) -> dict:
    """The `networks` of the gateway's service in an override, with the name on each."""
    return {network: {"aliases": [NAME]} for network in networks}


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
        return f"{SERVICE}:{PORT}"
    if document == URL or document.startswith(URL + "/"):
        return ACROSS_NODES_URL + document[len(URL):]
    return document

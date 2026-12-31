"""The link between the nodes of a distributed installation.

Every service keeps its address (`litellm:4000`, `keycloak:8443`, `librechat:3080`) on every
node. On a node where a service does not run, a link gateway carries the service's name as a
network alias on `papaia-net` and listens on its usual port. The gateway wraps the connection
in mutual TLS and hands it to the gateway of the node the service runs on, which unwraps it
and forwards it to the real container. The inner protocol is never touched: HTTP, WebSocket,
SSE and Keycloak's own TLS (with its certificate for the name `keycloak`) pass through as they
are.

    caller node                               target node
    librechat --> keycloak:8443  ==mTLS==>  :7443 --SNI keycloak--> keycloak:8443
                  (gateway alias)            (link port, client certificate required)

What this module decides, all of it from the topology and the static `EDGES` table:

* **which connections cross a node boundary** (`plan`): an edge whose caller and target share
  a node produces nothing;
* **the gateway configuration of each node** (HAProxy in TCP mode): one frontend per remote
  service on the caller side, one link port on the target side that requires a client
  certificate of the link CA, routes by SNI and only lets a client node reach the services
  the edge table allows it. A peer that is down means a refused connection, never a
  clear-text fallback: no backend has a server without `ssl verify required`;
* **the link CA** (`ensure_pki`): separate from the Keycloak CA. Its key stays in
  `$PAPAIA_CONFIG_DIR/link-ca/` on the controller; a node receives its own leaf certificate
  and key and the CA certificate, nothing else;
* **the firewall matrix** (`firewall_rules`): the connections the installation really uses.
  papaia never applies firewall rules itself.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import subprocess
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import yaml

from . import common, idp_bridge, topology
from .topology import Node, Topology, active_services

if TYPE_CHECKING:
    from . import addon_link

GATEWAY_PROFILE = "link-gateway"
GATEWAY_SERVICE = "link-gateway"
GATEWAY_FRAGMENT = "src/infra/link-gateway/docker-compose.yml"
GATEWAY_OVERRIDE = "docker-compose.link-gateway.override.yml"
# Where the gateway hands over what it carries for an add-on (lib/addon_link.py). The core's
# gateway is on no network of an add-on: its ports would open the core's routes there.
RELAY_NETWORK = "papaia-link-relay"
# Where the official HAProxy image reads its configuration.
GATEWAY_CONFIG_PATH = "/usr/local/etc/haproxy"

CA_DIR = "link-ca"
LINK_DIR = "link"
LEAF_DAYS = 397
CA_DAYS = 3650
RENEW_WARN_DAYS = 30

# Long enough for a streamed answer that pauses between tokens; the services' own
# timeouts still apply inside the tunnel. It only applies once both sides are connected:
# before that the short timeouts do, so a peer that opens connections and then idles in
# the TLS handshake or before its first bytes holds no slot for long.
TUNNEL_TIMEOUT = "1h"
IDLE_TIMEOUT = "30s"
HANDSHAKE_TIMEOUT = "10s"
CONNECT_TIMEOUT = "5s"
CHECK_INTERVAL = "5s"


class LinkError(Exception):
    """A topology the link cannot serve (two remote services on one port), or a failure
    to create the link certificates."""


@dataclass(frozen=True)
class Edge:
    """One connection a service opens to another, by the address it uses."""

    caller: str  # catalogue service that opens the connection
    target: str  # catalogue service it reaches
    host: str  # the name the caller dials (a Compose service, or the public auth host)
    port: int
    purpose: str
    required: bool = True
    # Set where the service runs on more than one node (the proxy): the node the
    # connection leaves from, or the node it goes to. Empty: the service's node.
    caller_node: str = ""
    target_node: str = ""
    # The name the edge is asked for on the link port, where it is not `host`: a service
    # reached on a second port needs a name of its own there.
    sni: str = ""
    # The Compose service the target node forwards to, where it is not `host`.
    forward: str = ""


# Every connection between catalogue services, by the address the caller uses. A
# connection inside one service (LibreChat to its MongoDB) is not listed: it never
# crosses a node.
EDGES: tuple[Edge, ...] = (
    Edge("librechat", "keycloak", "keycloak", 8443, "OIDC token exchange and keys"),
    Edge("librechat", "litellm", "litellm", 4000, "chat completions"),
    Edge("librechat", "rag", "qdrant-mcp", 8000, "MCP search tools", required=False),
    Edge("librechat", "rag", "qdrant-ingest", 8300, "MCP ingest tools", required=False),
    Edge("nginx", "keycloak", "keycloak", 8443, "public auth host and oauth2-proxy sign-in"),
    Edge("nginx", "librechat", "librechat", 3080, "public chat URL"),
    Edge("nginx", "litellm", "litellm", 4000, "public LiteLLM URL", required=False),
    Edge("nginx", "localai", "localai", 8080, "public LocalAI URL", required=False),
    Edge("nginx", "manager", "papaia-manager", 8000, "public manager URL", required=False),
    Edge("nginx", "rag", "qdrant", 6333, "public Qdrant URL", required=False),
    Edge("litellm", "keycloak", "keycloak", 8443, "admin UI sign-in", required=False),
    Edge("litellm", "localai", "localai", 8080, "local models", required=False),
    Edge("litellm", "voice", "speaches", 8000, "speech-to-text", required=False),
    Edge("litellm", "voice", "chatterbox", 8004, "text-to-speech", required=False),
    Edge("localai", "keycloak", "keycloak", 8443, "API sign-in", required=False),
    Edge("websearch", "litellm", "litellm", 4000, "reranking and extraction", required=False),
    Edge("web-search-mcp", "websearch", "searxng", 8080, "web search of the workplace"),
    Edge("web-search-mcp", "keycloak", "keycloak", 8443, "JWKS fetch", required=False),
    Edge("rag", "litellm", "litellm", 4000, "embeddings"),
    Edge("rag", "keycloak", "keycloak", 8443, "MCP sign-in", required=False),
    Edge(
        "librechat",
        "knowledge-map",
        "knowledge-map-mcp",
        8200,
        "MCP knowledge-source lookup",
        required=False,
    ),
    Edge("knowledge-map", "litellm", "litellm", 4000, "routing embeddings"),
    Edge("knowledge-map", "keycloak", "keycloak", 8443, "JWKS fetch", required=False),
    Edge("memory", "keycloak", "keycloak", 8443, "JWKS fetch"),
    Edge("litellm", "memory", "papaia-memory", 8080, "memory of the person", required=False),
    Edge("keycloak", "smtp", "smtp-relay", 587, "password reset mail", required=False),
    Edge("me", "smtp", "smtp-relay", 587, "test message by mail", required=False),
    Edge("manager", "keycloak", "keycloak", 8443, "Users & Roles"),
    Edge("manager", "litellm", "litellm", 4000, "Models & Usage", required=False),
    # agentgateway. The callers of models are those of LiteLLM above (`_declared`).
    Edge("nginx", "agentgateway", "agentgateway", 15002, "administration UI and public /v1",
         required=False, sni="agentgateway-web"),
    Edge("manager", "agentgateway", "agentgateway", 15001, "Models & Usage", required=False,
         sni="agentgateway-manage"),
    Edge("agentgateway", "keycloak", "keycloak", 8443, "admin UI sign-in", required=False),
    Edge("agentgateway", "localai", "localai", 8080, "local models", required=False),
    Edge("agentgateway", "voice", "speaches", 8000, "speech-to-text", required=False),
    Edge("agentgateway", "voice", "chatterbox", 8004, "text-to-speech", required=False),
    Edge("agentgateway", "memory", "papaia-memory", 8080, "memory of the person",
         required=False),
)

# The memory processor behind agentgateway is on two internal networks only, and dials
# papaia-memory on this one: the gateway of its node carries the name there.
PROCESSOR_NETWORK = "papaia-memory-processor-net"

# Services that discover the identity provider through its public URL from inside the
# container (LibreChat fetches the issuer's discovery document). Where the proxy runs on
# another node, the gateway carries the public auth host name as well and passes the TCP
# stream to the proxy's port 443 there: the real certificate, no split DNS.
PUBLIC_AUTH_CALLERS = ("librechat", "localai", "rag", "manager", "litellm", "knowledge-map",
                       "memory")


@dataclass(frozen=True)
class Route:
    """One remote address a caller node reaches through its gateway."""

    host: str
    port: int
    target_node: str
    target_host: str  # the Compose service on the target node
    target_port: int
    target_service: str
    purposes: tuple[str, ...]
    required: bool
    server_name: str = ""
    # The network the gateway carries `host` on, where it is not papaia-net.
    network: str = ""

    @property
    def sni(self) -> str:
        return self.server_name or self.host


@dataclass
class NodeLink:
    node: str
    # Caller side: what this node reaches on other nodes.
    routes: list[Route] = field(default_factory=list)
    # Target side: SNI name -> (local host, port, client nodes allowed).
    inbound: dict[str, tuple[str, int, list[str]]] = field(default_factory=dict)
    # What this node carries for add-ons (lib/addon_link.py), by add-on.
    lanes: dict[str, list[addon_link.Lane]] = field(default_factory=dict)

    @property
    def aliases(self) -> list[str]:
        return sorted({route.host for route in self.routes})

    @property
    def peers(self) -> list[str]:
        return sorted({route.target_node for route in self.routes})


@dataclass
class LinkPlan:
    topology: Topology
    nodes: dict[str, NodeLink]
    # The Compose project of the core, for the name of RELAY_NETWORK.
    project: str = "papaia"

    def for_node(self, name: str) -> NodeLink:
        return self.nodes[name]


def _auth_host(env: dict[str, str]) -> str | None:
    """The public auth host name, when the bundled Keycloak serves it by name."""
    if env.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
        return None
    try:
        parts = urlsplit(env.get("AUTH_HOST", ""))
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not host or port is not None or "." not in host:
        return None
    return host


def _published(edge: Edge, env: dict[str, str]) -> bool:
    """Whether the proxy publishes the edge's target. A service in PUBLISHED_ON_REQUEST has
    no route from the proxy until its public URL is a host name of its own."""
    if edge.caller != "nginx" or edge.target not in topology.PUBLISHED_ON_REQUEST:
        return True
    public_url = topology.CATALOGUE[edge.target].public_url
    return public_url is not None and topology.is_public_url(env.get(public_url[1], ""))


# What every proxy reaches, whether or not it serves the target's public URL: the login
# sidecar of each proxy redeems its codes at Keycloak.
EVERY_PROXY_TARGETS = ("keycloak", idp_bridge.SERVICE)

# The start gate of papaia-lifecycle (lib/startgate.py: CHECK_SERVICE, CHECK_PORT), which
# every proxy asks for every request. A proxy on another node than papaia-lifecycle reaches
# it through the link, on a port of its own: the check listens on 8080, which LocalAI's
# address takes on the link already, and the gateway carries one service per port. The
# gateway on the check's node forwards to the real port (`_target_host`); the proxy's gate
# block dials GATE_LINK_PORT where its node reaches the check that way (gate_check_port).
GATE_CHECK_SERVICE = "papaia-startgate-check"
GATE_CHECK_PORT = 8080
GATE_LINK_PORT = 8081
GATE_CHECK = Edge(
    "nginx", "lifecycle", GATE_CHECK_SERVICE, GATE_LINK_PORT, "start gate check",
    required=False,
)


def _public_host(service: str, env: dict[str, str]) -> str:
    public_url = topology.CATALOGUE[service].public_url
    if public_url is None:
        return ""
    try:
        return (urlsplit(env.get(public_url[1], "")).hostname or "").lower()
    except ValueError:
        return ""


def _proxy_nodes_of(topo: Topology, edge: Edge, env: dict[str, str]) -> tuple[str, ...]:
    """The proxy nodes an edge from the proxy leaves from: every proxy for the targets all
    of them need, else the one that serves the target's public URL."""
    if edge.target in EVERY_PROXY_TARGETS or not topo.multi_proxy:
        return topo.proxy_nodes
    return (topo.proxy_of_host(_public_host(edge.target, env), edge.target),)


def _declared(active: list[str]) -> tuple[Edge, ...]:
    """EDGES for this installation. While agentgateway is the model gateway the callers of
    models still dial LiteLLM's address, and the gateway's node hands it to agentgateway.
    The proxy is not among them: it publishes agentgateway on its own port. With an external
    Keycloak the bridge answers to Keycloak's address; the core's own services call the
    provider at its public one, so none of these connections is required."""
    declared = EDGES
    if idp_bridge.SERVICE in active and "keycloak" not in active:
        declared = tuple(
            replace(edge, target=idp_bridge.SERVICE, forward=idp_bridge.SERVICE, required=False,
                    purpose="external Keycloak under its inner name")
            if edge.target == "keycloak" else edge
            for edge in EDGES
        )
    if topology.LITELLM_SERVICE in active or topology.AGENTGATEWAY_SERVICE not in active:
        return declared
    return tuple(
        replace(edge, target=topology.AGENTGATEWAY_SERVICE,
                forward=topology.AGENTGATEWAY_SERVICE)
        if edge.target == topology.LITELLM_SERVICE and edge.caller != topology.PROXY_SERVICE
        else edge
        for edge in declared
    )


def edges(topo: Topology, active: list[str], env: dict[str, str] | None = None) -> list[Edge]:
    """The edges that cross a node boundary in this topology. An edge of the proxy leaves
    from the proxy node that needs it; with several proxies it carries that node."""
    env = env or {}
    found: list[Edge] = []
    for edge in _declared(active):
        if edge.caller not in active or edge.target not in active or not _published(edge, env):
            continue
        target_node = topo.node_of(edge.target)
        if edge.caller != topology.PROXY_SERVICE:
            if topo.node_of(edge.caller) != target_node:
                found.append(edge)
            continue
        for node in _proxy_nodes_of(topo, edge, env):
            if node != target_node:
                found.append(replace(edge, caller_node=node) if topo.multi_proxy else edge)
    if GATE_CHECK.target in active and topology.PROXY_PROFILE in active:
        for node in topo.proxy_nodes:
            if node != topo.node_of(GATE_CHECK.target):
                found.append(
                    replace(GATE_CHECK, caller_node=node) if topo.multi_proxy else GATE_CHECK
                )
    auth_host = _auth_host(env)
    if auth_host and "keycloak" in active and topology.PROXY_SERVICE in active:
        # The proxy that serves the public auth host; one in front of every proxy node
        # would make the name resolve to two nodes.
        auth_node = topo.proxy_of_host(auth_host, "keycloak")
        for caller in PUBLIC_AUTH_CALLERS:
            if caller in active and topo.node_of(caller) != auth_node:
                found.append(
                    Edge(
                        caller,
                        topology.PROXY_SERVICE,
                        auth_host,
                        443,
                        "OIDC discovery via the public auth host",
                        target_node=auth_node if topo.multi_proxy else "",
                    )
                )
    return found


def _target_host(edge: Edge) -> tuple[str, int]:
    """Where the target node's gateway forwards the edge to."""
    if edge.target == "nginx" and edge.port == 443:
        return "nginx-proxy-manager", 443
    if edge.host == GATE_CHECK_SERVICE:
        return GATE_CHECK_SERVICE, GATE_CHECK_PORT
    return edge.forward or edge.host, edge.port


def _callers(host: str) -> str:
    """Who dials an address, for a message that says what to move."""
    found = sorted({edge.caller for edge in EDGES if edge.host == host})
    return "called by " + ", ".join(found) if found else "called from this node"


def _or_move(topo: Topology, node: str, *hosts: str) -> str:
    """The second way out, for the targets that may run on this node at all."""
    movable = [
        host
        for host in hosts
        for edge in EDGES
        if edge.host == host and edge.target not in topology.CONTROLLER_ONLY
    ]
    return f", or '{movable[0]}' on '{node}'" if movable else ""


def plan(topo: Topology, active_profiles: list[str], env: dict[str, str]) -> LinkPlan:
    active = active_services(active_profiles)
    nodes = {name: NodeLink(name) for name in topo.nodes}
    routes: dict[tuple[str, str, int], dict] = {}
    for edge in edges(topo, active, env):
        caller_node = edge.caller_node or topo.node_of(edge.caller)
        target_node = edge.target_node or topo.node_of(edge.target)
        key = (caller_node, edge.host, edge.port)
        entry = routes.setdefault(
            key,
            {"edge": edge, "target_node": target_node, "purposes": [], "required": False},
        )
        if entry["target_node"] != target_node:
            raise LinkError(f"'{edge.host}:{edge.port}' resolves to two nodes from '{caller_node}'")
        if edge.purpose not in entry["purposes"]:
            entry["purposes"].append(edge.purpose)
        entry["required"] = entry["required"] or edge.required
        local_host, local_port = _target_host(edge)
        sni_entry = nodes[target_node].inbound.setdefault(
            edge.sni or edge.host, (local_host, local_port, [])
        )
        if caller_node not in sni_entry[2]:
            sni_entry[2].append(caller_node)

    for (caller_node, host, port), entry in sorted(routes.items()):
        edge = entry["edge"]
        local_host, local_port = _target_host(edge)
        nodes[caller_node].routes.append(
            Route(
                host=host,
                port=port,
                target_node=entry["target_node"],
                target_host=local_host,
                target_port=local_port,
                target_service=edge.target,
                purposes=tuple(entry["purposes"]),
                required=entry["required"],
                server_name=edge.sni,
                network=(PROCESSOR_NETWORK
                         if (edge.caller, edge.target)
                         == (topology.AGENTGATEWAY_SERVICE, "memory") else ""),
            )
        )

    for link in nodes.values():
        by_port: dict[int, str] = {}
        for route in link.routes:
            other = by_port.setdefault(route.port, route.host)
            if other != route.host:
                raise LinkError(
                    f"node '{link.node}' reaches both '{other}' ({_callers(other)}) and"
                    f" '{route.host}' ({_callers(route.host)}) on port {route.port} on other"
                    " nodes; the gateway can carry only one of them per port. Place the"
                    f" callers elsewhere{_or_move(topo, link.node, other, route.host)}."
                )
        if link.inbound and topo.link_port in {r.port for r in link.routes}:
            raise LinkError(
                f"node '{link.node}' reaches a service on port {topo.link_port}, which is"
                " also its link port; choose another link port"
            )
    return LinkPlan(topo, nodes)


# ─────────────────────────────────────────────────────────────────────────
# Gateway configuration
# ─────────────────────────────────────────────────────────────────────────


def _ident(text: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in text)


def link_bind_address(node: Node) -> str:
    """The address the link port is published on: the node's address when it is an IP
    literal, otherwise every address of the node."""
    return topology.address_bind(node)


def config_head(title: str, maxconn: int) -> list[str]:
    """What every gateway configuration starts with."""
    return [
        title,
        "# it is rewritten on every render.",
        "global",
        "    log stdout format raw local0 info",
        f"    maxconn {maxconn}",
        "    ssl-default-bind-options ssl-min-ver TLSv1.2",
        "    ssl-default-server-options ssl-min-ver TLSv1.2",
        "",
        "resolvers docker",
        "    nameserver dns 127.0.0.11:53",
        "    hold valid 10s",
        "",
        "defaults",
        "    mode tcp",
        "    log global",
        "    option tcplog",
        "    option clitcpka",
        "    option srvtcpka",
        f"    timeout connect {CONNECT_TIMEOUT}",
        f"    timeout client-hs {HANDSHAKE_TIMEOUT}",
        f"    timeout client {IDLE_TIMEOUT}",
        f"    timeout server {IDLE_TIMEOUT}",
        f"    timeout tunnel {TUNNEL_TIMEOUT}",
        "    timeout client-fin 30s",
        "    timeout server-fin 30s",
    ]


def peer_server(topo: Topology, target_node: str, sni: str) -> str:
    """The `server` line to a service of another node, by the name `sni` it has on the link.

    verify required + the link CA: a peer without a certificate of this installation is
    never talked to, and there is no server without TLS. The peer's certificate is checked
    against the SNI name: only the node that serves this service on the link has it in its
    certificate."""
    peer, conf = topo.nodes[target_node], GATEWAY_CONFIG_PATH
    return (
        f"    server {_ident(target_node)} {peer.address}:{topo.link_port}"
        f" ssl verify required ca-file {conf}/ca.crt crt {conf}/node.pem"
        f" sni str({sni}) check check-ssl check-sni {sni}"
        f" inter {CHECK_INTERVAL} fastinter 1s downinter 2s rise 1 fall 3"
    )


def local_server(host: str, port: int) -> str:
    """The `server` line to a container of this node."""
    return f"    server local {host}:{port} resolvers docker init-addr last,libc,none"


def haproxy_config(plan_: LinkPlan, node: str) -> str:
    topo = plan_.topology
    link = plan_.for_node(node)
    conf = f"{GATEWAY_CONFIG_PATH}"
    title = f"# Link gateway of node '{node}'. Generated by papaia-ctl -- do not edit;"
    lines = config_head(title, 4096)
    if link.routes:
        lines += ["", "# --- outgoing: services of other nodes, under their usual names ---"]
    for route in link.routes:
        name = f"{_ident(route.host)}_{route.port}"
        lines += [
            "",
            f"# {route.host}:{route.port} on '{route.target_node}': {', '.join(route.purposes)}",
            f"frontend out_{name}",
            f"    bind :{route.port}",
            f"    default_backend peer_{name}",
            f"backend peer_{name}",
            peer_server(topo, route.target_node, route.sni),
        ]
    if link.inbound:
        lines += [
            "",
            "# --- incoming: the link port ---",
            "frontend link_in",
            f"    bind :{topo.link_port} ssl crt {conf}/node.pem ca-file {conf}/ca.crt"
            " verify required",
        ]
        clients = sorted({c for _h, (_lh, _lp, cs) in link.inbound.items() for c in cs})
        for client in clients:
            lines.append(f"    acl client_{_ident(client)} ssl_c_s_dn(CN) -m str {client}")
        for host, (_local_host, _local_port, allowed) in sorted(link.inbound.items()):
            acl = f"to_{_ident(host)}"
            lines.append(f"    acl {acl} ssl_fc_sni -m str {host}")
            for client in sorted(allowed):
                lines.append(f"    use_backend in_{_ident(host)} if {acl} client_{_ident(client)}")
        lines += [
            "    default_backend link_refused",
            "",
            "backend link_refused",
            "    tcp-request content reject",
        ]
        for host, (local_host, local_port, _allowed) in sorted(link.inbound.items()):
            lines += [
                "",
                f"backend in_{_ident(host)}",
                local_server(local_host, local_port),
            ]
    return "\n".join(lines) + "\n"


def gateway_image(repo_root: Path) -> str:
    """The gateway image pinned in the gateway's Compose fragment."""
    doc = yaml.safe_load((Path(repo_root) / GATEWAY_FRAGMENT).read_text(encoding="utf-8"))
    image = (((doc or {}).get("services") or {}).get(GATEWAY_SERVICE) or {}).get("image")
    if not isinstance(image, str):
        raise LinkError(f"{GATEWAY_FRAGMENT} pins no image for {GATEWAY_SERVICE}")
    return image


def gateway_override(plan_: LinkPlan, node: Node, bundle_root: str, image: str = "") -> dict:
    """The node-specific part of the gateway's Compose service. `image` is the gateway
    image behind the installation's image mirror, or empty without one: the core's mirror
    override names only services of the core project, and the gateway is not one."""
    topo = plan_.topology
    link = plan_.for_node(node.name)
    service: dict = {
        "volumes": [f"{bundle_root.rstrip('/')}/{LINK_DIR}:{GATEWAY_CONFIG_PATH}:ro"],
    }
    if image:
        service["image"] = image
    if link.inbound:
        service["ports"] = [f"{link_bind_address(node)}:{topo.link_port}:{topo.link_port}"]
    names: dict[str, set[str]] = {"papaia-net": set()}
    for route in link.routes:
        names.setdefault(route.network or "papaia-net", set()).add(route.host)
    service["networks"] = {
        net: {"aliases": sorted(hosts)} if hosts else None for net, hosts in names.items()
    }
    if not link.lanes:
        return {"services": {GATEWAY_SERVICE: service}}
    service["networks"][RELAY_NETWORK] = None
    return {
        "services": {GATEWAY_SERVICE: service},
        "networks": {RELAY_NETWORK: {"name": relay_network(plan_)}},
    }


def relay_network(plan_: LinkPlan) -> str:
    """The Docker name of RELAY_NETWORK in this installation."""
    return f"{plan_.project}-link-relay"


def edge_summary(plan_: LinkPlan, node: str) -> dict:
    """What the node's own tools need to know about its link: the peers it calls and the
    addresses it serves. Written into the bundle as `link/edges.json`."""
    topo = plan_.topology
    link = plan_.for_node(node)
    return {
        "node": node,
        "link_port": topo.link_port,
        "outgoing": [
            {
                "host": route.host,
                "port": route.port,
                "peer": route.target_node,
                "peer_address": topo.nodes[route.target_node].address,
                "purposes": list(route.purposes),
                "required": route.required,
            }
            for route in link.routes
        ]
        + [
            {
                "host": route.target,
                "port": route.port,
                "peer": route.target_node,
                "peer_address": topo.nodes[route.target_node].address,
                "purposes": [f"add-on {route.addon}"],
                "required": False,
                "addon": route.addon,
                "network": route.network,
            }
            for lanes in link.lanes.values()
            for lane in lanes
            for route in lane.outgoing
        ],
        "incoming": [
            {"host": host, "forward": f"{lh}:{lp}", "clients": sorted(clients)}
            for host, (lh, lp, clients) in sorted(link.inbound.items())
        ],
    }


# ─────────────────────────────────────────────────────────────────────────
# Link PKI
# ─────────────────────────────────────────────────────────────────────────


def ca_dir(config_dir: Path) -> Path:
    return config_dir / CA_DIR


def leaf_dir(config_dir: Path, node: str) -> Path:
    """The node's link key and certificate on the controller. Outside the bundle
    directory, which is rewritten on every render."""
    return config_dir / "nodes" / node / LINK_DIR


def _openssl(args: list[str]) -> None:
    try:
        done = subprocess.run(
            ["openssl", *args], capture_output=True, text=True, timeout=60, check=False
        )
    except FileNotFoundError as exc:
        raise LinkError("openssl not found; it is needed for the link certificates") from exc
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip().splitlines()
        raise LinkError(f"openssl {args[0]} failed: {detail[-1] if detail else done.returncode}")


def _new_key(path: Path) -> None:
    tmp = path.with_suffix(".tmp")
    _openssl(
        ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(tmp)]
    )
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def ensure_ca(config_dir: Path) -> tuple[Path, Path]:
    """The link CA's key and certificate, created on first use."""
    directory = ca_dir(config_dir)
    key, cert = directory / "ca.key", directory / "ca.crt"
    if key.is_file() and cert.is_file():
        return key, cert
    common.ensure_dir(directory)
    os.chmod(directory, 0o700)
    _new_key(key)
    _openssl(
        [
            "req",
            "-new",
            "-x509",
            "-key",
            str(key),
            "-out",
            str(cert),
            "-days",
            str(CA_DAYS),
            "-subj",
            "/CN=papaia-link-ca/O=papAIa",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]
    )
    return key, cert


def leaf_names(node: Node, serves: list[str] | tuple[str, ...] = ()) -> list[str]:
    """The subject alternative names of a node's link certificate: the node itself, and
    every name it serves on its link port. A gateway that sets SNI checks the peer's
    certificate against that name, so the edge node proves it may answer for `keycloak`,
    not only that it holds a certificate of this installation."""
    names = [f"DNS:{node.name}"]
    try:
        ipaddress.ip_address(node.address)
        names.append(f"IP:{node.address}")
    except ValueError:
        if node.address:
            names.append(f"DNS:{node.address}")
    names += [f"DNS:{host}" for host in sorted(set(serves)) if f"DNS:{host}" not in names]
    return names


def issue_leaf(
    config_dir: Path, node: Node, *, serves: list[str] | tuple[str, ...] = (), force: bool = False
) -> tuple[Path, Path]:
    """The node's link key and certificate, signed by the link CA. Kept unless `force`
    (`papaia-ctl node renew-link`) or its names changed: a new address, or services
    placed on the node or taken off it."""
    ca_key, ca_cert = ensure_ca(config_dir)
    directory = leaf_dir(config_dir, node.name)
    key, cert = directory / "node.key", directory / "node.crt"
    names = leaf_names(node, serves)
    stamp = directory / "names"
    current = stamp.read_text(encoding="utf-8").split() if stamp.is_file() else []
    # A new link CA (the old one deleted to shut out a compromised node) reissues every leaf.
    issuer_stamp = directory / "issuer"
    issuer = hashlib.sha256(ca_cert.read_bytes()).hexdigest()
    signed_by = issuer_stamp.read_text(encoding="utf-8").strip() if issuer_stamp.is_file() else ""
    if (
        not force
        and key.is_file()
        and cert.is_file()
        and current == names
        and signed_by == issuer
    ):
        return key, cert
    common.ensure_dir(directory)
    os.chmod(directory, 0o700)
    # The new pair is made next to the old one and replaces it only once both exist, so a
    # failing openssl leaves the previous key and certificate as they were.
    new_key, new_cert = directory / "node.key.new", directory / "node.crt.new"
    _new_key(new_key)
    csr = directory / "node.csr"
    ext = directory / "node.ext"
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n"
        f"subjectAltName={','.join(names)}\n",
        encoding="utf-8",
    )
    try:
        _openssl(
            [
                "req",
                "-new",
                "-key",
                str(new_key),
                "-out",
                str(csr),
                "-subj",
                f"/CN={node.name}/O=papAIa",
            ]
        )
        _openssl(
            [
                "x509",
                "-req",
                "-in",
                str(csr),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(new_cert),
                "-days",
                str(LEAF_DAYS),
                "-extfile",
                str(ext),
            ]
        )
        os.replace(new_key, key)
        os.replace(new_cert, cert)
    finally:
        new_key.unlink(missing_ok=True)
        new_cert.unlink(missing_ok=True)
        csr.unlink(missing_ok=True)
        ext.unlink(missing_ok=True)
        (ca_dir(config_dir) / "ca.srl").unlink(missing_ok=True)
    common.atomic_write(stamp, "\n".join(names) + "\n")
    common.atomic_write(issuer_stamp, issuer + "\n")
    (directory / "address").unlink(missing_ok=True)
    return key, cert


def write_node_files(
    staging: Path, config_dir: Path, plan_: LinkPlan, node: Node, bundle_root: str,
    image: str = "",
) -> None:
    """The node's link material and gateway configuration, into its bundle. `image` as in
    gateway_override."""
    key, cert = issue_leaf(config_dir, node, serves=list(plan_.for_node(node.name).inbound))
    _ca_key, ca_cert = ensure_ca(config_dir)
    target = staging / LINK_DIR
    common.ensure_dir(target)
    common.atomic_write(target / "ca.crt", ca_cert.read_text(encoding="utf-8"))
    common.atomic_write(target / "node.crt", cert.read_text(encoding="utf-8"))
    common.atomic_write_private(target / "node.key", key.read_text(encoding="utf-8"))
    # HAProxy reads certificate and key from one file.
    common.atomic_write_private(
        target / "node.pem",
        cert.read_text(encoding="utf-8") + key.read_text(encoding="utf-8"),
    )
    common.atomic_write(target / "haproxy.cfg", haproxy_config(plan_, node.name))
    common.atomic_write(
        target / "edges.json", json.dumps(edge_summary(plan_, node.name), indent=2) + "\n"
    )
    common.atomic_write(
        staging / "overrides" / GATEWAY_OVERRIDE,
        common.generated_override_text(gateway_override(plan_, node, bundle_root, image)),
    )
    if plan_.for_node(node.name).lanes:
        from . import addon_link  # it builds on this module

        addon_link.write_node_files(staging, plan_, node, bundle_root, image)


def gate_check_port(config_dir: Path) -> int:
    """The port this node's proxy reaches the start gate check on: GATE_LINK_PORT where its
    link gateway carries the check from another node (the node's `link/edges.json`), else
    the check's own port. A single host has no link and always the latter."""
    try:
        topo = topology.load_config(config_dir)
    except (topology.TopologyError, OSError, ValueError, AttributeError, TypeError):
        topo = Topology()
    if topo.distributed and topo.controller:
        base = topology.bundle_dir(config_dir, topo.controller)
    else:
        base = config_dir
    try:
        summary = json.loads((base / LINK_DIR / "edges.json").read_text(encoding="utf-8"))
        outgoing = summary.get("outgoing") or []
    except (OSError, ValueError, AttributeError):
        return GATE_CHECK_PORT
    for route in outgoing if isinstance(outgoing, list) else []:
        if isinstance(route, dict) and route.get("host") == GATE_CHECK_SERVICE:
            port = route.get("port")
            if isinstance(port, int) and not isinstance(port, bool):
                return port
    return GATE_CHECK_PORT


def cert_not_after(path: Path) -> datetime | None:
    try:
        done = subprocess.run(
            ["openssl", "x509", "-enddate", "-noout", "-in", str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = done.stdout.strip().partition("=")[2]
    try:
        return datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ─────────────────────────────────────────────────────────────────────────
# Firewall matrix
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Rule:
    source: str
    destination: str
    destination_address: str
    port: int
    protocol: str
    purpose: str

    def to_dict(self) -> dict:
        return {
            "from": self.source,
            "to": self.destination,
            "to_address": self.destination_address,
            "port": self.port,
            "protocol": self.protocol,
            "purpose": self.purpose,
        }


def firewall_rules(plan_: LinkPlan) -> list[Rule]:
    """The connections between nodes this installation opens: SSH from the controller to
    every other node, and the link port wherever a node calls a service on another."""
    topo = plan_.topology
    rules: list[Rule] = []
    for node in topo.nodes.values():
        if node.name == topo.controller or node.is_local:
            continue
        rules.append(
            Rule(
                topo.controller,
                node.name,
                node.ssh_target,
                node.ssh_port,
                "tcp",
                "control channel (SSH, forced command)",
            )
        )
    pairs: dict[tuple[str, str], list[str]] = {}
    for link in plan_.nodes.values():
        for route in link.routes:
            pairs.setdefault((link.node, route.target_node), []).append(
                f"{route.host}:{route.port}"
            )
        for lanes in link.lanes.values():
            for carried in (route for lane in lanes for route in lane.outgoing):
                pairs.setdefault((link.node, carried.target_node), []).append(
                    f"{carried.target}:{carried.port} ({carried.addon})"
                )
    for (source, destination), hosts in sorted(pairs.items()):
        rules.append(
            Rule(
                source,
                destination,
                topo.nodes[destination].address,
                topo.link_port,
                "tcp",
                "link: " + ", ".join(sorted(set(hosts))),
            )
        )
    return rules


def format_rules(rules: list[Rule], fmt: str) -> str:
    if fmt == "json":
        return json.dumps([r.to_dict() for r in rules], indent=2)
    if fmt == "csv":
        lines = ["from,to,to_address,port,protocol,purpose"]
        lines += [
            ",".join(
                [
                    r.source,
                    r.destination,
                    r.destination_address,
                    str(r.port),
                    r.protocol,
                    '"' + r.purpose.replace('"', "'") + '"',
                ]
            )
            for r in rules
        ]
        return "\n".join(lines)
    header = ("FROM", "TO", "ADDRESS", "PORT", "PURPOSE")
    rows = [
        (r.source, r.destination, r.destination_address, f"{r.port}/{r.protocol}", r.purpose)
        for r in rules
    ]
    widths = [
        max(len(header[i]), *(len(row[i]) for row in rows)) if rows else len(header[i])
        for i in range(4)
    ]
    out = ["  ".join(header[i].ljust(widths[i]) for i in range(4)) + "  " + header[4]]
    out += ["  ".join(row[i].ljust(widths[i]) for i in range(4)) + "  " + row[4] for row in rows]
    if not rows:
        out.append("(no connections between nodes)")
    return "\n".join(out)

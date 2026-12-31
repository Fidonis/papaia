"""An add-on on one node, the core services it attaches to on others (ADR 0062).

On one host the core services an add-on names join its Docker networks, and both sides
call each other there by name. A Docker network ends at its node. Where a joined service
runs on another node than the add-on, this module stretches that one network over the link
(lib/link.py), for the connections the manifest names and for no other:

    node of the add-on                              node of the core service
    flow-api ──┐ papaia-papaia-flow-net             papaia-papaia-flow-net (a stand-in)
               ├─ lane: answers as keycloak:8443    lane: answers as flow-api:8080 ─┐
               │          │                               │                         ├─ keycloak
               │          └────── link port, mTLS, SNI ───┘                         └─ proxy

* **The add-on's node.** A lane is a small gateway container on the add-on's network. It
  answers there under the names of the joined services that run elsewhere, on their ports.
* **The service's node.** The network gets a stand-in of the same name, internal, made by
  the lanes' own Compose project. The core service joins it with the override it has on one
  host. A lane answers there under the names of the add-on's containers, on the ports the
  manifest declares for the services that call from that node.
* **Between them** runs the link as for the core: one published port per node, a client
  certificate, a name (SNI) per route, and a list of the nodes that may use it.

What decides who joins what is what decides it on one host: the generated overrides
(lib/gen_override.py, lib/egress.py, lib/chat_optin.py), read here. A pairing that brings a
service onto an add-on's network therefore brings its route, and one that is revoked takes
it away.

**One lane container per network.** The core's gateway joins none of these networks, since
every container of the network could then use its core routes. For the same reason a lane is
on one network of one add-on only: an isolated network of an add-on reaches what is declared
for that network and nothing of the others. The lanes meet the gateway on a network of their
own (link.RELAY_NETWORK). A network needs a further lane where two services behind it have
the same port, since a container has one address there; so add-ons are not held to the one
service per port of the core's own routes.

A service whose port is not known (SERVICE_PORTS) is not carried; `placement` refuses the
add-on before anything is installed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import (
    addon_core_env,
    chat_optin,
    common,
    deployment,
    egress,
    events,
    gen_override,
    idp_bridge,
    ingress,
    link,
    paperless_gate,
    topology,
)
from .topology import Topology

# Below the bundle's `link/`, which the containers of the link mount.
FOLDER = "addons"
ROLE = "addon-link"
ADDON_LABEL = "de.fidonis.addon"
# Set by the node's shim: the owner of the node's key file, which the lanes read.
USER_VARIABLE = "PAPAIA_LINK_USER"
# Where the core's gateway reaches a lane, one port per route.
FIRST_RELAY_PORT = 20001

# The ports a core service answers on, for an add-on that joined it: every service an add-on
# can use on another node. What is not here cannot be carried.
SERVICE_PORTS: dict[str, tuple[int, ...]] = {
    "agentgateway": (4000,),
    "chatterbox": (8004,),
    "connect": (8080,),
    "firecrawl": (3002,),
    "idp-bridge": (8443,),
    "keycloak": (8443,),
    "knowledge-map-mcp": (8200,),
    "librechat": (3080,),
    "litellm": (4000,),
    "localai": (8080,),
    "manager-tls": (8443,),
    "mcp-firecrawl": (3000,),
    "me-web": (8000,),
    "nginx-proxy-manager": (443,),
    "papaia-audit": (8443,),
    "papaia-chat-relay": (),
    "papaia-egress": (3128,),
    "papaia-work-bff": (8000,),
    "prefs": (8080,),
    "qdrant": (6333,),
    "qdrant-ingest": (8300,),
    "qdrant-ingest-tls": (8443,),
    "qdrant-mcp": (8000,),
    "qdrant-mcp-tls": (8443,),
    "searxng": (8080,),
    "smtp-relay": (587,),
    "speaches": (8000,),
}
# Services that only answer: joined, they never call the add-on.
_ANSWER_ONLY = frozenset({
    "agentgateway", "chatterbox", "firecrawl", "idp-bridge", "keycloak", "litellm", "localai",
    "manager-tls", "papaia-audit", "papaia-egress", "prefs", "qdrant", "qdrant-ingest-tls",
    "qdrant-mcp", "qdrant-mcp-tls", "searxng", "smtp-relay", "speaches",
})  # fmt: skip
# The ingester calls the receiver of events and nothing else of an add-on.
_EVENT_SENDERS = frozenset(gen_override.CORE_EVENT_SENDERS.values())

# Declarations only the realm sync puts into effect.
_REALM_KEYS = ("client_addresses", "client_keys", "decision_clients")

_LANE_NAME_RE = re.compile(r"[^a-z0-9-]+")


class AddonLinkError(link.LinkError):
    """A route of an add-on the link cannot carry."""


@dataclass(frozen=True)
class Carried:
    """One address of a service on an add-on's network that is reached from another node."""

    addon: str
    network: str
    caller_node: str
    target_node: str
    target: str  # the Compose service that answers
    names: tuple[str, ...]  # every name it has on the network, `target` first
    port: int

    @property
    def sni(self) -> str:
        return f"{self.target}.{self.port}.{self.network}".lower()


@dataclass
class Lane:
    """One container on one network of one add-on, on one node."""

    service: str
    addon: str
    network: str
    # Whether the add-on's own project creates the network on this node; else this one does.
    home: bool
    outgoing: list[Carried] = field(default_factory=list)
    # (route, port) the core's gateway hands what arrives for this node's side.
    incoming: list[tuple[Carried, int]] = field(default_factory=list)

    @property
    def aliases(self) -> list[str]:
        return sorted({name for route in self.outgoing for name in route.names})


# ─────────────────────────────────────────────────────────────────────────
# what an add-on declares
# ─────────────────────────────────────────────────────────────────────────


@dataclass
class _Addon:
    """An active add-on with what its files say about its networks."""

    name: str
    node: str
    manifest: dict
    # Docker name of a network -> {service: every name it has there}.
    networks: dict[str, dict[str, tuple[str, ...]]]


def _names(service: str, options: object) -> tuple[str, ...]:
    aliases = options.get("aliases") if isinstance(options, dict) else None
    found = [service, *(str(a) for a in aliases or ())]
    return tuple(dict.fromkeys(found))


def _joined(body: object) -> dict[str, object]:
    """The networks of a Compose service, key -> its options there."""
    networks = body.get("networks") if isinstance(body, dict) else None
    if isinstance(networks, dict):
        return {str(k): v for k, v in networks.items()}
    if isinstance(networks, list):
        return {str(k): None for k in networks}
    return {"default": None}


def _load(path: Path) -> dict:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _own_networks(
    addon_path: Path, env: dict[str, str], project: str
) -> dict[str, dict[str, tuple[str, ...]]]:
    """The networks the add-on's compose file creates, with the services on each."""
    doc = _load(addon_path / "docker-compose.yml")
    declared = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    resolved = {"default": f"{project}_default"}
    for key, body in declared.items():
        name = body.get("name") if isinstance(body, dict) else None
        resolved[str(key)] = (
            gen_override._expand_env_refs(name, env) if isinstance(name, str) and name
            else f"{project}_{key}"
        )
    found: dict[str, dict[str, tuple[str, ...]]] = {}
    for service, body in (doc.get("services") or {}).items():
        if not isinstance(body, dict) or body.get("network_mode"):
            continue
        for key, options in _joined(body).items():
            if key not in resolved:
                continue
            names = tuple(gen_override._expand_env_refs(n, env) for n in _names(service, options))
            found.setdefault(resolved[key], {})[str(service)] = names
    return found


def _active(config_dir: Path, repo_root: Path, topo: Topology) -> list[_Addon]:
    root = common.parse_env_file(config_dir / ".env")
    found = []
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        name = entry.get("name")
        if not isinstance(name, str) or not name or not entry.get("path"):
            continue
        if topology.addon_node(topo, entry) not in topo.nodes:
            continue  # the compatibility check names it
        path = deployment.resolve_addon_path(entry, repo_root)
        manifest, _ = deployment.load_addon_manifest(path)
        if manifest is None:
            continue
        env = addon_core_env.interpolation_env(
            root, common.parse_env_file(config_dir / "addons" / name / ".env")
        )
        found.append(_Addon(
            name, topology.addon_node(topo, entry), manifest,
            _own_networks(path, env, deployment.addon_project(entry, repo_root)),
        ))  # fmt: skip
    return found


def _addresses(manifest: dict) -> set[tuple[str, int]]:
    """(service, port) of every server the manifest declares: what a core service or another
    module calls."""
    found: set[tuple[str, int]] = set()
    for entry in manifest.get("exposes") or ():
        address = entry.get("address") if isinstance(entry, dict) else None
        if isinstance(address, dict) and isinstance(address.get("port"), int):
            found.add((str(address.get("service")), address["port"]))
    return found


def _receiver(manifest: dict, name: str) -> set[tuple[str, int]]:
    """(service, port) that takes events, or nothing."""
    try:
        _, receive = events.declarations(manifest, name)
    except events.EventsError:
        return set()
    return {receive.address[:2]} if receive is not None and receive.address else set()


def _chat_addresses(manifest: dict, addon_path: Path | None) -> set[tuple[str, int]]:
    """(service, port) of the tool servers in the fragment the add-on ships for the chat."""
    rel = (manifest.get("integration") or {}).get("librechat")
    if addon_path is None or not isinstance(rel, str):
        return set()
    servers = _load(addon_path / rel).get("mcpServers")
    found = set()
    for body in (servers.values() if isinstance(servers, dict) else ()):
        try:
            parts = urlsplit(str((body or {}).get("url") or ""))
            port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        except (AttributeError, ValueError):
            continue
        if parts.hostname and port:
            found.add((parts.hostname, port))
    return found


def _interfaces(manifest: dict) -> set[tuple[str, int]]:
    """(service, port) of the web interfaces the proxy serves."""
    nginx = (manifest.get("integration") or {}).get("nginx")
    return {
        (str(entry.get("service")), entry["port"])
        for entry in (nginx if isinstance(nginx, list) else ())
        if isinstance(entry, dict) and isinstance(entry.get("port"), int)
    }


def _called_by(service: str, addon: _Addon, addon_path: Path | None) -> set[tuple[str, int]]:
    """What the core service `service` calls of the add-on, once it is on its network."""
    if service in _ANSWER_ONLY:
        return set()
    if service == gen_override.INGRESS_PROXY:
        return _interfaces(addon.manifest)
    if service in _EVENT_SENDERS:
        return _receiver(addon.manifest, addon.name)
    return _addresses(addon.manifest) | _chat_addresses(addon.manifest, addon_path)


# ─────────────────────────────────────────────────────────────────────────
# who joins what
# ─────────────────────────────────────────────────────────────────────────


def core_override_files(config_dir: Path, name: str) -> list[Path]:
    """The generated overrides that put core services on the networks of add-on `name`, as
    far as they exist."""
    folder = config_dir / "overrides"
    paths = (
        gen_override.override_path(config_dir, name),
        egress.override_path(config_dir, name),
        folder / chat_optin.override_name(name),
    )
    return [path for path in paths if path.is_file()]


def _core_joins(config_dir: Path, name: str) -> dict[str, dict[str, tuple[str, ...]]]:
    """Network -> {core service: every name it has there}, from those overrides."""
    found: dict[str, dict[str, tuple[str, ...]]] = {}
    for path in core_override_files(config_dir, name):
        external = set(gen_override.external_networks(path))
        for service, body in (_load(path).get("services") or {}).items():
            for network, options in _joined(body).items():
                if network in external:
                    found.setdefault(network, {})[str(service)] = _names(service, options)
    return found


def _module_joins(config_dir: Path, name: str) -> dict[str, list[str]]:
    """Network of another add-on -> the services of add-on `name` that join it."""
    found: dict[str, list[str]] = {}
    for path in deployment.addon_override_files(config_dir, name):
        tag = path.name.removeprefix(f"docker-compose.{name}-")
        if gen_override.offer_target(path, name) is None and tag != "join.override.yml":
            continue
        external = set(gen_override.external_networks(path))
        for service, body in (_load(path).get("services") or {}).items():
            for network in _joined(body):
                if network in external:
                    found.setdefault(network, []).append(str(service))
    return found


def _service_nodes(
    topo: Topology, owner: str, home: str, manifest: dict, root: dict[str, str]
) -> tuple[str, ...]:
    """The nodes where an add-on on `home` meets the catalogue service `owner`: its own when
    the service runs there too, else every node of it. Of several proxies only those that
    serve one of the add-on's host names."""
    nodes = topo.nodes_of(owner)
    if home in nodes:
        return (home,)
    if owner != topology.PROXY_SERVICE or len(nodes) == 1:
        return nodes
    try:
        hosts = [h for route in ingress.addon_routes(manifest, root) for h in route.hostnames]
    except ingress.IngressError:
        hosts = []
    return tuple(dict.fromkeys(proxy_for(topo, home, host) for host in hosts or [""]))


def proxy_for(topo: Topology, home: str, hostname: str) -> str:
    """The proxy that serves a host name of an add-on on `home`: the one there, else the one
    `ingress` names, else the default proxy."""
    if home in topo.proxy_nodes:
        return home
    return topo.ingress.get(hostname) or topo.proxy_nodes[0]


def routes(
    config_dir: Path, repo_root: Path, topo: Topology, active: Iterable[str]
) -> list[Carried]:
    """Every address the installation carries for its add-ons, from the overrides as they are
    rendered now. Empty where each add-on runs beside the services it joins."""
    if not topo.distributed:
        return []
    active = set(active)
    owners: dict[str, str] = {}
    for body in topology.compose_services(repo_root):
        for profile in body.profiles:
            owner = topology.service_of_profile(profile)
            if owner in active:
                owners.setdefault(body.name, owner)
    addons = _active(config_dir, repo_root, topo)
    root = common.parse_env_file(config_dir / ".env")
    paths = {
        str(e.get("name")): deployment.resolve_addon_path(e, repo_root)
        for e in deployment.active_addons(deployment.load(config_dir) or {}) if e.get("path")
    }
    found: set[Carried] = set()

    def inward(addon: _Addon, network: str, node: str, called: set[tuple[str, int]]) -> None:
        there = addon.networks.get(network, {})
        for service, port in called:
            # A declared address may name a service by one of its aliases.
            target = service if service in there else next(
                (s for s, names in there.items() if service in names), None
            )
            if target is not None:
                found.add(Carried(
                    addon.name, network, node, addon.node, target, there[target], port
                ))  # fmt: skip

    for addon in addons:
        declared = topology.attached_compose_services(addon.manifest)
        for network, services in _core_joins(config_dir, addon.name).items():
            for service, names in services.items():
                owner = owners.get(service)
                if owner is None:
                    continue
                for node in _service_nodes(topo, owner, addon.node, addon.manifest, root):
                    if node == addon.node:
                        continue
                    if service not in SERVICE_PORTS:
                        raise AddonLinkError(
                            f"add-on '{addon.name}' on node '{addon.node}' joins '{service}' on"
                            f" node '{node}', which the link does not carry"
                        )
                    # What joins to call the add-on (the proxy, a paired client) is reached
                    # by it only where the manifest attaches it.
                    if service in _ANSWER_ONLY or service in declared:
                        for port in SERVICE_PORTS[service]:
                            found.add(Carried(
                                addon.name, network, addon.node, node, service, names, port
                            ))  # fmt: skip
                    inward(addon, network, node, _called_by(service, addon, paths[addon.name]))
        # Another module that docks onto a network of this one, on another node.
        for guest in addons:
            if guest is addon or guest.node == addon.node:
                continue
            for network, services in _module_joins(config_dir, guest.name).items():
                if network not in addon.networks:
                    continue
                own = _addresses(addon.manifest) | _receiver(addon.manifest, addon.name)
                inward(addon, network, guest.node, own)
                theirs = _addresses(guest.manifest) | _receiver(guest.manifest, guest.name)
                for service, port in theirs:
                    if service in services:
                        found.add(Carried(
                            addon.name, network, addon.node, guest.node, service, (service,), port
                        ))  # fmt: skip
    return sorted(found, key=lambda r: (r.addon, r.network, r.caller_node, r.target_node,
                                        r.port, r.target))  # fmt: skip


# ─────────────────────────────────────────────────────────────────────────
# lanes
# ─────────────────────────────────────────────────────────────────────────


def _pack(outgoing: list[Carried]) -> list[list[Carried]]:
    """Routes in as few groups as their ports allow: one container answers for one service
    per port, and a name leads to one container."""
    groups: list[list[Carried]] = []
    by_target: dict[tuple[str, str], list[Carried]] = {}
    for route in outgoing:
        by_target.setdefault((route.target, route.target_node), []).append(route)
    for wanted in by_target.values():
        ports = {route.port for route in wanted}
        for group in groups:
            if not ports & {route.port for route in group}:
                group.extend(wanted)
                break
        else:
            groups.append(list(wanted))
    return groups


def extend(
    plan: link.LinkPlan, config_dir: Path, repo_root: Path, active_profiles: Iterable[str]
) -> list[Carried]:
    """Add what the add-ons need to the plan of the link. The plan stays as it was, and every
    file made from it, where no add-on is apart from a service it joins."""
    found = routes(
        config_dir, repo_root, plan.topology, topology.active_services(set(active_profiles))
    )
    if not found:
        return found
    root = common.parse_env_file(config_dir / ".env")
    plan.project = root.get("COMPOSE_PROJECT_NAME") or "papaia"
    homes = {route.addon: "" for route in found}
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        if entry.get("name") in homes:
            homes[entry["name"]] = topology.addon_node(plan.topology, entry)
    for node, link_ in plan.nodes.items():
        sides: dict[tuple[str, str], tuple[list[Carried], list[Carried]]] = {}
        for route in found:
            if node in (route.caller_node, route.target_node):
                side = sides.setdefault((route.addon, route.network), ([], []))
                side[route.caller_node != node].append(route)
        for (addon, network), (outgoing, incoming) in sorted(sides.items()):
            lanes = link_.lanes.setdefault(addon, [])
            for group in _pack(outgoing) or [[]]:
                name = _LANE_NAME_RE.sub("-", f"link-{addon}-{len(lanes) + 1}".lower())
                lanes.append(Lane(name, addon, network, homes[addon] == node, group))
            # What arrives goes through the first lane of its network.
            first = next(lane for lane in lanes if lane.network == network)
            taken = {route.port for route in first.outgoing}
            port = FIRST_RELAY_PORT
            for route in incoming:
                while port in taken:
                    port += 1
                first.incoming.append((route, port))
                taken.add(port)
                entry = link_.inbound.setdefault(route.sni, (first.service, port, []))
                entry[2].append(route.caller_node)
    return found


def haproxy_config(plan: link.LinkPlan, lane: Lane) -> str:
    lines = link.config_head(
        f"# Link of add-on '{lane.addon}' on {lane.network}. Generated by papaia-ctl -- do not"
        " edit;", 1024,
    )  # fmt: skip
    for route in lane.outgoing:
        name = link._ident(f"{route.target}_{route.port}")
        lines += [
            "",
            f"# {', '.join(route.names)}:{route.port} on '{route.target_node}'",
            f"frontend out_{name}",
            f"    bind :{route.port}",
            f"    default_backend peer_{name}",
            f"backend peer_{name}",
            link.peer_server(plan.topology, route.target_node, route.sni),
        ]
    for route, port in lane.incoming:
        name = link._ident(f"{route.target}_{route.port}")
        lines += [
            "",
            f"# from '{route.caller_node}'",
            f"frontend in_{name}_{port}",
            f"    bind :{port}",
            f"    default_backend local_{name}_{port}",
            f"backend local_{name}_{port}",
            link.local_server(route.target, route.port),
        ]
    return "\n".join(lines) + "\n"


def project_name(core_project: str, addon: str) -> str:
    """The Compose project of the lanes of `addon` on a node."""
    return _LANE_NAME_RE.sub("-", f"{core_project}-link-{addon}".lower())


def compose_file(bundle: Path, addon: str) -> Path:
    return bundle / link.LINK_DIR / FOLDER / f"{addon}.compose.yml"


def linked_addons(bundle: Path) -> list[str]:
    """The add-ons whose lanes run on the node of this bundle."""
    folder = bundle / link.LINK_DIR / FOLDER
    return sorted(p.name.removesuffix(".compose.yml") for p in folder.glob("*.compose.yml"))


def external_networks(path: Path) -> list[str]:
    """The networks of a lanes file that other projects create: the gateway's and, on the
    add-on's node, the add-on's own."""
    networks = _load(path).get("networks") or {}
    return [body["name"] for body in networks.values() if (body or {}).get("external")]


def own_networks(path: Path) -> list[str]:
    """The stand-in networks a lanes file creates on this node."""
    networks = _load(path).get("networks") or {}
    return [body["name"] for body in networks.values() if (body or {}).get("internal")]


def lane_services(path: Path) -> list[str]:
    return list(_load(path).get("services") or {})


def peer_of(bundle: Path, addon: str, service: str) -> str | None:
    """The node that answers as the core service `service` for `addon` on the node of this
    bundle, or None when the service is not carried here."""
    try:
        summary = json.loads((bundle / link.LINK_DIR / "edges.json").read_text(encoding="utf-8"))
        outgoing = summary.get("outgoing") or []
    except (OSError, ValueError, AttributeError):
        return None
    return next((str(out["peer"]) for out in outgoing
                 if out.get("addon") == addon and out.get("host") == service), None)


def reached(link_: link.NodeLink) -> dict[str, set[str]]:
    """The add-ons with lanes on a node, with the services the node reaches over them."""
    return {
        addon: {route.target for lane in lanes for route in lane.outgoing}
        for addon, lanes in link_.lanes.items()
    }


def interface_services(addon_path: Path) -> set[str]:
    """The services of an add-on behind its web interfaces."""
    manifest, _ = deployment.load_addon_manifest(addon_path)
    return {service for service, _port in _interfaces(manifest or {})}


def _compose(
    plan: link.LinkPlan, lanes: list[Lane], bundle_root: str, image: str, digest: str
) -> dict:
    services, networks = {}, {
        link.RELAY_NETWORK: {"name": link.relay_network(plan), "external": True},
    }
    for lane in lanes:
        # On the service's node the stand-in: internal, so joining it opens no way out.
        networks[lane.network] = {
            "name": lane.network, **({"external": True} if lane.home else {"internal": True})
        }
        services[lane.service] = {
            "image": image,
            "restart": "unless-stopped",
            "user": f"${{{USER_VARIABLE}:?set by papaia-ctl}}",
            "command": ["haproxy", "-W", "-db", "-f",
                        f"{link.GATEWAY_CONFIG_PATH}/{FOLDER}/{lane.service}.cfg"],
            "read_only": True,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "sysctls": {"net.ipv4.ip_unprivileged_port_start": "0", "net.ipv4.ip_forward": "0"},
            "logging": gen_override.LOGGING,
            "volumes": [f"{bundle_root.rstrip('/')}/{link.LINK_DIR}:{link.GATEWAY_CONFIG_PATH}:ro"],
            "networks": {
                link.RELAY_NETWORK: None,
                lane.network: {"aliases": lane.aliases} if lane.aliases else None,
            },
            "labels": {
                "de.fidonis.module": "papaia-link-gateway",
                "de.fidonis.role": ROLE,
                ADDON_LABEL: lane.addon,
                # HAProxy reads its files once: `up` makes the container again with new ones.
                "de.fidonis.link.files": digest,
            },
        }  # fmt: skip
    return {"services": services, "networks": networks}


def write_node_files(
    staging: Path, plan: link.LinkPlan, node: topology.Node, bundle_root: str, image: str = ""
) -> None:
    """The lanes of one node, into its bundle beside the gateway's files (link.write_node_files
    has written the certificates)."""
    image = image or link.gateway_image(Path(__file__).resolve().parents[2])
    folder = staging / link.LINK_DIR / FOLDER
    common.ensure_dir(folder)
    certificates = hashlib.sha256()
    for name in ("ca.crt", "node.pem"):
        certificates.update((staging / link.LINK_DIR / name).read_bytes())
    for addon, lanes in plan.for_node(node.name).lanes.items():
        digest = certificates.copy()
        for lane in lanes:
            text = haproxy_config(plan, lane)
            digest.update(text.encode())
            common.atomic_write(folder / f"{lane.service}.cfg", text)
        common.atomic_write(
            compose_file(staging, addon),
            common.generated_override_text(
                _compose(plan, lanes, bundle_root, image, digest.hexdigest())
            ),
        )


# ─────────────────────────────────────────────────────────────────────────
# placement
# ─────────────────────────────────────────────────────────────────────────


def _realm_declarations(manifest: dict) -> bool:
    if any(manifest.get(key) for key in _REALM_KEYS):
        return True
    return any(
        isinstance(entry, dict)
        and any(entry.get(key) for key in ("audience", "roles", "service_accounts", "delegation"))
        for entry in manifest.get("exposes") or ()
    )


def refusal(
    topo: Topology, repo_root: Path, manifest: dict, node: str, active: Iterable[str],
    elsewhere: list[str], addon_path: Path | None = None,
) -> str | None:  # fmt: skip
    """Why an add-on cannot run on `node` while the catalogue services `elsewhere`, which it
    attaches to, run on other nodes; None when the link carries it."""
    name = str(manifest.get("name") or "")
    where = ", ".join(f"{service} ({', '.join(topo.nodes_of(service))})" for service in elsewhere)
    apart = f"not placeable on '{node}': it attaches to {where}, and "
    if name in paperless_gate.FRONT_SERVICES:
        return apart + (
            "it takes the signed-in person from a request header, which it accepts only from"
            " services on its own node"
        )
    by_name = {s.name: s for s in topology.compose_services(repo_root)}
    for service in topology.attached_compose_services(manifest):
        owners = {topology.service_of_profile(p) for p in by_name[service].profiles} \
            if service in by_name else set()
        if not owners & set(elsewhere):
            continue
        if service not in SERVICE_PORTS:
            return apart + f"the link gateway does not carry '{service}' for an add-on"
        if service in _ANSWER_ONLY or service == gen_override.INGRESS_PROXY:
            continue
        if addon_path is not None and not (
            _addresses(manifest) | _chat_addresses(manifest, addon_path)
            | _receiver(manifest, name)
        ):
            return apart + (
                f"it declares no address '{service}' could call it at (exposes[].address, or a"
                " chat fragment)"
            )
    if topology.PROXY_SERVICE in elsewhere:
        nginx = (manifest.get("integration") or {}).get("nginx")
        if not isinstance(nginx, list):
            return apart + (
                "the proxy on another node needs the interfaces as the list"
                " integration.nginx of the manifest"
            )
    keycloak = topo.node_of(idp_bridge.NAME)
    if idp_bridge.NAME in active and keycloak != topo.controller and _realm_declarations(manifest):
        return apart + (
            f"the bundled Keycloak runs on '{keycloak}': the clients, accounts and roles it"
            f" declares are set up only by a Keycloak on the controller '{topo.controller}'"
            " (preset dmz-edge) or an external one"
        )
    if node != topo.controller and addon_path is not None:
        from . import addon_carry  # it builds on this module

        problem = addon_carry.problem(name, manifest, addon_path)
        if problem:
            return apart + problem
    return None

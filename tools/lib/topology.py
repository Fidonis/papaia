"""Multi-node topology: which service runs on which node, and what each node is given.

An installation is either `single` (one host, one Docker daemon, one Compose project --
everything that existed before this module) or `distributed`. A distributed installation
is described by the `topology` block of `deployment.yaml`:

    topology:
      mode: distributed
      controller: internal          # holds the config tree, the CA keys and papaia-manager
      link:
        port: 7443                  # the one port each node's link gateway listens on
      nodes:
        internal:
          address: 10.0.2.10
          executor: local           # the controller itself
        edge:
          address: 10.0.1.10
          executor: ssh
          ssh: {user: papaia, port: 22}
          root: /srv/papaia-node    # the node's directory; its config dir is <root>/config
      placement:                    # service -> node; unlisted services stay on the controller
        nginx: edge
        keycloak: edge
        smtp: edge
        litellm: edge

**More than one proxy.** `nginx` alone may name a list of nodes (`nginx: [edge, internal]`):
every node of the list runs a Nginx Proxy Manager of its own. The first is the default
proxy. Every public URL is served by exactly one of them: by the proxy on the node of its
service, else by the default proxy; the optional `ingress` block (host name -> node)
overrides that per URL. Each proxy after the first needs the URL of its admin UI,
`nodes.<name>.npm_admin_host`; the default proxy keeps `NPM_ADMIN_HOST`. With a single
proxy nothing of this is written, and every file stays as it was.

A missing block means `single`. `setup` and `upgrade` never add the block to an existing
`deployment.yaml`; it is written once, by a distributed `setup` of a new installation.

**The unit of placement is a service of the catalogue** (`CATALOGUE`), not a container: a
service is one or two Compose profiles plus everything they always bring along (databases,
sidecars). Dependencies inside a profile are hard, while every `depends_on` that crosses a
profile is optional (`tests/test_compose_profiles.py` enforces it), so a profile can live
on one node and its optional peers on another.

**Two profile levels.** On a node, `COMPOSE_PROFILES` decides what starts there.
`PAPAIA_ACTIVE_MODULES` carries the profiles of the whole installation, for what is
decided cluster-wide: which realm clients exist, which proxy hosts the Nginx Proxy
Manager gets, whether the mail relay is part of the installation. A single-node `.env`
never has the second key, and `common.cluster_profiles` falls back to the first.

**Projection.** In distributed mode every render also writes one bundle per node to
`$PAPAIA_CONFIG_DIR/nodes/<name>/bundle/`: the root `.env` with the node's profiles, the
`.env` files and rendered configuration of the services placed there, the certificates
they need and the core overrides. Secrets of services placed elsewhere are left out --
also the ones in the root `.env`, which are blanked unless a Compose file of the node's
own services references them. The one exception is what Keycloak itself holds: the secrets
of the clients it signs in, also of Mein Bereich and the workplace on the controller, are in
its `.env`. The local CA key and the SSH keys never enter a bundle.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from . import (
    backup,
    common,
    compat,
    envtree,
    gateway_address,
    hosted_model,
    idp_bridge,
    keycloak_role_sync,
    memory_profile,
    paperless_gate,
    render_core,
    replay_access,
)
from . import deployment as deployment_module

SINGLE = "single"
DISTRIBUTED = "distributed"
MODES = (SINGLE, DISTRIBUTED)

EXECUTOR_LOCAL = "local"
EXECUTOR_SSH = "ssh"
EXECUTORS = (EXECUTOR_LOCAL, EXECUTOR_SSH)

DEFAULT_LINK_PORT = 7443
DEFAULT_SSH_USER = "papaia"
DEFAULT_SSH_PORT = 22
DEFAULT_NODE_ROOT = "/srv/papaia-node"

# Hardware hints a node may carry for the LocalAI check: what accelerator it has.
GPU_HINTS = ("none", "nvidia", "amd", "intel", "vulkan")

NODES_DIR = "nodes"
BUNDLE_DIR = "bundle"
NODE_MANIFEST = "node.json"

# The key of a node's root .env naming the profiles of the whole installation.
ACTIVE_MODULES_KEY = common.ACTIVE_MODULES_KEY

# Services the proxy publishes only when asked to: they stay on the internal network unless
# their public URL is a host name of its own. The manager holds the Docker socket and Qdrant
# the documents, so a proxy at the edge reaches them only by decision, not by default.
PUBLISHED_ON_REQUEST = ("localai", "rag", "manager")

_NODE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
_ADDRESS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# A node's root ends up quoted in a root-run install script and in the forced command of
# its authorized_keys line, so it is held to characters that need no quoting at all.
_ROOT_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")


class TopologyError(Exception):
    """A `topology` block that cannot be read at all (wrong types, unknown mode)."""


# ─────────────────────────────────────────────────────────────────────────
# Service catalogue
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ServiceSpec:
    """One unit of placement.

    `profiles` are the Compose profiles the service consists of; the containers that
    always go with it are whatever those profiles enable. `env_dirs` are the directories
    (relative to `src/`) whose `.env` belongs to the service alone. `start_group` orders
    `start` (ascending) and `stop` (descending). `public_url` names where the service's
    browser-facing URL is stored, as (env dir, key)."""

    name: str
    label: str
    profiles: tuple[str, ...]
    env_dirs: tuple[str, ...]
    start_group: int
    public_url: tuple[str, str] | None = None
    # Files below $PAPAIA_CONFIG_DIR/certs the service needs beyond the CA certificate.
    # Certificates only: a private key is a bind mount of the service (config_mounts).
    certs: tuple[str, ...] = ()


CATALOGUE: dict[str, ServiceSpec] = {
    spec.name: spec
    for spec in (
        ServiceSpec(
            "nginx",
            "Nginx Proxy Manager",
            ("nginx", "oauth2-proxy"),
            ("infra/nginx", "infra/oauth2-proxy"),
            start_group=3,
        ),
        ServiceSpec(
            "keycloak",
            "Keycloak",
            ("keycloak",),
            ("infra/keycloak",),
            start_group=0,
            public_url=("", "AUTH_HOST"),
            # Its key (keys/keycloak.key) travels as a mount of its own.
            certs=("keycloak.crt", "trust/ca-bundle.pem"),
        ),
        ServiceSpec(
            "idp-bridge",
            "Bridge to an external Keycloak",
            ("idp-bridge",),
            (),
            start_group=0,
            certs=("trust/ca-bundle.pem",),
        ),
        ServiceSpec(
            "litellm",
            "LiteLLM",
            ("litellm",),
            ("ai/litellm",),
            start_group=1,
            public_url=("", "LITELLM_PUBLIC_URL"),
        ),
        ServiceSpec(
            "librechat",
            "LibreChat",
            ("librechat",),
            ("ai/librechat",),
            start_group=2,
            public_url=("ai/librechat", "DOMAIN_SERVER"),
        ),
        ServiceSpec(
            "websearch",
            "Web search (SearXNG, Firecrawl)",
            ("web-search", "librechat-websearch"),
            ("services/searxng", "services/firecrawl", "ai/jinaai"),
            start_group=2,
        ),
        ServiceSpec(
            "web-search-mcp",
            "Web search for persons (mcp-websearch)",
            ("web-search-mcp",),
            (),
            start_group=2,
        ),
        ServiceSpec(
            "localai",
            "LocalAI",
            ("localai",),
            ("ai/localai",),
            start_group=2,
            public_url=("", "LOCALAI_PUBLIC_URL"),
        ),
        ServiceSpec(
            "rag",
            "RAG system",
            ("rag", "rag-docling"),
            ("ai/rag",),
            start_group=2,
            public_url=("", "QDRANT_PUBLIC_URL"),
        ),
        ServiceSpec(
            "voice",
            "Voice (STT/TTS)",
            ("voice",),
            ("ai/voice",),
            start_group=2,
        ),
        ServiceSpec(
            "knowledge-map",
            "Knowledge map",
            ("knowledge-map",),
            ("ai/knowledge-map",),
            start_group=2,
        ),
        ServiceSpec(
            "agentgateway",
            "agentgateway (preview)",
            # The second profile is the processor of the memory, which the generated
            # override switches on (lib/agentgateway.py).
            ("agentgateway", "papaia-memory-gateway"),
            (),
            start_group=1,
            public_url=("", "AGENTGATEWAY_PUBLIC_URL"),
        ),
        ServiceSpec(
            "memory",
            "Memory (papaia-memory)",
            ("memory",),
            (),
            start_group=1,
        ),
        ServiceSpec(
            "smtp",
            "SMTP relay",
            ("smtp",),
            ("infra/smtp-relay",),
            start_group=0,
        ),
        ServiceSpec(
            "egress",
            "papaia-egress (single exit)",
            ("egress",),
            (),
            start_group=0,
        ),
        ServiceSpec(
            "lifecycle",
            "papaia-lifecycle (account revocation)",
            ("lifecycle",),
            (),
            start_group=1,
            certs=("trust/ca-bundle.pem",),
        ),
        ServiceSpec(
            "audit",
            "papaia-audit (audit store)",
            ("audit",),
            (),
            start_group=0,
        ),
        ServiceSpec(
            "people",
            "papaia-people (people lookup)",
            ("people",),
            (),
            start_group=1,
        ),
        ServiceSpec(
            "connect",
            "Connection registry",
            ("connect",),
            ("infra/connect",),
            start_group=1,
        ),
        ServiceSpec(
            "me",
            "Mein Bereich (me-web, prefs)",
            ("me",),
            ("infra/me",),
            start_group=2,
            public_url=("", "ME_PUBLIC_URL"),
        ),
        ServiceSpec(
            "work",
            "Arbeitsplatz (work-web, papaia-work-bff, work-db)",
            ("work",),
            ("infra/work",),
            start_group=2,
            public_url=("", "WORK_PUBLIC_URL"),
        ),
        ServiceSpec(
            "manager",
            "papaia-manager",
            ("manager",),
            ("manager",),
            start_group=2,
            public_url=("", "MANAGER_PUBLIC_URL"),
        ),
    )
}

# Services that must run where the configuration tree is: the manager mounts the whole
# config dir and the Docker socket of the host that runs `papaia-ctl`, the RAG
# ingester keeps its catalogue and the operator's documents inside the config dir,
# knowledge-map-mcp reads the rendered map from it, papaia-egress reads the allow
# lists rendered there and joins the egress networks of the add-ons, which run there too,
# papaia-audit mounts its certificates and secrets from it, me-web reads the rendered
# registry and catalog from it, the connection registry mounts its certificates and
# the rendered catalog from it and shares its network with me-web, papaia-memory mounts its
# secrets and shares its key with the gateway through it, papaia-work-bff
# mounts the catalog, the halt folder, its audit certificate and its azp list from it, and
# mcp-websearch the last three.
CONTROLLER_ONLY = (
    "manager", "rag", "knowledge-map", "egress", "audit", "me", "work", "connect",
    "web-search-mcp", "memory",
)

# The two model gateways. A distributed installation runs one of them: both serve the
# same address across nodes (lib/gateway_address.py).
LITELLM_SERVICE = gateway_address.LITELLM
AGENTGATEWAY_SERVICE = gateway_address.AGENTGATEWAY
# The processor of the memory behind agentgateway: it runs on the gateway's node while the
# memory is part of the installation.
MEMORY_PROCESSOR_PROFILE = "papaia-memory-gateway"

# The bundled reverse proxy. Its profile, not the `nginx` service, says whether it runs.
PROXY_PROFILE = "nginx"
# The catalogue service of the proxy: the one service that may run on several nodes.
PROXY_SERVICE = "nginx"

# Placed together while both run: web search talks to nothing but the chat then (without
# the chat it is placed freely, and the workplace's server reaches it over the link);
# papaia-lifecycle reaches Keycloak only over an internal network of that node, and
# papaia-people reads the directory over the stack network of that node.
COLOCATED = (("websearch", "librechat"), ("lifecycle", "keycloak"), ("people", "keycloak"))

# The core overrides `setup` writes into $PAPAIA_CONFIG_DIR/overrides. Everything else in
# that directory belongs to an add-on.
CORE_OVERRIDES = (
    "docker-compose.ssl-cert.override.yml",
    "docker-compose.localai-gpu.override.yml",
    "docker-compose.localai-runtime.override.yml",
    "docker-compose.localai-models.override.yml",
    "docker-compose.voice-gpu.override.yml",
    "docker-compose.image-mirror.override.yml",
    "docker-compose.litellm-config.override.yml",
    "docker-compose.librechat-config.override.yml",
    "docker-compose.web-search.override.yml",
    # The networks of the profile rag (lib/rag_network.py).
    "docker-compose.rag-net.override.yml",
    "docker-compose.knowledge-map-telemetry.override.yml",
)

# Root keys that point at the controller's own directories. On another node they are
# replaced by the node's directory (see `_node_paths`).
_PATH_KEYS = ("PAPAIA_CONFIG_DIR", "PAPAIA_WORKSPACE_DIR", "PAPAIA_BACKUP_DIR")

_SECRET_NAME_RE = re.compile(r"(PASSWORD|SECRET|TOKEN|API_KEY|_KEY)$")


def service_of_profile(profile: str) -> str | None:
    for spec in CATALOGUE.values():
        if profile in spec.profiles:
            return spec.name
    return None


def active_services(profiles: list[str] | set[str]) -> list[str]:
    """Catalogue services with at least one active profile, in catalogue order."""
    wanted = set(profiles)
    return [name for name, spec in CATALOGUE.items() if wanted.intersection(spec.profiles)]


# ─────────────────────────────────────────────────────────────────────────
# Model
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Node:
    name: str
    address: str = ""
    executor: str = EXECUTOR_SSH
    ssh_user: str = DEFAULT_SSH_USER
    ssh_port: int = DEFAULT_SSH_PORT
    ssh_host: str = ""
    root: str = DEFAULT_NODE_ROOT
    # The address the node's published ports bind to (HOST_IP there). Empty: derived.
    bind_ip: str = ""
    # The address the edge proxy's ports bind to on this node (INGRESS_HOST_IP there),
    # when users reach it on another interface than node.address. Empty: derived.
    ingress_ip: str = ""
    gpu: str = ""
    # The public URL of this node's proxy admin UI, for every proxy but the default one
    # (which keeps NPM_ADMIN_HOST). Empty on a node without a proxy.
    npm_admin_host: str = ""

    @property
    def is_local(self) -> bool:
        return self.executor == EXECUTOR_LOCAL

    @property
    def ssh_target(self) -> str:
        return self.ssh_host or self.address

    @property
    def config_dir(self) -> str:
        """Where the node keeps its configuration (the installed bundle)."""
        return f"{self.root.rstrip('/')}/config"

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"address": self.address, "executor": self.executor}
        if self.executor == EXECUTOR_SSH:
            ssh: dict[str, Any] = {"user": self.ssh_user, "port": self.ssh_port}
            if self.ssh_host:
                ssh["host"] = self.ssh_host
            data["ssh"] = ssh
            data["root"] = self.root
        if self.bind_ip:
            data["bind_ip"] = self.bind_ip
        if self.ingress_ip:
            data["ingress_ip"] = self.ingress_ip
        if self.gpu:
            data["gpu"] = self.gpu
        if self.npm_admin_host:
            data["npm_admin_host"] = self.npm_admin_host
        return data


@dataclass(frozen=True)
class Topology:
    mode: str = SINGLE
    controller: str = ""
    nodes: dict[str, Node] = field(default_factory=dict)
    placement: dict[str, str] = field(default_factory=dict)
    link_port: int = DEFAULT_LINK_PORT
    # Every node that runs a proxy, the default one first, when `placement.nginx` names
    # more than one. Empty otherwise: the proxy runs on node_of("nginx") alone.
    proxies: tuple[str, ...] = ()
    # Public host name -> the proxy node that serves it, where the default rule does not.
    ingress: dict[str, str] = field(default_factory=dict)

    @property
    def distributed(self) -> bool:
        return self.mode == DISTRIBUTED

    def node_of(self, service: str) -> str:
        """The node a service runs on: its placement, else the controller. For `nginx`
        with several proxies, the node of the default proxy. agentgateway without a
        placement of its own takes the one of LiteLLM, the gateway it stands in for."""
        node = self.placement.get(service)
        if not node and service == AGENTGATEWAY_SERVICE:
            node = self.placement.get(LITELLM_SERVICE)
        return node or self.controller

    @property
    def proxy_nodes(self) -> tuple[str, ...]:
        """Every node that runs a proxy, the default one first."""
        return self.proxies or (self.node_of(PROXY_SERVICE),)

    @property
    def multi_proxy(self) -> bool:
        return len(self.proxy_nodes) > 1

    def nodes_of(self, service: str) -> tuple[str, ...]:
        """Every node a service runs on: one, except for the proxy."""
        if service == PROXY_SERVICE:
            return self.proxy_nodes
        return (self.node_of(service),)

    def services_on(self, node: str, active: list[str]) -> list[str]:
        return [service for service in active if node in self.nodes_of(service)]

    def proxy_of(self, service: str) -> str:
        """The proxy that serves a service's public URL by default: the one on the
        service's node, else the default proxy."""
        node = self.node_of(service)
        return node if node in self.proxy_nodes else self.proxy_nodes[0]

    def proxy_of_host(self, hostname: str, service: str | None = None) -> str:
        """The proxy that serves `hostname`: its `ingress` entry, else the proxy of
        `service`, else the default proxy."""
        override = self.ingress.get(hostname.lower()) if self.multi_proxy else None
        if override:
            return override
        return self.proxy_of(service) if service else self.proxy_nodes[0]

    def to_dict(self) -> dict[str, Any]:
        placement: dict[str, Any] = dict(self.placement)
        if self.proxies:
            placement[PROXY_SERVICE] = list(self.proxies)
        data: dict[str, Any] = {
            "mode": self.mode,
            "controller": self.controller,
            "link": {"port": self.link_port},
            "nodes": {name: node.to_dict() for name, node in self.nodes.items()},
            "placement": placement,
        }
        if self.ingress:
            data["ingress"] = dict(self.ingress)
        return data


# Root .env key, in every bundle of an installation with several proxies: the admin URL of
# every proxy, the default one first. The realm gives each its login callback.
ADMIN_HOSTS_KEY = "NPM_ADMIN_HOSTS"


def admin_hosts(topo: Topology, default_admin: str) -> list[str]:
    """The admin URL of every proxy, the default one first; empty with a single proxy."""
    if not topo.multi_proxy:
        return []
    found = [default_admin] if default_admin else []
    for name in topo.proxy_nodes[1:]:
        url = topo.nodes[name].npm_admin_host if name in topo.nodes else ""
        if url and url not in found:
            found.append(url)
    return found


def admin_hosts_value(config_dir: Path, root: dict[str, str]) -> str:
    """ADMIN_HOSTS_KEY for the realm: from the bundle a node holds, or on the controller
    from its topology. Empty with a single proxy."""
    if root.get(ADMIN_HOSTS_KEY):
        return root[ADMIN_HOSTS_KEY]
    try:
        topo = load_config(config_dir)
    except (TopologyError, yaml.YAMLError, OSError, AttributeError, TypeError):
        return ""
    return ",".join(admin_hosts(topo, root.get("NPM_ADMIN_HOST", "")))


def root_problem(root: str) -> str:
    """Why a node root is refused, or "" when it is fine."""
    if not _ROOT_RE.match(root) or ".." in root.split("/"):
        return (
            f"root must be an absolute path of letters, digits and '._/-' without '..',"
            f" got {root!r}"
        )
    return ""


def unsafe_node_field(node: Node) -> str:
    """The first field of `node` that must not reach a script, a key line or a command
    line, or "" when there is none. `validate` reports these too; the code that writes
    those lines checks again, since not every path to it runs `validate` first."""
    if not _NODE_NAME_RE.match(node.name):
        return f"node name {node.name!r}"
    if node.address and not _ADDRESS_RE.match(node.address):
        return f"address {node.address!r}"
    if node.ssh_host and not _ADDRESS_RE.match(node.ssh_host):
        return f"ssh host {node.ssh_host!r}"
    if not _SSH_USER_RE.match(node.ssh_user):
        return f"ssh user {node.ssh_user!r}"
    # The controller's root is never used: it runs from its own checkout and config dir.
    if not node.is_local and root_problem(node.root):
        return f"root {node.root!r}"
    return ""


def _int(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise TopologyError(f"{what} must be a number, got {value!r}")
    try:
        return int(value)
    except ValueError as exc:
        raise TopologyError(f"{what} must be a number, got {value!r}") from exc


def _str(value: Any, what: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise TopologyError(f"{what} must be a string, got {value!r}")
    return str(value).strip()


def _parse_node(name: str, raw: Any) -> Node:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise TopologyError(f"topology.nodes.{name} must be a mapping")
    ssh = raw.get("ssh") or {}
    if not isinstance(ssh, dict):
        raise TopologyError(f"topology.nodes.{name}.ssh must be a mapping")
    return Node(
        name=name,
        address=_str(raw.get("address"), f"topology.nodes.{name}.address"),
        executor=_str(raw.get("executor"), f"topology.nodes.{name}.executor") or EXECUTOR_SSH,
        ssh_user=_str(ssh.get("user"), f"topology.nodes.{name}.ssh.user") or DEFAULT_SSH_USER,
        ssh_port=_int(ssh.get("port", DEFAULT_SSH_PORT), f"topology.nodes.{name}.ssh.port"),
        ssh_host=_str(ssh.get("host"), f"topology.nodes.{name}.ssh.host"),
        root=_str(raw.get("root"), f"topology.nodes.{name}.root") or DEFAULT_NODE_ROOT,
        bind_ip=_str(raw.get("bind_ip"), f"topology.nodes.{name}.bind_ip"),
        ingress_ip=_str(raw.get("ingress_ip"), f"topology.nodes.{name}.ingress_ip"),
        gpu=_str(raw.get("gpu"), f"topology.nodes.{name}.gpu").lower(),
        npm_admin_host=_str(raw.get("npm_admin_host"), f"topology.nodes.{name}.npm_admin_host"),
    )


def _placement(raw: Any) -> tuple[dict[str, str], tuple[str, ...]]:
    """`topology.placement`: service -> node, and the proxy nodes when `nginx` names a
    list. A list of one is the same as its node."""
    if not isinstance(raw, dict):
        raise TopologyError("topology.placement must be a mapping of service to node")
    placement: dict[str, str] = {}
    proxies: tuple[str, ...] = ()
    for service, node in raw.items():
        service = str(service)
        if not isinstance(node, list):
            placement[service] = _str(node, f"topology.placement.{service}")
            continue
        if service != PROXY_SERVICE:
            raise TopologyError(
                f"topology.placement.{service} must name one node; only"
                f" '{PROXY_SERVICE}' may run on more than one"
            )
        names = tuple(_str(n, f"topology.placement.{service}[]") for n in node)
        if not names or not all(names):
            raise TopologyError(f"topology.placement.{service} must name at least one node")
        placement[service] = names[0]
        if len(names) > 1:
            proxies = names
    return placement, proxies


def _ingress(raw: Any) -> dict[str, str]:
    """`topology.ingress`: public host name -> the proxy node that serves it."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise TopologyError("topology.ingress must be a mapping of host name to node")
    return {
        str(host).strip().lower(): _str(node, f"topology.ingress.{host}")
        for host, node in raw.items()
    }


def parse(raw: Any) -> Topology:
    """Read a `topology` block. None (no block) is a single-node installation."""
    if raw is None:
        return Topology()
    if not isinstance(raw, dict):
        raise TopologyError("topology must be a mapping")
    mode = _str(raw.get("mode"), "topology.mode") or SINGLE
    if mode not in MODES:
        raise TopologyError(f"topology.mode must be one of {', '.join(MODES)}, got {mode!r}")
    nodes_raw = raw.get("nodes") or {}
    if not isinstance(nodes_raw, dict):
        raise TopologyError("topology.nodes must be a mapping of node name to node")
    nodes = {str(name): _parse_node(str(name), body) for name, body in nodes_raw.items()}
    placement, proxies = _placement(raw.get("placement") or {})
    link = raw.get("link") or {}
    if not isinstance(link, dict):
        raise TopologyError("topology.link must be a mapping")
    return Topology(
        mode=mode,
        controller=_str(raw.get("controller"), "topology.controller"),
        nodes=nodes,
        placement=placement,
        link_port=_int(link.get("port", DEFAULT_LINK_PORT), "topology.link.port"),
        proxies=proxies,
        ingress=_ingress(raw.get("ingress")),
    )


def load(deployment: dict | None) -> Topology:
    return parse((deployment or {}).get("topology"))


def load_config(config_dir: Path) -> Topology:
    from . import deployment as deployment_module

    return load(deployment_module.load(config_dir))


def is_distributed(config_dir: Path) -> bool:
    try:
        return load_config(config_dir).distributed
    except TopologyError:
        # A broken block is reported by `validate`; here it must not pass for single.
        return True
    except (yaml.YAMLError, AttributeError, TypeError, OSError):
        # A deployment.yaml that does not parse at all is what it was before topologies
        # existed: the single-host commands report it their own way.
        return False


# ─────────────────────────────────────────────────────────────────────────
# Building a topology from setup's flags
# ─────────────────────────────────────────────────────────────────────────

_NODE_OPTIONS = ("ssh", "root", "gpu", "bind_ip", "ingress_ip", "npm_admin_host")


def parse_node_spec(spec: str) -> tuple[str, dict[str, str]]:
    """`NAME=ADDR[,ssh=USER@HOST[:PORT]][,root=DIR][,gpu=HINT][,bind_ip=IP][,ingress_ip=IP]
    [,npm_admin_host=URL]`."""
    name, sep, rest = spec.partition("=")
    if not sep or not name or not rest:
        raise TopologyError(f"--node needs NAME=ADDRESS[,ssh=USER@HOST[:PORT]], got {spec!r}")
    address, *options = rest.split(",")
    values: dict[str, str] = {"address": address.strip()}
    for option in options:
        key, sep, value = option.partition("=")
        key = key.strip().replace("-", "_")
        if not sep or key not in _NODE_OPTIONS:
            raise TopologyError(
                f"unknown node option {option!r} in {spec!r} (one of {', '.join(_NODE_OPTIONS)})"
            )
        values[key] = value.strip()
    return name.strip(), values


def _node_from_spec(name: str, values: dict[str, str], *, local: bool) -> Node:
    if local:
        return Node(
            name,
            address=values["address"],
            executor=EXECUTOR_LOCAL,
            bind_ip=values.get("bind_ip", ""),
            ingress_ip=values.get("ingress_ip", ""),
            gpu=values.get("gpu", ""),
            npm_admin_host=values.get("npm_admin_host", ""),
        )
    user, host, port = DEFAULT_SSH_USER, "", DEFAULT_SSH_PORT
    ssh = values.get("ssh", "")
    if ssh:
        user_part, at, host_part = ssh.rpartition("@")
        if at:
            user = user_part or DEFAULT_SSH_USER
        else:
            host_part = ssh
        host_part, colon, port_part = host_part.partition(":")
        host = host_part
        if colon:
            if not port_part.isdigit():
                raise TopologyError(f"node '{name}': ssh port {port_part!r} is not a number")
            port = int(port_part)
    return Node(
        name,
        address=values["address"],
        executor=EXECUTOR_SSH,
        ssh_user=user,
        ssh_port=port,
        ssh_host="" if host == values["address"] else host,
        root=values.get("root") or DEFAULT_NODE_ROOT,
        bind_ip=values.get("bind_ip", ""),
        ingress_ip=values.get("ingress_ip", ""),
        gpu=values.get("gpu", ""),
        npm_admin_host=values.get("npm_admin_host", ""),
    )


def from_flags(
    *,
    node_specs: list[str],
    places: list[str],
    preset: str | None,
    controller: str | None,
    link_port: int | None,
) -> Topology:
    """The topology a distributed `setup` asks for. A node without `ssh=` is local, which
    only the controller may be; `--controller` names it when that is ambiguous.
    `--place=nginx=EDGE,INTERNAL` puts a proxy on each node named, the first the default."""
    parsed = [parse_node_spec(spec) for spec in node_specs]
    names = [name for name, _ in parsed]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise TopologyError(f"node named twice: {', '.join(duplicates)}")
    if not controller:
        local = [name for name, values in parsed if "ssh" not in values]
        if len(local) != 1:
            raise TopologyError(
                "name the controller with --controller=NAME (the node papaia-ctl runs on;"
                " it is the one --node without ssh=)"
            )
        controller = local[0]
    nodes = {
        name: _node_from_spec(name, values, local=name == controller) for name, values in parsed
    }
    placement: dict[str, str] = {}
    proxies: tuple[str, ...] = ()
    if preset:
        others = [n for n in nodes if n != controller]
        if len(others) != 1:
            raise TopologyError(
                f"preset {preset!r} places services on one edge node; this topology has"
                f" {len(others)} nodes besides the controller (use --place instead)"
            )
        placement.update(preset_placement(preset, others[0]))
    for place in places:
        service, sep, node = place.partition("=")
        if not sep or not service or not node:
            raise TopologyError(f"--place needs SERVICE=NODE, got {place!r}")
        service = service.strip()
        names = tuple(n.strip() for n in node.split(","))
        if len(names) > 1 and service != PROXY_SERVICE:
            raise TopologyError(
                f"--place={place}: only '{PROXY_SERVICE}' may run on more than one node"
            )
        if not all(names):
            raise TopologyError(f"--place needs SERVICE=NODE, got {place!r}")
        placement[service] = names[0]
        if service == PROXY_SERVICE:
            proxies = names if len(names) > 1 else ()
    # A service placed on the controller is the default; keep the block short. Several
    # proxies stay listed, whichever node comes first, and agentgateway kept on the
    # controller while LiteLLM is placed elsewhere, which it would follow otherwise.
    elsewhere = placement.get(LITELLM_SERVICE, controller) != controller
    placement = {
        s: n
        for s, n in placement.items()
        if n != controller
        or (s == PROXY_SERVICE and proxies)
        or (s == AGENTGATEWAY_SERVICE and elsewhere)
    }
    return Topology(
        mode=DISTRIBUTED,
        controller=controller,
        nodes=nodes,
        placement=placement,
        link_port=link_port or DEFAULT_LINK_PORT,
        proxies=proxies,
    )


def from_file(path: Path) -> Topology:
    """A topology file: a YAML document holding the `topology` block (or the block alone)."""
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise TopologyError(f"cannot read {path}: {exc}") from exc
    if isinstance(document, dict) and "topology" in document:
        document = document["topology"]
    topo = parse(document)
    if not topo.distributed:
        raise TopologyError(f"{path}: topology.mode is not 'distributed'")
    return topo


# ─────────────────────────────────────────────────────────────────────────
# Presets
# ─────────────────────────────────────────────────────────────────────────

# Services each preset puts on the edge node. Everything else stays on the controller.
PRESETS: dict[str, tuple[str, ...]] = {
    # Ingress, identity, mail and the LLM gateway at the edge; data behind it.
    "dmz-split": ("nginx", "keycloak", "smtp", "litellm"),
    # Ingress and the LLM gateway at the edge; identity stays internal.
    "dmz-edge": ("nginx", "litellm"),
}


def preset_placement(preset: str, edge: str) -> dict[str, str]:
    if preset not in PRESETS:
        raise TopologyError(f"unknown preset {preset!r} (one of {', '.join(PRESETS)})")
    return {service: edge for service in PRESETS[preset]}


# ─────────────────────────────────────────────────────────────────────────
# Validation
# ─────────────────────────────────────────────────────────────────────────


@dataclass
class Findings:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


# LocalAI image variant -> the hardware hints it runs on.
_VARIANT_HARDWARE = {
    "nvidia-cuda-12": ("nvidia",),
    "nvidia-cuda-13": ("nvidia",),
    "hipblas": ("amd",),
    "intel": ("intel",),
    "vulkan": ("nvidia", "amd", "intel", "vulkan"),
}

# The voice TTS catalogue speaks its own, shorter vocabulary (see
# x-papaia-voice-tts-gpu-images in src/ai/voice/docker-compose.yml).
_VOICE_VARIANT_HARDWARE = {
    "nvidia": ("nvidia",),
    "hipblas": ("amd",),
}


def is_public_url(url: str) -> bool:
    return _is_subdomain_url(url)


def _is_subdomain_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return False
    if not parts.scheme or not host or port is not None:
        return False
    if host in ("localhost", "host.docker.internal") or re.fullmatch(r"[0-9.]+", host):
        return False
    return "." in host


def _published_ports(repo_root: Path, profiles: set[str], env: dict[str, str]) -> dict[int, str]:
    """Host port -> compose service, for the services the profiles enable."""
    root = repo_root / "src" / "docker-compose.yml"
    found: dict[int, str] = {}
    if not root.is_file():
        return found
    for path in compat.compose_files(root):
        if not path.is_file():
            continue
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for name, body in (doc.get("services") or {}).items():
            declared = set((body or {}).get("profiles") or [])
            if declared and not declared & profiles:
                continue
            for entry in (body or {}).get("ports") or []:
                if not isinstance(entry, str):
                    continue
                parts = backup.expand(entry, env).rsplit(":", 2)
                host_port = parts[-2] if len(parts) >= 2 else ""
                if host_port.isdigit():
                    found.setdefault(int(host_port), name)
    return found


def _is_url(url: str) -> bool:
    try:
        urlsplit(url).port  # noqa: B018 - raises ValueError for a bad port
    except ValueError:
        return False
    return True


def _validate_proxies(
    topo: Topology, found: Findings, active_profiles: list[str], env: dict[str, str]
) -> None:
    """The proxy list, the admin URL of every proxy after the default one and the
    `ingress` overrides."""
    if topo.proxies:
        seen: list[str] = []
        for name in topo.proxies:
            if name not in topo.nodes:
                found.errors.append(f"placement puts '{PROXY_SERVICE}' on unknown node '{name}'")
            elif name in seen:
                found.errors.append(f"placement names '{PROXY_SERVICE}' on node '{name}' twice")
            seen.append(name)
        if PROXY_PROFILE not in active_profiles:
            found.errors.append(
                f"'{PROXY_SERVICE}' is placed on {len(topo.proxies)} nodes, but the bundled"
                " Nginx Proxy Manager is not switched on (an external proxy is one proxy)"
            )
    admin_urls: dict[str, str] = {}
    default_admin = env.get("NPM_ADMIN_HOST", "")
    if default_admin and topo.multi_proxy:
        admin_urls[_host_of(default_admin)] = topo.proxy_nodes[0]
    for node in topo.nodes.values():
        where = f"node '{node.name}'"
        if not topo.multi_proxy or node.name not in topo.proxy_nodes:
            if node.npm_admin_host:
                found.warnings.append(
                    f"{where}: npm_admin_host has no effect, no second proxy runs on this node"
                )
            continue
        if node.name == topo.proxy_nodes[0]:
            if node.npm_admin_host:
                found.warnings.append(
                    f"{where}: npm_admin_host has no effect on the default proxy, which"
                    " keeps NPM_ADMIN_HOST"
                )
            continue
        if not node.npm_admin_host:
            found.errors.append(
                f"{where}: the proxy there needs the URL of its admin UI"
                f" (nodes.{node.name}.npm_admin_host, e.g. https://npm-{node.name}.example.org)"
            )
            continue
        if not _is_subdomain_url(node.npm_admin_host):
            found.errors.append(
                f"{where}: npm_admin_host {node.npm_admin_host!r} must be a URL with a host"
                " name and no port"
            )
            continue
        host = _host_of(node.npm_admin_host)
        if host in admin_urls:
            found.errors.append(
                f"{where}: npm_admin_host {node.npm_admin_host} is already the admin URL of"
                f" the proxy on '{admin_urls[host]}'"
            )
        admin_urls[host] = node.name
    for host, node in topo.ingress.items():
        where = f"ingress '{host}'"
        if not topo.multi_proxy:
            found.warnings.append(f"{where}: has no effect with a single proxy")
            continue
        if node not in topo.proxy_nodes:
            found.errors.append(
                f"{where}: '{node}' runs no proxy (the proxies run on"
                f" {', '.join(topo.proxy_nodes)})"
            )
        if host in admin_urls:
            found.errors.append(
                f"{where}: an admin UI is served by its own proxy and cannot be moved"
            )


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _followed_by_agentgateway(topo: Topology, service: str, active: list[str]) -> bool:
    """Whether a placement of LiteLLM places agentgateway, which has none of its own."""
    return (
        service == LITELLM_SERVICE
        and AGENTGATEWAY_SERVICE in active
        and AGENTGATEWAY_SERVICE not in topo.placement
    )


def validate(
    topo: Topology,
    *,
    active_profiles: list[str],
    env: dict[str, str] | None = None,
    repo_root: Path | None = None,
) -> Findings:
    """Everything that makes a topology unusable (errors) or suspicious (warnings).

    Runs before anything changes. `env` is the root `.env` merged with the service
    `.env` files that hold public URLs; without it the URL and port checks are skipped."""
    found = Findings()
    if not topo.distributed:
        if topo.placement:
            found.warnings.append("topology.placement is ignored while topology.mode is 'single'")
        return found

    env = env or {}
    active = active_services(active_profiles)

    # --- nodes -----------------------------------------------------------
    if len(topo.nodes) < 2:
        found.errors.append("a distributed installation needs at least two nodes")
    for node in topo.nodes.values():
        where = f"node '{node.name}'"
        if not _NODE_NAME_RE.match(node.name):
            found.errors.append(
                f"{where}: names are lowercase letters, digits and '-', starting with a letter"
            )
        if node.executor not in EXECUTORS:
            found.errors.append(
                f"{where}: executor must be one of {', '.join(EXECUTORS)}, got {node.executor!r}"
            )
        if not node.address:
            found.errors.append(f"{where}: an address is required")
        elif not _ADDRESS_RE.match(node.address):
            found.errors.append(f"{where}: {node.address!r} is not a host name or IP address")
        if node.bind_ip and not _ADDRESS_RE.match(node.bind_ip):
            found.errors.append(f"{where}: bind_ip {node.bind_ip!r} is not an IP address")
        if node.ingress_ip and not _is_ip(node.ingress_ip):
            found.errors.append(f"{where}: ingress_ip {node.ingress_ip!r} is not an IP address")
        if node.gpu and node.gpu not in GPU_HINTS:
            found.errors.append(
                f"{where}: gpu must be one of {', '.join(GPU_HINTS)}, got {node.gpu!r}"
            )
        if node.executor == EXECUTOR_SSH:
            if not _SSH_USER_RE.match(node.ssh_user):
                found.errors.append(f"{where}: {node.ssh_user!r} is not a valid user name")
            if not 1 <= node.ssh_port <= 65535:
                found.errors.append(f"{where}: ssh port {node.ssh_port} is out of range")
            if node.ssh_host and not _ADDRESS_RE.match(node.ssh_host):
                found.errors.append(
                    f"{where}: ssh host {node.ssh_host!r} is not a host name or IP address"
                )
            if root_problem(node.root):
                found.errors.append(f"{where}: {root_problem(node.root)}")

    if not topo.controller:
        found.errors.append("topology.controller is not set")
    elif topo.controller not in topo.nodes:
        found.errors.append(f"controller '{topo.controller}' is not one of the nodes")
    else:
        controller = topo.nodes[topo.controller]
        if not controller.is_local:
            found.errors.append(
                f"the controller '{topo.controller}' must use the 'local' executor:"
                " it is the machine papaia-ctl runs on"
            )
    for node in topo.nodes.values():
        if node.is_local and node.name != topo.controller:
            found.errors.append(
                f"node '{node.name}' uses the 'local' executor but is not the controller;"
                " every other node is reached over SSH"
            )

    # --- placement -------------------------------------------------------
    for service, node in topo.placement.items():
        if service not in CATALOGUE:
            found.errors.append(
                f"placement names unknown service '{service}' (one of {', '.join(CATALOGUE)})"
            )
            continue
        if node not in topo.nodes:
            found.errors.append(f"placement puts '{service}' on unknown node '{node}'")
            continue
        if service not in active and not _followed_by_agentgateway(topo, service, active):
            found.warnings.append(
                f"placement of '{service}' has no effect: the service is not switched on"
            )
    if LITELLM_SERVICE in active and AGENTGATEWAY_SERVICE in active:
        found.errors.append(
            "LiteLLM and agentgateway do not run side by side on a distributed installation:"
            " choose one with 'papaia-ctl setup --model-gateway=agentgateway|litellm'"
        )
    _validate_proxies(topo, found, active_profiles, env)
    for node in topo.nodes.values():
        if node.ingress_ip and (
            PROXY_PROFILE not in active or node.name not in topo.proxy_nodes
        ):
            found.warnings.append(
                f"node '{node.name}': ingress_ip has no effect, the edge proxy does not run"
                " on this node"
            )
    for service in CONTROLLER_ONLY:
        if service in active and topo.node_of(service) != topo.controller:
            found.errors.append(
                f"'{service}' must run on the controller '{topo.controller}'"
                f" (it is placed on '{topo.node_of(service)}'): it works on the"
                " configuration directory, which only the controller has"
            )
    for service, partner in COLOCATED:
        if (
            service in active
            and partner in active
            and topo.node_of(service) != topo.node_of(partner)
        ):
            found.errors.append(
                f"'{service}' must run on the node of '{partner}'"
                f" ('{topo.node_of(partner)}'), not on '{topo.node_of(service)}'"
            )
    if (
        "smtp" in active
        and "keycloak" in active
        and topo.node_of("smtp") != topo.node_of("keycloak")
    ):
        found.warnings.append(
            "the SMTP relay is not on Keycloak's node: Keycloak reaches it through the link,"
            " but 'start' does not update the mail server of an existing realm there"
        )

    # --- LocalAI hardware ------------------------------------------------
    if "localai" in active and env.get("LOCALAI_RUNTIME", "").strip() == "native":
        found.errors.append(
            "LOCALAI_RUNTIME=native runs LocalAI as a process on one Mac and is for a"
            " single-host installation; set it back with"
            " 'papaia-ctl setup --localai-runtime=container'"
        )
    if "localai" in active and topo.node_of("localai") in topo.nodes:
        node = topo.nodes[topo.node_of("localai")]
        variant = env.get("LOCALAI_IMAGE_VARIANT", "") or "cpu"
        needs = _VARIANT_HARDWARE.get(variant)
        if needs:
            if not node.gpu:
                found.warnings.append(
                    f"LocalAI runs the '{variant}' image on '{node.name}', whose hardware is"
                    " not recorded (nodes.<name>.gpu); the preflight checks it"
                )
            elif node.gpu not in needs:
                found.errors.append(
                    f"LocalAI runs the '{variant}' image, but node '{node.name}' has"
                    f" gpu: {node.gpu}"
                )

    # --- Voice TTS hardware ----------------------------------------------
    if "voice" in active and topo.node_of("voice") in topo.nodes:
        node = topo.nodes[topo.node_of("voice")]
        variant = env.get("VOICE_TTS_IMAGE_VARIANT", "") or "cpu"
        needs = _VOICE_VARIANT_HARDWARE.get(variant)
        if needs:
            if not node.gpu:
                found.warnings.append(
                    f"the voice TTS engine runs the '{variant}' image on '{node.name}', whose"
                    " hardware is not recorded (nodes.<name>.gpu); the preflight checks it"
                )
            elif node.gpu not in needs:
                found.errors.append(
                    f"the voice TTS engine runs the '{variant}' image, but node"
                    f" '{node.name}' has gpu: {node.gpu}"
                )

    # --- link and ports --------------------------------------------------
    if not 1024 <= topo.link_port <= 65535:
        found.errors.append(f"link port {topo.link_port} must be between 1024 and 65535")
    elif repo_root is not None:
        for node in topo.nodes.values():
            profiles = {
                p
                for p in active_profiles
                if service_of_profile(p) in topo.services_on(node.name, active)
            }
            ports = _published_ports(repo_root, profiles, env)
            if topo.link_port in ports:
                found.errors.append(
                    f"link port {topo.link_port} collides with the port '{ports[topo.link_port]}'"
                    f" publishes on node '{node.name}'"
                )

    # --- public URLs -----------------------------------------------------
    # The `nginx` profile, not the service: `oauth2-proxy` also runs in front of an
    # external proxy.
    if PROXY_PROFILE in active_profiles:
        for service in active:
            spec = CATALOGUE[service]
            if spec.public_url is None or service in PUBLISHED_ON_REQUEST:
                continue
            url = env.get(spec.public_url[1], "")
            if url and not _is_subdomain_url(url):
                host = (urlsplit(url).hostname or "") if _is_url(url) else ""
                found.errors.append(
                    f"the public URL of {spec.label} ({url}) must be a host name without a"
                    " port in distributed mode: Nginx Proxy Manager serves it on"
                    f" '{topo.proxy_of_host(host, service)}'"
                )
    elif active:
        found.warnings.append(
            "no bundled Nginx Proxy Manager: the external proxy has to reach every service"
            " on the node it runs on"
        )

    # --- link plan -------------------------------------------------------
    # Only once the nodes and the placement hold: the plan takes them for granted.
    if found.ok:
        # Local import: link builds on this module's model.
        from . import link

        try:
            link.plan(topo, active_profiles, env)
        except link.LinkError as exc:
            found.errors.append(str(exc))
    return found


# ─────────────────────────────────────────────────────────────────────────
# Compose introspection
# ─────────────────────────────────────────────────────────────────────────

_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)|\$([A-Za-z_][A-Za-z0-9_]*)")
_CONFIG_REF_RE = re.compile(r"^\$\{PAPAIA_CONFIG_DIR\}/?(.*)$")


@dataclass
class ComposeService:
    name: str
    profiles: tuple[str, ...]
    body: dict
    text: str  # the YAML of the service, for variable references

    def config_mounts(self) -> list[str]:
        """Paths under ${PAPAIA_CONFIG_DIR} the service bind-mounts, relative to it."""
        found: list[str] = []
        for entry in self.body.get("volumes") or []:
            if isinstance(entry, dict):
                source = str(entry.get("source") or "")
            elif isinstance(entry, str):
                source = entry.split(":", 1)[0]
            else:
                continue
            match = _CONFIG_REF_RE.match(source)
            if match and match.group(1).strip("/") not in found:
                found.append(match.group(1).strip("/"))
        return found


def compose_services(repo_root: Path) -> list[ComposeService]:
    root = repo_root / "src" / "docker-compose.yml"
    if not root.is_file():
        return []
    found: list[ComposeService] = []
    for path in compat.compose_files(root):
        if not path.is_file():
            continue
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for name, body in (doc.get("services") or {}).items():
            body = body or {}
            found.append(
                ComposeService(
                    name=name,
                    profiles=tuple(body.get("profiles") or ()),
                    body=body,
                    text=yaml.safe_dump(body, sort_keys=True),
                )
            )
    return found


def services_of(repo_root: Path, catalogue_services: list[str]) -> list[ComposeService]:
    """The Compose services the catalogue services consist of."""
    profiles = {p for name in catalogue_services for p in CATALOGUE[name].profiles}
    return [s for s in compose_services(repo_root) if profiles.intersection(s.profiles)]


def referenced_variables(services: list[ComposeService]) -> set[str]:
    names: set[str] = set()
    for service in services:
        for match in _VAR_REF_RE.finditer(service.text):
            names.add(match.group(1) or match.group(2))
    return names


# ─────────────────────────────────────────────────────────────────────────
# Add-ons
# ─────────────────────────────────────────────────────────────────────────


def addon_node(topo: Topology, entry: dict) -> str:
    """The node an add-on runs on: its `node` in deployment.yaml, else the controller."""
    return str(entry.get("node") or "") or topo.controller


def off_keycloak_node(deployed: dict | None, name: str) -> tuple[str, str] | None:
    """In a distributed installation with the bundled Keycloak: (the node of add-on `name`,
    Keycloak's node) when the add-on does not run on Keycloak's node, else None.

    `keycloak-role-sync` runs as a hook on Keycloak's node with that node's bundle, which
    carries only the add-ons placed there, so the Keycloak clients of an add-on on another
    node are not created by `start` or by that command (docs/architecture.md): they are
    imported by hand. None on a single host, without the bundled Keycloak (an external
    identity provider has no clients of the core's making either), for an add-on that is
    not registered and for a topology that cannot be read (`validate` reports it)."""
    try:
        topo = load(deployed)
    except TopologyError:
        return None
    if not topo.distributed:
        return None
    profiles = ((deployed or {}).get("core") or {}).get("profiles") or []
    if "keycloak" not in active_services(profiles):
        return None
    entry = next((a for a in (deployed or {}).get("addons") or [] if a.get("name") == name), None)
    if entry is None:
        return None
    node, keycloak = addon_node(topo, entry), topo.node_of("keycloak")
    return (node, keycloak) if node != keycloak else None


def attached_compose_services(manifest: dict) -> list[str]:
    """The Compose services of the core an add-on attaches (`networks.attach`, papaia-audit
    for `networks.audit`), by the names the manifest uses for them."""
    networks = (manifest or {}).get("networks") or {}
    attach = networks.get("attach") or []
    attach = gateway_address.services_of(attach) if isinstance(attach, list) else []
    if isinstance(networks.get("audit"), dict):
        attach.append(compat.AUDIT_SERVICE)
    return attach


def attached_services(repo_root: Path, manifest: dict) -> list[str]:
    """The catalogue services whose containers an add-on's Seam-1 override attaches to its
    networks (`networks.attach`, papaia-audit for `networks.audit`). Names the core does not
    have are left to the compatibility check, which reports them."""
    attach = attached_compose_services(manifest)
    by_name = {s.name: s for s in compose_services(repo_root)}
    found: list[str] = []
    for name in attach:
        service = by_name.get(str(name))
        if service is None:
            continue
        for profile in service.profiles:
            owner = service_of_profile(profile)
            if owner and owner not in found:
                found.append(owner)
    return found


def _served(services: list[str], active: list[str]) -> list[str]:
    """`services` as an add-on reaches them: LiteLLM's name stands for agentgateway while
    that is the gateway of the installation (lib/gateway_address.py)."""
    if idp_bridge.PROFILE in active:
        # The bridge has Keycloak's name while the provider is an external Keycloak.
        services = [idp_bridge.SERVICE if s == idp_bridge.NAME else s for s in services]
    if LITELLM_SERVICE in active or AGENTGATEWAY_SERVICE not in active:
        return services
    return list(dict.fromkeys(
        AGENTGATEWAY_SERVICE if s == LITELLM_SERVICE else s for s in services
    ))


def placement_problem(
    topo: Topology, repo_root: Path, manifest: dict, node: str, active: list[str],
    addon_path: Path | None = None,
) -> str | None:  # fmt: skip
    """Why an add-on cannot run on `node`, or None. An add-on's network exists on one
    Docker daemon; the link carries it to the core services that run elsewhere, as far as it
    can (lib/addon_link.py). With several proxies, the proxy on the add-on's node is the one
    it attaches to, else the one that serves its host names. `addon_path`: its directory,
    for what its compose file mounts."""
    if node not in topo.nodes:
        return f"unknown node '{node}'"
    # The revocation list is a volume on the node of papaia-lifecycle (ADR 0043).
    lists = "lifecycle"
    if (manifest.get("revocations") is not None and lists in active
            and node not in topo.nodes_of(lists)):
        return (
            f"not placeable on '{node}': it declares revocations:, and the revocation list"
            f" is a volume on the node of papaia-lifecycle ({', '.join(topo.nodes_of(lists))})"
        )
    elsewhere = [
        service
        for service in _served(attached_services(repo_root, manifest), active)
        if service in active and node not in topo.nodes_of(service)
    ]
    if not elsewhere:
        return None
    from . import addon_link  # local: it builds on this module

    return addon_link.refusal(topo, repo_root, manifest, node, active, elsewhere, addon_path)


def default_addon_node(topo: Topology, repo_root: Path, manifest: dict, active: list[str]) -> str:
    """Where an add-on goes when `--node` is not given: the node of the services it attaches
    to when they share one, else the controller. Where several proxies leave more than
    one node, the controller wins when it is one of them (the data stays internal), else
    the proxy listed first."""
    shared: set[str] | None = None
    for service in _served(attached_services(repo_root, manifest), active):
        if service in active:
            nodes = set(topo.nodes_of(service))
            shared = nodes if shared is None else shared & nodes
    if not shared:
        return topo.controller
    if len(shared) == 1:
        return shared.pop()
    if topo.controller in shared:
        return topo.controller
    return next(n for n in topo.proxy_nodes if n in shared)


# ─────────────────────────────────────────────────────────────────────────
# Projection
# ─────────────────────────────────────────────────────────────────────────


def is_secret_key(key: str, seed_value: str | None) -> bool:
    """Whether a root `.env` key holds a secret: marked for generation in the shipped
    template, or named like one."""
    if seed_value is not None and common.marks_generated_secret(seed_value):
        return True
    return bool(_SECRET_NAME_RE.search(key))


def bundle_dir(config_dir: Path, node: str) -> Path:
    return config_dir / NODES_DIR / node / BUNDLE_DIR


def node_config_dir(topo: Topology, node: Node, config_dir: Path) -> str:
    """$PAPAIA_CONFIG_DIR as the node sees it. The controller keeps the full tree."""
    return str(config_dir) if node.name == topo.controller else node.config_dir


def node_bundle_root(topo: Topology, node: Node, config_dir: Path) -> str:
    """Where the node reads its bundle's own files (link certificates, overrides)."""
    if node.name == topo.controller:
        return str(bundle_dir(config_dir, node.name))
    return node.config_dir


def _node_paths(topo: Topology, node: Node, config_dir: Path, root: dict[str, str]) -> dict:
    if node.name == topo.controller:
        return {key: root.get(key, "") for key in _PATH_KEYS}
    base = node.root.rstrip("/")
    return {
        "PAPAIA_CONFIG_DIR": node.config_dir,
        "PAPAIA_WORKSPACE_DIR": base,
        "PAPAIA_BACKUP_DIR": f"{base}/backup",
    }


def _holds_certificates(config_dir: Path, repo_root: Path, topo: Topology, node: Node) -> bool:
    """Whether an add-on on this node has certificates of the platform PKI (`pki:`). They are
    in its bundle then, and the root `.env` names them there."""
    for entry in deployment_module.active_addons(deployment_module.load(config_dir)):
        if addon_node(topo, entry) == node.name and entry.get("path"):
            path = deployment_module.resolve_addon_path(entry, repo_root)
            if (deployment_module.load_addon_manifest(path)[0] or {}).get("pki"):
                return True
    return False


def _bind_ip(node: Node, cluster_profiles: list[str]) -> str:
    if node.bind_ip:
        return node.bind_ip
    # Behind the bundled proxy nothing needs a published port from outside the node:
    # the proxy and the link gateway reach the services over the Docker network, and the
    # provisioning steps use localhost. Without it the external proxy needs the address.
    return "127.0.0.1" if PROXY_PROFILE in cluster_profiles else node.address


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def address_bind(node: Node) -> str:
    """The address a port published "on the node's address" binds to: node.address when
    it is an IP literal, otherwise every address of the node. Shared by the link port and
    the edge, so the two cannot drift apart."""
    return node.address if _is_ip(node.address) else "0.0.0.0"


def _ingress_bind_ip(node: Node, services: list[str]) -> str:
    """The edge's own bind address on this node; empty falls back to HOST_IP.

    With the bundled proxy, HOST_IP of a node is loopback unless set explicitly, so that
    the ports published outside the edge stay off the network. The edge itself must
    stay reachable from the users: the node running it binds the edge ports to
    ingress_ip when set (a dual-homed node whose users come in on another interface),
    else to its own address, unless an explicit bind_ip already covers the edge."""
    if PROXY_PROFILE not in services:
        return ""
    if node.ingress_ip:
        return node.ingress_ip
    if node.bind_ip:
        return ""
    return address_bind(node)


# What an add-on's directory carries that a node does not need, or must not get.
_ADDON_EXCLUDE = shutil.ignore_patterns(".git", ".env", "__pycache__", "node_modules", ".venv")


def _copy_addon(source: Path, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    if source.is_dir():
        shutil.copytree(source, dest, ignore=_ADDON_EXCLUDE)


def _copy_path(source: Path, dest: Path) -> None:
    if source.is_dir():
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(source, dest)
    elif source.is_file():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, dest)


def _ship_addon_chat_content(config_dir: Path, staging: Path, node_dir: str) -> None:
    """What the add-ons bring for LibreChat, for the node of LibreChat: the
    override `render` wrote, with the paths of that node, and the directories it mounts.
    The controller's own are in place in its config directory."""
    shipped = render_core.librechat_addon_override_for(config_dir, node_dir)
    if shipped is None:
        return
    override, content = shipped
    common.atomic_write(staging / render_core.LIBRECHAT_ADDON_OVERRIDE, override)
    if node_dir != str(config_dir):
        for rel in content:
            _copy_path(config_dir / rel, staging / rel)


def _agentgateway_override(config_dir: Path) -> dict:
    """The override agentgateway's render wrote (lib/agentgateway.py), or {} without one."""
    from . import agentgateway  # local: agentgateway builds on this module

    path = config_dir / agentgateway.OVERRIDE
    if not path.is_file():
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


# Entries of that override that only make sense where the gateway runs: they join a service
# to a network the gateway or its database is on.
_BESIDE_GATEWAY = ("papaia-memory", "papaia-replay")
AGENTGATEWAY_NODE_OVERRIDE = "docker-compose.agentgateway.override.yml"


def _ship_agentgateway(
    config_dir: Path,
    staging: Path,
    services: list[str],
    own: list[ComposeService],
    controller: bool,
) -> None:
    """The part of agentgateway's override for the services of this node, and for the
    gateway's node the password files of its database. The override carries the keys of
    the providers and of the modules, so no node gets an entry of a service it does not
    run."""
    document = _agentgateway_override(config_dir)
    if not document:
        return
    from . import agentgateway, agentgateway_access, model_usage  # local: see above

    names = {s.name for s in own}
    if AGENTGATEWAY_SERVICE not in services:
        names.difference_update(_BESIDE_GATEWAY)
    kept = {k: v for k, v in (document.get("services") or {}).items() if k in names}
    if kept:
        part: dict = {"services": kept}
        used = {net for body in kept.values() for net in (body.get("networks") or ())}
        networks = {k: v for k, v in (document.get("networks") or {}).items() if k in used}
        if networks:
            part["networks"] = networks
        target = staging / "overrides" / AGENTGATEWAY_NODE_OVERRIDE
        common.atomic_write(target, common.generated_override_text(part), mode=0o600)
    if controller or AGENTGATEWAY_SERVICE not in services:
        return
    # Compose secrets of the database, which `config_mounts` does not list.
    for rel in (agentgateway.DB_PASSWORD_FILE, agentgateway_access.DB_PASSWORD_FILE,
                model_usage.REPLAY_PASSWORD_FILE):
        _copy_path(config_dir / rel, staging / rel)


def _retained_volumes(
    config_dir: Path, repo_root: Path, topo: Topology, node: str, active: list[str]
) -> list[str]:
    """The volume keys of the model gateway that is switched off, on the node it ran on:
    its database stays for a switch back, so a restore point keeps it, as on one host."""
    from . import agentgateway  # local: agentgateway builds on this module

    if AGENTGATEWAY_SERVICE in active and LITELLM_SERVICE not in active:
        off = LITELLM_SERVICE
    elif (LITELLM_SERVICE in active and AGENTGATEWAY_SERVICE not in active
          and (config_dir / agentgateway.DB_PASSWORD_FILE).is_file()):
        off = AGENTGATEWAY_SERVICE
    else:
        return []
    if topo.node_of(off) != node:
        return []
    profiles = set(CATALOGUE[off].profiles)
    owners = backup.resolve_core_volume_owners(repo_root)
    return sorted(k for k, owner in owners.items() if profiles.intersection(owner.profiles))


def _ship_account_keys(
    config_dir: Path, staging: Path, addon: str, make: Iterable[str] = ()
) -> None:
    """The private keys of the service accounts of an add-on on another node. For an
    external Keycloak `papaia-ctl realm external apply` makes them on the controller. The
    bundled one registers the keys it finds: those of the accounts `make` are made here, so
    the add-on has them at its first start."""
    from . import realm_sync  # local: it reaches this module through the render path

    keys = realm_sync.keystore(config_dir)
    for account in make:
        if keys.public_jwk(account) is None:
            keys.generate(account)
    if not keys.root.is_dir():
        return
    accounts = realm_sync.reading_register(config_dir).service_accounts
    for folder in sorted(keys.root.iterdir()):
        entry = accounts.get(folder.name)
        if entry is not None and entry.declared_by(addon):
            key = keys.key_path(folder.name)
            _copy_path(key, staging / key.relative_to(config_dir))


@dataclass
class NodeBundle:
    node: str
    path: Path
    services: list[str]
    profiles: list[str]
    compose_services: list[str]
    state_dirs: list[str]
    manifest: dict


def _render_dirs() -> set[str]:
    # The proxy's gate secret is written by `setup` on the controller and travels with
    # the proxy to its node; it is not state the proxy keeps.
    from . import agentgateway  # local: agentgateway builds on this module

    return {target for target in render_core.BASE_RENDER_TARGETS} | {
        "infra/keycloak/realm-import",
        # What agentgateway, its guard and the collector of its metrics read.
        str(agentgateway.CONFIG_DIR),
        str(agentgateway.GUARD_DIR),
        str(agentgateway.METRICS_DIR),
        paperless_gate.PROXY_SECRET_DIR,
        # The key the model gateway proves itself with at papaia-memory, likewise.
        str(memory_profile.GATEWAY_DIR),
        str(memory_profile.WORK_DIR),
    }


def project_node(
    config_dir: Path,
    repo_root: Path,
    topo: Topology,
    node: Node,
    *,
    tree: envtree.EnvTree,
    seed: envtree.EnvTree,
    cluster_profiles: list[str],
    extra_profiles: list[str] | None = None,
    writer: Callable[[Path], None] | None = None,
    linked: dict[str, set[str]] | None = None,
) -> NodeBundle:
    """Write one node's bundle. Replaces whatever bundle the node had. `linked`: the add-ons
    with lanes on this node and the services it reaches over them (lib/addon_link.py)."""
    active = active_services(cluster_profiles)
    services = topo.services_on(node.name, active)
    profiles = [p for p in cluster_profiles if service_of_profile(p) in services]
    profiles += [p for p in extra_profiles or [] if p not in profiles]
    # The profile `memory` is the controller's, the processor runs next to the gateway.
    if (AGENTGATEWAY_SERVICE in services and "memory" in cluster_profiles
            and MEMORY_PROCESSOR_PROFILE not in profiles):
        profiles.append(MEMORY_PROCESSOR_PROFILE)
    own = services_of(repo_root, services)
    referenced = referenced_variables(own)

    target = bundle_dir(config_dir, node.name)
    staging = target.with_name(BUNDLE_DIR + ".new")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    # --- root .env -------------------------------------------------------
    root = dict(tree.get("", {}))
    seed_root = seed.get("", {})
    for key in list(root):
        if is_secret_key(key, seed_root.get(key)) and key not in referenced:
            # Blank rather than absent: Compose interpolates the fragments of disabled
            # services too and warns about every variable that is not set at all.
            root[key] = ""
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    root[ACTIVE_MODULES_KEY] = ",".join(cluster_profiles)
    root["PAPAIA_NODE"] = node.name
    # An alias does not reach another host: across nodes the consumers dial the gateway's
    # service, which the link gateway carries (lib/gateway_address.py).
    if str(root.get(gateway_address.KEY) or "").rstrip("/") in ("", gateway_address.URL):
        root[gateway_address.KEY] = gateway_address.ACROSS_NODES_URL
    root["HOST_IP"] = _bind_ip(node, cluster_profiles)
    root["INGRESS_HOST_IP"] = _ingress_bind_ip(node, services)
    if topo.multi_proxy:
        root[ADMIN_HOSTS_KEY] = ",".join(admin_hosts(topo, root.get("NPM_ADMIN_HOST", "")))
        if node.name in topo.proxy_nodes[1:] and node.npm_admin_host:
            # The admin UI of this node's own proxy: its login sidecar's callback.
            root["NPM_ADMIN_HOST"] = node.npm_admin_host
    root.update(_node_paths(topo, node, config_dir, root))
    if node.name != topo.controller and _holds_certificates(config_dir, repo_root, topo, node):
        root["PAPAIA_PKI_DIR"] = f"{node.config_dir}/pki"
    librechat_url = tree.get("ai/librechat", {}).get("DOMAIN_SERVER", "")
    if librechat_url:
        # npm_provision reads the LibreChat URL from LibreChat's own .env, which only
        # LibreChat's node has. The URL is not a secret; every node gets it here.
        root["LIBRECHAT_PUBLIC_URL"] = librechat_url
    template = repo_root / "src" / ".env.example"
    common.write_env_file(
        staging / ".env", root, template_path=template if template.is_file() else None
    )

    # --- service .env files ----------------------------------------------
    env_dirs = [d for name in services for d in CATALOGUE[name].env_dirs]
    for rel_dir in env_dirs:
        if rel_dir not in tree:
            continue
        template = repo_root / "src" / rel_dir / ".env.example"
        values = dict(tree[rel_dir])
        if rel_dir == keycloak_role_sync._KEYCLOAK_NODE:
            # The role sync creates and aligns these clients on this node.
            values.update(keycloak_role_sync.sign_in_secrets_elsewhere(tree, env_dirs))
        common.write_env_file(
            staging / rel_dir / ".env",
            values,
            template_path=template if template.is_file() else None,
        )

    # --- rendered configuration and certificates -------------------------
    controller = node.name == topo.controller
    by_name = {
        str(entry.get("name")): entry
        for entry in deployment_module.active_addons(deployment_module.load(config_dir))
    }
    render_dirs = _render_dirs()
    state_dirs: list[str] = []
    for service in own:
        for rel in service.config_mounts():
            if rel in ("", "certs"):
                continue
            source = config_dir / rel
            # pki/core/<service>: the certificates `pki-issue` writes on the controller. They
            # travel with their service, which cannot start without them. The CA's own
            # folder (pki/ca, with its key) never does.
            if source.is_dir() and rel not in render_dirs and not rel.startswith("pki/core/"):
                # State the service keeps on its own node (the proxy's database and
                # certificates, the ingester's catalogue). Created there, never shipped.
                if rel not in state_dirs:
                    state_dirs.append(rel)
                continue
            if not controller:
                _copy_path(source, staging / rel)
    if not controller and any(s.name == replay_access.SERVICE for s in own):
        replay_access.write_node_files(staging, set(cluster_profiles))
    certs = ["local-ca.crt"] + [c for name in services for c in CATALOGUE[name].certs]
    # What the add-ons of the node trust with an external Keycloak; there only then.
    certs.append(idp_bridge.ADDON_CA.relative_to("certs").as_posix())
    for cert in certs:
        source = config_dir / "certs" / cert
        if source.is_file():
            _copy_path(source, staging / "certs" / cert)

    # --- core overrides --------------------------------------------------
    for name in CORE_OVERRIDES:
        source = config_dir / "overrides" / name
        if source.is_file():
            _copy_path(source, staging / "overrides" / name)
    # LiteLLM behind papaia-egress while a declared inference host is a route
    # (lib/hosted_model.py). The override changes both services, so it goes only to the
    # controller, and only while LiteLLM runs there.
    if controller and hosted_model.SERVICE in services:
        source = hosted_model.override_path(config_dir)
        if source.is_file():
            _copy_path(source, staging / "overrides" / source.name)
    _ship_agentgateway(config_dir, staging, services, own, controller)
    if "librechat" in services:
        _ship_addon_chat_content(config_dir, staging, node_config_dir(topo, node, config_dir))

    # --- add-ons placed on this node ------------------------------------
    from . import addon_carry, addon_link  # local: they build on this module

    node_addons: list[dict] = []
    addon_files: dict[str, addon_carry.Carry] = {}
    for entry in deployment_module.active_addons(deployment_module.load(config_dir)):
        name = str(entry.get("name") or "")
        if not name or addon_node(topo, entry) != node.name:
            continue
        local_path = deployment_module.resolve_addon_path(entry, repo_root)
        apart = False
        if controller:
            node_path = str(local_path)
        else:
            # The add-on's directory name is its Compose project, on every node: its
            # containers and volumes are named after it.
            node_path = f"{node.config_dir}/addons/{name}/{local_path.name}"
            _copy_addon(local_path, staging / "addons" / name / local_path.name)
            manifest_ = deployment_module.load_addon_manifest(local_path)[0] or {}
            apart = addon_carry.needed(topo, repo_root, manifest_, node.name, active)
            if apart:
                carry = addon_carry.ship(config_dir, staging, name, manifest_, local_path)
                addon_files[name] = carry
            if idp_bridge.external(root):
                _ship_account_keys(config_dir, staging, name)
            elif apart and idp_bridge.NAME in active:
                _ship_account_keys(
                    config_dir, staging, name, sorted(addon_carry.declared_accounts(manifest_))
                )
        bundle_env = config_dir / "addons" / name / ".env"
        if bundle_env.is_file():
            _copy_path(bundle_env, staging / "addons" / name / ".env")
        # The core services on its networks, papaia-egress and the chat relay among them.
        for override in addon_link.core_override_files(config_dir, name):
            _copy_path(override, staging / "overrides" / override.name)
        addon_overrides = config_dir / "overrides" / "addons"
        if addon_overrides.is_dir():
            for path in sorted(addon_overrides.glob(f"docker-compose.{name}-*.override.yml")):
                _copy_path(path, staging / "overrides" / "addons" / path.name)
        if apart:
            addon_files[name].journal = addon_carry.move_journal(
                config_dir, staging, name, f"{node.root.rstrip('/')}/backup")
        node_addons.append({**entry, "path": node_path})

    # --- add-ons of other nodes a core service here joins (lib/addon_link.py) ---
    guests: list[dict] = []
    for name, services_here in sorted((linked or {}).items()):
        entry = by_name[name]
        for path in addon_link.core_override_files(config_dir, name):
            _copy_path(path, staging / "overrides" / path.name)
        if addon_node(topo, entry) == node.name or controller:
            continue
        local_path = deployment_module.resolve_addon_path(entry, repo_root)
        if services_here & addon_link.interface_services(local_path):
            # Its manifest, for the host names this node's proxy serves for it.
            rel = f"addons/{name}/{local_path.name}"
            _copy_path(local_path / "papaia-app.yaml", staging / rel / "papaia-app.yaml")
            guests.append({"name": name, "path": f"{node.config_dir}/{rel}",
                           "node": addon_node(topo, entry)})  # fmt: skip

    # What the node's own `status` and `doctor` read: the profiles that run there. The
    # add-ons placed on the node are added with them (see `addon --node`).
    node_manifest = {
        "customer": root.get("COMPOSE_PROJECT_NAME", "papaia"),
        "platform_version": envtree.resolve_platform_version(repo_root),
        "node": node.name,
        "core": {"profiles": profiles},
        "addons": node_addons,
    }
    if guests:
        node_manifest[deployment_module.ELSEWHERE_KEY] = guests
    common.atomic_write(
        staging / "deployment.yaml",
        yaml.safe_dump(node_manifest, sort_keys=False, default_flow_style=False),
    )

    if writer is not None:
        writer(staging)

    manifest = {
        "node": node.name,
        "controller": topo.controller,
        "papaia_version": envtree.resolve_platform_version(repo_root),
        "services": services,
        "profiles": profiles,
        "compose_services": sorted(
            s.name for s in compose_services(repo_root) if set(profiles).intersection(s.profiles)
        ),
        "state_dirs": state_dirs,
        "config_dir": node_config_dir(topo, node, config_dir),
        "bundle_root": node_bundle_root(topo, node, config_dir),
    }
    retained = _retained_volumes(config_dir, repo_root, topo, node.name, active)
    if retained:
        manifest["retained_volumes"] = retained
    if addon_files:
        manifest[addon_carry.MANIFEST_KEY] = {
            name: carry.as_dict() for name, carry in addon_files.items()
        }
    common.atomic_write(
        staging / NODE_MANIFEST, json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )

    if target.exists():
        shutil.rmtree(target)
    staging.rename(target)
    return NodeBundle(
        node=node.name,
        path=target,
        services=services,
        profiles=profiles,
        compose_services=manifest["compose_services"],
        state_dirs=state_dirs,
        manifest=manifest,
    )


def require_file_modes(config_dir: Path) -> None:
    """A distributed installation writes the link CA and every node's link key with mode
    600 (lib/link.py). A config dir that cannot keep modes, such as a Windows drive under
    /mnt in WSL2 mounted without `metadata`, would fail halfway through the projection or
    leave the keys readable, so it is refused up front."""
    try:
        problem = common.file_mode_problem(config_dir)
    except OSError as exc:
        raise TopologyError(
            f"Cannot create a file in the config dir {config_dir}: {exc.strerror or exc}. "
            "Run papaia-ctl as the user that owns it."
        ) from exc
    if problem:
        raise TopologyError(
            f"The config dir {config_dir} does not keep file modes ({problem}). A "
            "distributed installation protects its link keys with them. Keep the config "
            "dir on a Linux filesystem, e.g. inside the WSL distribution rather than under "
            "/mnt/c, or mount the drive with the 'metadata' option."
        )


def _require_gateway_behind_exit(config_dir: Path, topo: Topology, profiles: list[str]) -> None:
    """While the model gateway is rendered with a route outside the stack, it stays on the
    controller: what puts it behind papaia-egress goes to no other node (project_node). The
    render refuses such a placement (lib/hosted_model.py); a projection without a render
    (`node add`, `addon start`, a restore) must not hand the route to another node either."""
    from . import egress  # local: egress builds on this module

    active = active_services(profiles)
    for gateway, label, behind in (
        (LITELLM_SERVICE, "LiteLLM",
         lambda: hosted_model.override_path(config_dir).is_file()),
        (AGENTGATEWAY_SERVICE, "agentgateway",
         lambda: egress.SERVICE in (_agentgateway_override(config_dir).get("services") or {})),
    ):
        node = topo.node_of(gateway)
        if node != topo.controller and gateway in active and behind():
            raise TopologyError(
                f"{label} is rendered with a model route outside the stack, which needs it on"
                f" the controller node '{topo.controller}', where papaia-egress runs; this"
                f" topology places it on node '{node}'. No node bundle was written: move"
                f" {label} back, or remove the route and run 'papaia-ctl render'"
                " (docs/model-gateway.md)"
            )


def project(config_dir: Path, repo_root: Path, topo: Topology) -> list[NodeBundle]:
    """Write every node's bundle and remove the bundles of nodes that are gone.

    Each bundle also carries the node's link gateway: its configuration, its leaf
    certificate and the CA certificate (see lib/link.py)."""
    if not topo.distributed:
        return []
    require_file_modes(config_dir)
    # Local import: link and proxies build on this module's model.
    from . import addon_link, images, link, proxies

    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    seed = envtree.load_seed_tree(repo_root)
    cluster = [p for p in tree.get("", {}).get("COMPOSE_PROFILES", "").split(",") if p]
    _require_gateway_behind_exit(config_dir, topo, cluster)
    env = validation_env(config_dir, repo_root)
    try:
        link_plan = link.plan(topo, cluster, env)
        addon_link.extend(link_plan, config_dir, repo_root, cluster)
    except link.LinkError as exc:
        raise TopologyError(str(exc)) from exc
    # The gateway is no service of the core project, so the mirror override leaves it
    # out; its own override carries the mirrored image.
    try:
        mirror = images.validate_mirror(tree.get("", {}).get(images.MIRROR_VAR, "").strip())
        gateway = mirror + link.gateway_image(repo_root) if mirror else ""
    except (images.ImageError, link.LinkError, OSError, yaml.YAMLError) as exc:
        raise TopologyError(f"link gateway image: {exc}") from exc

    hosts = proxies.assignment_files(config_dir, repo_root, topo, tree)

    def writer_for(node: Node) -> Callable[[Path], None]:
        bundle_root = node_bundle_root(topo, node, config_dir)

        def write(staging: Path) -> None:
            link.write_node_files(staging, config_dir, link_plan, node, bundle_root, gateway)
            if node.name in hosts:
                proxies.write_assignment(staging, hosts[node.name])

        return write

    bundles = [
        project_node(
            config_dir,
            repo_root,
            topo,
            node,
            tree=tree,
            seed=seed,
            cluster_profiles=cluster,
            extra_profiles=[link.GATEWAY_PROFILE],
            writer=writer_for(node),
            linked=addon_link.reached(link_plan.for_node(node.name)),
        )
        for node in topo.nodes.values()
    ]
    nodes_root = config_dir / NODES_DIR
    if nodes_root.is_dir():
        for child in nodes_root.iterdir():
            stale = child / BUNDLE_DIR
            if child.name not in topo.nodes and stale.is_dir():
                shutil.rmtree(stale)
    return bundles


def validation_env(config_dir: Path, repo_root: Path) -> dict[str, str]:
    """The root `.env` plus the public URL keys that live in a service's `.env`."""
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    env = dict(tree.get("", {}))
    for spec in CATALOGUE.values():
        if spec.public_url and spec.public_url[0]:
            rel_dir, key = spec.public_url
            value = tree.get(rel_dir, {}).get(key)
            if value is not None:
                env.setdefault(key, value)
    return env


def validate_config(config_dir: Path, repo_root: Path, topo: Topology) -> Findings:
    env = validation_env(config_dir, repo_root)
    profiles = [p for p in env.get("COMPOSE_PROFILES", "").split(",") if p]
    found = validate(topo, active_profiles=profiles, env=env, repo_root=repo_root)
    if found.ok and topo.distributed:
        from . import addon_link, link

        try:
            addon_link.extend(link.plan(topo, profiles, env), config_dir, repo_root, profiles)
        except link.LinkError as exc:
            found.errors.append(str(exc))
    if found.ok and topo.multi_proxy:
        # Local import: proxies builds on this module's model.
        from . import proxies

        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        try:
            proxies.assignments(config_dir, repo_root, topo, tree)
        except proxies.ProxyError as exc:
            found.errors.append(f"proxies: {exc}")
    return found


# ─────────────────────────────────────────────────────────────────────────
# Rendering
# ─────────────────────────────────────────────────────────────────────────


def format_table(topo: Topology, active_profiles: list[str]) -> str:
    if not topo.distributed:
        return "Topology: single (one host)"
    active = active_services(active_profiles)
    lines = [
        f"Topology: distributed, controller '{topo.controller}', link port {topo.link_port}",
        "",
    ]
    rows = [("NODE", "ADDRESS", "ACCESS", "SERVICES")]
    for node in topo.nodes.values():
        access = "local" if node.is_local else f"ssh {node.ssh_user}@{node.ssh_target}"
        if node.executor == EXECUTOR_SSH and node.ssh_port != DEFAULT_SSH_PORT:
            access += f":{node.ssh_port}"
        rows.append(
            (node.name, node.address, access, ", ".join(topo.services_on(node.name, active)) or "-")
        )
    widths = [max(len(r[i]) for r in rows) for i in range(3)]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(3)) + "  " + row[3])
    return "\n".join(lines)

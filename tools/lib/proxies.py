"""Several proxies in a distributed installation: which one serves which host name.

With `placement.nginx: [edge, internal]` every node of the list runs a Nginx Proxy Manager
of its own (lib/topology.py). Every public host name is served by exactly one of them:

* a core interface by the proxy on its service's node, else by the default proxy (the
  first of the list);
* an add-on's interface by the proxy on the add-on's node, the one it attaches to; on a node
  without a proxy by the default one, over the link (lib/addon_link.py);
* the Paperless route likewise, and the main address by the proxy of Mein Bereich;
* the admin UI of a proxy by that proxy itself: `NPM_ADMIN_HOST` for the default one,
  `nodes.<name>.npm_admin_host` for every other;
* `topology.ingress` (host name -> node) moves a core host name or the main address to
  another proxy, and the host name of an add-on whose node runs none. Where the add-on's
  node has a proxy, the host name stays with it.

The controller decides, since only it has every `.env` and every add-on, and writes the
result into the bundle of each proxy node (`ingress-proxy.json`). `npm-provision` on that
node creates, corrects and keeps exactly the hosts the file names; a core host the file
gives to another proxy is removed there. With a single proxy no file is written and
`npm-provision` serves every host name, as it always did.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import addon_link, common, deployment, ingress, paperless_gate, sign_in, topology
from .topology import Topology

ASSIGNMENT_FILE = "ingress-proxy.json"
FORMAT = "papaia.ingress-proxy/1"

# The core interface whose host is the admin UI of a proxy (ingress.CORE_PROXY_HOSTS).
ADMIN_LABEL = "npm"


class ProxyError(Exception):
    """Host names that cannot be given to a proxy: an override of an add-on's host to
    another node, an override naming no host of the installation, unreadable add-ons."""


@dataclass(frozen=True)
class Assignment:
    hostname: str
    node: str
    what: str  # "core:chat", "add-on docs:docs", "admin", "entry", "paperless"
    url: str

    def as_dict(self) -> dict:
        return {"hostname": self.hostname, "node": self.node, "what": self.what, "url": self.url}


def _service_of_label(label: str) -> str | None:
    for profile, _env, _key, name, *_rest in ingress.CORE_PROXY_HOSTS:
        if name == label:
            return topology.service_of_profile(profile)
    return None


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def assignments(
    config_dir: Path, repo_root: Path, topo: Topology, tree: dict
) -> list[Assignment]:
    """Every host name the bundled proxies serve and the proxy node that serves it, in
    the order the core, the admin UIs, the add-ons, Paperless and the main address come.
    Empty without the bundled proxy. ProxyError for a host name no proxy can serve."""
    root = tree.get("", {})
    if (root.get("REVERSE_PROXY_PROVIDER") or "internal_nginx") != "internal_nginx":
        return []
    found: list[Assignment] = []
    try:
        core = ingress.core_routes(tree)
        everything = ingress.routes(tree, config_dir, repo_root)
    except ingress.IngressError as exc:
        raise ProxyError(str(exc)) from exc
    default = topo.proxy_nodes[0]
    for route in core:
        hostname = route.hostnames[0]
        if route.host_key == ADMIN_LABEL:
            found.append(Assignment(hostname, default, "admin", route.public_url))
            continue
        service = _service_of_label(route.host_key)
        node = topo.proxy_of_host(hostname, service)
        found.append(Assignment(hostname, node, f"core:{route.host_key}", route.public_url))
    edge = ingress.edge_ports(root)
    for name in topo.proxy_nodes[1:]:
        url = topo.nodes[name].npm_admin_host if name in topo.nodes else ""
        if url and ingress.is_proxied_url(url, edge):
            found.append(Assignment(_host(url), name, "admin", url.rstrip("/")))

    entries = {
        str(entry.get("name") or ""): entry
        for entry in deployment.active_addons(deployment.load(config_dir))
    }
    for route in everything:
        if route.module == "core":
            continue
        home = topology.addon_node(topo, entries.get(route.module) or {})
        for hostname in route.hostnames:
            node = _proxy_of_addon(topo, hostname, home, route.module)
            found.append(
                Assignment(hostname, node, f"add-on {route.module}:{route.host_key}",
                           route.public_url)
            )  # fmt: skip
    if paperless_gate.ADDON in entries:
        env = common.parse_env_file(config_dir / "addons" / paperless_gate.ADDON / ".env")
        url = env.get(paperless_gate.PUBLIC_URL_KEY, "")
        if ingress.is_proxied_url(url, edge):
            node = topology.addon_node(topo, entries[paperless_gate.ADDON])
            if node not in topo.proxy_nodes:
                raise ProxyError(
                    f"{_host(url)} is an interface of the add-on '{paperless_gate.ADDON}' on"
                    f" '{node}', which runs no proxy; place the add-on on a proxy node"
                )
            _proxy_of_addon(topo, _host(url), node, paperless_gate.ADDON)
            found.append(Assignment(_host(url), node, "paperless", url.rstrip("/")))
    main, _note = sign_in.entry_and_note(tree, everything)
    if main is not None:
        node = topo.proxy_of_host(main.hostname, "me")
        found.append(Assignment(main.hostname.lower(), node, "entry", main.target))

    unique: list[Assignment] = []
    seen: set[str] = set()
    for item in found:
        if item.hostname and item.hostname not in seen:
            unique.append(item)
            seen.add(item.hostname)
    unknown = sorted(set(topo.ingress) - seen)
    if unknown:
        raise ProxyError(
            f"topology.ingress names {', '.join(unknown)}, which no interface of this"
            " installation is served under"
        )
    return unique


def _proxy_of_addon(topo: Topology, hostname: str, home: str, module: str) -> str:
    """The proxy that serves a host name of the add-on `module` on the node `home`."""
    override = topo.ingress.get(hostname)
    if home in topo.proxy_nodes and override and override != home:
        raise ProxyError(
            f"topology.ingress gives {hostname} to the proxy on '{override}', but it is an"
            f" interface of the add-on '{module}' on '{home}', which the proxy on its own node"
            " serves"
        )
    return addon_link.proxy_for(topo, home, hostname)


def assignment_files(
    config_dir: Path, repo_root: Path, topo: Topology, tree: dict
) -> dict[str, dict]:
    """The `ingress-proxy.json` of every proxy node, by node. Empty with a single proxy:
    nothing changes for it."""
    if not topo.multi_proxy:
        return {}
    try:
        found = assignments(config_dir, repo_root, topo, tree)
    except ProxyError as exc:
        raise topology.TopologyError(f"proxies: {exc}") from exc
    root = tree.get("", {})
    files: dict[str, dict] = {}
    for name in topo.proxy_nodes:
        own = [a for a in found if a.node == name]
        admin = next((a.url for a in own if a.what == "admin"), "")
        if not admin and name == topo.proxy_nodes[0]:
            admin = root.get("NPM_ADMIN_HOST", "")
        files[name] = {
            "format": FORMAT,
            "node": name,
            "default": name == topo.proxy_nodes[0],
            "admin_host": admin,
            "hosts": sorted(a.hostname for a in own),
            "elsewhere": {a.hostname: a.node for a in found if a.node != name},
        }
    return files


def write_assignment(staging: Path, document: dict) -> None:
    common.atomic_write(
        staging / ASSIGNMENT_FILE, json.dumps(document, indent=2, sort_keys=True) + "\n"
    )


def assignment_path(config_dir: Path) -> Path:
    """Where `npm-provision` finds the file of the proxy it runs for: in the config dir of
    a remote node (which is its bundle), in the controller's own bundle on the controller."""
    try:
        topo = topology.load_config(config_dir)
    except (topology.TopologyError, OSError, ValueError, AttributeError, TypeError):
        # A deployment.yaml that cannot be read is no distributed controller's; the
        # file is then looked for where a node keeps it.
        topo = Topology()
    if topo.distributed and topo.controller:
        return topology.bundle_dir(config_dir, topo.controller) / ASSIGNMENT_FILE
    return config_dir / ASSIGNMENT_FILE


@dataclass(frozen=True)
class Served:
    """What one proxy of several serves (from its `ingress-proxy.json`)."""

    node: str
    hosts: frozenset[str]
    elsewhere: dict[str, str]
    admin_host: str

    def serves(self, hostname: str) -> bool:
        return hostname.lower() in self.hosts


def load_served(config_dir: Path) -> Served | None:
    """The hosts of the proxy `npm-provision` runs for, or None with a single proxy (no
    file): then it serves every host. ProxyError for a file it cannot trust; serving every
    host instead would put the other proxy's names on this one."""
    path = assignment_path(config_dir)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ProxyError(f"{path}: {exc}") from exc
    hosts = data.get("hosts") if isinstance(data, dict) else None
    elsewhere = data.get("elsewhere") if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or data.get("format") != FORMAT
        or not isinstance(hosts, list)
        or not all(isinstance(h, str) for h in hosts)
        or not isinstance(elsewhere, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in elsewhere.items())
    ):
        raise ProxyError(f"{path}: not a {FORMAT} document")
    return Served(
        node=str(data.get("node") or ""),
        hosts=frozenset(h.lower() for h in hosts),
        elsewhere={k.lower(): v for k, v in elsewhere.items()},
        admin_host=str(data.get("admin_host") or ""),
    )


def format_table(found: list[Assignment]) -> str:
    """Host name -> proxy node, for `topology validate` and `topology show`."""
    rows = [("HOST NAME", "PROXY", "SERVES")] + [(a.hostname, a.node, a.what) for a in found]
    widths = [max(len(r[i]) for r in rows) for i in range(2)]
    return "\n".join(
        f"{r[0].ljust(widths[0])}  {r[1].ljust(widths[1])}  {r[2]}".rstrip() for r in rows
    )

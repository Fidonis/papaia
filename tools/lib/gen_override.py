"""Seam-1 (network) and auth-provider Docker Compose override generation.

For each active addon, attaches the core containers it declares to its
own bridge network via a generated override file at
$PAPAIA_CONFIG_DIR/overrides/docker-compose.<name>.override.yml. The core
compose itself is never mutated.

On the lean core, `deployment.yaml`'s `addons` list is always empty, so
`generate_overrides()` produces zero files -- a real, generically correct
no-op rather than a special case.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import (
    audit,
    common,
    compat,
    deployment,
    direct_ports,
    egress,
    erasure_journal,
    federation,
    gateway_address,
    gpu_detect,
    hosted_model,
    images,
    me_connect,
    module_tls,
    paperless_gate,
    revocations,
    sql_uplink,
    subnet_pool,
    work_settings,
)

# `${VAR}` / `${VAR:-default}` — the two interpolation forms an add-on's
# `networks.app_network` may use to scope its bridge name to the deployment
# (in practice `${PAPAIA_PROJECT:-papaia}-<name>-net`).
_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env_refs(value: str, env: dict[str, str]) -> str:
    """Resolve `${VAR}` / `${VAR:-default}` in *value* against *env*, matching
    docker compose interpolation: an unset or empty `VAR` falls back to the
    default (or "" when none is given). Text without a `${...}` match is
    returned untouched."""

    def repl(match: re.Match[str]) -> str:
        name, default = match.group(1), match.group(2)
        resolved = env.get(name) or ""
        if resolved:
            return resolved
        return default if default is not None else ""

    return _ENV_REF_RE.sub(repl, value)


def resolve_app_network(raw: str, config_dir: Path) -> str:
    """The add-on's Seam-1 network name with any deployment-scoping reference
    (`${PAPAIA_PROJECT:-papaia}-<name>-net`) resolved against the rendered core
    `.env`, so the generated override names the same bridge the add-on's own
    compose file creates. The same `.env` is passed to that compose file as an
    --env-file, so both sides read the identical value. A plain literal (no
    `${`) is returned unchanged, which keeps pre-templating manifests working."""
    if "${" not in raw:
        return raw
    return _expand_env_refs(raw, common.parse_env_file(config_dir / ".env"))


def override_path(config_dir: Path, name: str) -> Path:
    """The core override of add-on `name`: the core services on its networks."""
    return config_dir / "overrides" / f"docker-compose.{name}.override.yml"


def generate_override(
    addon_manifest: dict,
    config_dir: Path,
    addon_path: Path | None = None,
    paired: Collection[str] = (),
    docked: Collection[tuple[str, str]] = (),
) -> Path | None:
    """Generate a single addon's network-attachment override.

    `addon_manifest` is the parsed papaia-app.yaml-shaped dict for one
    active addon, expected to carry:
        networks:
          app_network: papaia-<name>-net
          attach: [nginx, librechat, ...]

    `paired` names the core services that join the add-on's network because a
    confirmed pairing lets their client exchange a token for one of its audiences
    (`paired_services`); they join like the services of `attach`. `docked` names
    (core service, network) pairs: a core service that sends a core profile's events to
    the add-on's receiver joins the internal network the receiver's service is on
    (`core_event_dockings`), never the add-on's app network.

    Returns the written path, or None if there is nothing to attach; a file left from an
    earlier render (a pairing since revoked) is then removed.
    """
    name = addon_manifest.get("name")
    networks = addon_manifest.get("networks") or {}
    app_network = networks.get("app_network")
    attach = gateway_address.services_of(networks.get("attach") or [])
    if _serves_ingress(addon_manifest, config_dir) and INGRESS_PROXY not in attach:
        # Generation 12: the bundled proxy reaches the interfaces of `integration.nginx`
        # on the add-on's network (lib/ingress.py), without the manifest attaching it.
        attach.append(INGRESS_PROXY)
    # A paired server with a network of its own (PAIRED_SERVER_NETWORKS) joins only that
    # one, unless the manifest attaches it to the app network as well. While the add-on's
    # compose file creates no such network, that server is left out: the network would
    # never exist, and the whole override, with every other join, would stay out of `up`.
    networks_of_own = paired_server_networks(str(name), config_dir, addon_path)
    lacking = [
        service for service in paired
        if (name, service) in PAIRED_SERVER_NETWORKS
        and service not in networks_of_own and service not in attach
    ]
    for service in lacking:
        print(
            f"WARNING: add-on '{name}' creates no network"
            f" {resolve_app_network(PAIRED_SERVER_NETWORKS[(name, service)], config_dir)};"
            f" {service} does not join it. Upgrade the add-on to a release that has it.",
            file=sys.stderr,
        )
    paired = [service for service in paired if service not in lacking]
    own = {
        service: network for service, network in networks_of_own.items()
        if service in paired and service not in attach
    }
    attach.extend(service for service in paired if service not in attach)
    # Generation 16: the add-on's isolated networks, validated again here so that no
    # path around the compatibility check puts more than LiteLLM on one of them.
    isolated = _isolated_networks(addon_manifest, config_dir, addon_path)
    # Generation 29: its audit network, which papaia-audit joins and nothing else.
    audit = _audit_network(addon_manifest, config_dir, addon_path)
    if audit is not None:
        isolated = [*isolated, (audit, [compat.AUDIT_SERVICE])]
    if name and (isolated or docked) and not (app_network and attach):
        empty: dict = {"services": {}, "networks": {}}
        return _write_override(
            name, _with_docked(_with_isolated(empty, isolated), docked), config_dir
        )
    if not name or not app_network or not attach:
        if isinstance(name, str) and name:
            override_path(config_dir, name).unlink(missing_ok=True)
        return None

    sealed = sorted(set(attach) & compat.NEVER_ATTACHABLE)
    if sealed:
        # The compatibility check refuses such an add-on; this keeps the override from
        # ever putting the audit database on an add-on network.
        raise ValueError(f"add-on '{name}' may not attach {', '.join(sealed)}")

    app_network = resolve_app_network(app_network, config_dir)

    override = {
        "services": {
            service: {"networks": [own.get(service, app_network)]} for service in attach
        },
        "networks": {app_network: {"external": True}},
    }
    for network in sorted(set(own.values())):
        override["networks"][network] = {"external": True}
    if all(service in own for service in attach):
        del override["networks"][app_network]
    if name in paperless_gate.FRONT_SERVICES:
        # The add-on takes the person from a request header: only the proxy joins its
        # network. Every other core service it attaches (the chat service) joins the
        # front network instead, where only the add-on's MCP server is.
        # Without an MCP server in the add-on's compose file (`addon_path` given) there is
        # no front network, and those services are not attached at all.
        front = front_network_name(name, config_dir)
        services = {}
        for service in attach:
            network = attach_network(name, service, app_network, config_dir, addon_path)
            if network is not None:
                services[service] = {"networks": [network]}
            else:
                print(
                    f"WARNING: addon '{name}': '{service}' is not attached; the add-on has"
                    f" none of {', '.join(paperless_gate.FRONT_SERVICES[name])}",
                    file=sys.stderr,
                )
        override["services"] = services
        if any(body["networks"] == [front] for body in services.values()):
            override["networks"][front] = {"external": True}
        if not services and not isolated and not docked:
            override_path(config_dir, name).unlink(missing_ok=True)
            return None

    return _write_override(
        name, _with_docked(_with_isolated(override, isolated), docked), config_dir
    )


def _write_override(name: str, override: dict, config_dir: Path) -> Path:
    # Which gateway joins where the manifest names one, and under which names, follows the
    # installation: the one that serves the consumers answers to the neutral name
    # (addon_api 32) on the add-on's network, whichever of the two names the manifest used.
    if gateway_address.LITELLM in override["services"]:
        root = common.parse_env_file(config_dir / ".env")
        services: dict = {}
        for service, body in override["services"].items():
            if service != gateway_address.LITELLM:
                services[service] = body
                continue
            for gateway in gateway_address.running(root):
                services[gateway] = {
                    "networks": gateway_address.on_networks(gateway, root, body["networks"])
                }
        override["services"] = services
    out_path = override_path(config_dir, name)
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )
    return out_path


def audit_network_name(
    addon_manifest: dict, config_dir: Path, addon_path: Path | None
) -> str | None:
    """The name of the add-on's audit network (addon_api 29), resolved against the root
    .env; None when it declares none or one the compatibility check refuses."""
    try:
        return _audit_network(addon_manifest, config_dir, addon_path)
    except ValueError:
        return None


def _audit_network(
    addon_manifest: dict, config_dir: Path, addon_path: Path | None
) -> str | None:
    """The add-on's `networks.audit` network (addon_api 29), resolved against the root
    .env, or None when it declares none. Raises ValueError for every declaration the
    compatibility check refuses, and when the add-on's directory is unknown."""
    entry = compat.audit_network(addon_manifest)
    if entry is None:
        return None
    name = addon_manifest.get("name")
    if addon_path is None:
        raise ValueError(
            f"add-on '{name}': networks.audit needs the add-on's directory to check its"
            " compose file"
        )
    compat.check_audit_network(entry, addon_path)
    network = resolve_app_network(entry[0], config_dir)
    core = egress.core_networks(common.parse_env_file(config_dir / ".env"))
    if network in core:
        raise ValueError(
            f"add-on '{name}': networks.audit.network {network!r} is {core[network]}"
        )
    app_network = (addon_manifest.get("networks") or {}).get("app_network")
    if isinstance(app_network, str) and resolve_app_network(app_network, config_dir) == network:
        raise ValueError(
            f"add-on '{name}': networks.audit.network {network!r} is the add-on's app_network"
        )
    return network


def isolated_network_names(
    addon_manifest: dict, config_dir: Path, addon_path: Path | None
) -> list[str]:
    """The names of the add-on's isolated networks (addon_api 16), resolved against the
    root .env; [] when it declares none or one the compatibility check refuses (the
    override generation names that one)."""
    try:
        entries = _isolated_networks(addon_manifest, config_dir, addon_path)
    except ValueError:
        return []
    return [network for network, _ in entries]


def _isolated_networks(
    addon_manifest: dict, config_dir: Path, addon_path: Path | None
) -> list[tuple[str, list[str]]]:
    """The add-on's `networks.isolated` entries (addon_api 16) with each network name
    resolved against the root .env, or [] when it declares none.

    Raises ValueError for every declaration the compatibility check refuses, and also
    when the add-on's directory is unknown: without its compose file, `internal: true`
    cannot be checked, and an isolated network with a route out is no isolation."""
    entries = compat.isolated_networks(addon_manifest)
    if not entries:
        return []
    name = addon_manifest.get("name")
    if addon_path is None:
        raise ValueError(
            f"add-on '{name}': networks.isolated needs the add-on's directory to check"
            " internal: true"
        )
    compat.check_isolated_internal(entries, addon_path)
    env = common.parse_env_file(config_dir / ".env")
    core = egress.core_networks(env)
    networks = addon_manifest.get("networks") or {}
    app_network = networks.get("app_network")
    own = resolve_app_network(app_network, config_dir) if isinstance(app_network, str) else None
    resolved: list[tuple[str, list[str]]] = []
    for index, (raw, attach) in enumerate(entries):
        network = resolve_app_network(raw, config_dir)
        if network in core:
            raise ValueError(
                f"add-on '{name}': networks.isolated[{index}].network {network!r} is"
                f" {core[network]}"
            )
        if network == own:
            raise ValueError(
                f"add-on '{name}': networks.isolated[{index}].network {network!r} is the"
                " add-on's app_network"
            )
        resolved.append((network, attach))
    return resolved


def _with_isolated(override: dict, isolated: list[tuple[str, list[str]]]) -> dict:
    """`override` with each isolated network joined by exactly its listed services, after
    the networks they already have here. Nothing else joins an isolated network."""
    for network, attach in isolated:
        for service in attach:
            body = override["services"].setdefault(service, {"networks": []})
            if network not in body["networks"]:
                body["networks"].append(network)
        override["networks"][network] = {"external": True}
    return override


def _with_docked(override: dict, docked: Collection[tuple[str, str]]) -> dict:
    """`override` with each (core service, network) of `docked`: the service joins the
    network after the networks it already has here."""
    for service, network in docked:
        body = override["services"].setdefault(service, {"networks": []})
        if network not in body["networks"]:
            body["networks"].append(network)
        override["networks"][network] = {"external": True}
    return override


# The core services that send the events of a core profile (lib/events.py, CORE_SENDS):
# profile -> service. The ingester of `rag` sends its document events to the receiver of
# an add-on, papaia Flow's relay `flow-link-in` (docs/events.md, ADR 0048 decision 15).
CORE_EVENT_SENDERS: dict[str, str] = {"rag": "qdrant-ingest"}


def core_event_dockings(config_dir: Path, repo_root: Path) -> dict[str, list[tuple[str, str]]]:
    """(core service, network) pairs by add-on: while a core send counts
    (`events.core_sends`: its profile on, its entry declared with events), its service joins
    every internal network with a name of the add-on that receives events at an own service
    (`events.receive.address`), as long as that service is on it and the network is neither
    the add-on's app network nor its egress network. The receiver is the first active add-on
    by name, as for the delivery. Nothing else of the add-on is reached."""
    from . import events  # events imports compat, which imports this module

    active, _ = events.core_sends(config_dir, repo_root)
    senders = [
        CORE_EVENT_SENDERS[profile]
        for profile, send in sorted(events.CORE_SENDS.items())
        if send in active and profile in CORE_EVENT_SENDERS
    ]
    if not senders:
        return {}
    addons = sorted(
        deployment.active_addons(deployment.load(config_dir) or {}),
        key=lambda a: str(a.get("name") or ""),
    )
    for addon in addons:
        name = addon.get("name")
        if not isinstance(name, str) or not name or not addon.get("path"):
            continue
        addon_path = deployment.resolve_addon_path(addon, repo_root)
        manifest, _ = deployment.load_addon_manifest(addon_path)
        if not isinstance(manifest, dict):
            continue
        try:
            _, receive = events.declarations(manifest, name)
        except events.EventsError:
            continue
        if receive is None or receive.address is None:
            continue
        networks = _receiver_networks(manifest, Path(addon_path), receive.address[0], config_dir)
        return {name: [(s, n) for n in networks for s in senders]} if networks else {}
    return {}


def _receiver_networks(
    manifest: dict, addon_path: Path, service: str, config_dir: Path
) -> list[str]:
    """The internal networks with a name that `service` of the add-on joins, resolved,
    without the app network and the egress network."""
    try:
        doc = _compose_document(addon_path / "docker-compose.yml")
    except (OSError, yaml.YAMLError):
        return []
    body = (doc.get("services") or {}).get(service)
    joined = body.get("networks") if isinstance(body, dict) else None
    declared = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    networks = manifest.get("networks") if isinstance(manifest.get("networks"), dict) else {}
    excluded = set()
    for raw in (networks.get("app_network"), (networks.get("egress") or {}).get("network")
                if isinstance(networks.get("egress"), dict) else None):
        if isinstance(raw, str):
            excluded.add(resolve_app_network(raw, config_dir))
    found: list[str] = []
    for key in joined or ():
        config = declared.get(key) if isinstance(key, str) else None
        if not isinstance(config, dict) or config.get("internal") is not True:
            continue
        raw = config.get("name")
        if not isinstance(raw, str) or not raw:
            continue
        network = resolve_app_network(raw, config_dir)
        if network not in excluded and network not in found:
            found.append(network)
    return found


# The bundled proxy's service in the core compose (src/infra/nginx/docker-compose.yml).
INGRESS_PROXY = "nginx-proxy-manager"


def _serves_ingress(addon_manifest: dict, config_dir: Path) -> bool:
    """Whether the bundled proxy serves this add-on's interfaces: ingress entries in
    the list form of generation 12, and the installation runs the bundled proxy."""
    nginx = (addon_manifest.get("integration") or {}).get("nginx")
    if not isinstance(nginx, list) or not nginx:
        return False
    provider = common.parse_env_file(config_dir / ".env").get("REVERSE_PROXY_PROVIDER")
    return (provider or "internal_nginx") == "internal_nginx"


def attach_network(
    name: str, service: str, app_network: str, config_dir: Path, addon_path: Path | None = None
) -> str | None:
    """The network on which the core service `service` of `networks.attach` reaches the
    add-on `name`: its app network (resolved), or its front network; None when the add-on
    has no service there, so the service is not attached."""
    if name not in paperless_gate.FRONT_SERVICES or service in paperless_gate.PROXY_SERVICES:
        return app_network
    if addon_path is None or _front_services(name, addon_path):
        return front_network_name(name, config_dir)
    return None


def front_network_name(name: str, config_dir: Path) -> str:
    """The resolved name of the front network of a header-identity add-on."""
    return resolve_app_network(paperless_gate.front_network(name)[1], config_dir)


def has_front_network(name: str, addon_path: Path) -> bool:
    """Whether the add-on's project creates a front network (lib/paperless_gate.py)."""
    return bool(_front_services(name, addon_path))


def _front_services(name: str, addon_path: Path) -> list[str]:
    """The services of the add-on that join its front network: those of FRONT_SERVICES
    its compose file has."""
    compose = addon_path / "docker-compose.yml"
    if not compose.is_file():
        return []
    doc = _compose_document(compose)
    present = set((doc.get("services") or {}).keys())
    return [s for s in paperless_gate.FRONT_SERVICES.get(name, ()) if s in present]


def _write_front_override(name: str, active: bool, path: Path, config_dir: Path) -> None:
    """The add-on side of the front network: its MCP server joins a network the
    add-on's project creates, next to the networks it already has. Removed when the
    add-on is not active."""
    out_path = config_dir / "overrides" / "addons" / f"docker-compose.{name}-front.override.yml"
    services = _front_services(name, path) if active else []
    if not services:
        out_path.unlink(missing_ok=True)
        return
    key, _ = paperless_gate.front_network(name)
    override = {
        "services": {
            service: {"networks": [*_service_networks(path, service), key]} for service in services
        },
        "networks": {key: {"name": front_network_name(name, config_dir)}},
    }
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )


def generate_overrides(config_dir: Path, repo_root: Path | None = None) -> list[Path]:
    """Read deployment.yaml's active addons and (re-)generate every
    Seam-1 override, plus the attachment of papaia-egress to each add-on's
    egress network (lib/egress.py) and, while a model route leaves the stack (a declared
    inference host or the test stack's hosted model), the override that puts LiteLLM
    behind papaia-egress (lib/hosted_model.py).

    `repo_root` is used as the base when resolving relative addon paths
    from deployment.yaml (matching render_core.render's behaviour). When
    omitted, Path.cwd() is used — kept for backwards compatibility but
    callers should always supply repo_root.
    """
    # LiteLLM behind papaia-egress while a model route leaves the stack.
    hosted = hosted_model.generate_override(config_dir, repo_root)
    written: list[Path] = [hosted] if hosted is not None else []
    # The proxy, me-web and the workplace with their platform certificates under kritis.
    tls = generate_module_tls_override(config_dir)
    if tls is not None:
        written.append(tls)
    # Web search of the workplace: what is preselected, and the revocation list for its
    # server where it can have one.
    try:
        search = generate_web_search_override(config_dir)
    except work_settings.WorkSettingsError as exc:
        from .render_core import RenderError  # render_core does not import this module

        raise RenderError(str(exc)) from None
    if search is not None:
        written.append(search)
    # The services that read the identity provider's configuration at its public address
    # reach the bundled proxy's edge and trust its CA (lib/edge_reach.py).
    from . import edge_reach  # edge_pki reaches this module through the render path

    reach = edge_reach.generate_override(config_dir)
    if reach is not None:
        written.append(reach)
    # The same for the services of each add-on that name the local CA (`local_ca_env`), in
    # overrides/addons/, which `addon start` and `start --addons` apply to the add-on.
    edge_reach.generate_addon_overrides(
        config_dir, repo_root if repo_root is not None else Path.cwd()
    )
    # me-web as a person client of the connection registry while both profiles are on.
    registry = me_connect.generate_override(config_dir, repo_root)
    if registry is not None:
        written.append(registry)
    # The internal network of the profile rag, its peers and the ingester's way out
    # through papaia-egress (lib/rag_network.py).
    from . import rag_network  # it imports me_connect and egress, as this module does

    try:
        rag_net = rag_network.generate_override(config_dir)
    except rag_network.RagNetworkError as exc:
        raise ValueError(f"rag: {exc}") from None
    if rag_net is not None:
        written.append(rag_net)
    # The connection registry's own way to papaia-egress, and its closed route
    # (lib/connect_network.py).
    from . import connect_network

    registry_net = connect_network.generate_override(config_dir)
    if registry_net is not None:
        written.append(registry_net)
    # papaia-audit behind papaia-egress while a SIEM target is set (lib/audit.py).
    siem = audit.generate_siem_override(config_dir)
    if siem is not None:
        written.append(siem)
    # papaia-lifecycle behind papaia-egress while the federation's status sync is on.
    federated = federation.generate_override(
        config_dir, repo_root if repo_root is not None else Path.cwd()
    )
    if federated is not None:
        written.append(federated)
    deployed = deployment.load(config_dir)
    if not deployed:
        return written

    base = repo_root if repo_root is not None else Path.cwd()
    # The chat relay on the app network of each add-on allowed in the chat (ADR 0029).
    from . import chat_optin  # it reaches this module through the render path

    try:
        written.extend(chat_optin.generate_overrides(config_dir, base))
    except chat_optin.OptInError as exc:
        raise ValueError(f"chat relay: {exc}") from None
    _check_isolated_claims(deployed, base, config_dir)
    paired = paired_services(config_dir, base)
    docked = core_event_dockings(config_dir, base)
    for addon in deployment.active_addons(deployed):
        addon_path = deployment.resolve_addon_path(addon, base)
        manifest, _ = deployment.load_addon_manifest(addon_path)
        if manifest is None:
            continue
        name = str(addon.get("name"))
        result = generate_override(
            manifest, config_dir, addon_path, paired.get(name, ()), docked.get(name, ())
        )
        if result is not None:
            written.append(result)
    written.extend(egress.generate_overrides(config_dir, base))
    return written


def _paired_client_services(config_dir: Path) -> dict[str, str]:
    """The core clients that call an add-on's server from a core service of their own, by
    client: the sign-in clients of the core profiles that are on (lib/sign_in.py; Mein
    Bereich and the workplace), each with the service its internal address names. The
    chat relay is not one: its overrides follow the chat opt-in (lib/chat_optin.py)."""
    from urllib.parse import urlsplit

    from . import sign_in  # it reaches this module through lib/ingress.py

    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    found: dict[str, str] = {}
    for client in sign_in.SIGN_IN_CLIENTS:
        if client.internal is None or client.module not in profiles:
            continue
        host = urlsplit(client.internal).hostname
        if host:
            found[client.client_id] = host
    return found


# The audiences of core profiles whose server an add-on reaches through a core service on
# the add-on's network, once a pairing of one of the add-on's clients with the audience
# counts: audience -> (profile, service). The search server and the ingester of `rag` and
# the manager have no TLS listener, and a module sends a person's token only over TLS:
# their TLS bridges join the network of the add-on whose client (papaia Flow's
# `flow-engine`) is paired with `mcp-qdrant`, `mcp-qdrant-ingest` (docs/rag.md, ADR 0048
# decision 14) or `papaia-manager-api` (the manager's service routes, `rag.uploads`;
# Fidonis/papaia#881 and #952, ADR 0048 decision 16). The plain servers never do.
PAIRED_CORE_SERVERS: dict[str, tuple[str, str]] = {
    "mcp-qdrant": ("rag", "qdrant-mcp-tls"),
    "mcp-qdrant-ingest": ("rag", "qdrant-ingest-tls"),
    "papaia-manager-api": ("manager", "manager-tls"),
}
# A paired core server that joins another network of the add-on than its app network:
# (add-on, core service) -> network. papaia Flow sends a person's token only from its
# component `provider-link`, which is on its network `flow-p-link` alone
# (Fidonis/papaia-flow#69); the TLS bridges join that network, not Flow's app network
# (ADR 0048 decision 14, amendment).
PAIRED_SERVER_NETWORKS: dict[tuple[str, str], str] = {
    ("papaia-flow", "qdrant-mcp-tls"): "${PAPAIA_PROJECT:-papaia}-papaia-flow-p-link",
    ("papaia-flow", "qdrant-ingest-tls"): "${PAPAIA_PROJECT:-papaia}-papaia-flow-p-link",
    ("papaia-flow", "manager-tls"): "${PAPAIA_PROJECT:-papaia}-papaia-flow-p-link",
}


# The component of a module that calls the services of other add-ons itself, with a token of
# the run: the only service of the module that joins a link network (ADR 0061). Like the
# table above it names a module of the platform; a manifest key for it would need a contract
# generation.
LINK_COMPONENTS: dict[str, str] = {"papaia-flow": "provider-link"}
_LINK_TAG = "-link-"
# The label the core puts on the network it creates for a link: the feature and the pair.
LINK_LABEL = "de.fidonis.papaia.link"
_LINK_NAME_RE = re.compile(r"\A[a-z][a-z0-9]*(-[a-z0-9]+)*\Z")


def link_network_name(x: str, y: str) -> str:
    """The Docker name of the network of the link from module `x` to add-on `y`: one network
    for the pair, so its two members are all it has. Both names and a digest of them, cut to a
    length every Docker version takes; the digest keeps two pairs apart whatever the cut."""
    import hashlib

    digest = hashlib.sha256(f"{x}\0{y}".encode()).hexdigest()[:8]
    return f"${{PAPAIA_PROJECT:-papaia}}-link-{x[:16]}-{y[:16]}-{digest}"


def link_override_path(config_dir: Path, y: str, x: str) -> Path:
    """The override of add-on `y` that creates the network of its link from module `x` and
    puts its service on it."""
    return (
        config_dir / deployment.ADDON_OVERRIDES
        / f"docker-compose.{y}{_LINK_TAG}{x}.override.yml"
    )


# The module's side of a link is a file of its own, apart from its `networks.join_addons`
# offers: while the link network is missing (the add-on is stopped) only this file is left
# out at a start, never a docking the module has onto the same add-on.
_LINKED_TAG = "-linked-"


def linked_override_path(config_dir: Path, x: str, y: str) -> Path:
    """The override of module `x` that puts its component on the network of its link to
    add-on `y`."""
    return (
        config_dir / deployment.ADDON_OVERRIDES
        / f"docker-compose.{x}{_LINKED_TAG}{y}.override.yml"
    )


def linked_target(path: Path, x: str) -> str | None:
    """The add-on a link override of module `x` leads to, None for any other file."""
    prefix = f"docker-compose.{x}{_LINKED_TAG}"
    suffix = ".override.yml"
    if path.name.startswith(prefix) and path.name.endswith(suffix):
        return path.name[len(prefix):-len(suffix)] or None
    return None


# The pair a link file was written for, `<module>:<add-on>`, a Compose `x-` extension field
# that docker compose ignores. A file name cannot say it without doubt (an add-on may be called
# `foo-linked-bar`), so a link file is deleted only when it records the very pair.
LINK_PAIR_KEY = "x-papaia-link"


def _is_generated_file(path: Path) -> bool:
    """Whether the core wrote `path` (it starts with the marker); an operator's file of a
    similar name is never ours to delete."""
    try:
        return common.is_generated_override(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return False


def _is_link_file(path: Path, module: str, addon: str) -> bool:
    """Whether `path` is a file the core generated for the link from `module` to `addon`: it
    starts with the marker and records that pair."""
    if not _is_generated_file(path):
        return False
    try:
        return _compose_document(path).get(LINK_PAIR_KEY) == f"{module}:{addon}"
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return False


def link_target(path: Path, y: str) -> str | None:
    """The module a link override of add-on `y` leads to, None for any other file."""
    prefix = f"docker-compose.{y}{_LINK_TAG}"
    suffix = ".override.yml"
    if path.name.startswith(prefix) and path.name.endswith(suffix):
        return path.name[len(prefix):-len(suffix)] or None
    return None


def _service_network_map(addon_path: Path, service: str) -> dict[str, Any]:
    """The networks `service` joins in the add-on's compose file, each with its settings
    (addresses, aliases), or {"default": {}} when it names none. An override that lists
    networks has to repeat them all."""
    compose = addon_path / "docker-compose.yml"
    try:
        doc = _compose_document(compose)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return {"default": {}}
    networks = ((doc.get("services") or {}).get(service) or {}).get("networks")
    if isinstance(networks, dict) and networks:
        return {str(k): (dict(v) if isinstance(v, dict) else {}) for k, v in networks.items()}
    if isinstance(networks, list) and networks:
        return {n: {} for n in networks if isinstance(n, str)} or {"default": {}}
    return {"default": {}}


@dataclass(frozen=True)
class ServiceLink:
    """A link from module `target` to a service of add-on `addon` (ADR 0061): the network
    created for the pair, the service of the add-on and the component of the module."""

    addon: str
    target: str
    service: str
    component: str
    network: str  # the Docker name, `${PAPAIA_PROJECT:-papaia}` resolved


def _taken_names(
    config_dir: Path, repo_root: Path, module_compose: dict[str, dict], component: str
) -> set[str]:
    """The names the service of an add-on must not carry when it joins a link: every service
    of the module's project, the names and aliases of the component, and the core's TLS fronts
    and services with a certificate of the platform PKI. The component calls one service
    name, so a name that also belongs to another server would send the token to either."""
    from . import pki

    names = set(module_compose)
    body = module_compose.get(component) or {}
    if isinstance(body.get("container_name"), str):
        names.add(body["container_name"])
    networks = body.get("networks")
    for value in networks.values() if isinstance(networks, dict) else ():
        for alias in (value or {}).get("aliases") or [] if isinstance(value, dict) else ():
            if isinstance(alias, str):
                names.add(alias)
    names |= {service for _, service in PAIRED_CORE_SERVERS.values()}
    names |= {service for (_, service) in PAIRED_SERVER_NETWORKS}
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    try:
        for request in pki.core_requests(repo_root, profiles):
            names.add(request.name)
            names.update(request.dns)
    except pki.PkiError:
        pass
    return names


def service_links(config_dir: Path, repo_root: Path) -> list[ServiceLink]:
    """The links of the installation: for every service grant the realm sync plans as active
    (`plan.service_grants`, the one source of truth) from a service account of a module with a
    link component (LINK_COMPONENTS) to an audience an installed, active add-on serves over
    https, the add-on's service and the module's component, joined by a network of their own.
    Without a grant file, with a grant that is waiting, revoked or inactive, or once either
    side is stopped or uninstalled there is none, and the next generation writes nothing for
    it.

    Only the service named in the add-on's `exposes` address joins, and only when that address
    is https under a name the add-on's server certificate covers, its compose file has the
    service, the service is reached under no other container name and no other server of the
    installation answers to its name (_taken_names). What does not meet that is named in a
    warning and left out. Anything the plan or the lookups raise is a warning and no link; it
    never stops the render."""
    from . import addon_azp, envtree, module_tls, pki
    from . import realm_sync as rs

    if not rs.service_grants_path(config_dir).exists():
        return []
    try:
        return _service_links(config_dir, repo_root, addon_azp, envtree, module_tls, pki, rs)
    except (rs.RealmSyncError, pki.PkiError, OSError, ValueError, KeyError, TypeError,
            AttributeError, yaml.YAMLError) as exc:
        print(f"WARNING: the service links cannot be worked out ({type(exc).__name__}: {exc});"
              " no add-on joins a link network", file=sys.stderr)
        return []


def _service_links(config_dir, repo_root, addon_azp, envtree, module_tls, pki, rs):
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    plan, _ = rs.installation_plan(tree, config_dir, repo_root, person_policies=False)
    register = rs.reading_register(config_dir)
    if not plan.service_grants:
        return []
    deployed = deployment.load(config_dir) or {}
    active: dict[str, tuple[dict, Path]] = {}
    for addon in deployment.active_addons(deployed):
        if not addon.get("name") or not addon.get("path"):
            continue
        path = deployment.resolve_addon_path(addon, repo_root)
        manifest, _ = deployment.load_addon_manifest(path)
        if manifest is not None:
            active[str(addon["name"])] = (manifest, path)
    serving = addon_azp.audiences(config_dir, repo_root)
    nodes = _link_nodes(deployed)
    found: list[ServiceLink] = []
    for audience, accounts in sorted(plan.service_grants.items()):
        addon = serving.get(audience)
        if addon not in active:
            continue  # a core profile's audience, or one whose add-on is not active
        manifest, path = active[addon]
        targets: set[str] = set()
        for account in sorted(accounts):
            row = register.installed.get((account, "service-account"))
            entry = register.service_accounts.get(account)
            module = row.owner if row is not None else getattr(entry, "owner", None)
            if module in LINK_COMPONENTS and module != addon and module in active:
                targets.add(module)
        if not targets:
            continue
        declared = next(
            (e.get("address") for e in manifest.get("exposes") or []
             if isinstance(e, dict) and e.get("audience") == audience
             and isinstance(e.get("address"), dict)),
            None,
        )
        service = declared.get("service") if declared else None
        why = None
        if not isinstance(service, str) or not service:
            why = "its exposes entry names no service"
        elif not _LINK_NAME_RE.match(addon) or declared.get("scheme") != "https":
            why = "its address is not https; a token would cross the network in plain text"
        else:
            compose = _compose_services(path)
            body = compose.get(service)
            if body is None:
                why = f"its compose file has no service {service!r}"
            elif isinstance(body.get("container_name"), str) and body["container_name"] != service:
                why = f"its service {service!r} is reached under another name"
            else:
                try:
                    dns = module_tls.server_names(
                        manifest.get("pki"), addon, f"{addon}: pki", addon=True,
                        context=pki.request_context(
                            addon, path, config_dir, repo_root, by_precedence=True
                        ),
                    ).get(service, ())
                except (module_tls.ModuleTlsError, pki.PkiError) as exc:
                    why = str(exc)
                else:
                    if service not in dns:
                        why = (f"its server certificate does not cover the name {service!r}"
                               " (`pki:` server.dns)")
        for module in sorted(targets):
            component = LINK_COMPONENTS[module]
            module_compose = _compose_services(active[module][1])
            reason = why
            if reason is None and nodes is None:
                reason = "the topology cannot be read, so the nodes of the two are not known"
            elif reason is None and nodes.get(addon) != nodes.get(module):
                reason = (
                    f"it runs on node '{nodes.get(addon)}' and '{module}' on node"
                    f" '{nodes.get(module)}'; a network does not span two nodes"
                )
            if reason is None and component not in module_compose:
                reason = f"'{module}' has no service {component!r}"
            if reason is None and service in _taken_names(
                config_dir, repo_root, module_compose, component
            ):
                reason = (f"its service name {service!r} is the name of another server of "
                          f"'{module}' or of the core")
            if reason is not None:
                print(
                    f"WARNING: add-on '{addon}' does not link to '{module}' for the service"
                    f" grant to {audience}: {reason}",
                    file=sys.stderr,
                )
                continue
            found.append(ServiceLink(
                addon, module, str(service), component,
                resolve_app_network(link_network_name(module, addon), config_dir),
            ))
    return found


def _link_nodes(deployed: dict) -> dict[str, str] | None:
    """The node of every active add-on, for the check that the two ends of a link share a
    Docker daemon: a link network exists on one node only (ADR 0061). All on one name on a
    single host; None when the topology cannot be read."""
    from . import topology  # it imports this module through the render path

    try:
        topo = topology.load(deployed)
    except topology.TopologyError:
        return None
    return {
        str(addon["name"]): (topology.addon_node(topo, addon) if topo.distributed else "")
        for addon in deployment.active_addons(deployed) if addon.get("name")
    }


def _compose_document(path: Path) -> dict:
    """A Compose file or override as Compose reads it (direct_ports.compose_document with
    `as_compose`): `!override` is its value and a key under `!reset` is not there. An operator's
    file may carry them."""
    doc = direct_ports.compose_document(path, as_compose=True)
    return doc if isinstance(doc, dict) else {}


def _compose_services(addon_path: Path) -> dict[str, dict]:
    try:
        doc = _compose_document(addon_path / "docker-compose.yml")
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return {}
    services = doc.get("services") if isinstance(doc, dict) else None
    return {k: (v or {}) for k, v in services.items()} if isinstance(services, dict) else {}


def _link_prefix(config_dir: Path) -> str:
    return resolve_app_network("${PAPAIA_PROJECT:-papaia}-link-", config_dir)


def remove_link_overrides(config_dir: Path, name: str, deployed: dict) -> list[Path]:
    """Remove every file of the links of add-on `name`: its own offer and link overrides, and
    the overrides other add-ons (the modules) have for a link to it. Exactly the files
    `name` owns or that were written for it and that the core generated: another add-on's
    files and an operator's own stay. Returns the files of other add-ons that were removed."""
    foreign: list[Path] = []
    for path in deployment.addon_override_files(config_dir, name, deployed):
        own = link_target(path, name)
        module = linked_target(path, name)
        if offer_target(path, name) is not None:
            if _is_generated_file(path):
                path.unlink(missing_ok=True)
        elif own is not None and _is_link_file(path, own, name):
            path.unlink(missing_ok=True)
        elif module is not None and _is_link_file(path, name, module):
            path.unlink(missing_ok=True)
    for other in (a.get("name") for a in deployed.get("addons") or []):
        if not isinstance(other, str) or other == name:
            continue
        path = linked_override_path(config_dir, other, name)
        if path.is_file() and _is_link_file(path, other, name):
            path.unlink(missing_ok=True)
            foreign.append(path)
    return foreign


def late_leaves(
    config_dir: Path,
    name: str,
    project: str,
    run: Callable[[list[str], float], Any] | None = None,
    timeout: float = 15,
    repo_root: Path | None = None,
) -> list[dict[str, str]]:
    """The link networks a running container of add-on `name` (Compose project `project`) is
    still on although no override of the add-on names them any more: a grant was revoked or
    a link dropped, and the container keeps the network until it is recreated. Each is
    disconnected; {container, network} for each, empty when Docker cannot be asked."""
    from . import status  # status reads deployment state; imported where it is needed

    run = run or status.run_command
    prefix = _link_prefix(config_dir)
    pattern = re.compile(re.escape(prefix) + r"[a-z0-9-]+-[0-9a-f]{8}")
    wanted: set[str] = set()
    for path in deployment.addon_override_files(config_dir, name):
        try:
            doc = _compose_document(path)
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            return []  # what the file names is unknown: no network is taken away on a guess
        wanted |= {str(n) for n in (doc.get("networks") or {})}
    declared = _declared_networks(config_dir, repo_root or config_dir, name, project)
    listed = run(
        [
            "docker", "ps", "--no-trunc",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", "label=com.docker.compose.oneoff=False",
            "--format", "{{.Names}}\t{{.Networks}}",
        ],
        timeout,
    )
    if listed.returncode != 0:
        return []
    left = []
    for line in listed.stdout.splitlines():
        container, _, networks = line.strip().partition("\t")
        for network in networks.split(","):
            if not network.startswith(prefix) or network in wanted or network in declared:
                continue
            if not _is_generated_link(network, pattern, run, timeout):
                continue
            done = run(["docker", "network", "disconnect", network, container], timeout)
            if done.returncode == 0:
                left.append({"container": container, "network": network})
    return left


def _is_generated_link(network: str, pattern: re.Pattern, run: Any, timeout: float) -> bool:
    """Whether `network` is one the core created for a link: it carries the link label. Where
    the label cannot be read, only a name of exactly the generated form counts. An add-on
    called `link` has networks such as `papaia-link-net`; those are never taken for one."""
    import json

    found = run(["docker", "network", "inspect", network, "--format", "{{json .Labels}}"],
                timeout)
    if found.returncode == 0:
        try:
            labels = json.loads(found.stdout.strip() or "null")
        except ValueError:
            return bool(pattern.fullmatch(network))
        return isinstance(labels, dict) and LINK_LABEL in labels
    return bool(pattern.fullmatch(network))


def _declared_networks(config_dir: Path, repo_root: Path, name: str, project: str) -> set[str]:
    """The Docker names of the networks the add-on's own compose file declares: they are the
    add-on's, whatever they are called."""
    try:
        addon = next(
            a for a in (deployment.load(config_dir) or {}).get("addons") or []
            if a.get("name") == name
        )
        path = deployment.resolve_addon_path(addon, repo_root)
    except (StopIteration, OSError, ValueError, TypeError):
        return set()
    try:
        doc = _compose_document(path / "docker-compose.yml")
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return set()
    found: set[str] = set()
    for key, body in (doc.get("networks") or {}).items():
        body = body if isinstance(body, dict) else {}
        named = body.get("name")
        found.add(resolve_app_network(named, config_dir) if isinstance(named, str)
                  else f"{project}_{key}")
    return found


# The driver option that keeps the Docker host off an internal network: `internal: true`
# alone leaves the host an address on it. Docker Engine accepts the mode `isolated` of
# `gateway_mode_ipv4`, on an internal network, from 28.0 (its release notes); 27.x knows the
# option only with `nat` and `routed` and refuses to create the network with this value.
GATEWAY_ISOLATED = {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}
_ISOLATED_SINCE = (28, 0)


def _engine_version() -> tuple[int, ...] | None:
    """The Docker Engine's version, None when it cannot be asked."""
    from . import status  # status reads deployment state; imported where it is needed

    try:
        done = status.run_command(["docker", "version", "--format", "{{.Server.Version}}"], 15)
    except OSError:
        return None
    if done.returncode != 0:
        return None
    match = re.match(r"(\d+)\.(\d+)", (done.stdout or "").strip())
    return (int(match.group(1)), int(match.group(2))) if match else None


def _link_network_body(link: ServiceLink, target: str, name: str) -> dict:
    """The network of a link, as its add-on's override creates it: a bridge network without a
    bridge name of its own, internal, without the host's gateway address, labelled with the
    feature and the pair (`<module>:<add-on>`). An engine older than 28.0, which does not know
    the mode, and one that cannot be asked get the network without the driver option: it is
    created all the same and the add-on starts, and a warning says the host keeps an address on
    it."""
    body: dict = {
        "name": link.network, "driver": "bridge", "internal": True,
        "labels": {LINK_LABEL: f"{target}:{name}"},
    }
    version = _engine_version()
    if version is not None and version >= _ISOLATED_SINCE:
        body["driver_opts"] = dict(GATEWAY_ISOLATED)
    else:
        shown = ".".join(map(str, version)) if version else "(unknown)"
        print(
            f"WARNING: the link network of '{name}' keeps an address of the Docker host: the"
            f" engine {shown} is not known to accept the driver option gateway_mode_ipv4"
            " isolated (Docker 28.0 or newer does)",
            file=sys.stderr,
        )
    return body


def _write_link_overrides(
    name: str, path: Path, links: Collection[ServiceLink], config_dir: Path, deployed: dict
) -> None:
    """The overrides of add-on `name` that create the network of each of its links and put its
    service on it (`docker-compose.<name>-link-<module>.override.yml`); every other such file
    of `name` is removed. The module's side is written by `_write_offer_overrides`."""
    wanted = {link.target: link for link in links if link.addon == name}
    for existing in deployment.addon_override_files(config_dir, name, deployed):
        target = link_target(existing, name)
        if target is not None and target not in wanted and _is_link_file(existing, target, name):
            existing.unlink(missing_ok=True)
    for target, link in wanted.items():
        networks = _service_network_map(path, link.service)
        networks[link.network] = {}
        body = {
            LINK_PAIR_KEY: f"{target}:{name}",
            "services": {link.service: {"networks": networks}},
            "networks": {link.network: _link_network_body(link, target, name)},
        }
        out = link_override_path(config_dir, name, target)
        if not out.is_file():
            print(
                f"NOTE: add-on '{name}': {link.service} joins a network of its own with"
                f" {link.component} of '{target}' ({link.network}) because of a service grant;"
                f" it joins at its next start ('papaia-ctl addon start {name}')",
                file=sys.stderr,
            )
        common.atomic_write(out, common.generated_override_text(body))


def _write_linked_overrides(
    name: str, path: Path, links: Collection[ServiceLink], config_dir: Path, deployed: dict
) -> None:
    """The overrides of module `name` that put its component on the network of each of its
    links (`docker-compose.<name>-linked-<add-on>.override.yml`); every other such file the
    core wrote for `name` is removed. The file is optional, as a docking onto a module that
    may be absent: while the network does not exist a start leaves out this file alone, and
    no `networks.join_addons` offer of the module is in it."""
    wanted = {link.addon: link for link in links}
    for existing in deployment.addon_override_files(config_dir, name, deployed):
        target = linked_target(existing, name)
        if target is not None and target not in wanted and _is_link_file(existing, name, target):
            existing.unlink(missing_ok=True)
    for target, link in wanted.items():
        networks = _service_network_map(path, link.component)
        networks[link.network] = {}
        body = {
            DOCKING_KEY: DOCKING_OPTIONAL,
            LINK_PAIR_KEY: f"{name}:{target}",
            "services": {link.component: {"networks": networks}},
            "networks": {link.network: {"external": True}},
        }
        out = linked_override_path(config_dir, name, target)
        if not out.is_file():
            print(
                f"NOTE: '{name}': {link.component} joins the network of its link to"
                f" '{target}' ({link.network}), which has {link.service} of '{target}' as its"
                f" other member, because of a service grant. It joins at its next start"
                f" ('papaia-ctl start')",
                file=sys.stderr,
            )
        common.atomic_write(out, common.generated_override_text(body))


def paired_server_networks(
    name: str, config_dir: Path, addon_path: Path | None
) -> dict[str, str]:
    """{core service: network} of PAIRED_SERVER_NETWORKS for add-on `name`, as far as its
    compose file creates the network under that name."""
    wanted = {
        service: resolve_app_network(network, config_dir)
        for (addon, service), network in PAIRED_SERVER_NETWORKS.items()
        if addon == name
    }
    if not wanted or addon_path is None:
        return {}
    try:
        doc = _compose_document(addon_path / "docker-compose.yml")
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return {}
    declared = doc.get("networks") if isinstance(doc, dict) else None
    created = {
        resolve_app_network(body["name"], config_dir)
        for body in (declared.values() if isinstance(declared, dict) else ())
        if isinstance(body, dict) and isinstance(body.get("name"), str)
        and not body.get("external")
    }
    return {service: network for service, network in wanted.items() if network in created}


def _paired_core_servers(
    config_dir: Path, pairings: list, register: object
) -> dict[str, list[str]]:
    """The core services of PAIRED_CORE_SERVERS each active add-on's network takes: for
    every confirmed pairing whose audience is one of them, with its profile on, and whose
    client the register gives to that add-on.

    An add-on's network exists on the Docker daemon of its node only. In a distributed
    installation a server joins only the network of an add-on on its own node (both
    profiles of the table run on the controller, topology.CONTROLLER_ONLY); for an add-on
    placed elsewhere a warning names the pairing that cannot be reached; such an add-on is
    installed on the controller (`addon install --node`, docs/distributed.md)."""
    from . import topology

    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    deployed = deployment.load(config_dir) or {}
    nodes = {
        str(addon.get("name") or ""): addon for addon in deployment.active_addons(deployed)
    }
    try:
        topo = topology.load(deployed)
    except topology.TopologyError:
        topo = None
    clients = getattr(register, "clients", {}) or {}
    found: dict[str, list[str]] = {}
    for pairing in pairings:
        served = PAIRED_CORE_SERVERS.get(pairing.audience)
        entry = clients.get(pairing.client)
        owner = getattr(entry, "owner", None)
        if not pairing.confirmed or served is None or served[0] not in profiles:
            continue
        if not isinstance(owner, str) or owner not in nodes:
            continue
        if topo is not None and topo.distributed:
            node = topology.addon_node(topo, nodes[owner])
            if node not in topo.nodes_of(served[0]):
                print(
                    f"WARNING: {served[1]} runs on node '{topo.node_of(served[0])}' and does not"
                    f" join the network of {owner} on node '{node}'; the pairing"
                    f" {pairing.client} -> {pairing.audience} is not reachable there",
                    file=sys.stderr,
                )
                continue
        services = found.setdefault(owner, [])
        if served[1] not in services:
            services.append(served[1])
    return found


def paired_services(config_dir: Path, repo_root: Path) -> dict[str, list[str]]:
    """The core services each active add-on's network takes because of a pairing, by
    add-on: for every pairing the realm sync counts (`realm_sync.counted_pairings`:
    confirmed, a self-approval only while approvals.four_eyes is off and the audience's
    data class is below confidential) whose client is one
    of `_paired_client_services` and whose audience an active add-on declares in
    `exposes`, the client's service. Mein Bereich (`papaia-me -> mcp-paperless`) thus
    reaches the add-on's server once the pairing is confirmed, and no longer after it is
    revoked. The other way round, the server of a core profile in PAIRED_CORE_SERVERS
    joins the network of the add-on whose client is paired with its audience (papaia
    Flow's `flow-engine -> mcp-qdrant`: the TLS bridge `qdrant-mcp-tls`; `flow-engine ->
    mcp-qdrant-ingest`: `qdrant-ingest-tls`; `flow-engine -> papaia-manager-api`:
    `manager-tls`).

    A pairings file the realm sync would refuse joins nothing; the warning names it and
    the realm sync itself fails on it."""
    from . import addon_azp  # it imports the realm sync, which reaches the render path
    from . import realm_sync as rs

    clients = _paired_client_services(config_dir)
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    if not clients and not any(p in profiles for p, _ in PAIRED_CORE_SERVERS.values()):
        return {}
    try:
        register = rs.reading_register(config_dir)
        pairings, _ = rs.counted_pairings(config_dir, register)
    except (rs.RealmSyncError, OSError, ValueError) as exc:
        print(
            f"WARNING: the pairings cannot be read ({exc}); no core service joins an add-on"
            " network for a pairing",
            file=sys.stderr,
        )
        return {}
    found = _paired_core_servers(config_dir, pairings, register)
    if not clients:
        return found
    audiences = addon_azp.audiences(config_dir, repo_root)
    for pairing in pairings:
        service = clients.get(pairing.client)
        addon = audiences.get(pairing.audience)
        if not pairing.confirmed or service is None or addon is None:
            continue
        if pairing.audience not in register.audiences:
            continue  # the audience of an add-on whose names are gone (ADR 0049)
        services = found.setdefault(addon, [])
        if service not in services:
            services.append(service)
    return found


def refresh_addon_joins(config_dir: Path, repo_root: Path) -> list[str]:
    """Write the core override of every active add-on again, with the services of the
    pairings as they stand now, and return the core services named in one of them before
    or after, in order. The realm sync's commands bring the running ones of them up with
    the core's override files, so a service paired since the last render joins the
    add-on's network, one whose pairing was revoked leaves it, and one recreated without
    the override files gets its networks back."""
    deployed = deployment.load(config_dir)
    if not deployed:
        return []
    paired = paired_services(config_dir, repo_root)
    docked = core_event_dockings(config_dir, repo_root)
    services: list[str] = []
    for addon in deployment.active_addons(deployed):
        name = addon.get("name")
        if not isinstance(name, str) or not name or not addon.get("path"):
            continue
        addon_path = deployment.resolve_addon_path(addon, repo_root)
        manifest, _ = deployment.load_addon_manifest(addon_path)
        if manifest is None:
            continue
        path = override_path(config_dir, name)
        before = attached_services(path)
        generate_override(
            manifest, config_dir, addon_path, paired.get(name, ()), docked.get(name, ())
        )
        for service in [*before, *attached_services(path)]:
            if service not in services:
                services.append(service)
    return services


def _check_isolated_claims(deployed: dict, base: Path, config_dir: Path) -> None:
    """An isolated network (addon_api 16) or audit network (addon_api 29) belongs to one
    add-on: refuse the render when such a network of an active add-on is a network another
    add-on (active or not) names. The scope prefix alone does not ensure it: `papaia-a-b-net`
    is scoped to both `a` and `a-b`."""
    claims: list[tuple[str, str, str]] = []
    for addon in deployed.get("addons") or []:
        if not addon.get("path"):
            continue
        manifest, _ = deployment.load_addon_manifest(deployment.resolve_addon_path(addon, base))
        if manifest is not None:
            claims.extend(
                (network, owner, kind, bool(addon.get("active")))
                for network, owner, kind in egress.claims_of(
                    manifest, str(addon.get("name")), config_dir
                )
            )
    closed = {"isolated network": "networks.isolated", "audit network": "networks.audit"}
    for network, owner, kind, active in claims:
        if not active or kind not in closed:
            continue
        for other_network, other, other_kind, _ in claims:
            if other_network == network and other != owner:
                raise ValueError(
                    f"add-on '{owner}': {closed[kind]}: {network!r} is also the"
                    f" {other_kind} of add-on '{other}'"
                )


def external_networks(override_path: Path) -> list[str]:
    """The names of all `external: true` networks declared in one override
    file. The bash dispatcher uses this to skip overrides whose addon
    networks don't exist yet (the addon isn't running)."""
    if not override_path.is_file():
        return []
    doc = _compose_document(override_path)
    return [
        name
        for name, cfg in (doc.get("networks") or {}).items()
        if (cfg or {}).get("external")
    ]


def attached_services(override_path: Path) -> list[str]:
    """The core services one add-on's override puts on its networks (`networks.attach`,
    the proxy of its host names, the services of its isolated networks), in file order.
    `addon start` recreates the running ones of them, so they join the add-on's networks
    without a `start` of the core."""
    if not override_path.is_file():
        return []
    doc = _compose_document(override_path)
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return []
    return [name for name in services if isinstance(name, str)]


def is_optional_docking(override_path: Path) -> bool:
    """Whether an offer override carries only optional entries (addon_api 22)."""
    try:
        doc = _compose_document(override_path)
    except (OSError, yaml.YAMLError):
        return False
    return isinstance(doc, dict) and doc.get(DOCKING_KEY) == DOCKING_OPTIONAL


def _service_networks(addon_path: Path, service: str) -> list[str]:
    """The networks `service` already joins in the addon's own compose file, or
    ["default"] when it names none. A compose `networks:` override replaces the
    service's list, so the join override has to repeat them."""
    compose = addon_path / "docker-compose.yml"
    if not compose.is_file():
        return ["default"]
    doc = _compose_document(compose)
    networks = ((doc.get("services") or {}).get(service) or {}).get("networks")
    if isinstance(networks, dict):
        return list(networks) or ["default"]
    if isinstance(networks, list):
        return [n for n in networks if isinstance(n, str)] or ["default"]
    return ["default"]


def generate_addon_join_overrides(
    config_dir: Path, repo_root: Path, also_active: Collection[str] = ()
) -> None:
    """Write or remove each addon's `networks.join_addons` overrides.

    For an active addon that declares

        networks:
          join_addons:
            - addon: <required addon>
              services: [<service>, ...]
              network: <offered network>     # optional, addon_api 17

    an entry without `network` puts the listed services on the required addon's
    resolved `app_network` (declared external), in
    docker-compose.<name>-join.override.yml. An entry with `network` puts them on that
    network and never on the `app_network`, in
    docker-compose.<name>-offer-<target>.override.yml, and only while the target is
    active and still offers the network (compat.check_join_offer); otherwise the entry
    is skipped with a warning naming the target and the network. Every other service of
    the addon stays off both. The files live in overrides/addons/ and are applied to the
    addon's own compose project by `papaia-ctl addon start`, like the ssl-cert overrides.

    `also_active` names registered addons to write the overrides for although
    they are inactive: `addon uninstall --purge-data` runs the clean-up action of
    an addon that `addon remove` deactivated, and that action needs the networks
    of the addons it wrote into.
    """
    deployed = deployment.load(config_dir)
    entries = deployed.get("addons") or [] if deployed else []
    manifests: dict[str, tuple[dict, Path]] = {}
    for addon in entries:
        if not addon.get("name") or not addon.get("path"):
            continue
        path = deployment.resolve_addon_path(addon, repo_root)
        manifest, _ = deployment.load_addon_manifest(path)
        if manifest is not None:
            manifests[addon["name"]] = (manifest, path)
    active = {addon.get("name") for addon in entries if addon.get("active")}
    links = service_links(config_dir, repo_root)

    for addon in entries:
        name = addon.get("name")
        if not name:
            continue
        manifest, path = manifests.get(name, ({}, Path()))
        if name in paperless_gate.FRONT_SERVICES:
            _write_front_override(name, bool(addon.get("active")), path, config_dir)
        out_path = config_dir / "overrides" / "addons" / f"docker-compose.{name}-join.override.yml"
        try:
            wanted = addon.get("active") or name in also_active
            joins = compat.join_entries(manifest) if wanted else []
        except ValueError:
            joins = []  # the compatibility gate reports the malformed manifest
        services: dict[str, list[str]] = {}
        external: dict[str, dict] = {}
        for join in joins:
            if join.network is not None:
                continue
            target_manifest = manifests.get(join.addon, ({}, Path()))[0]
            raw = (target_manifest.get("networks") or {}).get("app_network")
            if not raw:
                print(
                    f"WARNING: addon '{name}': '{join.addon}' declares no networks.app_network;"
                    " join_addons entry skipped",
                    file=sys.stderr,
                )
                continue
            network = resolve_app_network(raw, config_dir)
            external[network] = {"external": True}
            for service in join.services:
                current = services.setdefault(service, _service_networks(path, service))
                if network not in current:
                    current.append(network)
        if not services:
            out_path.unlink(missing_ok=True)
        else:
            override = {
                "services": {service: {"networks": nets} for service, nets in services.items()},
                "networks": external,
            }
            common.atomic_write(
                out_path, common.generated_override_text(override)
            )
        _write_offer_overrides(name, path, joins, manifests, active, config_dir, deployed)
        _write_linked_overrides(
            name, path, [link for link in links if link.target == name], config_dir, deployed
        )
        _write_link_overrides(name, path, links, config_dir, deployed)
    # The direct route of `mcp-mssql` to the SQL source (lib/sql_uplink.py), also an
    # override of the add-on's own project.
    sql_uplink.generate_override(config_dir, repo_root)
    generate_addon_logging_overrides(config_dir, repo_root)
    # Each add-on's own erasure journal file and nothing else of the backup target.
    try:
        erasure_journal.generate_overrides(config_dir, repo_root)
    except erasure_journal.ErasureJournalError as exc:
        from .render_core import RenderError  # render_core does not import this module

        raise RenderError(str(exc)) from None
    # The signed revocation list for the services that declare `revocations:` (ADR 0043).
    try:
        revocations.generate_overrides(config_dir, repo_root)
    except revocations.RevocationsError as exc:
        from .render_core import RenderError  # render_core does not import this module

        raise RenderError(str(exc)) from None
    # Last: the address range of every network the overrides above and the compose files
    # declare (PAPAIA_SUBNET_POOL, lib/subnet_pool.py).
    try:
        subnet_pool.generate_overrides(config_dir, repo_root)
    except subnet_pool.SubnetPoolError as exc:
        from .render_core import RenderError  # render_core does not import this module

        raise RenderError(str(exc)) from None


# Log rotation of every container (BE-27): the core fragments set it per service; an
# add-on's compose file is not the core's to change, so its project gets this override.
LOGGING = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}}


def _addon_services(addon_path: Path) -> list[str]:
    try:
        document = _compose_document(addon_path / "docker-compose.yml")
    except (OSError, yaml.YAMLError):
        return []
    services = (document or {}).get("services") if isinstance(document, dict) else None
    return [str(name) for name in services] if isinstance(services, dict) else []


def generate_addon_logging_overrides(config_dir: Path, repo_root: Path) -> None:
    """Write `docker-compose.<name>-logging.override.yml` for every active add-on (the
    rotation of every one of its services) and remove it for every other one; `addon
    start` applies it to the add-on's project like the other files in overrides/addons/."""
    deployed = deployment.load(config_dir)
    for addon in deployed.get("addons") or [] if deployed else []:
        name = addon.get("name")
        if not name:
            continue
        out_path = (
            config_dir / "overrides" / "addons" / f"docker-compose.{name}-logging.override.yml"
        )
        services = (
            _addon_services(deployment.resolve_addon_path(addon, repo_root))
            if addon.get("active") and addon.get("path") else []
        )
        if not services:
            out_path.unlink(missing_ok=True)
            continue
        override = {"services": {service: {"logging": LOGGING} for service in services}}
        common.atomic_write(
            out_path, common.generated_override_text(override)
        )


_OFFER_TAG = "-offer-"
# Marks an offer override whose every entry is optional (addon_api 22); a compose `x-`
# extension field, which docker compose ignores.
DOCKING_KEY = "x-papaia-docking"
DOCKING_OPTIONAL = "optional"


def offer_override_path(config_dir: Path, name: str, target: str) -> Path:
    """The override that puts services of add-on `name` on the network `target` offers."""
    return (
        config_dir / deployment.ADDON_OVERRIDES
        / f"docker-compose.{name}{_OFFER_TAG}{target}.override.yml"
    )


def offer_target(path: Path, name: str) -> str | None:
    """The target of an offer override of add-on `name`, or None for any other file."""
    prefix = f"docker-compose.{name}{_OFFER_TAG}"
    suffix = ".override.yml"
    if path.name.startswith(prefix) and path.name.endswith(suffix):
        return path.name[len(prefix):-len(suffix)] or None
    return None


def _write_offer_overrides(
    name: str,
    path: Path,
    joins: list[compat.AddonJoin],
    manifests: dict[str, tuple[dict, Path]],
    active: set,
    config_dir: Path,
    deployed: dict,
) -> None:
    """One offer override per target for the entries of `name` with `network` (addon_api
    17); every other offer override of `name` is removed. An entry is skipped, with a
    warning, while its target is not active, and refused, with a warning, when the
    target no longer offers the network or the name resolves to a core network or the
    target's app_network: the services then join nothing, never more.

    An `optional` entry (addon_api 22) docks onto a module that may be absent: while the
    target is not installed or not active it is skipped without a word, and a refusal is
    a note, not a warning. A note also says when the docking comes or goes, so the
    operator knows that the next `addon start <name>` attaches or detaches the network.
    Its override carries `x-papaia-docking: optional`, which tells
    `usable_addon_override_files` to leave it out quietly while the network is missing."""
    env = common.parse_env_file(config_dir / ".env")
    core = egress.core_networks(env)
    bodies: dict[str, dict] = {}
    required: set[str] = set()
    for join in joins:
        if join.network is None:
            continue
        if join.addon not in active or join.addon not in manifests:
            if join.optional:
                if offer_override_path(config_dir, name, join.addon).is_file():
                    print(
                        f"NOTE: addon '{name}': '{join.addon}' is no longer installed and"
                        f" active; '{name}' leaves the network"
                        f" {resolve_app_network(join.network, config_dir)!r} at its next"
                        f" start ('papaia-ctl addon start {name}')",
                        file=sys.stderr,
                    )
                continue
            print(
                f"WARNING: addon '{name}': '{join.addon}' is not installed and active; the"
                f" network {resolve_app_network(join.network, config_dir)!r} it offers is not"
                " joined",
                file=sys.stderr,
            )
            continue
        target_manifest, target_path = manifests[join.addon]
        network = resolve_app_network(join.network, config_dir)
        try:
            compat.check_join_offer(join, target_manifest, target_path)
            if network in core:
                raise ValueError(
                    f"networks.join_addons[{join.index}].network {network!r} is {core[network]}"
                )
            app_raw = (target_manifest.get("networks") or {}).get("app_network")
            if isinstance(app_raw, str) and resolve_app_network(app_raw, config_dir) == network:
                raise ValueError(
                    f"networks.join_addons[{join.index}].network {network!r} is the"
                    f" app_network of '{join.addon}'"
                )
        except ValueError as exc:
            level = "NOTE" if join.optional else "WARNING"
            print(f"{level}: addon '{name}': {exc}; not joined", file=sys.stderr)
            continue
        body = bodies.setdefault(join.addon, {"services": {}, "networks": {}})
        if not join.optional:
            required.add(join.addon)
        for service in join.services:
            current = body["services"].setdefault(
                service, {"networks": _service_networks(path, service)}
            )["networks"]
            if network not in current:
                current.append(network)
        body["networks"][network] = {"external": True}
    for existing in deployment.addon_override_files(config_dir, name, deployed):
        target = offer_target(existing, name)
        if target is not None and target not in bodies and _is_generated_file(existing):
            existing.unlink(missing_ok=True)
    for target, body in bodies.items():
        out = offer_override_path(config_dir, name, target)
        # Optional only while every entry onto this target is: a required join keeps its
        # warnings.
        if target not in required:
            if not out.is_file():
                print(
                    f"NOTE: addon '{name}' docks onto"
                    f" {', '.join(repr(n) for n in body['networks'])} of '{target}'; it joins"
                    f" at its next start ('papaia-ctl addon start {name}')",
                    file=sys.stderr,
                )
            body = {DOCKING_KEY: DOCKING_OPTIONAL, **body}
        common.atomic_write(
            out, common.generated_override_text(body)
        )


def network_exists(name: str) -> bool:
    """Whether Docker knows the network `name` on this host."""
    from . import status  # status reads deployment state; imported where it is needed

    return status.run_command(["docker", "network", "inspect", name], 15).returncode == 0


def usable_addon_override_files(config_dir: Path, name: str) -> list[Path]:
    """The overrides/addons/ files of add-on `name` for a verb that starts containers:
    every one of deployment.addon_override_files, except an offer override (addon_api 17)
    whose network does not exist, for example while its target is stopped. That one is
    left out with a warning naming the target and the network, so the add-on starts
    without the join instead of failing; the next start after the target picks it up."""
    usable: list[Path] = []
    for path in deployment.addon_override_files(config_dir, name):
        target = offer_target(path, name) or linked_target(path, name)
        if target is not None:
            missing = [net for net in external_networks(path) if not network_exists(net)]
            if missing and is_optional_docking(path):
                # addon_api 22: the module may be stopped; the add-on runs without it.
                print(
                    f"NOTE: addon '{name}': '{target}' is not running (network"
                    f" {', '.join(missing)} missing); '{name}' starts without docking onto"
                    f" it. Once '{target}' runs, 'papaia-ctl start' or 'papaia-ctl addon start"
                    f" {name}' docks.",
                    file=sys.stderr,
                )
                continue
            if missing:
                print(
                    f"WARNING: addon '{name}': the network {', '.join(missing)} that '{target}'"
                    f" offers does not exist; '{name}' starts without it. Start '{target}',"
                    f" then 'papaia-ctl addon start {name}'.",
                    file=sys.stderr,
                )
                continue
        usable.append(path)
    return usable


# `docker ps` of one Compose project: the service and the networks of each running or
# restarting container, without the one-off containers of `compose run`.
_PS_NETWORKS = '{{.Label "com.docker.compose.service"}}\t{{.Networks}}'


def late_joins(
    config_dir: Path,
    name: str,
    project: str,
    run: Callable[[list[str], float], Any] | None = None,
    timeout: float = 15,
) -> list[dict[str, str]]:
    """The offered networks (addon_api 17) that exist while a running container of add-on
    `name` (Compose project `project`) is not on them: it started before the add-on that
    offers them, so `usable_addon_override_files` left the join out. One {service, network,
    target} each; empty when Docker cannot be asked. A service without a running container
    is not named, so whatever is stopped stays stopped."""
    from . import status  # status reads deployment state; imported where it is needed

    run = run or status.run_command
    wanted: dict[tuple[str, str], str] = {}
    for path in deployment.addon_override_files(config_dir, name):
        target = offer_target(path, name) or linked_target(path, name)
        if target is None:
            continue
        doc = _compose_document(path)
        networks = external_networks(path)
        # As usable_addon_override_files: `up` takes this file whole or not at all, so a
        # service is named only once every network of the file exists.
        if any(run(["docker", "network", "inspect", n], timeout).returncode for n in networks):
            continue
        for network in networks:
            for service, body in (doc.get("services") or {}).items():
                if network in ((body or {}).get("networks") or []):
                    wanted[(service, network)] = target
    if not wanted:
        return []
    listed = run(
        [
            "docker", "ps", "--no-trunc",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", "label=com.docker.compose.oneoff=False",
            # A service that keeps restarting may do so for lack of the network.
            "--filter", "status=running", "--filter", "status=restarting",
            "--format", _PS_NETWORKS,
        ],
        timeout,
    )  # fmt: skip
    if listed.returncode != 0:
        return []
    missing: set[tuple[str, str]] = set()
    for line in listed.stdout.splitlines():
        service, _, networks = line.strip().partition("\t")
        joined = networks.split(",")
        missing |= {key for key in wanted if key[0] == service and key[1] not in joined}
    return [
        {"service": service, "network": network, "target": wanted[(service, network)]}
        for service, network in sorted(missing)
    ]


# Services that mount the local Keycloak CA cert via SSL_CERT_FILE.  For
# external OIDC the cert file is absent, so SSL_CERT_FILE must be cleared to
# let Python's ssl module fall back to the system CA bundle.
# LiteLLM is not listed: it points at a bundle it builds itself, and its image
# has no hashed CA directory that Python could fall back to.
_SSL_CERT_SERVICES = (
    "oauth2-proxy",
    "localai",
    "papaia-manager",
    "qdrant-mcp",
    "qdrant-ingest",
    "knowledge-map-mcp",
    "me-web",
    "prefs",
    "connect",
)


# Core services that name the local CA or another part of the bundled Keycloak in a
# variable of their own: cleared like SSL_CERT_FILE, so they trust the system's roots and
# reach the external provider instead.
_LOCAL_CA_VARIABLES: dict[str, tuple[str, ...]] = {
    "papaia-work-bff": ("WORK_OIDC_CA_FILE",),
    # The internal address of the bundled Keycloak's signing keys (OIDC_JWKS_URL of the
    # root .env), which an external provider leaves pointing at a Keycloak that does not
    # run: cleared, the servers read the keys of the provider's discovery document.
    "qdrant-mcp": ("OIDC_JWKS_URL",),
    "qdrant-ingest": ("QI_OIDC_JWKS_URL",),
    "mcp-websearch": ("OIDC_JWKS_URL",),
}


def _load_addon_local_ca_env(addon: dict, repo_root: Path) -> dict:
    """Return the manifest's local_ca_env mapping (service -> list of env
    vars) for one deployment.yaml addon entry, or {} when the manifest is
    missing or declares none."""
    if not addon.get("path"):
        return {}
    manifest, _ = deployment.load_addon_manifest(deployment.resolve_addon_path(addon, repo_root))
    if manifest is None:
        return {}
    return manifest.get("local_ca_env") or {}


def generate_addon_ssl_cert_overrides(
    config_dir: Path, auth_provider: str, repo_root: Path, also_active: Collection[str] = ()
) -> None:
    """Write or remove the per-addon SSL cert overrides for external OIDC.

    Addons whose services mount the bundled Keycloak CA cert declare the
    affected env vars in their manifest:

        local_ca_env:
          <service>: [REQUESTS_CA_BUNDLE, ...]

    With external OIDC, certs/ is empty — those vars must be cleared so
    requests/httpx fall back to the system CA bundle instead of failing on
    the absent local-ca.crt.  The files live in overrides/addons/ so the
    core compose loop (which globs overrides/docker-compose.*.override.yml)
    does not pick them up; `papaia-ctl addon start` instead applies the
    files there that `py_cli addon-override-files` attributes to the addon
    being started. `also_active` as for `generate_addon_join_overrides`.
    """
    deployed = deployment.load(config_dir)

    for addon in deployed.get("addons") or []:
        name = addon.get("name")
        if not name:
            continue
        out_path = (
            config_dir / "overrides" / "addons" / f"docker-compose.{name}-ssl-cert.override.yml"
        )
        local_ca_env = _load_addon_local_ca_env(addon, repo_root)
        active = addon.get("active") or name in also_active
        if not active or auth_provider != "external_oidc" or not local_ca_env:
            out_path.unlink(missing_ok=True)
            continue

        override = {
            "services": {
                service: {
                    "environment": {
                        var: ""
                        for var in ([env] if isinstance(env, str) else env)
                    }
                }
                for service, env in local_ca_env.items()
            }
        }
        common.atomic_write(
            out_path, common.generated_override_text(override)
        )


_LOCALAI_COMPOSE = "src/ai/localai/docker-compose.yml"


def _localai_base_image(repo_root: Path) -> tuple[str, str] | None:
    """The (name, version) of the LocalAI image pinned in the core compose file.

    The version is never persisted to the config dir: reading it back here on
    every run means a release that bumps the pin carries straight through to the
    native LocalAI, instead of a stale version surviving `papaia-ctl upgrade`
    via sticky reuse. The accelerator images have their own pins
    (_localai_gpu_images).
    """
    try:
        doc = yaml.safe_load((repo_root / _LOCALAI_COMPOSE).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    image = ((doc.get("services") or {}).get("localai") or {}).get("image")
    if not isinstance(image, str):
        return None
    # `name:tag@sha256:...`: the version is the tag.
    image = image.partition("@")[0]
    name, sep, version = image.rpartition(":")
    # No separator, or a colon that belongs to a registry:port rather than a
    # tag -- an unpinned image cannot be rewritten into a variant.
    if not sep or "/" in version:
        return None
    return name, version


def _localai_gpu_images(repo_root: Path) -> dict[str, str]:
    """The accelerator image per LocalAI variant, pinned with its digest in the core
    compose file next to the CPU image and read back on every render."""
    try:
        doc = yaml.safe_load((repo_root / _LOCALAI_COMPOSE).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    pinned = doc.get("x-papaia-localai-gpu-images")
    if not isinstance(pinned, dict):
        return {}
    return {k: v for k, v in pinned.items() if isinstance(v, str)}


def localai_variant_image(repo_root: Path, variant: str) -> str | None:
    """The accelerator image the LocalAI override pins for `variant`, or None when the
    compose file's own (CPU) image runs: CPU, an unknown variant or one without a pin."""
    if not gpu_detect.TAG_SUFFIX.get(variant):
        return None
    return _localai_gpu_images(repo_root).get(variant)


def generate_localai_gpu_override(
    config_dir: Path,
    repo_root: Path,
    variant: str,
    dev_root: Path = Path("/dev"),
    mirror: str = "",
) -> None:
    """Write or remove the LocalAI accelerator override.

    CPU is the image pinned in the core compose file, so it needs no override
    at all -- the file is removed instead, which is also what makes switching
    a host back from GPU to CPU actually take effect.
    """
    out_path = config_dir / "overrides" / "docker-compose.localai-gpu.override.yml"

    image = localai_variant_image(repo_root, variant)
    if image is None:
        out_path.unlink(missing_ok=True)
        return

    service: dict = {"image": mirror + image}
    service.update(gpu_detect.compose_fragment(variant, dev_root))

    override = {"services": {"localai": service}}
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )


LOCALAI_RUNTIME_OVERRIDE = "docker-compose.localai-runtime.override.yml"


def generate_localai_runtime_override(config_dir: Path, runtime: str, home: Path | None) -> None:
    """Write or remove the override of the native LocalAI runtime (ADR 0012).

    The services stay declared, because the add-on contract pins `localai` and
    `localai-model-init` (ATTACHABLE_SERVICES): `localai` gets no container (`replicas: 0`)
    and is never pulled (`pull_policy: never`; `replicas: 0` alone still pulls the
    multi-GB image), and the init job writes the models into the host directory the
    native process reads, instead of the `localai-models` volume. Removed for `container`,
    which is what brings the container back."""
    out_path = config_dir / "overrides" / LOCALAI_RUNTIME_OVERRIDE
    if runtime != "native" or home is None:
        out_path.unlink(missing_ok=True)
        return
    override = {
        "services": {
            "localai": {"pull_policy": "never", "deploy": {"replicas": 0}},
            "localai-model-init": {
                "volumes": [
                    {
                        "type": "bind",
                        "source": str(home / "models"),
                        "target": "/models",
                        "bind": {"create_host_path": True},
                    }
                ]
            },
        }
    }
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )


_VOICE_COMPOSE = "src/ai/voice/docker-compose.yml"

# voice variant id -> gpu_detect variant whose Compose device fragment applies.
# The voice catalogue is shorter than LocalAI's because upstream publishes
# fewer accelerator builds (see the x-papaia-voice-tts-gpu-images mapping).
_VOICE_VARIANT_FRAGMENT = {
    "nvidia": gpu_detect.NVIDIA_CUDA_12,
    "hipblas": gpu_detect.HIPBLAS,
}


def _voice_gpu_images(repo_root: Path) -> dict[str, str]:
    """The accelerator image per voice variant, pinned in the voice compose file.

    Read back on every render for the same reason as _localai_base_image: a
    release that bumps the pins must carry through without a stale image
    surviving in the generated override."""
    try:
        doc = yaml.safe_load((repo_root / _VOICE_COMPOSE).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    images = doc.get("x-papaia-voice-tts-gpu-images")
    if not isinstance(images, dict):
        return {}
    return {k: v for k, v in images.items() if isinstance(v, str)}


def voice_variant_image(repo_root: Path, variant: str) -> str | None:
    """The accelerator image the voice override pins for `variant`, or None when the
    compose file's own (CPU) image runs."""
    # cpu (and anything unknown) short-circuits before the compose file is
    # parsed, like the LocalAI counterpart above.
    if not variant or variant not in _VOICE_VARIANT_FRAGMENT:
        return None
    return _voice_gpu_images(repo_root).get(variant)


def generate_voice_gpu_override(
    config_dir: Path,
    repo_root: Path,
    variant: str,
    dev_root: Path = Path("/dev"),
    mirror: str = "",
) -> None:
    """Write or remove the voice TTS accelerator override.

    CPU is the image pinned in the voice compose file, so it needs no override
    at all -- the file is removed instead, which is also what makes switching
    a host back from GPU to CPU actually take effect."""
    out_path = config_dir / "overrides" / "docker-compose.voice-gpu.override.yml"

    image = voice_variant_image(repo_root, variant)
    if image is None:
        out_path.unlink(missing_ok=True)
        return
    fragment_variant = _VOICE_VARIANT_FRAGMENT[variant]

    # The accelerator images are published for linux/amd64, same as the CPU
    # build, so the platform pin of the base service stays correct.
    service: dict = {"image": mirror + image}
    service.update(gpu_detect.compose_fragment(fragment_variant, dev_root))

    override = {"services": {"chatterbox": service}}
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )


IMAGE_MIRROR_OVERRIDE = "docker-compose.image-mirror.override.yml"
_IMAGE_VARIANT_OVERRIDES = (
    "docker-compose.localai-gpu.override.yml",
    "docker-compose.voice-gpu.override.yml",
)


def generate_image_mirror_override(config_dir: Path, repo_root: Path, mirror: str) -> None:
    """Write or remove the override that pulls every core image through a mirror.

    Each service gets `<mirror><image>`, its pinned reference behind the mirror's
    prefix; digests stay the same, so the image check still applies. A service an
    accelerator override replaces gets that override's image, so the result does not
    depend on the order in which Compose reads the override files. Run after the
    accelerator overrides; they put the same prefix in front of their own image."""
    out_path = config_dir / "overrides" / IMAGE_MIRROR_OVERRIDE
    if not mirror:
        out_path.unlink(missing_ok=True)
        return
    images.validate_mirror(mirror)
    # The services of the project `up` reads, never another fragment under src/: a
    # service the project does not define would be a new one here, without a profile and
    # always enabled (the link gateway on one host). A node's gateway gets the mirror
    # through its own override (link.gateway_override).
    chosen = images.project_services(repo_root)
    for name in _IMAGE_VARIANT_OVERRIDES:
        path = config_dir / "overrides" / name
        if not path.is_file():
            continue
        doc = _compose_document(path)
        for service, body in (doc.get("services") or {}).items():
            if isinstance(body, dict) and isinstance(body.get("image"), str):
                chosen[service] = body["image"].removeprefix(mirror)
    override = {
        "services": {
            service: {"image": mirror + image} for service, image in sorted(chosen.items())
        }
    }
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )


def addon_image_mirror_override(
    compose_file: Path, overrides: Collection[Path], mirror: str
) -> dict | None:
    """The override that pulls an add-on's images through the mirror `mirror`, or None
    when there is no mirror or nothing to pull.

    Each service of the add-on's own compose file that names an image gets
    `<mirror><image>`, the image being the one the last of `compose_file` and
    `overrides` (in the order Compose reads them) sets for it. The value is copied as
    written, `${VAR:-default}` included, so Compose resolves it with the same env files
    as the add-on's own file and the digest stays the one the image check verifies at the
    mirror (images.mirrored). An image that already starts with the mirror is kept. A
    service the compose file builds is left alone, and no service is added: an override
    service the project does not define would be a new one with nothing but an image.

    Applied as the last compose file of every call for the add-on (lib/sh/addon.sh and a
    node's lib/node_shell.py), so the override always fits the compose file in use."""
    if not mirror:
        return None
    images.validate_mirror(mirror)
    base = yaml.safe_load(compose_file.read_text(encoding="utf-8")) or {}
    defined = {
        service: body
        for service, body in (base.get("services") or {}).items()
        if isinstance(body, dict) and "build" not in body
    }
    chosen = {
        service: body["image"]
        for service, body in defined.items()
        if isinstance(body.get("image"), str)
    }
    for path in overrides:
        doc = _compose_document(path)
        for service, body in (doc.get("services") or {}).items():
            if service in defined and isinstance(body, dict) and isinstance(body.get("image"), str):
                chosen[service] = body["image"]
    if not chosen:
        return None
    return {
        "services": {
            service: {"image": image if image.startswith(mirror) else mirror + image}
            for service, image in sorted(chosen.items())
        }
    }


def write_addon_image_mirror_override(
    compose_file: Path, overrides: Collection[Path], mirror: str, out_path: Path
) -> bool:
    """Write addon_image_mirror_override to `out_path`; False, writing nothing, when
    there is none."""
    override = addon_image_mirror_override(compose_file, overrides, mirror)
    if override is None:
        return False
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )
    return True


def installation_images(repo_root: Path, env: dict[str, str]) -> list[str]:
    """The images an installation with the root `.env` values `env` runs from the core
    tree `repo_root`, as `docker compose config --images` lists them once that tree has
    rendered its overrides: the services of the Compose project that `COMPOSE_PROFILES`
    enables, with the accelerator image the LocalAI and voice overrides choose for the
    installed variants. Without the mirror prefix (images.mirrored adds it).

    For stage 0 of an upgrade, which has to check the target before its env files and
    overrides exist."""
    profiles = {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",") if p.strip()}
    chosen = images.project_services(repo_root, profiles)
    # As cli._apply_image_overrides writes them: LocalAI always, voice only while its
    # profile is active.
    localai = localai_variant_image(repo_root, env.get("LOCALAI_IMAGE_VARIANT", "").strip())
    if localai is not None and "localai" in chosen:
        chosen["localai"] = localai
    if "voice" in profiles:
        voice = voice_variant_image(repo_root, env.get("VOICE_TTS_IMAGE_VARIANT", "").strip())
        if voice is not None and "chatterbox" in chosen:
            chosen["chatterbox"] = voice
    return list(dict.fromkeys(chosen.values()))


def generate_module_tls_override(config_dir: Path) -> Path | None:
    """Write or remove the override that gives the proxy, me-web and the workplace their
    directory of the platform PKI under the `kritis` security profile (lib/module_tls.py):
    the proxy checks the module services against the platform CA, me-web,
    papaia-work-bff and work-web listen with their server certificates. Only for the
    services whose profile runs on this host. Under `standard` the proxy alone keeps its
    directory while a stored host of it names a file there (module_tls.edge_hosts_left);
    otherwise the override is removed. ValueError for a security profile that is not one."""
    out_path = config_dir / "overrides" / module_tls.OVERRIDE
    root = common.parse_env_file(config_dir / ".env")
    profiles = {p.strip() for p in root.get("COMPOSE_PROFILES", "").split(",") if p.strip()}
    if module_tls.required(root):
        override = module_tls.override(profiles)
    elif "nginx" in profiles and module_tls.edge_hosts_left(config_dir):
        override = module_tls.edge_override()
    else:
        override = None
    if override is None:
        out_path.unlink(missing_ok=True)
        return None
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )
    return out_path


WEB_SEARCH_OVERRIDE = "docker-compose.web-search.override.yml"


def web_search_revocations(config_dir: Path) -> str:
    """Whether the web search server of the workplace (profile `web-search-mcp`) can read the
    signed revocation list (ADR 0043): "on" while papaia-lifecycle writes it on the server's
    host, "elsewhere" while it does on another node (the volume is local to a host), "off"
    without the server or without papaia-lifecycle."""
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    if not {"web-search-mcp", "lifecycle"} <= profiles:
        return "off"
    from . import topology  # it imports this module through the render path

    try:
        topo = topology.load_config(config_dir)
    except topology.TopologyError:
        # Reported by `topology validate`; without a placement the list is not required.
        return "elsewhere"
    here = not topo.distributed or topo.node_of("lifecycle") == topo.controller
    return "on" if here else "elsewhere"


def chat_safe_search(config_dir: Path) -> str | None:
    """`webSearch.safeSearch` of the rendered librechat.yaml, the operator's overlay included,
    as SearXNG's `safesearch`; None without a usable value: the web search server of the
    workplace then takes LibreChat's default."""
    path = config_dir / "ai" / "librechat" / "librechat.yaml"
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))["webSearch"]["safeSearch"]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError):
        return None
    return str(value) if type(value) is int and value in (0, 1, 2) else None


def generate_web_search_override(config_dir: Path) -> Path | None:
    """Write or remove the override of the workplace's web search (profile `web-search-mcp`):
    the value of `work.web_search_default` in effect for the workplace, the chat's safe search
    value for the server (chat_safe_search), and, where the server can have it
    (web_search_revocations), the revocation list, which makes the server refuse every call
    without a current one."""
    out_path = config_dir / "overrides" / WEB_SEARCH_OVERRIDE
    if "web-search-mcp" not in common.cluster_profiles(
        common.parse_env_file(config_dir / ".env")
    ):
        out_path.unlink(missing_ok=True)
        return None
    services: dict[str, dict] = {
        "papaia-work-bff": {
            "environment": {"WORK_WEB_SEARCH_DEFAULT": work_settings.in_effect(config_dir)}
        }
    }
    environment: dict[str, str] = {}
    server: dict[str, object] = {"environment": environment}
    safe_search = chat_safe_search(config_dir)
    if safe_search is not None:
        environment["WEBSEARCH_SAFE_SEARCH"] = safe_search
    state = web_search_revocations(config_dir)
    if state == "elsewhere":
        print(
            "WARNING: papaia-lifecycle runs on another node: the web search server of the "
            "workplace does not read the revocation list, so a deactivated person keeps web "
            "search until their token expires (docs/web-search.md).",
            file=sys.stderr,
        )
    elif state == "on":
        environment["WEBSEARCH_REVOCATIONS_DIR"] = "/run/papaia/revocations"
        server["volumes"] = [
            {
                "type": "volume",
                "source": "papaia-security-state",
                "target": "/run/papaia/revocations",
                "read_only": True,
            }
        ]
    if environment:
        services["mcp-websearch"] = server
    common.atomic_write(out_path, common.generated_override_text({"services": services}))
    return out_path


def generate_ssl_cert_override(config_dir: Path, auth_provider: str) -> None:
    """Write or remove the SSL_CERT_FILE override for external OIDC.

    With external OIDC, $PAPAIA_CONFIG_DIR/certs/ is empty (the local CA cert
    is only generated for bundled Keycloak).  Setting SSL_CERT_FILE to an empty
    string is falsy in Python's ssl.create_default_context, so it skips
    load_verify_locations and uses system CAs instead of crashing on the
    missing file path.
    """
    out_path = config_dir / "overrides" / "docker-compose.ssl-cert.override.yml"
    if auth_provider != "external_oidc":
        out_path.unlink(missing_ok=True)
        return

    services: dict[str, dict] = {
        svc: {"environment": {"SSL_CERT_FILE": ""}} for svc in _SSL_CERT_SERVICES
    }
    for svc, variables in _LOCAL_CA_VARIABLES.items():
        services.setdefault(svc, {"environment": {}})["environment"].update(
            dict.fromkeys(variables, "")
        )
    override = {"services": services}
    common.atomic_write(
        out_path, common.generated_override_text(override)
    )

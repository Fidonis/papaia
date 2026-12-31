"""The profile `sandbox` beyond its compose fragment (src/ai/sandbox, ADR 0061,
docs/sandbox.md): the sandbox for code a model wrote.

`papaia-ctl setup --sandbox` switches it on; it is off by default. This module writes
`overrides/docker-compose.sandbox.override.yml` while the profile runs on this host:

- **The way out**, only while the operator named hosts in `SANDBOX_NETWORK_ALLOW` (root
  `.env`, comma separated `host` or `host:port`, port 443 without one). The gateway
  `mcp-sandbox` joins an internal network of its own, `<project>-papaia-sandbox-egress`,
  shared with papaia-egress only (alias `egress-papaia-sandbox`), and papaia-egress lets
  that source reach the named hosts (`egress_source`). The executors have no network at
  all in either case: a run with network reaches the proxy through the gateway.
- **The revocation list** (ADR 0043), while papaia-lifecycle writes it on this host: the
  gateway then refuses every call without a current list.
"""

from __future__ import annotations

import sys
from pathlib import Path

from . import common, egress

PROFILE = "sandbox"
SERVICE = "mcp-sandbox"
SOURCE = "papaia-sandbox"
ALLOW_KEY = "SANDBOX_NETWORK_ALLOW"
OVERRIDE = "docker-compose.sandbox.override.yml"
# The operator's document templates, below the configuration folder.
TEMPLATES = Path("sandbox") / "templates"
DEFAULT_PORT = 443


class SandboxProfileError(ValueError):
    """A setting of the profile that cannot be used; the message names it."""


def _project(env: dict[str, str]) -> str:
    return env.get("PAPAIA_PROJECT") or env.get("COMPOSE_PROJECT_NAME") or "papaia"


def egress_network(env: dict[str, str]) -> str:
    return f"{_project(env)}-{SOURCE}-egress"


def active(env: dict[str, str]) -> bool:
    return PROFILE in {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",")}


def allow_list(env: dict[str, str]) -> list[dict]:
    """The allow list of papaia-egress from `SANDBOX_NETWORK_ALLOW`; empty: no network."""
    ports: dict[str, set[int]] = {}
    for raw in env.get(ALLOW_KEY, "").split(","):
        item = raw.strip()
        if not item:
            continue
        host, sep, port = item.rpartition(":")
        if not sep:
            host, port = item, str(DEFAULT_PORT)
        if not host or not port.isdigit() or not 0 < int(port) < 65536:
            raise SandboxProfileError(f"{ALLOW_KEY}: {item!r} is not host or host:port")
        try:
            checked = egress.allowed_host(host.lower())
        except ValueError as exc:
            raise SandboxProfileError(f"{ALLOW_KEY}: {item!r}: {exc}") from None
        ports.setdefault(checked, set()).add(int(port))
    return [{"host": host, "ports": sorted(found)} for host, found in sorted(ports.items())]


def egress_source(config_dir: Path) -> dict | None:
    """The source `papaia-sandbox` of papaia-egress while the operator released a network."""
    env = common.parse_env_file(config_dir / ".env")
    if not active(env):
        return None
    try:
        allow = allow_list(env)
    except SandboxProfileError as exc:
        raise egress.EgressError(str(exc)) from None
    if not allow:
        return None
    return {
        "name": SOURCE,
        "alias": egress.alias(SOURCE),
        "allow": allow,
        "internal": egress.load_internal_targets(config_dir).get(SOURCE, []),
    }


def revocations(config_dir: Path) -> str:
    """Whether the gateway can read the signed revocation list: "on" while papaia-lifecycle
    writes it on the gateway's host, "elsewhere" while it does on another node (the volume
    is local to a host), "off" without the profile or without papaia-lifecycle."""
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    if not {PROFILE, "lifecycle"} <= profiles:
        return "off"
    from . import topology  # it imports the render path, which imports this module

    try:
        topo = topology.load_config(config_dir)
    except topology.TopologyError:
        # Reported by `topology validate`; without a placement the list is not required.
        return "elsewhere"
    here = not topo.distributed or topo.node_of("lifecycle") == topo.controller
    return "on" if here else "elsewhere"


def override(config_dir: Path) -> dict | None:
    """The override for this host; None while the profile does not run here or nothing
    has to be added to its compose fragment."""
    env = common.parse_env_file(config_dir / ".env")
    if not active(env):
        return None
    services: dict = {}
    networks: dict = {}
    volumes: list = []
    environment: dict[str, str] = {}
    server: dict = {}
    if allow_list(env):
        net = egress_network(env)
        networks[net] = {"name": net, "internal": True}
        server["networks"] = {net: {}}
        environment["SANDBOX_EGRESS_PROXY"] = f"{egress.alias(SOURCE)}:{egress.PORT}"
        services[egress.SERVICE] = {
            "networks": {
                egress.EGRESS_NETWORK: {},
                net: {"aliases": [egress.alias(SOURCE)]},
            }
        }
    state = revocations(config_dir)
    if state == "elsewhere":
        print(
            "WARNING: papaia-lifecycle runs on another node: the sandbox does not read the "
            "revocation list, so a deactivated person keeps it until their token expires "
            "(docs/sandbox.md).",
            file=sys.stderr,
        )
    elif state == "on":
        environment["SANDBOX_REVOCATIONS_DIR"] = "/run/papaia/revocations"
        volumes.append(
            {
                "type": "volume",
                "source": "papaia-security-state",
                "target": "/run/papaia/revocations",
                "read_only": True,
            }
        )
    if environment:
        server["environment"] = environment
    if volumes:
        server["volumes"] = volumes
    if server:
        services[SERVICE] = server
    if not services:
        return None
    document: dict = {"services": services}
    if networks:
        document["networks"] = networks
    return document


def generate_override(config_dir: Path) -> Path | None:
    """Write or remove the override; returns its path while it exists. Also makes the
    folder of the templates, which the compose fragment mounts, while the profile runs."""
    if active(common.parse_env_file(config_dir / ".env")):
        common.ensure_dir(config_dir / TEMPLATES)
        # The gateway runs as an account of its own: it lists what everyone may list.
        common.share_tree(config_dir / TEMPLATES.parts[0])
    path = config_dir / "overrides" / OVERRIDE
    document = override(config_dir)
    if document is None:
        path.unlink(missing_ok=True)
        return None
    common.atomic_write(path, common.generated_override_text(document))
    return path

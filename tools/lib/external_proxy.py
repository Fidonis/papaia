"""`REVERSE_PROXY_PROVIDER=external_proxy` across the 1.10 move of the core ports.

Releases before 1.10 published a host port per core service (`KEYCLOAK_EXT_PORT`,
`MANAGER_EXT_PORT`, ...), and an external proxy, on the same host or on another one,
forwarded to `HOST_IP:<port>`. From 1.10 on only the edge proxy publishes a port; behind
`external_proxy` there is no edge, so the services are reached on `papaia-net` by name,
which only a proxy container on the same host can do. An upgrade across that line leaves
every core host of such a proxy answering 502, and nothing in the stack says why.

Direct port access is no way back for `external_proxy`: `setup` refuses it while `me-web`,
a module with a header identity or a module with delegation is part of the installation
(lib/direct_ports.py), the public addresses of the services would become `<host>:<port>`
instead of the host names the proxy serves, and the services would sit on a host address
without TLS. A proxy on another host moves to the bundled edge (`internal_nginx`), which
listens on `HOST_IP` and takes every host name on one port (README, "External reverse
proxy").

This module only decides and words the stop of the upgrade preflight; nothing here
changes a file.
"""

from __future__ import annotations

from . import direct_ports, semver

EXTERNAL_PROXY = "external_proxy"

# The first release whose core services publish no port of their own.
PORTS_REMOVED_IN = "1.10.0"

# The option that acknowledges the stop (lib/sh/upgrade.sh).
ACK_FLAG = "--external-proxy-checked"

README_SECTION = "README, \"External reverse proxy\""


def crosses_port_removal(from_version: str, to_version: str) -> bool:
    """True when an upgrade from `from_version` to `to_version` moves from a release that
    published the core ports to one that does not. Versions that do not parse never
    count: the check must not stop an upgrade it cannot place."""
    try:
        return (
            semver.compare(from_version, PORTS_REMOVED_IN) < 0
            and semver.compare(to_version, PORTS_REMOVED_IN) >= 0
        )
    except ValueError:
        return False


def ports_in_use(root: dict[str, str]) -> list[str]:
    """`NAME=value` for every core host port variable the root `.env` sets. An installation
    of an earlier release has them all (`setup` stored the defaults), so a proxy that
    forwards to a port finds one here; a value other than the default shows that someone
    chose it."""
    found = []
    for port in direct_ports.CORE_DIRECT_PORTS:
        value = (root.get(port.variable) or "").strip()
        if value:
            found.append(f"{port.variable}={value}")
    return sorted(found)


def upgrade_finding(
    root: dict[str, str], from_version: str, to_version: str, *, acknowledged: bool
) -> str | None:
    """The reason the upgrade must stop before anything is backed up or stopped, or None.

    The stop applies to every `external_proxy` installation that crosses the 1.10 line: the
    stack cannot tell a proxy that forwards to the ports from one that is attached to
    `papaia-net`, and the cost of a wrong guess is every core host down."""
    if acknowledged:
        return None
    if (root.get("REVERSE_PROXY_PROVIDER") or "").strip() != EXTERNAL_PROXY:
        return None
    if not crosses_port_removal(from_version, to_version):
        return None
    ports = ports_in_use(root)
    seen = f" (the root .env sets {', '.join(ports)})" if ports else ""
    return (
        f"REVERSE_PROXY_PROVIDER=external_proxy: from {PORTS_REMOVED_IN} on no core service "
        f"publishes a host port{seen}. A proxy that forwards to HOST_IP:<port> would answer "
        f"502 for every core host after this upgrade ({from_version} -> {to_version}). "
        "A proxy on the same host reaches the services by name on papaia-net: attach it "
        "('docker network connect papaia-net <proxy>') and forward to the targets of "
        "'papaia-ctl proxy list'. A proxy on another host needs the bundled edge: move the "
        "installation to --reverse-proxy-provider=internal_nginx and let the other proxy "
        f"forward every host name to HOST_IP:INGRESS_HTTPS_EXT_PORT ({README_SECTION}, "
        f"\"Proxy on another host\"). Once the proxy no longer uses the ports, run the "
        f"upgrade again with {ACK_FLAG}"
    )


def proxy_list_note() -> str:
    """Said under the forwards of `proxy list` at the end of `setup`."""
    return (
        "These targets are service names on papaia-net of this host. A proxy on another host "
        "cannot reach them: use --reverse-proxy-provider=internal_nginx and forward every "
        f"host name to the edge ({README_SECTION})."
    )

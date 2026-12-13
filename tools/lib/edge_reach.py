"""Services that discover the identity provider at its public address, behind the bundled proxy.

With the bundled proxy, the identity provider's address is a name on the edge: locally
`https://auth.<env>.papaia.localhost:<edge port>`, with a domain `https://auth.<domain>`.
The chat, LocalAI, the RAG tool server and its ingest service, the connection registry, the
knowledge map and the work area's server read the provider's configuration from this
address, from inside their own containers (`OIDC_ISSUER`; the issuer in its tokens is this
address, so an internal address cannot stand in for it). Inside a container two things were missing:

- the name. A name below `localhost` is in no DNS; only `host.docker.internal` points to
  the host. The override maps the name to the host (`host-gateway`), where the edge's port
  is published. The edge answers there when it is bound to 0.0.0.0 (the default; `HOST_IP`)
  or, on Docker Desktop, to 127.0.0.1. On Docker Engine the bridge's gateway does not
  reach a listener bound to 127.0.0.1: `doctor` names that case.
- the trust. The edge's certificate is signed by the edge CA (`tls: internal`,
  lib/edge_pki.py), which the services did not trust. The override names the bundle of the
  platform CA and the edge CA (`certs/edge-trust.crt`) in the variable each service reads
  its extra roots from.

Both are generated, as the other core overrides are, into `$PAPAIA_CONFIG_DIR/overrides/`
by `setup` and `render`. They apply only to an installation with the bundled identity
provider behind the bundled proxy; with `--allow-direct-port-access` or another proxy the
services reach the provider at `https://host.docker.internal:<port>` and need neither.
A distributed installation is not covered: the host of another node is not the edge's.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from . import common, edge_pki

OVERRIDE = "docker-compose.edge-reach.override.yml"
BUNDLED_PROXY = "internal_nginx"
BUNDLED_PROVIDER = "internal_keycloak"
DIRECT_HOST = "host.docker.internal"

# Service -> (its profile, the variable naming the roots it trusts besides the system's).
SERVICES: dict[str, tuple[str, str]] = {
    "librechat": ("librechat", "NODE_EXTRA_CA_CERTS"),
    "localai": ("localai", "SSL_CERT_FILE"),
    "qdrant-mcp": ("rag", "SSL_CERT_FILE"),
    "qdrant-ingest": ("rag", "SSL_CERT_FILE"),
    "connect": ("connect", "SSL_CERT_FILE"),
    "knowledge-map-mcp": ("knowledge-map", "SSL_CERT_FILE"),
    "papaia-work-bff": ("work", "WORK_OIDC_CA_FILE"),
}


def issuer_host(root: dict[str, str]) -> str:
    """The host name of the issuer when it is a name on the bundled proxy's edge; "" for
    an installation where the services reach the provider another way."""
    if root.get("REVERSE_PROXY_PROVIDER") != BUNDLED_PROXY:
        return ""
    if root.get("AUTH_PROVIDER", BUNDLED_PROVIDER) != BUNDLED_PROVIDER:
        return ""
    try:
        host = (urlsplit(root.get("OIDC_ISSUER", "").strip()).hostname or "").lower()
    except ValueError:
        return ""
    return "" if host in ("", DIRECT_HOST) else host


def _is_local(host: str) -> bool:
    return host == "localhost" or host.endswith(".localhost")


def loopback_edge(root: dict[str, str], profiles: set[str]) -> str:
    """The address the edge is bound to when it is a loopback address and an active service
    here reaches the edge through `host-gateway`; "" otherwise. On Docker Engine for Linux
    such a service cannot connect: the bridge's gateway is not the host's loopback."""
    if not _is_local(issuer_host(root)):
        return ""
    if not any(profile in profiles for profile, _ in SERVICES.values()):
        return ""
    address = (root.get("INGRESS_HOST_IP") or root.get("HOST_IP") or "").strip()
    return address if address in ("127.0.0.1", "::1", "localhost") else ""


def override(config_dir: Path, root: dict[str, str]) -> dict | None:
    """The compose override for the active services in `SERVICES`; None when there is
    nothing to add. Refreshes `certs/edge-trust.crt` when the edge CA serves the installation."""
    host = issuer_host(root)
    if not host:
        return None
    profiles = {p.strip() for p in root.get("COMPOSE_PROFILES", "").split(",") if p.strip()}
    bundle = None
    if edge_pki.enabled(config_dir, root):
        # Named even before the edge CA exists: `pki-issue` (part of `setup` and `start`,
        # before the stack comes up) makes the CA and rewrites the file.
        edge_pki.write_trust_bundle(config_dir)
        bundle = edge_pki.trust_bundle_path(config_dir)
    local = _is_local(host)
    services: dict = {}
    for name, (profile, variable) in SERVICES.items():
        if profile not in profiles:
            continue
        entry: dict = {}
        if local:
            entry["extra_hosts"] = [f"{host}:host-gateway"]
        if bundle is not None:
            entry["environment"] = {variable: f"/certs/{bundle.name}"}
        if entry:
            services[name] = entry
    return {"services": services} if services else None


def generate_override(config_dir: Path) -> Path | None:
    """Writes or removes the override of `override()`; the path when written."""
    import yaml

    out_path = config_dir / "overrides" / OVERRIDE
    root = common.parse_env_file(config_dir / ".env")
    wanted = override(config_dir, root)
    if wanted is None:
        out_path.unlink(missing_ok=True)
        return None
    common.atomic_write(out_path, yaml.safe_dump(wanted, sort_keys=False, default_flow_style=False))
    return out_path

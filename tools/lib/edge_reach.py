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
  its extra roots from. Most services take that file for all they trust, so with a public
  issuer name the bundle also holds the public roots of the host: a certificate of a public
  CA that the operator sets on the issuer's proxy host works too.

Both are generated, as the other core overrides are, into `$PAPAIA_CONFIG_DIR/overrides/`
by `setup` and `render`. They apply only to an installation with the bundled identity
provider behind the bundled proxy; with `--allow-direct-port-access` or another proxy the
services reach the provider at `https://host.docker.internal:<port>` and need neither.
A distributed installation is not covered: the host of another node is not the edge's.

Add-ons have the same two gaps. An add-on names the services that talk to the identity
provider, and the variables in which they name the local CA, under `local_ca_env` in its
manifest (the external provider clears those variables, lib/gen_override.py). For each
such service, `overrides/addons/docker-compose.<add-on>-edge-reach.override.yml` maps the
issuer's local name to the host and, where the variable names `local-ca.crt` in the
mounted `certs/` directory of the configuration, names the trust bundle beside it instead.
A variable that names something else (empty: the system's roots) is left alone.
"""

from __future__ import annotations

import os
import re
from collections.abc import Collection
from pathlib import Path
from urllib.parse import urlsplit

from . import common, deployment, edge_pki

OVERRIDE = "docker-compose.edge-reach.override.yml"
ADDON_SUFFIX = "edge-reach"
BUNDLED_PROXY = "internal_nginx"
BUNDLED_PROVIDER = "internal_keycloak"
DIRECT_HOST = "host.docker.internal"

# Service -> (its profile, the variable naming the roots it trusts). The chat adds them to its
# own; most of the others trust that file alone.
SERVICES: dict[str, tuple[str, str]] = {
    "librechat": ("librechat", "NODE_EXTRA_CA_CERTS"),
    "localai": ("localai", "SSL_CERT_FILE"),
    "qdrant-mcp": ("rag", "SSL_CERT_FILE"),
    "qdrant-ingest": ("rag", "SSL_CERT_FILE"),
    "connect": ("connect", "SSL_CERT_FILE"),
    "knowledge-map-mcp": ("knowledge-map", "SSL_CERT_FILE"),
    "papaia-memory": ("memory", "SSL_CERT_FILE"),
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
        # With the key service the registry's one CA file holds the bundle below and the
        # platform CA; the override of the key service sets it (lib/connect_keys.py).
        keeps_own = name == "connect" and "connect-keyservice" in profiles
        if bundle is not None and not keeps_own:
            entry["environment"] = {variable: f"/certs/{bundle.name}"}
        if entry:
            services[name] = entry
    return {"services": services} if services else None


def generate_override(config_dir: Path) -> Path | None:
    """Writes or removes the override of `override()`; the path when written."""
    out_path = config_dir / "overrides" / OVERRIDE
    root = common.parse_env_file(config_dir / ".env")
    wanted = override(config_dir, root)
    if wanted is None:
        out_path.unlink(missing_ok=True)
        return None
    common.atomic_write(out_path, common.generated_override_text(wanted))
    return out_path


# ── add-ons ─────────────────────────────────────────────────────────────────

# `${VAR}` / `${VAR:-default}`, the forms a compose file of an add-on uses.
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
LOCAL_CA = "local-ca.crt"


def _expand(value: str, env: dict[str, str]) -> str:
    return _ENV_REF.sub(lambda m: env.get(m.group(1)) or (m.group(2) or ""), value)


def addon_override_path(config_dir: Path, name: str) -> Path:
    return config_dir / deployment.ADDON_OVERRIDES / (
        f"docker-compose.{name}-{ADDON_SUFFIX}.override.yml"
    )


_CONFIG_CERTS = re.compile(r"\$\{PAPAIA_CONFIG_DIR(?::-[^}]*)?\}/certs/?")


def _is_config_certs(source: str, config_dir: Path, env: dict[str, str]) -> bool:
    if _CONFIG_CERTS.fullmatch(source.strip()):
        return True
    expanded = _expand(source.strip(), env)
    return bool(expanded) and os.path.realpath(expanded) == os.path.realpath(config_dir / "certs")


def _certs_target(service: dict, config_dir: Path, env: dict[str, str]) -> str | None:
    """Where `service` mounts the `certs/` directory of the configuration, or None."""
    for volume in service.get("volumes") or []:
        if isinstance(volume, dict):
            source, target = str(volume.get("source") or ""), str(volume.get("target") or "")
        elif isinstance(volume, str):
            # The source may carry `${VAR:-default}`, whose `:` is not a separator.
            raw = _ENV_REF.sub(lambda m: "\0" * len(m.group(0)), volume)
            cut = raw.find(":")
            if cut < 0:
                continue
            source, target = volume[:cut], volume[cut + 1:].split(":", 1)[0]
        else:
            continue
        if target.startswith("/") and _is_config_certs(source, config_dir, env):
            return target.rstrip("/") or None
    return None


def _environment(service: dict) -> dict[str, str]:
    raw = service.get("environment")
    if isinstance(raw, dict):
        return {str(k): "" if v is None else str(v) for k, v in raw.items()}
    if isinstance(raw, list):
        pairs = (str(item).split("=", 1) for item in raw)
        return {pair[0]: pair[1] if len(pair) > 1 else "" for pair in pairs}
    return {}


def addon_override(
    config_dir: Path, root: dict[str, str], manifest: dict, compose: dict, env: dict[str, str]
) -> dict | None:
    """The override of one add-on: for each service under `local_ca_env` the issuer's
    local name on the host and, where a variable names the local CA in the mounted
    `certs/` directory, the trust bundle there; None when there is nothing to add.
    `compose` is the add-on's compose file, `env` the values it is started with."""
    host = issuer_host(root)
    local_ca_env = manifest.get("local_ca_env")
    if not host or not isinstance(local_ca_env, dict):
        return None
    bundle = None
    if edge_pki.enabled(config_dir, root):
        edge_pki.write_trust_bundle(config_dir)
        bundle = edge_pki.trust_bundle_path(config_dir)
    local = _is_local(host)
    env = {"PAPAIA_CONFIG_DIR": str(config_dir), **env}
    services = compose.get("services") if isinstance(compose, dict) else None
    services = services if isinstance(services, dict) else {}
    found: dict = {}
    for name, variables in local_ca_env.items():
        service = services.get(name)
        if not isinstance(service, dict):
            continue
        entry: dict = {}
        if local:
            entry["extra_hosts"] = [f"{host}:host-gateway"]
        target = _certs_target(service, config_dir, env) if bundle is not None else None
        if target is not None:
            values = _environment(service)
            names = [variables] if isinstance(variables, str) else variables or []
            trusted = {
                str(var): f"{target}/{bundle.name}"
                for var in names
                if _expand(values.get(str(var), ""), env) == f"{target}/{LOCAL_CA}"
            }
            if trusted:
                entry["environment"] = trusted
        if entry:
            found[str(name)] = entry
    return {"services": found} if found else None


def generate_addon_overrides(config_dir: Path, repo_root: Path) -> list[Path]:
    """Writes or removes the override of `addon_override` for every registered add-on,
    also the file of an add-on no longer registered; the paths written. An add-on whose
    manifest or compose file cannot be read gets none."""
    import yaml

    root = common.parse_env_file(config_dir / ".env")
    deployed = deployment.load(config_dir) or {}
    registered: set[str] = set()
    written: list[Path] = []
    for addon in deployed.get("addons") or []:
        name = addon.get("name")
        if not isinstance(name, str) or not name:
            continue
        registered.add(name)
        out_path = addon_override_path(config_dir, name)
        wanted = None
        if addon.get("path"):
            addon_path = deployment.resolve_addon_path(addon, repo_root)
            manifest, _ = deployment.load_addon_manifest(addon_path)
            try:
                compose = yaml.safe_load(
                    (addon_path / "docker-compose.yml").read_text(encoding="utf-8")
                )
            except (OSError, yaml.YAMLError):
                compose = None
            if manifest is not None and compose is not None:
                env = {
                    **root,
                    **common.parse_env_file(config_dir / "addons" / name / ".env"),
                }
                wanted = addon_override(config_dir, root, manifest, compose, env)
        if wanted is None:
            out_path.unlink(missing_ok=True)
            continue
        common.atomic_write(out_path, common.generated_override_text(wanted))
        written.append(out_path)
    _remove_unregistered(config_dir, registered)
    return written


def _remove_unregistered(config_dir: Path, registered: Collection[str]) -> None:
    folder = config_dir / deployment.ADDON_OVERRIDES
    prefix, suffix = "docker-compose.", f"-{ADDON_SUFFIX}.override.yml"
    if not folder.is_dir():
        return
    for path in folder.glob(f"{prefix}*{suffix}"):
        if path.name[len(prefix):-len(suffix)] not in registered:
            path.unlink(missing_ok=True)

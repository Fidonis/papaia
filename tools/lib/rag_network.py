"""The networks of the profile `rag` beyond its compose fragment (docs/rag.md "Networks",
ADR 0048 decision 18).

Qdrant, the search server, its TLS bridge and the ingester sit on `papaia-rag-net`, an
internal network the fragment creates: Docker gives it no route out of the host. This
module writes `overrides/docker-compose.rag-net.override.yml` while the profile runs on
this host:

- **Peers.** The services that call into the profile, or that the profile calls, join
  `papaia-rag-net` while their own profile runs on this host: the identity provider (the
  signing keys, the ingester's token for the registry), the model gateway (embeddings,
  reranking), the chat, papaia-manager, Mein Bereich, the edge (Qdrant's dashboard) and the
  link gateway of a distributed installation. Nothing else reaches the profile.
- **The ingester's way out.** The ingester alone reads remote sources. It gets an internal
  network of its own, `<project>-papaia-rag-egress`, shared with papaia-egress only (alias
  `egress-papaia-rag`), and `HTTPS_PROXY` pointing there. The proxy lets it reach the hosts
  of its catalog (`egress_source`): the source hosts named in `ai/rag/catalog/jobs.yaml`
  plus the operator's `RAG_INGEST_EGRESS_ALLOW`. The proxy only tunnels (`CONNECT`), so a
  source is reached this way over https only. Internal addresses (a Nextcloud in the LAN)
  are refused until the operator opens their range for the source `papaia-rag` in
  `security/egress-internal-targets.yaml` (docs/egress.md).
- **Direct route, by the operator's choice.** Sources that speak no HTTP (sftp, smb, ftp,
  imap) and plain-http sources cannot pass a tunnel-only proxy. With
  `RAG_INGEST_DIRECT_ROUTE=true` in the root `.env` the ingester also joins `papaia-net`,
  which has a route out; `doctor rag` warns while it does. Without it such a source fails
  its run with a connection error, and `doctor rag` names it.
- **Direct port access.** Published ports need a network with a route, so with direct port
  access (`no_proxy`) Qdrant and the ingester also join `papaia-net`; `doctor rag` warns.
- **External identity provider.** With `AUTH_PROVIDER=external_oidc` the two servers read the
  provider's discovery document and keys from the outside, so they also join `papaia-net`;
  `doctor rag` warns.
- **The connection registry.** While the registry runs on this host and the naming
  register lists the ingester's service account (lib/me_connect.py
  `rag_service_registered`), the ingester and the registry share the internal network
  `<project>-papaia-rag-connect`; the ingester gets the registry's address, the token
  endpoint of the bundled identity provider, its client certificate of the platform PKI
  (src/ai/rag/pki.yaml) and a CA file with the platform CA and the local CA
  (`ai/rag/connect-trust/ca.pem`, written here). The registry is not put on
  `papaia-rag-net`, and the ingester never on `papaia-connect-net`, which has a route out.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import common, direct_ports, egress, me_connect

PROFILE = "rag"
NETWORK = "papaia-rag-net"
SOURCE = "papaia-rag"
INGESTER = "qdrant-ingest"
SEARCH = "qdrant-mcp"
QDRANT = "qdrant"
OVERRIDE = "docker-compose.rag-net.override.yml"
CATALOG_JOBS = Path("ai") / "rag" / "catalog" / "jobs.yaml"
RAG_ENV = Path("ai") / "rag" / ".env"
TRUST_DIR = Path("ai") / "rag" / "connect-trust"
LOCAL_CA = Path("certs") / "local-ca.crt"
PLATFORM_CA = Path("certs") / "trust" / "ca-bundle.pem"

ALLOW_KEY = "RAG_INGEST_EGRESS_ALLOW"
DIRECT_KEY = "RAG_INGEST_DIRECT_ROUTE"

# Service -> the profile it belongs to. Joins papaia-rag-net while that profile runs here.
PEERS: dict[str, str] = {
    "keycloak": "keycloak",
    "litellm": "litellm",
    "librechat": "librechat",
    "papaia-manager": "manager",
    "me-web": "me",
    "nginx-proxy-manager": "nginx",
    "link-gateway": "link-gateway",
}

# Names the ingester reaches inside the stack, never through the proxy.
NO_PROXY = (
    "localhost", "127.0.0.1", "::1", "keycloak", "litellm", "qdrant", "qdrant-mcp",
    "qdrant-ingest-tika", "qdrant-ingest-docling", "connect", "papaia-audit",
)

# Source types and where they are reached: https through the proxy, or not at all.
TUNNEL_TYPES = ("webdav", "s3", "http", "azureblob", "gdrive", "sharepoint", "onedrive")
DIRECT_TYPES = ("sftp", "smb", "ftp", "imap")
_DEFAULT_PORTS = {"https": 443, "http": 80}
_GDRIVE_HOSTS = ("www.googleapis.com", "oauth2.googleapis.com")

# The ingester's settings for the registry (Fidonis/qdrant-ingest#83).
CONNECT_URL = "https://connect:8080"
TLS_DIR = "/run/papaia/connect"
TRUST_MOUNT = "/run/papaia/connect-trust"


class RagNetworkError(ValueError):
    """A setting of the profile's networks that cannot be used; the message names it."""


def project(env: dict[str, str]) -> str:
    return env.get("PAPAIA_PROJECT") or env.get("COMPOSE_PROJECT_NAME") or "papaia"


def egress_network(env: dict[str, str]) -> str:
    return f"{project(env)}-{SOURCE}-egress"


def connect_network(env: dict[str, str]) -> str:
    return f"{project(env)}-{SOURCE}-connect"


def _host_profiles(env: dict[str, str]) -> set[str]:
    return {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",") if p.strip()}


def external_issuer(env: dict[str, str]) -> bool:
    """Whether the tokens come from an identity provider outside the stack."""
    return env.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak"


def direct_route(env: dict[str, str]) -> bool:
    return env.get(DIRECT_KEY, "").strip().lower() in ("1", "true", "yes", "on")


# ─────────────────────────────────────────────────────────────────────────
# What the ingester reaches: the hosts of its catalog
# ─────────────────────────────────────────────────────────────────────────


def _sources(config_dir: Path) -> list[dict]:
    """Every source of the job catalog: the named ones and those written into a job."""
    path = config_dir / CATALOG_JOBS
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise RagNetworkError(f"{CATALOG_JOBS} cannot be read: {exc}") from None
    if not isinstance(doc, dict):
        return []
    found = [s for s in doc.get("sources") or [] if isinstance(s, dict)]
    for job in doc.get("jobs") or []:
        source = job.get("source") if isinstance(job, dict) else None
        if isinstance(source, dict) and "type" in source:
            found.append(source)
    return found


def _url_target(value: object) -> tuple[str, int, str] | None:
    """(host, port, scheme) of a source URL; None when it names no host."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parts = urlsplit(value.strip())
        port = parts.port or _DEFAULT_PORTS.get(parts.scheme)
    except ValueError:
        return None
    if not parts.hostname or port is None:
        return None
    return parts.hostname.lower(), port, parts.scheme


def source_targets(source: dict) -> tuple[list[tuple[str, int]], list[str]]:
    """(hosts the proxy must let the source reach, reasons it cannot pass the proxy)."""
    kind = str(source.get("type") or "")
    label = str(source.get("name") or source.get("label") or kind)
    if kind in DIRECT_TYPES:
        return [], [f"{label} ({kind}) speaks no HTTP and cannot pass the proxy"]
    if kind in ("webdav", "http"):
        target = _url_target(source.get("url"))
        if target is None:
            return [], []
        host, port, scheme = target
        if scheme != "https":
            return [], [f"{label} ({kind}) is reached over {scheme}, the proxy tunnels https only"]
        return [(host, port)], []
    if kind == "s3":
        endpoint = str(source.get("endpoint") or "")
        if endpoint:
            if "://" not in endpoint:
                endpoint = f"https://{endpoint}"
            target = _url_target(endpoint)
            if target is None:
                return [], []
            host, port, scheme = target
            if scheme != "https":
                return [], [f"{label} (s3) is reached over {scheme}, the proxy tunnels https only"]
            return [(host, port)], []
        region = str(source.get("region") or "us-east-1")
        bucket = str(source.get("bucket") or "")
        hosts = [f"s3.{region}.amazonaws.com", "s3.amazonaws.com"]
        if bucket:
            hosts.insert(0, f"{bucket}.s3.{region}.amazonaws.com")
        return [(h, 443) for h in hosts], []
    if kind == "azureblob":
        account = str(source.get("account") or "")
        return ([(f"{account}.blob.core.windows.net", 443)] if account else []), []
    if kind == "gdrive":
        return [(h, 443) for h in _GDRIVE_HOSTS], []
    if kind in ("sharepoint", "onedrive"):
        found = []
        for key, default in (("graph_url", "https://graph.microsoft.com"),
                             ("login_url", "https://login.microsoftonline.com")):
            target = _url_target(source.get(key) or default)
            if target is not None:
                found.append((target[0], target[1]))
        return found, []
    return [], []


def _operator_allow(env: dict[str, str]) -> list[tuple[str, int]]:
    found = []
    for raw in env.get(ALLOW_KEY, "").split(","):
        item = raw.strip()
        if not item:
            continue
        host, _, port = item.rpartition(":")
        if not host or not port.isdigit() or not 0 < int(port) < 65536:
            raise RagNetworkError(f"{ALLOW_KEY}: {item!r} is not host:port")
        found.append((host.lower(), int(port)))
    return found


def catalog_targets(config_dir: Path) -> tuple[list[dict], list[str]]:
    """(the allow list of the source papaia-rag, the sources that cannot pass the proxy)."""
    env = common.parse_env_file(config_dir / ".env")
    pairs: list[tuple[str, int]] = []
    blocked: list[str] = []
    for source in _sources(config_dir):
        hosts, reasons = source_targets(source)
        pairs += hosts
        blocked += reasons
    pairs += _operator_allow(env)
    ports: dict[str, list[int]] = {}
    for host, port in pairs:
        try:
            checked = egress.allowed_host(host)
        except ValueError as exc:
            blocked.append(f"{host}: {exc}")
            continue
        known = ports.setdefault(checked, [])
        if port not in known:
            known.append(port)
    allow = [{"host": h, "ports": sorted(p)} for h, p in sorted(ports.items())]
    return allow, blocked


def egress_source(config_dir: Path) -> dict | None:
    """The source `papaia-rag` of papaia-egress while the profile runs on this host."""
    env = common.parse_env_file(config_dir / ".env")
    if PROFILE not in _host_profiles(env):
        return None
    try:
        allow, _ = catalog_targets(config_dir)
    except RagNetworkError as exc:
        raise egress.EgressError(str(exc)) from exc
    return {
        "name": SOURCE,
        "alias": egress.alias(SOURCE),
        "allow": allow,
        "internal": egress.load_internal_targets(config_dir).get(SOURCE, []),
    }


# ─────────────────────────────────────────────────────────────────────────
# The override
# ─────────────────────────────────────────────────────────────────────────


def _no_proxy(config_dir: Path) -> str:
    names = list(NO_PROXY)
    events = common.parse_env_file(config_dir / RAG_ENV).get("QI_EVENTS_TARGET_URL", "")
    target = _url_target(events)
    if target is not None and target[0] not in names:
        names.append(target[0])
    return ",".join(names)


def _connect_wired(env: dict[str, str]) -> bool:
    return (
        me_connect.CONNECT_PROFILE in _host_profiles(env)
        and env.get("AUTH_PROVIDER", "internal_keycloak") == "internal_keycloak"
        and me_connect.rag_service_registered()
    )


def write_connect_trust(config_dir: Path) -> Path | None:
    """The CA file of the ingester's registry client: the platform CA (the registry's
    server certificate) and the local CA (the identity provider's token endpoint)."""
    parts = []
    for rel in (PLATFORM_CA, LOCAL_CA):
        try:
            parts.append((config_dir / rel).read_text(encoding="utf-8").strip() + "\n")
        except (OSError, UnicodeDecodeError):
            return None
    path = config_dir / TRUST_DIR / "ca.pem"
    common.atomic_write(path, "".join(parts))
    return path


def override(config_dir: Path, *, connect: bool | None = None) -> dict | None:
    """The override for this host; None while the profile does not run here. `connect`
    stands in for the registry condition (_connect_wired) in tests."""
    env = common.parse_env_file(config_dir / ".env")
    host = _host_profiles(env)
    if PROFILE not in host:
        return None
    services: dict = {
        service: {"networks": {NETWORK: {}}}
        for service, profile in PEERS.items()
        if profile in host
    }
    egress_net = egress_network(env)
    proxy = f"http://{egress.alias(SOURCE)}:{egress.PORT}"
    ingester: dict = {
        "networks": {NETWORK: {}, "papaia-rag-extract-net": {}, egress_net: {}},
        "environment": {
            "HTTPS_PROXY": proxy,
            "https_proxy": proxy,
            "NO_PROXY": _no_proxy(config_dir),
            "no_proxy": _no_proxy(config_dir),
        },
    }
    networks: dict = {egress_net: {"name": egress_net, "internal": True}}
    if direct_route(env) or direct_ports.direct_mode(env) is not None:
        ingester["networks"]["papaia-net"] = {}
    if direct_ports.direct_mode(env) is not None:
        services[QDRANT] = {"networks": {NETWORK: {}, "papaia-net": {}}}
    if external_issuer(env):
        # The servers read an external provider's discovery document and signing keys from
        # the outside (OIDC_JWKS_URL is cleared for it): they keep a routed network.
        services[SEARCH] = {"networks": {NETWORK: {}, "papaia-net": {}}}
        ingester["networks"]["papaia-net"] = {}
    from . import model_gateway  # it renders the routes this override reads

    reranker = model_gateway.search_reranker(config_dir)
    if reranker:
        # The search server reranks only through a route its module key holds (ADR 0048
        # decision 21); the render of the gateway has written the routes before this.
        services.setdefault(SEARCH, {})["environment"] = {"RERANK_MODEL": reranker}
    if connect if connect is not None else _connect_wired(env):
        net = connect_network(env)
        networks[net] = {"name": net, "internal": True}
        ingester["networks"][net] = {}
        ingester["volumes"] = [
            f"${{PAPAIA_PKI_DIR}}/core/{INGESTER}:{TLS_DIR}:ro",
            f"${{PAPAIA_CONFIG_DIR}}/{TRUST_DIR.as_posix()}:{TRUST_MOUNT}:ro",
        ]
        ingester["environment"].update({
            "QI_CONNECT_URL": CONNECT_URL,
            "QI_CONNECT_TOKEN_URL": env.get("OIDC_TOKEN_URL", ""),
            "QI_CONNECT_CA_FILE": f"{TRUST_MOUNT}/ca.pem",
            "QI_CONNECT_CLIENT_CERT": f"{TLS_DIR}/client.crt",
            "QI_CONNECT_CLIENT_KEY": f"{TLS_DIR}/client.key",
        })
        services[me_connect.REGISTRY_SERVICE] = {"networks": {net: {}}}
    services[INGESTER] = ingester
    services[egress.SERVICE] = {
        "networks": {
            egress.EGRESS_NETWORK: {},
            egress_net: {"aliases": [egress.alias(SOURCE)]},
        }
    }
    return {"services": services, "networks": networks}


def generate_override(config_dir: Path) -> Path | None:
    """Write or remove the override; returns its path while it exists."""
    path = config_dir / "overrides" / OVERRIDE
    env = common.parse_env_file(config_dir / ".env")
    doc = override(config_dir)
    if doc is None:
        path.unlink(missing_ok=True)
        return None
    if _connect_wired(env):
        if write_connect_trust(config_dir) is None:
            raise RagNetworkError(
                "the ingester's CA file for the connection registry cannot be written: "
                f"{PLATFORM_CA} or {LOCAL_CA} is missing"
            )
        # The client secret exists before the ingester starts; the realm sync, which runs
        # after the containers are up, then sets the same value on the account.
        from . import rag_ingest_account  # it imports realm_sync

        rag_ingest_account.secret(config_dir, create=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(path, common.generated_override_text(doc))
    return path

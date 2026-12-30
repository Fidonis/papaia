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
  link gateway of a distributed installation. No other service joins that network.
- **The workplace.** It calls the catalog addresses of the profile, which are the two TLS
  bridges, and nothing else of it. While `rag` and `work` run on this host, `papaia-work-bff`,
  `qdrant-mcp-tls` and `qdrant-ingest-tls` share an internal network of their own,
  `<project>-papaia-rag-work`; the workplace does not join `papaia-rag-net`.
- **The ingester's way out.** The ingester alone reads remote sources. It gets an internal
  network of its own, `<project>-papaia-rag-egress`, shared with papaia-egress only (alias
  `egress-papaia-rag`), and `HTTPS_PROXY` pointing there. The proxy lets it reach the hosts
  of its catalog (`egress_source`): the source hosts named in `ai/rag/catalog/jobs.yaml`
  plus the operator's `RAG_INGEST_EGRESS_ALLOW` (`host:port` or `host:first-last`). The
  proxy only tunnels (`CONNECT`), and a tunnel carries any TCP protocol: https sources, and
  from qdrant-ingest 1.4.0 also sftp, ftp, smb and imap sources, which the ingester dials
  through the tunnel itself (ADR 0048 decision 23). An ftp server's passive data ports are
  the operator's entry. Internal addresses (a Nextcloud or a file server in the LAN) are
  refused until the operator opens their range for the source `papaia-rag` in
  `security/egress-internal-targets.yaml` (docs/egress.md).
- **Direct route, by the operator's choice.** Plain-http sources cannot pass a tunnel-only
  proxy. With `RAG_INGEST_DIRECT_ROUTE=true` in the root `.env` the ingester also joins
  `papaia-net`, which has a route out; `doctor rag` warns while it does. Without it such a
  source fails its run, and `doctor rag` names it.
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

import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import common, direct_ports, egress, gateway_address, me_connect, rag_images

PROFILE = "rag"
NETWORK = "papaia-rag-net"
SOURCE = "papaia-rag"
INGESTER = "qdrant-ingest"
SEARCH = "qdrant-mcp"
QDRANT = "qdrant"
TIKA = "qdrant-ingest-tika"
EXTRACT_NETWORK = "papaia-rag-extract-net"
# The workplace and what it may dial of the profile: the addresses the catalog names.
WORKPLACE = "papaia-work-bff"
WORKPLACE_PROFILE = "work"
BRIDGES = ("qdrant-mcp-tls", "qdrant-ingest-tls")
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
    "agentgateway": "agentgateway",
    "librechat": "librechat",
    "papaia-manager": "manager",
    "me-web": "me",
    "nginx-proxy-manager": "nginx",
    "link-gateway": "link-gateway",
}

# Names the ingester reaches inside the stack, never through the proxy.
NO_PROXY = (
    "localhost", "127.0.0.1", "::1", "keycloak", "litellm", "model-gateway", "agentgateway",
    "qdrant", "qdrant-mcp",
    "qdrant-ingest-tika", "qdrant-ingest-docling", "connect", "papaia-audit",
)

# Source types that speak no HTTP: the ingester opens their tunnel itself (sftp and ftp
# through rclone's http_proxy, smb through a loopback relay, imap over a tunnelled socket;
# Fidonis/qdrant-ingest docs/operations.md "Behind an egress proxy").
TCP_TYPES = ("sftp", "smb", "ftp", "imap")
_TCP_PORTS = {"sftp": 22, "smb": 445, "ftp": 21}
_IMAP_PORTS = {"tls": 993, "starttls": 143}
_DEFAULT_PORTS = {"https": 443, "http": 80}
# At most this many ports in one operator range (an ftp server's passive ports), like the
# port list of an add-on's egress declaration.
MAX_RANGE = 64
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


def workplace_network(env: dict[str, str]) -> str:
    return f"{project(env)}-{SOURCE}-work"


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
    if kind in TCP_TYPES:
        host = str(source.get("host") or "").strip().lower()
        if not host:
            return [], []
        port = source.get("port")
        if kind == "imap" and port in (None, ""):
            port = _IMAP_PORTS.get(str(source.get("security") or "tls"), 993)
        elif kind == "smb" or port in (None, ""):
            port = _TCP_PORTS[kind]
        try:
            number = int(port)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return [], [f"{label} ({kind}): port {port!r} is not a number"]
        return [(host, number)], []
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
    """`host:port` and `host:first-last` (at most MAX_RANGE ports) of RAG_INGEST_EGRESS_ALLOW."""
    found = []
    for raw in env.get(ALLOW_KEY, "").split(","):
        item = raw.strip()
        if not item:
            continue
        host, _, ports = item.rpartition(":")
        first, sep, last = ports.partition("-")
        if not sep:
            last = first
        if (not host or not first.isdigit() or not last.isdigit()
                or not 0 < int(first) <= int(last) < 65536):
            raise RagNetworkError(f"{ALLOW_KEY}: {item!r} is not host:port or host:first-last")
        if int(last) - int(first) >= MAX_RANGE:
            raise RagNetworkError(
                f"{ALLOW_KEY}: {item!r} spans more than {MAX_RANGE} ports; give the server "
                "a smaller passive port range")
        found += [(host.lower(), p) for p in range(int(first), int(last) + 1)]
    return found


def catalog_targets(config_dir: Path) -> tuple[list[dict], list[str]]:
    """(the allow list of the source papaia-rag, the sources that cannot pass the proxy)."""
    env = common.parse_env_file(config_dir / ".env")
    pairs: list[tuple[str, int]] = []
    blocked: list[str] = []
    ftp_hosts: dict[str, tuple[str, int]] = {}
    for source in _sources(config_dir):
        hosts, reasons = source_targets(source)
        pairs += hosts
        blocked += reasons
        if source.get("type") == "ftp" and hosts:
            label = str(source.get("name") or source.get("label") or "ftp")
            ftp_hosts[hosts[0][0]] = (label, hosts[0][1])
    operator = _operator_allow(env)
    pairs += operator
    for host, (label, control) in sorted(ftp_hosts.items()):
        # Passive mode opens a data connection to a port the server announces; without the
        # server's passive range on the list the listing fails after the login.
        if not any(h == host and port != control for h, port in operator):
            blocked.append(f"{label} (ftp): add the passive data ports of {host} to "
                           f"{ALLOW_KEY} ({host}:first-last)")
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
    for gateway in gateway_address.GATEWAYS:
        if gateway not in gateway_address.running(env):
            services.pop(gateway, None)
        elif gateway in services:
            services[gateway] = {
                "networks": gateway_address.on_networks(gateway, env, {NETWORK: {}})}
    egress_net = egress_network(env)
    proxy = f"http://{egress.alias(SOURCE)}:{egress.PORT}"
    ingester: dict = {
        "networks": {NETWORK: {}, EXTRACT_NETWORK: {}, egress_net: {}},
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

    # The search server reranks only through a route its module key holds (ADR 0048
    # decision 21); the render of the gateway has written the routes before this.
    search_env = {}
    reranker = model_gateway.search_reranker(config_dir)
    if reranker:
        search_env["RERANK_MODEL"] = reranker
    # New personal collections record the model that makes their vectors, not the alias.
    personal = model_gateway.personal_embedding_model(config_dir)
    if personal != rag_images.PERSONAL_EMBEDDING_MODEL:
        search_env["PERSONAL_EMBEDDING_MODEL"] = personal
    if search_env:
        services.setdefault(SEARCH, {})["environment"] = search_env
    if WORKPLACE_PROFILE in host:
        work_net = workplace_network(env)
        networks[work_net] = {"name": work_net, "internal": True}
        services[WORKPLACE] = {"networks": {work_net: {}}}
        for bridge in BRIDGES:
            services[bridge] = {"networks": {NETWORK: {}, work_net: {}}}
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
    # The platform's extraction server also runs for the workplace, on papaia-extract-net;
    # the ingester and the search server reach it on their extraction network.
    services[TIKA] = {"networks": {EXTRACT_NETWORK: {}}}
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
            # A first setup renders before the local CA and the platform PKI exist;
            # `start` renders again once they do, before the ingester runs.
            print(
                "NOTE: rag: the CA file of the ingester for the connection registry follows "
                f"with the next render, once {PLATFORM_CA.as_posix()} and "
                f"{LOCAL_CA.as_posix()} exist ('papaia-ctl start')",
                file=sys.stderr,
            )
        # The client secret exists before the ingester starts; the realm sync, which runs
        # after the containers are up, then sets the same value on the account.
        from . import rag_ingest_account  # it imports realm_sync

        rag_ingest_account.secret(config_dir, create=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(path, common.generated_override_text(doc))
    return path

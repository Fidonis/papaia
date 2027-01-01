"""The connection registry as a source of papaia-egress (docs/egress.md, ADR 0055).

While the profile `connect` runs on this host, the registry is the source `papaia-connect`
of the exit. Its allow list is empty, with one exception: `CONNECT_M365_PERSONS=direct` in
`infra/connect/.env` puts exactly `login.microsoftonline.com:443` on it. That variable is a
switch of the installation that only the core reads: it says that the operator has set the
registry to redeem the tokens of persons at the tenant's token endpoint itself. The registry's
image does not read it and does not get it. The core cannot see the targets in the registry's
database, so this switch is what it reads. The operator can add no other host and open no
internal range for this source: the registry has one outside partner.

The override `overrides/docker-compose.connect-net.override.yml` carries two things:

- **The way to the proxy.** The registry and papaia-egress share an internal network of
  their own, `<project>-papaia-connect-egress` (alias `egress-papaia-connect`), as the RAG
  ingester does (lib/rag_network.py). The proxy is never put on `papaia-connect-net`: Mein
  Bereich and the add-ons that attach the registry would share its allow list.
- **The closed route.** `papaia-connect-net` has a route out only because the registry
  reads the signing keys of the public issuer through the host. The route is closed (the
  network becomes internal, `HTTPS_PROXY` points at the proxy) only where nothing the
  registry needs goes through it:
  - the image reads the keys at an internal address (the variable `JWKS_VARIABLE`, which
    the pinned image does not yet; `image_reads_jwks`), set here to `OIDC_JWKS_URL`;
  - the bundled identity provider runs on this host (`keycloak` joins the network), so
    `AUTH_PROVIDER` is `internal_keycloak`;
  - the installation has a key address (`OIDC_JWKS_URL` is not empty);
  - the master key is held inside the host (`CONNECT_KEY_PROVIDER` is `file`, `pkcs11` or
    unset, or it is `openbao` and the key service of the profile `connect-keyservice` runs on
    this host, so the registry reaches it on a network of its own with no route out; an
    `openbao` the operator runs elsewhere leaves the route open, as does any other value).

  Whether the registry's redeemer uses the proxy, the core cannot know: if it does not,
  redeeming fails closed once the route is closed.

  Otherwise the network stays as it is and the registry gets no proxy settings: a proxy
  that refuses the identity provider would stop every token check.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import common, connect_env, connect_keys, egress

PROFILE = "connect"
SERVICE = "connect"
SOURCE = "papaia-connect"
NETWORK = "papaia-connect-net"
IDENTITY_PROVIDER = "keycloak"
OVERRIDE = "docker-compose.connect-net.override.yml"
CONNECT_ENV = Path("infra") / "connect" / ".env"

GATE_KEY = "CONNECT_M365_PERSONS"
GATE_VALUE = "direct"
TOKEN_HOST = "login.microsoftonline.com"  # noqa: S105 - a host name, not a secret
TOKEN_PORT = 443
# The contract with the registry; named in ADR 0055.
JWKS_VARIABLE = "CONNECT_OIDC_JWKS_URL"
PROVIDER_KEY = "CONNECT_KEY_PROVIDER"
# Key providers that hold the master key inside this host.
LOCAL_KEY_PROVIDERS = ("", "file", "pkcs11")
# The provider that is local only while the core runs the key service itself.
LOCAL_KEY_SERVICE_PROVIDER = "openbao"

# Names the registry reaches inside the stack, never through the proxy: itself, the identity
# provider, the audit ingest, its database and its key service. (The database client does not
# use HTTP.)
NO_PROXY = (
    "localhost", "127.0.0.1", "::1", "keycloak", "papaia-audit", "connect-db",
    "connect-keyservice",
)  # fmt: skip


def project(env: dict[str, str]) -> str:
    return env.get("PAPAIA_PROJECT") or env.get("COMPOSE_PROJECT_NAME") or "papaia"


def egress_network(env: dict[str, str]) -> str:
    return f"{project(env)}-{SOURCE}-egress"


def _host_profiles(env: dict[str, str]) -> set[str]:
    return {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",") if p.strip()}


def _connect_env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(config_dir / CONNECT_ENV)


def m365_direct(config_dir: Path) -> bool:
    """Whether the operator says the registry redeems the tokens of persons at Microsoft."""
    return _connect_env(config_dir).get(GATE_KEY, "") == GATE_VALUE


def image_reads_jwks(repo_root: Path | None = None) -> bool:
    """Whether the pinned registry image reads its signing keys at an address of the
    operator (the list `service-env.json` records what the image reads)."""
    root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
    try:
        listed = json.loads((root / connect_env.ENV_LIST_REL).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    reads = listed.get("reads") if isinstance(listed, dict) else None
    return isinstance(reads, list) and JWKS_VARIABLE in reads


def _key_provider_local(config_dir: Path, env: dict[str, str]) -> bool:
    """Whether the master key is held inside this host: key files or a token in a hardware
    module, or the key service this core runs (lib/connect_keys.py)."""
    # As Compose resolves it for the registry: the root .env wins over its own.
    provider = env.get(PROVIDER_KEY, _connect_env(config_dir).get(PROVIDER_KEY, ""))
    if provider in LOCAL_KEY_PROVIDERS:
        return True
    return provider == LOCAL_KEY_SERVICE_PROVIDER and connect_keys.enabled(config_dir)


def route_closed(config_dir: Path, *, reads_jwks: bool | None = None) -> bool:
    """Whether the registry's network is made internal on this host (see the module text)."""
    env = common.parse_env_file(config_dir / ".env")
    return (
        (image_reads_jwks() if reads_jwks is None else reads_jwks)
        and PROFILE in _host_profiles(env)
        and IDENTITY_PROVIDER in _host_profiles(env)
        and env.get("AUTH_PROVIDER", "internal_keycloak") == "internal_keycloak"
        and bool(env.get("OIDC_JWKS_URL", "").strip())
        and _key_provider_local(config_dir, env)
    )


def egress_source(config_dir: Path) -> dict | None:
    """The source `papaia-connect` of papaia-egress while the profile runs on this host."""
    env = common.parse_env_file(config_dir / ".env")
    if PROFILE not in _host_profiles(env):
        return None
    allow = []
    if m365_direct(config_dir):
        allow = [{"host": egress.allowed_host(TOKEN_HOST), "ports": [TOKEN_PORT]}]
    # No internal range: whatever the operator opened under this name stays unused.
    return {"name": SOURCE, "alias": egress.alias(SOURCE), "allow": allow, "internal": []}


def override(config_dir: Path, *, reads_jwks: bool | None = None) -> dict | None:
    """The override for this host; None while the profile does not run here.
    `reads_jwks` stands in for the image's list (`image_reads_jwks()`) in tests."""
    env = common.parse_env_file(config_dir / ".env")
    if PROFILE not in _host_profiles(env):
        return None
    net = egress_network(env)
    registry: dict = {"networks": {net: {}}}
    services: dict = {
        SERVICE: registry,
        egress.SERVICE: {
            "networks": {
                egress.EGRESS_NETWORK: {},
                net: {"aliases": [egress.alias(SOURCE)]},
            }
        },
    }
    networks: dict = {net: {"name": net, "internal": True}}
    if route_closed(config_dir, reads_jwks=reads_jwks):
        proxy = f"http://{egress.alias(SOURCE)}:{egress.PORT}"
        no_proxy = ",".join(NO_PROXY)
        registry["environment"] = {
            JWKS_VARIABLE: env["OIDC_JWKS_URL"].strip(),
            "HTTPS_PROXY": proxy,
            "https_proxy": proxy,
            "NO_PROXY": no_proxy,
            "no_proxy": no_proxy,
        }
        services[IDENTITY_PROVIDER] = {"networks": {NETWORK: {}}}
        networks[NETWORK] = {"internal": True}
    return {"services": services, "networks": networks}


def generate_override(config_dir: Path) -> Path | None:
    """Write or remove the override; returns its path while it exists."""
    path = config_dir / "overrides" / OVERRIDE
    doc = override(config_dir)
    if doc is None:
        path.unlink(missing_ok=True)
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(path, common.generated_override_text(doc))
    return path

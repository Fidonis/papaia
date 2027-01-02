"""Setup resolution: hostnames, OIDC, reverse proxy, profiles.

The heart of `papaia-ctl setup`: every derive_*/resolve_*/migrate_* pass
takes the env tree plus the operator's SetupArgs and returns the tree with
one concern resolved. All passes honour the sticky-reuse contract -- a
value from a prior run is never clobbered unless the operator explicitly
overrides it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import common, gateway_address, ingress, me_profile, smtp
from .envtree import EnvTree

_HOSTLIKE_NO_FQDN = {"localhost", "127.0.0.1", "host.docker.internal"}
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


class SetupError(Exception):
    """A user-facing, non-traceback-worthy setup failure."""


class NoEdgeDomain(SetupError):
    """The bundled edge needs host names, and the app host names no domain."""


@dataclass
class SetupArgs:
    config_dir: Path
    env_name: str = "papaia"
    host_ip: str | None = None
    app_host: str | None = None
    auth_host: str | None = None
    librechat_host: str | None = None  # public LibreChat URL (DOMAIN_SERVER/DOMAIN_CLIENT)
    localai_host: str | None = None  # public LocalAI URL (LOCALAI_PUBLIC_URL)
    litellm_host: str | None = None  # public LiteLLM proxy URL (LITELLM_PUBLIC_URL)
    # Which gateway serves the consumers: "agentgateway" | "litellm"; None = sticky, on a
    # first setup agentgateway (resolve_model_gateway)
    model_gateway: str | None = None
    # LiteLLM (profile litellm); None = sticky, off on a first setup with agentgateway
    enable_litellm: bool | None = None
    # The operator's word about the forwards of an own reverse proxy (gateway_address)
    gateway_forwards_removed: bool = False
    # A distributed installation, which runs one of the two gateways only
    distributed: bool = False
    manager_host: str | None = None  # public papaia-manager URL (MANAGER_PUBLIC_URL)
    qdrant_host: str | None = None  # public Qdrant URL (QDRANT_PUBLIC_URL)
    npm_admin_host: str | None = None  # public NPM admin URL (NPM_ADMIN_HOST)
    auth_provider: str | None = None  # None = unset/sticky; "internal_keycloak" | "external_oidc"
    oidc_issuer: str | None = None  # explicit external issuer; only used for external_oidc
    external_reverse_proxy: bool | None = None  # None = unset / auto-detect (legacy alias)
    # None = sticky; "internal_nginx" | "external_proxy" | "no_proxy"
    reverse_proxy_provider: str | None = None
    # The chat (profile librechat); None = sticky / no change, on in a first setup's
    # default profiles (resolve_reverse_proxy)
    enable_librechat: bool | None = None
    enable_web_search: bool | None = None  # None = sticky / no change
    enable_local_ai: bool | None = None  # None = sticky / no change
    # LocalAI accelerator image variant (gpu_detect.VARIANTS); None = sticky / no change
    localai_variant: str | None = None
    # Where LocalAI runs: "container" | "native" (Apple Silicon, ADR 0012); None = sticky
    localai_runtime: str | None = None
    enable_manager: bool | None = None  # None = sticky / no change
    enable_rag: bool | None = None  # None = sticky / no change
    # The layout extractor docling-serve of the profile rag (rag-docling); None = sticky.
    enable_rag_docling: bool | None = None
    enable_voice: bool | None = None  # None = sticky / no change
    enable_knowledge_map: bool | None = None  # None = sticky / no change
    enable_memory: bool | None = None  # None = sticky / no change
    enable_sandbox: bool | None = None  # None = sticky / no change
    # None = on for a first setup (fresh_init), sticky / no change afterwards
    enable_me: bool | None = None
    # The account page of an external identity provider (ME_ACCOUNT_URL); None = sticky.
    me_account_url: str | None = None
    enable_connect: bool | None = None  # None = sticky / no change
    # The key service of the registry (profile connect-keyservice, ADR 0062); None = sticky.
    enable_connect_key_service: bool | None = None
    # Voice TTS accelerator image variant ("cpu", "nvidia", "hipblas"); None = sticky
    voice_variant: str | None = None
    # Outbound mail relay (profile smtp). Every field None = sticky / no change.
    enable_smtp: bool | None = None
    smtp_host: str | None = None  # upstream mail server host
    smtp_port: str | None = None
    smtp_security: str | None = None  # "starttls" | "tls" | "none"
    smtp_user: str | None = None
    smtp_no_auth: bool = False  # drop the stored login and password
    smtp_from: str | None = None  # sender address
    # Only accepted when it equals installation_name: one sender name for every mail.
    smtp_from_name: str | None = None
    # Name of the installation (catalog brand, overlay/platform/branding.yaml); the
    # relay's sender name. The caller reads it; the default is the product name.
    installation_name: str = smtp.DEFAULT_FROM_NAME
    smtp_password: str | None = field(default=None, repr=False)  # never printed or stored in env
    # Set by resolve_smtp, written by store_smtp_password once the setup is validated.
    smtp_password_to_store: str | None = field(default=None, repr=False)
    reranker_model: str | None = None  # None = sticky / no change
    allow_direct_port_access: bool = False
    non_interactive: bool = False
    force: bool = False
    # Whether this is a first setup, as envtree.load_setup_tree decides: the
    # config dir holds no configuration to keep. The tree of such a *fresh*
    # config dir comes straight from .env.example, whose
    # PAPAIA_HOST already holds a real-looking illustrative default
    # (http://host.docker.internal) rather than a GENERATE_*-style
    # placeholder -- so it must NOT be treated as a genuine sticky value
    # from a prior papaia-ctl run, or the --app-host requirement below
    # would be silently bypassed on every first run.
    fresh_init: bool = True
    prompt: callable[[str, str], str] | None = None  # injected for testability
    confirm: callable[[str, bool], bool] | None = None
    extra: dict[str, str] = field(default_factory=dict)


def _is_https(url: str) -> bool:
    return url.startswith("https://")


def derive_auth_host_default(app_host: str, keycloak_ext_port: str) -> str:
    """FQDN -> <scheme>://auth.<domain> (no port); IP/localhost/
    host.docker.internal -> https://<host>:<KEYCLOAK_EXT_PORT>.

    Local hostnames always get https:// because Keycloak now terminates TLS
    natively and the locally-generated CA cert covers these SANs. For FQDNs the
    scheme is preserved from app_host -- the operator already has a real cert."""
    parts = urlsplit(app_host)
    hostname = parts.hostname or ""
    scheme = parts.scheme or "http"
    is_fqdn = hostname not in _HOSTLIKE_NO_FQDN and not _IPV4_RE.match(hostname) and "." in hostname
    if is_fqdn:
        return f"{scheme}://auth.{hostname}"
    return f"https://{hostname}:{keycloak_ext_port}"


def _is_local_host(hostname: str) -> bool:
    """A host derive_auth_host_default treats as local: no FQDN, so https and a port."""
    return (
        hostname in _HOSTLIKE_NO_FQDN or bool(_IPV4_RE.match(hostname)) or "." not in hostname
    )


def sticky_auth_host(
    stored: str, *, prior_provider: str, stored_app_host: str, keycloak_ext_port: str
) -> str:
    """The stored AUTH_HOST if the operator chose it, else "" (derive it again).

    Only Keycloak's own setup writes a value worth keeping: after external_oidc the
    stored one never served this installation's Keycloak. That also drops a value
    chosen before a switch to external_oidc and back, which an explicit provider
    switch accepts.

    A value that is just the stored app host's derivation was never chosen either: it
    follows a changed app host instead of pinning the old one. That covers an
    --auth-host equal to the derivation as well: the two look the same. Local hosts
    are compared without the scheme, since older releases derived them as http; the
    old KEYCLOAK_EXT_PORT is gone by now, so a local value with another port counts as
    chosen. An FQDN keeps the app host's scheme in the derivation, so it is compared
    with it."""
    if prior_provider != "internal_keycloak" or not stored or common.is_placeholder(stored):
        return ""
    if stored_app_host:
        old_derived = urlsplit(derive_auth_host_default(stored_app_host, keycloak_ext_port))
        value = urlsplit(stored)
        same_host = value.netloc.lower() == old_derived.netloc.lower()
        if same_host and (
            _is_local_host(old_derived.hostname or "") or value.scheme == old_derived.scheme
        ):
            return ""
    return stored


# The host name the bundled Keycloak shares with the plain-http ports of a local
# installation with direct ports; see browser_host.
_DOCKER_HOST = "host.docker.internal"


def browser_host(app_host: str) -> str:
    """The app host as a browser on this machine reaches a plain-http port of it.

    host.docker.internal over plain HTTP becomes localhost. It is also the host name
    of the bundled Keycloak, which is served there over https, and HSTS covers a host
    name on every port: once a browser has learned it (Keycloak's admin console sends
    it), a plain-http interface on the same name no longer loads. Only interfaces that
    browsers alone reach take this host; containers reach them over the stack network.
    Everything else stays as it is."""
    parts = urlsplit(app_host)
    if parts.scheme == "http" and parts.hostname == _DOCKER_HOST:
        return app_host.replace(_DOCKER_HOST, "localhost", 1)
    return app_host


def earlier_port_address(stored: str, derive, port: str, *app_hosts: str) -> bool:
    """True when a stored address is only what an earlier release derived for one of
    these app hosts (the app host with the port) and the derivation is another one
    now (browser_host): no choice of the operator's, so it follows the derivation. An
    operator who typed exactly that address looks the same and follows as well."""
    value = (stored or "").rstrip("/")
    return any(
        value == f"{host.rstrip('/')}:{port}" and derive(host, port) != value
        for host in dict.fromkeys(app_hosts)
        if host
    )


def derive_librechat_url_default(app_host: str, librechat_port: str) -> str:
    """Default browser-facing LibreChat URL (DOMAIN_SERVER/DOMAIN_CLIENT):
    the public host plus the external LibreChat port.

    host.docker.internal over plain HTTP is rewritten to localhost, because
    LibreChat marks its OIDC session cookie Secure for any host other than
    localhost/127.0.0.1/::1 -- served over plain HTTP the browser then drops
    that cookie and OIDC login fails. Everything else keeps app_host as-is (the
    OIDC issuer still uses app_host so the container reaches the bundled
    Keycloak for discovery)."""
    return f"{browser_host(app_host)}:{librechat_port}"


def derive_litellm_url_default(app_host: str, litellm_port: str) -> str:
    """Default browser-facing LiteLLM proxy URL: the browser host plus the external
    LiteLLM port (its admin UI and sign-in; services call it over the stack network)."""
    return f"{browser_host(app_host)}:{litellm_port}"


def derive_localai_url_default(app_host: str, localai_port: str) -> str:
    """Default LocalAI URL: the public host plus the external LocalAI port.

    Not the browser host: LocalAI builds every link it returns from this address
    (LOCALAI_BASE_URL), the links of generated files as well, which a container may
    fetch; localhost would point that container at itself. While it shares the host
    name of the bundled Keycloak over plain http, the realm sends no HSTS
    (render_core._auth_host_shares_a_plain_http_hostname)."""
    return f"{app_host}:{localai_port}"


def derive_manager_url_default(app_host: str, manager_port: str) -> str:
    """Default browser-facing papaia-manager URL: the browser host plus the external
    manager port."""
    return f"{browser_host(app_host)}:{manager_port}"


def derive_qdrant_url_default(app_host: str, qdrant_port: str) -> str:
    """Default browser-facing Qdrant URL: the browser host plus the external Qdrant port.

    The dashboard authenticates with the api-key per request; services reach Qdrant over
    the stack network."""
    return f"{browser_host(app_host)}:{qdrant_port}"


def derive_npm_admin_host_default(app_host: str, npm_admin_ext_port: str) -> str:
    """Default browser-facing NPM admin URL.

    Mirrors derive_librechat_url_default: plain-HTTP host.docker.internal is
    rewritten to localhost so the oauth2-proxy CSRF cookie is scoped to the
    same origin the browser uses. Without this, the callback from Keycloak
    (which uses the redirect_url hostname) doesn't match the origin that set
    the CSRF cookie, and browsers refuse to send it."""
    return f"{browser_host(app_host)}:{npm_admin_ext_port}"


# The core interfaces whose default moves onto the edge (E-35, BE-06): the bundled proxy
# serves each one under `<label>.<domain>`; none of them publishes a host port any more.
EDGE_LABELS = ("auth", "chat", "manager", "litellm", "localai", "qdrant", "npm", "oauth2")


def _effective_proxy_provider(root: dict[str, str], args: SetupArgs) -> str:
    """The provider resolve_reverse_proxy will settle on, known before it runs (the
    host names come first). Same order: flag, legacy flag, stored, the profile of an
    older installation, then the app host's scheme."""
    if args.reverse_proxy_provider:
        return args.reverse_proxy_provider
    if args.external_reverse_proxy is not None:
        return "external_proxy" if args.external_reverse_proxy else "internal_nginx"
    # Like resolve_reverse_proxy, the stored value counts on a fresh run too: there it is
    # the shipped default (internal_nginx), which that function settles on as well.
    stored = root.get("REVERSE_PROXY_PROVIDER", "")
    if stored:
        return stored
    if "nginx" in root.get("COMPOSE_PROFILES", "").split(","):
        return "internal_nginx"
    return "external_proxy" if _is_https(root.get("PAPAIA_HOST", "")) else "internal_nginx"


def local_edge(
    app_host: str,
    project: str,
    root: dict[str, str],
    *,
    provider: str | None,
    allow_direct: bool,
) -> ingress.HostScheme | None:
    """The edge scheme when it applies: the bundled proxy without direct port access.
    A local app host gets `.localhost` names (E-35), a server domain (or INGRESS_DOMAIN)
    `<label>.<domain>`. None for an external proxy, no proxy and direct port access:
    there the earlier derivation stays. SetupError for an unusable edge port or project
    name, and for an app host without a domain (a LAN address or a bare host name): no
    service publishes a port of its own, so its interfaces need host names."""
    if allow_direct or (provider or "internal_nginx") != "internal_nginx":
        return None
    hostname = (urlsplit(app_host).hostname or "").lower()
    if not hostname:
        return None
    view = {
        **root,
        "PAPAIA_HOST": app_host,
        "REVERSE_PROXY_PROVIDER": "internal_nginx",
        "COMPOSE_PROJECT_NAME": project,
    }
    try:
        scheme = ingress.host_scheme(view)
    except ingress.IngressError as exc:
        raise SetupError(str(exc)) from exc
    if scheme.domain is None:
        raise NoEdgeDomain(
            f"PAPAIA_HOST={app_host} names no domain, and only the edge proxy publishes"
            f" ports: set {ingress.DOMAIN_KEY} in the root .env to a domain whose names"
            " resolve to this host, or choose --reverse-proxy-provider=no_proxy or"
            " --allow-direct-port-access for direct ports"
        )
    return scheme


def edge_url_default(
    label: str,
    app_host: str,
    project: str,
    root: dict[str, str],
    *,
    provider: str | None,
    allow_direct: bool,
) -> str | None:
    """The default URL of a core interface on the local edge,
    `https://<label>.<env>.papaia.localhost` with the edge port, or None."""
    edge = local_edge(app_host, project, root, provider=provider, allow_direct=allow_direct)
    return edge.url(label) if edge else None


def is_edge_derivation(value: str, label: str) -> bool:
    """A stored value that is only an earlier edge derivation (any env, any port), so
    a run follows a changed edge port instead of keeping the old one."""
    suffix = re.escape(ingress.LOCAL_SUFFIX)
    pattern = rf"https://{label}\.(?:[a-z0-9-]+\.)?{suffix}(?::\d{{1,5}})?"
    return bool(re.fullmatch(pattern, value or ""))


def _edge_default(
    edge: ingress.HostScheme | None, label: str, stored: str, legacy: tuple[str, ...] = ()
) -> str | None:
    """The edge derivation for `label` when `stored` is no choice of the operator's:
    empty, a placeholder, an earlier edge derivation, or the port address an earlier
    release derived (`legacy`): that port is no longer published. Any other stored
    address is kept."""
    if edge is None:
        return None
    if (
        not stored
        or common.is_placeholder(stored)
        or is_edge_derivation(stored, label)
        or stored.rstrip("/") in legacy
    ):
        return edge.url(label)
    return None


def _legacy(derive, port: str, *hosts: str) -> tuple[str, ...]:
    """The port addresses earlier releases derived for these app hosts."""
    return tuple(derive(h, port) for h in dict.fromkeys(hosts) if h)


def _legacy_before_browser_host(derive, port: str, *hosts: str) -> tuple[str, ...]:
    """_legacy for an interface that moved to browser_host: also the app host with the
    port, which releases before it derived."""
    raw = tuple(f"{h.rstrip('/')}:{port}" for h in dict.fromkeys(hosts) if h)
    return tuple(dict.fromkeys((*_legacy(derive, port, *hosts), *raw)))


def _external_proxy_url(root: dict[str, str], label: str, *app_hosts: str) -> list[str]:
    """`<label>.<domain>` under an external proxy for each of these app hosts (the
    CORE-021 host scheme, no port of its own): what `papaia-ctl proxy list` names. An app
    host without a domain gives nothing."""
    urls = []
    for host in dict.fromkeys(h for h in app_hosts if h):
        view = {**root, "PAPAIA_HOST": host, "REVERSE_PROXY_PROVIDER": "external_proxy"}
        try:
            scheme = ingress.host_scheme(view)
        except ingress.IngressError as exc:
            raise SetupError(str(exc)) from exc
        if scheme.domain is not None:
            urls.append(scheme.url(label))
    return urls


def _oauth2_public_url(
    root: dict[str, str],
    args: SetupArgs,
    edge: ingress.HostScheme | None,
    app_host: str,
    sticky_app_host: str,
) -> str:
    """OAUTH2_PROXY_PUBLIC_URL, the browser-facing base of oauth2-proxy's callback
    (src/infra/oauth2-proxy/docker-compose.yml: --redirect-url).

    A value the operator chose is kept in every mode. A derived one follows the mode:
    `oauth2.<domain>` on the edge and behind an external proxy (no port of its own, since
    oauth2-proxy publishes none there), the app host with OAUTH2_PROXY_EXT_PORT only with
    direct port access. Derived means empty, a placeholder, an edge derivation or one of
    the addresses an earlier run derived for this or the previous app host."""
    port = root.get("OAUTH2_PROXY_EXT_PORT", "4180")
    hosts = (app_host, sticky_app_host)
    legacy = _legacy(lambda h, p: f"{h.rstrip('/')}:{p}", port, *hosts)
    stored = "" if args.fresh_init else root.get("OAUTH2_PROXY_PUBLIC_URL", "")
    if edge is not None:
        return _edge_default(edge, "oauth2", stored, legacy) or stored
    external = _external_proxy_url(root, "oauth2", *hosts)
    derived = (
        not stored
        or common.is_placeholder(stored)
        or is_edge_derivation(stored, "oauth2")
        or stored.rstrip("/") in (*legacy, *external)
    )
    if not derived:
        return stored
    provider = _effective_proxy_provider(root, args)
    if args.allow_direct_port_access or provider == "no_proxy":
        return legacy[0] if legacy else ""
    current = _external_proxy_url(root, "oauth2", app_host)
    if current:
        return current[0]
    raise SetupError(
        f"PAPAIA_HOST={app_host} names no domain for the forward-auth proxy behind the"
        f" external proxy: set {ingress.DOMAIN_KEY} in the root .env, or set"
        " OAUTH2_PROXY_PUBLIC_URL there to the URL your proxy serves oauth2-proxy:4180 at"
    )


def _resolve_external_oidc_issuer(args: SetupArgs) -> str:
    """Resolve the real external issuer URL on a first-time transition into
    external_oidc. Never falls back to the bundled-Keycloak-shaped seed
    default -- that value is real-looking, not a GENERATE_* placeholder, so
    silently keeping it would misconfigure the stack against a customer's
    real IdP without any signal that something is wrong."""
    issuer = args.oidc_issuer
    if issuer:
        return issuer
    if not args.non_interactive and args.prompt is not None:
        issuer = args.prompt("External OIDC issuer URL (OIDC_ISSUER)", "")
        if issuer:
            return issuer
    raise SetupError(
        "--oidc-issuer is required when selecting external_oidc for the first "
        "time: no real issuer URL was provided and there is no interactive "
        "terminal to prompt in."
    )


COOKIE_DOMAIN_KEY = "PAPAIA_COOKIE_DOMAIN"
# The modules a person moves between: each sets the frame cookies pk_ui (language,
# appearance, etag of prefs) and pk_sidebar for this domain (papaia-kit shell.md section 7).
_COOKIE_HOSTS = ("MANAGER_PUBLIC_URL", "ME_PUBLIC_URL", "WORK_PUBLIC_URL")
_COOKIE_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# Parents under which unrelated parties register names. A browser drops a cookie whose
# domain is on its public suffix list, also for the host that sets it, so a change of the
# language would be lost everywhere. The core ships no copy of that list: these are the
# second-level registries of country domains (`co.uk`, `or.at`) and common dynamic DNS
# zones. A shared zone that is missing here costs the same, never more: no secret is in
# the cookies.
_REGISTRY_LABELS = frozenset(
    "ac co com edu gob gouv gov govt gv mil ne net nom or org sch".split()
)
_SHARED_ZONES = frozenset(
    "ddns.net dedyn.io duckdns.org dyndns.org myfritz.net nip.io no-ip.org sslip.io "
    "synology.me traefik.me".split()
)


def _registry_suffix(domain: str) -> bool:
    """Whether names directly below `domain` belong to unrelated parties."""
    labels = domain.split(".")
    return domain in _SHARED_ZONES or (
        len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _REGISTRY_LABELS
    )


def _apps_share_the_site(root: dict[str, str]) -> bool:
    """Whether Studio's app host is `apps.<domain>` on the platform's own site. Host values
    the edge refuses count as such: no cookie domain until they are corrected."""
    try:
        return ingress.host_scheme(root).single_site
    except ingress.IngressError:
        return True


def cookie_domain(root: dict[str, str]) -> str:
    """PAPAIA_COOKIE_DOMAIN: the common parent domain of the person-facing modules, so a
    change of language, appearance or sidebar in one of them reaches the others at their
    next page (Fidonis/papaia#716). Always derived, never asked.

    Empty, and every module keeps a cookie for its own host, when fewer than two different
    host names serve the modules, when their parents differ, when the parent is a single
    label (`localhost`, a top-level domain), an address or a registry suffix
    (`_registry_suffix`), or when Studio's app hosts would receive the cookies: the parent
    is the app domain (INGRESS_APP_DOMAIN) or lies inside it, or the apps share the
    platform's site (INGRESS_APP_SINGLE_SITE without an app domain, `apps.<domain>`), where
    every platform cookie stays host-only (lib/edge_guard.py). The cookies carry no person
    and no secret."""
    hosts = set()
    for key in _COOKIE_HOSTS:
        value = root.get(key, "")
        if not value or common.is_placeholder(value):
            continue
        hosts.add((urlsplit(value).hostname or "").lower())
    parents = {host.partition(".")[2] for host in hosts}
    if len(hosts) < 2 or len(parents) != 1:
        return ""
    (parent,) = parents
    labels = parent.split(".")
    if len(labels) < 2 or not all(_COOKIE_LABEL.fullmatch(label) for label in labels):
        return ""
    if labels[-1].isdigit() or _registry_suffix(parent):
        return ""
    app_domain = root.get(ingress.APP_DOMAIN_KEY, "").strip().lower().rstrip(".")
    if app_domain and (parent == app_domain or parent.endswith("." + app_domain)):
        return ""
    if _apps_share_the_site(root):
        return ""
    return parent


def _me_public_url(
    root: dict[str, str],
    args: SetupArgs,
    edge: ingress.HostScheme | None,
    app_host: str,
    sticky_app_host: str,
) -> str:
    """ME_PUBLIC_URL, the browser-facing address of me-web (src/infra/me/docker-compose.yml).

    me-web publishes no port of its own, also not with direct port access (architecture
    A-02), so the only derivation is a host name: `me.<domain>` on the edge and behind an
    external proxy. A value the operator chose is kept; without a proxy nothing is derived
    and the stored value (empty by default) stays."""
    stored = "" if args.fresh_init else root.get("ME_PUBLIC_URL", "")
    if common.is_placeholder(stored):
        stored = ""
    if edge is not None:
        return _edge_default(edge, "me", stored) or stored
    if args.allow_direct_port_access or _effective_proxy_provider(root, args) == "no_proxy":
        return stored
    external = _external_proxy_url(root, "me", app_host, sticky_app_host)
    derived = not stored or is_edge_derivation(stored, "me") or stored.rstrip("/") in external
    current = _external_proxy_url(root, "me", app_host)
    return current[0] if derived and current else stored


def _work_public_url(
    root: dict[str, str],
    args: SetupArgs,
    edge: ingress.HostScheme | None,
    app_host: str,
    sticky_app_host: str,
) -> str:
    """WORK_PUBLIC_URL, the browser-facing address of the workplace (work-web,
    src/infra/work/docker-compose.yml). Like Mein Bereich's address: work-web publishes no
    port, so the only derivation is the host name `work.<domain>` on the edge and behind an
    external proxy; a value the operator chose is kept."""
    stored = "" if args.fresh_init else root.get("WORK_PUBLIC_URL", "")
    if common.is_placeholder(stored):
        stored = ""
    if edge is not None:
        return _edge_default(edge, "work", stored) or stored
    if args.allow_direct_port_access or _effective_proxy_provider(root, args) == "no_proxy":
        return stored
    external = _external_proxy_url(root, "work", app_host, sticky_app_host)
    derived = not stored or is_edge_derivation(stored, "work") or stored.rstrip("/") in external
    current = _external_proxy_url(root, "work", app_host)
    return current[0] if derived and current else stored


def _agentgateway_public_url(
    root: dict[str, str],
    args: SetupArgs,
    edge: ingress.HostScheme | None,
    app_host: str,
    sticky_app_host: str,
) -> str:
    """AGENTGATEWAY_PUBLIC_URL, the browser-facing address of agentgateway's administration
    UI (profile agentgateway): `agentgateway.<domain>` on the edge and behind an external
    proxy, the browser host with AGENTGATEWAY_EXT_PORT with direct port access. A value the
    operator chose is kept."""
    port = root.get("AGENTGATEWAY_EXT_PORT", "8201")
    hosts = (app_host, sticky_app_host)
    direct = _legacy(lambda h, p: f"{browser_host(h)}:{p}", port, *hosts)
    stored = "" if args.fresh_init else root.get("AGENTGATEWAY_PUBLIC_URL", "")
    if common.is_placeholder(stored):
        stored = ""
    if edge is not None:
        return _edge_default(edge, "agentgateway", stored, direct) or stored
    external = _external_proxy_url(root, "agentgateway", *hosts)
    derived = (
        not stored
        or is_edge_derivation(stored, "agentgateway")
        or stored.rstrip("/") in (*direct, *external)
    )
    if not derived:
        return stored
    if args.allow_direct_port_access or _effective_proxy_provider(root, args) == "no_proxy":
        return f"{browser_host(app_host)}:{port}"
    current = _external_proxy_url(root, "agentgateway", app_host)
    return current[0] if current else stored


def resolve_hostnames(tree: EnvTree, args: SetupArgs) -> EnvTree:
    root = tree.setdefault("", {})
    keycloak = tree.setdefault("infra/keycloak", {})
    librechat = tree.setdefault("ai/librechat", {})
    litellm = tree.setdefault("ai/litellm", {})
    localai = tree.setdefault("ai/localai", {})

    prior_auth_provider = root.get("AUTH_PROVIDER", "internal_keycloak")
    auth_provider = args.auth_provider or prior_auth_provider

    if auth_provider == "external_oidc" and prior_auth_provider == "external_oidc":
        # Already sticky from a prior run -- advanced user manages their own
        # IdP config by hand. Never clobber it, regardless of what
        # args.auth_provider says this run (re-passing the same value is a
        # no-op; nothing to prompt for). The cookie domain is none of it: it follows the
        # stored addresses, also for an installation from before the key existed.
        root[COOKIE_DOMAIN_KEY] = cookie_domain(root)
        return tree

    root["AUTH_PROVIDER"] = auth_provider

    # --- PAPAIA_HOST (provider-independent) ---
    sticky_app_host = "" if args.fresh_init else root.get("PAPAIA_HOST", "")
    if sticky_app_host and common.is_placeholder(sticky_app_host):
        sticky_app_host = ""
    app_host = args.app_host or sticky_app_host
    if not args.app_host:
        if not args.non_interactive and args.prompt is not None:
            app_host = args.prompt(
                "Public URL of this server (PAPAIA_HOST)",
                sticky_app_host or "http://host.docker.internal",
            )
        elif not sticky_app_host:
            raise SetupError(
                "--app-host is required: no prior PAPAIA_HOST value to reuse and "
                "no interactive terminal to prompt in."
            )
    root["PAPAIA_HOST"] = app_host

    # --- Local edge scheme (E-35): `<label>.<env>.papaia.localhost` with the edge port ---
    edge = local_edge(
        app_host,
        root.get("COMPOSE_PROJECT_NAME", ""),
        root,
        provider=_effective_proxy_provider(root, args),
        allow_direct=args.allow_direct_port_access,
    )

    # --- LITELLM_PUBLIC_URL (provider-independent) ---
    # Resolved before the auth-provider branch so both branches can reference
    # litellm_url for their OIDC redirect / logout URIs without duplication.
    litellm_port = root.get("LITELLM_EXT_PORT", "8200")
    derived_litellm = derive_litellm_url_default(app_host, litellm_port)
    sticky_litellm = "" if args.fresh_init else root.get("LITELLM_PUBLIC_URL", "")
    if sticky_litellm and common.is_placeholder(sticky_litellm):
        sticky_litellm = ""
    if earlier_port_address(
        sticky_litellm, derive_litellm_url_default, litellm_port, app_host, sticky_app_host
    ):
        sticky_litellm = ""
    edge_litellm = _edge_default(
        edge,
        "litellm",
        sticky_litellm,
        _legacy_before_browser_host(
            derive_litellm_url_default, litellm_port, app_host, sticky_app_host
        ),
    )
    if edge_litellm:
        derived_litellm, sticky_litellm = edge_litellm, ""
    litellm_url = args.litellm_host or sticky_litellm or derived_litellm
    if not args.litellm_host and not args.non_interactive and args.prompt is not None:
        litellm_url = args.prompt(
            "Public URL of LiteLLM Proxy (LITELLM_PUBLIC_URL)",
            sticky_litellm or derived_litellm,
        )
    root["LITELLM_PUBLIC_URL"] = litellm_url

    if auth_provider == "external_oidc":
        # First-time transition (fresh init, or switching this run). The
        # seed/prior OIDC_ISSUER is bundled-Keycloak-shaped -- never kept
        # silently. AUTH_HOST / KC_HOSTNAME / KC_* split endpoints are
        # Keycloak-specific; they are left untouched since the bundled
        # Keycloak isn't started for this provider.
        root["OIDC_ISSUER"] = _resolve_external_oidc_issuer(args)
        librechat["OPENID_ISSUER"] = root["OIDC_ISSUER"]

        # Derive LiteLLM OIDC endpoints from the external issuer. The path
        # suffix (/protocol/openid-connect/*) follows RFC 8414 and matches
        # Keycloak and most other providers; operators using a non-standard path
        # layout can adjust these values manually after setup.
        issuer = root["OIDC_ISSUER"]
        litellm["GENERIC_AUTHORIZATION_ENDPOINT"] = (
            f"{issuer}/protocol/openid-connect/auth"
        )
        litellm["GENERIC_TOKEN_ENDPOINT"] = (
            f"{issuer}/protocol/openid-connect/token"
        )
        litellm["GENERIC_USERINFO_ENDPOINT"] = (
            f"{issuer}/protocol/openid-connect/userinfo"
        )
        litellm["GENERIC_REDIRECT_URI"] = f"{litellm_url}/sso/callback"
        litellm["PROXY_LOGOUT_URL"] = (
            f"{issuer}/protocol/openid-connect/logout"
            f"?client_id=litellm&post_logout_redirect_uri={litellm_url}/sso/key/generate"
        )
    else:
        # --- AUTH_HOST + KC_HOSTNAME ---
        keycloak_port = root.get("KEYCLOAK_EXT_PORT", "8110")
        derived_auth_host = derive_auth_host_default(app_host, keycloak_port)
        # A prior run's AUTH_HOST wins over the derived default, like LITELLM_PUBLIC_URL:
        # an upgrade re-runs setup non-interactively without --auth-host, and
        # re-deriving here moved KC_HOSTNAME and the issuer of every client.
        # `papaia-ctl defaults` applies the same rules to the interactive prompt.
        stored_auth_host = "" if args.fresh_init else root.get("AUTH_HOST", "")
        sticky_auth = sticky_auth_host(
            stored_auth_host,
            prior_provider=prior_auth_provider,
            stored_app_host=sticky_app_host,
            keycloak_ext_port=keycloak_port,
        )
        edge_auth = _edge_default(
            edge,
            "auth",
            stored_auth_host,
            _legacy(derive_auth_host_default, keycloak_port, app_host, sticky_app_host),
        )
        if edge_auth:
            derived_auth_host, sticky_auth = edge_auth, ""
        auth_host = args.auth_host or sticky_auth or derived_auth_host
        if not args.auth_host and not args.non_interactive and args.prompt is not None:
            auth_host = args.prompt(
                "Public Keycloak URL (AUTH_HOST)", sticky_auth or derived_auth_host
            )
        root["AUTH_HOST"] = auth_host
        keycloak["KC_HOSTNAME"] = auth_host

        # --- OIDC issuer + split endpoints ---
        root["OIDC_ISSUER"] = f"{auth_host}/realms/papaia"
        root["OIDC_AUTH_URL"] = f"{auth_host}/realms/papaia/protocol/openid-connect/auth"
        root["OIDC_TOKEN_URL"] = (
            "https://keycloak:8443/realms/papaia/protocol/openid-connect/token"
        )
        root["OIDC_JWKS_URL"] = (
            "https://keycloak:8443/realms/papaia/protocol/openid-connect/certs"
        )

        # --- LibreChat ---
        # OPENID_ISSUER is provider-specific (bundled-Keycloak issuer here); the
        # browser-facing DOMAIN_SERVER/DOMAIN_CLIENT are resolved below, outside
        # this branch, since LibreChat is served for either auth provider.
        librechat["OPENID_ISSUER"] = root["OIDC_ISSUER"]
        # TRUST_PROXY is intentionally left untouched: it's a static value (1)
        # correct for every topology this repo supports.

        # --- LiteLLM ---
        litellm["GENERIC_AUTHORIZATION_ENDPOINT"] = root["OIDC_AUTH_URL"]
        litellm["GENERIC_TOKEN_ENDPOINT"] = root["OIDC_TOKEN_URL"]
        litellm["GENERIC_USERINFO_ENDPOINT"] = (
            "https://keycloak:8443/realms/papaia/protocol/openid-connect/userinfo"
        )
        litellm["GENERIC_REDIRECT_URI"] = f"{litellm_url}/sso/callback"
        litellm["PROXY_LOGOUT_URL"] = (
            f"{auth_host}/realms/papaia/protocol/openid-connect/logout"
            f"?client_id=litellm&post_logout_redirect_uri={litellm_url}/sso/key/generate"
        )

    # --- LibreChat browser URL (DOMAIN_SERVER/DOMAIN_CLIENT) ---
    # Provider-independent: LibreChat is served regardless of the IdP, so its
    # public URL is resolved for both internal_keycloak and external_oidc.
    # --librechat-host wins, else a prior run's sticky value, else the derived
    # default -- same arg/sticky/prompt shape as PAPAIA_HOST, including the
    # fresh_init guard (the seed default http://host.docker.internal:8000 is a
    # real-looking illustrative value, not a GENERATE_* placeholder, so it must
    # not be reused as sticky).
    librechat_port = root.get("LIBRECHAT_EXT_PORT", "8000")
    derived_librechat = derive_librechat_url_default(app_host, librechat_port)
    sticky_librechat = "" if args.fresh_init else librechat.get("DOMAIN_SERVER", "")
    if sticky_librechat and common.is_placeholder(sticky_librechat):
        sticky_librechat = ""
    edge_chat = _edge_default(
        edge,
        "chat",
        sticky_librechat,
        _legacy(derive_librechat_url_default, librechat_port, app_host, sticky_app_host),
    )
    if edge_chat:
        derived_librechat, sticky_librechat = edge_chat, ""
    librechat_url = args.librechat_host or sticky_librechat or derived_librechat
    if not args.librechat_host and not args.non_interactive and args.prompt is not None:
        librechat_url = args.prompt(
            "Public URL of LibreChat (DOMAIN_SERVER)",
            sticky_librechat or derived_librechat,
        )
    librechat["DOMAIN_SERVER"] = librechat_url
    librechat["DOMAIN_CLIENT"] = librechat_url

    # --- LocalAI public URL + native OIDC config ---
    # LOCALAI_PUBLIC_URL is exposed in the root .env (docker compose ${VAR}
    # expansion in localai/docker-compose.yml). Per-service OIDC vars go into
    # the ai/localai env node, which is written to $PAPAIA_CONFIG_DIR/ai/localai/.env.
    # NOTE: LOCALAI_BASE_URL is intentionally NOT written to ai/localai/.env —
    # docker-compose.yml injects it via `environment: LOCALAI_BASE_URL: ${LOCALAI_PUBLIC_URL}`
    # (environment: wins over env_file:), so a per-service copy would be dead code
    # that misleads operators into editing the wrong file.
    localai_port = root.get("LOCALAI_EXT_PORT", "8080")
    derived_localai = derive_localai_url_default(app_host, localai_port)
    sticky_localai = "" if args.fresh_init else root.get("LOCALAI_PUBLIC_URL", "")
    if sticky_localai and common.is_placeholder(sticky_localai):
        sticky_localai = ""
    edge_localai = _edge_default(
        edge,
        "localai",
        sticky_localai,
        _legacy(derive_localai_url_default, localai_port, app_host, sticky_app_host),
    )
    if edge_localai:
        derived_localai, sticky_localai = edge_localai, ""
    localai_url = args.localai_host or sticky_localai or derived_localai
    if not args.localai_host and not args.non_interactive and args.prompt is not None:
        localai_url = args.prompt(
            "Public URL of LocalAI (LOCALAI_PUBLIC_URL)",
            sticky_localai or derived_localai,
        )
    root["LOCALAI_PUBLIC_URL"] = localai_url
    localai["LOCALAI_OIDC_ISSUER"] = root["OIDC_ISSUER"]
    localai["LOCALAI_OIDC_CLIENT_ID"] = "localai"

    # --- papaia-manager public URL ---
    # MANAGER_PUBLIC_URL is exposed in the root .env (consumed by docker compose
    # ${VAR} expansion in manager/docker-compose.yml). Always derived and stored
    # so the sticky value survives profile changes.
    manager_port = root.get("MANAGER_EXT_PORT", "8120")
    derived_manager = derive_manager_url_default(app_host, manager_port)
    sticky_manager = "" if args.fresh_init else root.get("MANAGER_PUBLIC_URL", "")
    if sticky_manager and common.is_placeholder(sticky_manager):
        sticky_manager = ""
    if earlier_port_address(
        sticky_manager, derive_manager_url_default, manager_port, app_host, sticky_app_host
    ):
        sticky_manager = ""
    edge_manager = _edge_default(
        edge,
        "manager",
        sticky_manager,
        _legacy_before_browser_host(
            derive_manager_url_default, manager_port, app_host, sticky_app_host
        ),
    )
    if edge_manager:
        derived_manager, sticky_manager = edge_manager, ""
    manager_url = args.manager_host or sticky_manager or derived_manager
    if not args.manager_host and not args.non_interactive and args.prompt is not None:
        manager_url = args.prompt(
            "Public URL of papaia-manager (MANAGER_PUBLIC_URL)",
            sticky_manager or derived_manager,
        )
    root["MANAGER_PUBLIC_URL"] = manager_url

    # --- Mein Bereich public URL (host name only, see _me_public_url) ---
    root["ME_PUBLIC_URL"] = _me_public_url(root, args, edge, app_host, sticky_app_host)

    # --- Workplace public URL (host name only, see _work_public_url) ---
    root["WORK_PUBLIC_URL"] = _work_public_url(root, args, edge, app_host, sticky_app_host)

    # --- agentgateway's administration UI (see _agentgateway_public_url) ---
    root["AGENTGATEWAY_PUBLIC_URL"] = _agentgateway_public_url(
        root, args, edge, app_host, sticky_app_host
    )

    # --- Domain of the frame cookies pk_ui and pk_sidebar (see cookie_domain) ---
    root[COOKIE_DOMAIN_KEY] = cookie_domain(root)

    # --- NPM admin public URL ---
    # Always derived regardless of REVERSE_PROXY_PROVIDER: resolve_reverse_proxy
    # runs after resolve_hostnames and the value is only read by docker compose
    # when the nginx profile is active. Storing it unconditionally lets the
    # sticky value survive a temporary switch to external_proxy and back.
    npm_admin_port = root.get("NPM_ADMIN_EXT_PORT", "8100")
    derived_npm_admin = derive_npm_admin_host_default(app_host, npm_admin_port)
    sticky_npm_admin = "" if args.fresh_init else root.get("NPM_ADMIN_HOST", "")
    if sticky_npm_admin and common.is_placeholder(sticky_npm_admin):
        sticky_npm_admin = ""
    edge_npm = _edge_default(
        edge,
        "npm",
        sticky_npm_admin,
        _legacy(derive_npm_admin_host_default, npm_admin_port, app_host, sticky_app_host),
    )
    if edge_npm:
        derived_npm_admin, sticky_npm_admin = edge_npm, ""
    npm_admin_url = args.npm_admin_host or sticky_npm_admin or derived_npm_admin
    if not args.npm_admin_host and not args.non_interactive and args.prompt is not None:
        npm_admin_url = args.prompt(
            "Public URL of NPM admin UI (NPM_ADMIN_HOST)",
            sticky_npm_admin or derived_npm_admin,
        )
    root["NPM_ADMIN_HOST"] = npm_admin_url

    # --- oauth2-proxy public URL (its callback) ---
    root["OAUTH2_PROXY_PUBLIC_URL"] = _oauth2_public_url(
        root, args, edge, app_host, sticky_app_host
    )

    # --- Cookie-secure: always re-derived, never sticky ---
    root["OAUTH2_PROXY_COOKIE_SECURE"] = "true" if _is_https(app_host) else "false"

    return tree


def resolve_multi_env(tree: EnvTree, args: SetupArgs) -> EnvTree:
    root = tree.setdefault("", {})
    env_name = args.env_name or "papaia"
    if env_name == "papaia":
        root.setdefault("COMPOSE_PROJECT_NAME", "papaia")
        root.setdefault("DOCKER_NETWORK", "papaia-net")
    else:
        root["COMPOSE_PROJECT_NAME"] = f"papaia-{env_name}"
        root["DOCKER_NETWORK"] = f"papaia-{env_name}-net"
    # Track the (possibly sticky) compose project name under a key docker compose
    # does not special-case, so an add-on's ${PAPAIA_PROJECT:-papaia}-<name>-net
    # survives `docker compose -p <addon>` and its Seam-1 bridge scopes per
    # deployment. Unconditional so a re-run without --env still syncs it to a
    # previously stuck papaia-<env> value.
    root["PAPAIA_PROJECT"] = root["COMPOSE_PROJECT_NAME"]
    if args.host_ip:
        root["HOST_IP"] = args.host_ip
    else:
        root.setdefault("HOST_IP", "0.0.0.0")
    return tree


def resolve_reverse_proxy(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Decide whether the bundled Nginx Proxy Manager (`nginx` Compose
    profile) is included, and persist the choice as REVERSE_PROXY_PROVIDER.

    Provider resolution order (highest wins):
      1. args.reverse_proxy_provider  — explicit new-style flag
      2. args.external_reverse_proxy  — legacy bool flag (translated to string)
      3. stored REVERSE_PROXY_PROVIDER in the current tree (sticky re-run)
      4. migration: derive from current COMPOSE_PROFILES when variable absent
      5. first-run auto-detect: HTTPS app/auth host → external_proxy, else → internal_nginx

    `nginx` is excluded for `external_proxy` (operator has their own proxy) and
    `no_proxy` (explicit direct-port-access choice), but never accidentally: the
    default is always `internal_nginx` when neither flag is given and no sticky
    value exists.
    """
    root = tree.setdefault("", {})
    app_host = root.get("PAPAIA_HOST", "")

    # --- Resolve effective provider ---
    prior_provider = root.get("REVERSE_PROXY_PROVIDER", "")

    # Migration: derive from COMPOSE_PROFILES for installs without the variable
    if not prior_provider:
        existing_profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
        if "nginx" in existing_profiles:
            prior_provider = "internal_nginx"

    if args.reverse_proxy_provider:
        provider = args.reverse_proxy_provider
    elif args.external_reverse_proxy is not None:
        provider = "external_proxy" if args.external_reverse_proxy else "internal_nginx"
    elif prior_provider:
        provider = prior_provider
    else:
        # First run, no stored value: auto-detect from URL scheme
        auth_host = root.get("AUTH_HOST", "")
        auto_external = _is_https(app_host) or _is_https(auth_host)
        provider = "external_proxy" if auto_external else "internal_nginx"

    root["REVERSE_PROXY_PROVIDER"] = provider
    # Both external_proxy and no_proxy exclude the bundled nginx profile.
    # no_proxy is an explicit operator choice, so unlike allow_direct_port_access
    # it never triggers the "no proxy and no TLS" confirmation prompt.
    external = provider in ("external_proxy", "no_proxy")

    # --- Profile manipulation ---
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    if not profiles:
        profiles = ["keycloak", "oauth2-proxy", "librechat", "litellm"]
    if root.get("AUTH_PROVIDER", "internal_keycloak") == "external_oidc":
        # Bundled Keycloak (+ its Postgres) is not started with an external IdP.
        profiles = [p for p in profiles if p != "keycloak"]
    profiles = [p for p in profiles if p != "nginx"]

    bundle_nginx = not external and not args.allow_direct_port_access
    if bundle_nginx:
        profiles.append("nginx")

    no_proxy_anywhere = not external and "nginx" not in profiles
    if no_proxy_anywhere and not _is_https(app_host):
        if not args.non_interactive and args.confirm is not None:
            ok = args.confirm(
                "No reverse proxy and no TLS detected -- services will be reachable "
                "on plain HTTP ports directly. Continue?",
                False,
            )
            if not ok:
                raise SetupError("Aborted: direct port access was not confirmed.")

    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


# The chat: LibreChat with its stores and the chat relay (ADR 0029). An optional profile,
# on by default: resolve_reverse_proxy puts it into a first setup's profiles, and an
# installation that has it keeps it until `--no-librechat`.
CHAT_PROFILE = "librechat"
# Web search. `web-search` (SearXNG and Firecrawl) is the operator's switch; the other two
# follow from it (derive_web_search_profiles): the server through which persons of the
# workplace search, and what only the chat needs (its tool server and the reranker).
WEB_SEARCH_PROFILE = "web-search"
WEB_SEARCH_MCP_PROFILE = "web-search-mcp"
CHAT_WEB_SEARCH_PROFILE = "librechat-websearch"
_WEB_SEARCH_LEGACY_PROFILES = {"searxng", "firecrawl", "jinaai"}
# Every name under which a stored configuration says that web search is on.
WEB_SEARCH_NAMES = frozenset(
    {WEB_SEARCH_PROFILE, CHAT_WEB_SEARCH_PROFILE, *_WEB_SEARCH_LEGACY_PROFILES}
)

# (dir, old_key) -> (dir, new_key). Renames and relocations of env keys that
# shipped in earlier releases. Values carry over; the old key is dropped.
_RENAMED_KEYS: dict[tuple[str, str], tuple[str, str]] = {
    # The KC_ infix wrongly implied these were Keycloak-only and collided
    # visually with the real KC_* vars in infra/keycloak/.env.
    ("", "OIDC_ISSUER_KC_AUTH"): ("", "OIDC_AUTH_URL"),
    ("", "OIDC_ISSUER_KC_TOKEN"): ("", "OIDC_TOKEN_URL"),
    ("", "OIDC_ISSUER_KC_CERTS"): ("", "OIDC_JWKS_URL"),
    # Single-consumer host paths: they belong to the service that reads them.
    ("", "LIBRECHAT_AGENTS_DIR"): ("ai/librechat", "LIBRECHAT_AGENTS_DIR"),
    ("", "LIBRECHAT_PROMPTS_DIR"): ("ai/librechat", "LIBRECHAT_PROMPTS_DIR"),
    # Only the nginx compose module reads these. Relocating rather than
    # regenerating matters for the password: NPM honours INITIAL_ADMIN_* on
    # first boot only, so a fresh value would no longer open its API.
    ("", "NPM_ADMIN_EMAIL"): ("infra/nginx", "NPM_ADMIN_EMAIL"),
    ("", "NPM_ADMIN_PASSWORD"): ("infra/nginx", "NPM_ADMIN_PASSWORD"),
    ("", "NPM_API_LOCAL_PORT"): ("infra/nginx", "NPM_API_LOCAL_PORT"),
    # The root copy never reached the container -- manager/docker-compose.yml
    # delivers it via env_file: from the manager node only, so a root-level
    # value was a silent no-op for the operator.
    ("", "MANAGER_ADMIN_ROLE"): ("manager", "MANAGER_ADMIN_ROLE"),
}

# (dir, key) pairs dropped outright -- nothing in the repo ever read them.
# Addon client secrets are included: addons register their own OIDC client and
# generate their own secret at install time, so the core value was never used.
_REMOVED_KEYS: set[tuple[str, str]] = {
    ("", "TIMEZONE"),
    ("", "OIDC_CLIENT_ID"),
    ("", "OIDC_ROLE_CLAIM"),
    ("", "OIDC_USERNAME_CLAIM"),
    ("", "OIDC_EMAIL_CLAIM"),
    ("", "LITELLM_EXT_PG_PORT"),
    ("", "LITELLM_EXT_PROMETHEUS_PORT"),
    ("", "JINAAI_EXT_PORT"),
    ("infra/keycloak", "KC_PAPERLESS_CLIENT_SECRET"),
    ("infra/keycloak", "KC_QDRANT_RAG_CLIENT_SECRET"),
    # The image tag is pinned directly in manager/docker-compose.yml; no
    # ${MANAGER_IMAGE_TAG} interpolation is left to read it.
    ("", "MANAGER_IMAGE_TAG"),
    # papaia-knowledge-map 0.3.0 takes exactly one audience and its callers from the azp
    # allow list the core writes (lib/knowledge_map_access.py); a caller holding a token
    # of another audience exchanges it. `dropped_knowledge_map_settings` names a value
    # that was set before the keys go.
    ("ai/knowledge-map", "KM_EXTRA_AUDIENCES"),
    ("ai/knowledge-map", "KM_ALLOWED_AZP"),
}

KNOWLEDGE_MAP_PROFILE = "knowledge-map"
# The key cache time papaia-knowledge-map 0.3.0 accepts (OIDC_JWKS_CACHE_TTL); outside
# it the server refuses to start.
KM_JWKS_CACHE_TTL_RANGE = (30, 3600)
_KM_DROPPED = {
    "KM_EXTRA_AUDIENCES": (
        "the knowledge map accepts only tokens of the audience mcp-knowledge-map; a "
        "caller that forwarded a token of another audience exchanges it for "
        "mcp-knowledge-map instead (a confirmed pairing, docs/knowledge-map.md)"
    ),
    "KM_ALLOWED_AZP": (
        "the clients the knowledge map accepts come from its azp allow list, which "
        "papaia-ctl writes (security/knowledge-map/azp-allowlist.json)"
    ),
}


def dropped_knowledge_map_settings(tree: EnvTree) -> list[str]:
    """The settings of ai/knowledge-map/.env that `migrate_env_keys` drops and that held
    a value, each with what replaces it. Call it before `migrate_env_keys`."""
    values = tree.get("ai/knowledge-map") or {}
    return [
        f"{key}={values[key]} in ai/knowledge-map/.env is dropped: {why}."
        for key, why in _KM_DROPPED.items()
        if (values.get(key) or "").strip()
    ]


def knowledge_map_problems(tree: EnvTree) -> list[str]:
    """What keeps the knowledge map server from starting while its profile is on: an
    issuer that is not https (the check chain takes the exact https issuer) and a key
    cache time outside KM_JWKS_CACHE_TTL_RANGE."""
    root = tree.get("") or {}
    if KNOWLEDGE_MAP_PROFILE not in common.cluster_profiles(root):
        return []
    problems = []
    issuer = (root.get("OIDC_ISSUER") or "").strip()
    if not issuer.startswith("https://"):
        problems.append(
            f"the knowledge map needs an https issuer, OIDC_ISSUER is {issuer or 'empty'!r}: "
            "knowledge-map-mcp does not start until the identity provider is reached "
            "over https (an https AUTH_HOST, --auth-host)"
        )
    raw = ((tree.get("ai/knowledge-map") or {}).get("KM_OIDC_JWKS_CACHE_TTL") or "").strip()
    low, high = KM_JWKS_CACHE_TTL_RANGE
    if raw and not (raw.isdigit() and low <= int(raw) <= high):
        problems.append(
            f"KM_OIDC_JWKS_CACHE_TTL={raw} in ai/knowledge-map/.env is outside {low} to "
            f"{high} seconds: knowledge-map-mcp does not start with it"
        )
    return problems


def migrate_env_keys(tree: EnvTree) -> EnvTree:
    """Rename, relocate and drop env keys that changed shape between releases.

    Runs unconditionally on every `papaia-ctl setup` so an existing config
    bundle upgrades without operator action -- a no-op once migrated. A rename
    never clobbers an already-present destination: if both keys exist the newer
    one wins, since it is what the current code path writes."""
    for (old_dir, old_key), (new_dir, new_key) in _RENAMED_KEYS.items():
        source = tree.get(old_dir)
        if source is None or old_key not in source:
            continue
        value = source.pop(old_key)
        destination = tree.setdefault(new_dir, {})
        destination.setdefault(new_key, value)

    for rel_dir, key in _REMOVED_KEYS:
        values = tree.get(rel_dir)
        if values is not None:
            values.pop(key, None)

    return tree


def _before_proxy(profiles: list[str], profile: str) -> None:
    """Add `profile` unless it is listed, before the bundled proxy, which
    resolve_reverse_proxy keeps last: behind it, the profile would move on every later run."""
    if profile not in profiles:
        profiles.insert(profiles.index("nginx") if "nginx" in profiles else len(profiles), profile)


def migrate_web_search_profiles(tree: EnvTree) -> EnvTree:
    """Give an installation that has web search under an earlier name the profile
    `web-search`: the per-component names are dropped, `librechat-websearch` (all of web
    search up to 1.15) stays for what the chat needs. Runs unconditionally, so existing
    config dirs are migrated on the next `papaia-ctl setup`."""
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    if not WEB_SEARCH_NAMES.intersection(profiles):
        return tree
    profiles = [p for p in profiles if p not in _WEB_SEARCH_LEGACY_PROFILES]
    _before_proxy(profiles, WEB_SEARCH_PROFILE)
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


def resolve_librechat(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `librechat` Compose profile (the chat, its stores and the chat
    relay) based on the operator's choice; None keeps what a prior run wrote (sticky), so
    a first setup and an upgrade keep the chat on. A profile already listed keeps its
    place. Switching the chat off keeps its data and settings; web search stays for the
    workplace, only the chat's part of it goes."""
    if args.enable_librechat is None:
        return tree
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    if args.enable_librechat:
        if CHAT_PROFILE in profiles:
            return tree
        _before_proxy(profiles, CHAT_PROFILE)
    else:
        dropped = {CHAT_PROFILE, CHAT_WEB_SEARCH_PROFILE, *_WEB_SEARCH_LEGACY_PROFILES}
        profiles = [p for p in profiles if p not in dropped]
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


def resolve_web_search(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `web-search` Compose profile (SearXNG and Firecrawl) based on the
    operator's choice. Web search serves the chat and the workplace: switching it on with
    neither is refused (resolve_librechat runs before; the workplace is switched on after,
    by resolve_work, in every checkout that ships it).

    When `enable_web_search` is None the call is a no-op — whatever was
    already written to COMPOSE_PROFILES on a prior run is preserved (sticky)."""
    if args.enable_web_search is None:
        return tree
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    if args.enable_web_search:
        if CHAT_PROFILE not in profiles and "work" not in profiles and WORK_ENV_DIR not in tree:
            raise SetupError(
                "web search serves the chat and the workplace and needs one of them: switch "
                "the chat on with --librechat or leave out --web-search"
            )
        profiles = [p for p in profiles if p not in _WEB_SEARCH_LEGACY_PROFILES]
        _before_proxy(profiles, WEB_SEARCH_PROFILE)
    else:
        dropped = WEB_SEARCH_NAMES | {WEB_SEARCH_MCP_PROFILE}
        profiles = [p for p in profiles if p not in dropped]
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


def derive_web_search_profiles(tree: EnvTree) -> EnvTree:
    """The profiles that follow from web search: the server for persons while the workplace
    runs, what only the chat needs while the chat does. Runs after every profile is
    decided, so flags, stored values and upgrades end alike."""
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    on = WEB_SEARCH_PROFILE in profiles
    hosts = ((WEB_SEARCH_MCP_PROFILE, "work"), (CHAT_WEB_SEARCH_PROFILE, CHAT_PROFILE))
    for derived, host in hosts:
        if on and host in profiles:
            _before_proxy(profiles, derived)
        else:
            profiles = [p for p in profiles if p != derived]
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


def resolve_local_ai(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `localai` Compose profile based on the operator's choice.

    When `enable_local_ai` is None the call is a no-op — whatever was
    already written to COMPOSE_PROFILES on a prior run is preserved (sticky)."""
    if args.enable_local_ai is None:
        return tree
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    profiles = [p for p in profiles if p != "localai"]
    if args.enable_local_ai:
        profiles.append("localai")
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


def resolve_default_model(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Name the shipped default models with `--local-ai` (E-32), unless one is named.

    The chat model (`PAPAIA_DEFAULT_MODEL`): the variant decides, Q8_0 with an accelerator
    image, Q4_K_M otherwise. Runs after resolve_localai_variant. The reranker
    (`PAPAIA_DEFAULT_RERANK_MODEL`, alias papaia-rerank, ADR 0048 decision 21): the shipped
    `bge-reranker-v2-m3`. `--no-local-ai` drops a shipped default (its model is gone with
    LocalAI), never a model the operator named. Without either flag nothing changes, so an
    existing installation does not start a download on its own."""
    from . import model_gateway

    if args.enable_local_ai is None:
        return tree
    root = tree.setdefault("", {})
    current = root.get(model_gateway.DEFAULT_MODEL_VAR, "").strip()
    reranker = root.get(model_gateway.DEFAULT_RERANK_VAR, "").strip()
    if args.enable_local_ai:
        if not current:
            variant = root.get("LOCALAI_IMAGE_VARIANT", "")
            root[model_gateway.DEFAULT_MODEL_VAR] = model_gateway.default_model_for(variant)
        if not reranker:
            root[model_gateway.DEFAULT_RERANK_VAR] = model_gateway.RERANKER_DEFAULT
        return tree
    if current in model_gateway.LOCAL_DEFAULTS:
        root[model_gateway.DEFAULT_MODEL_VAR] = ""
    if reranker in model_gateway.LOCAL_RERANKERS:
        root[model_gateway.DEFAULT_RERANK_VAR] = ""
    return tree


def resolve_localai_variant(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Write LOCALAI_IMAGE_VARIANT into the root env when the operator chose one.

    Only the variant is stored, never a full image tag — the version stays
    pinned in ai/localai/docker-compose.yml so an upgrade can move it.

    The key lives in the root env rather than ai/localai because it is
    consumed by the override generator, not by the container: ai/localai/.env
    is mounted via env_file:, so a LOCALAI_-prefixed key there would be
    injected into LocalAI's own environment for no reason.

    When localai_variant is None the call is a no-op — whatever was already
    written on a prior run is preserved (sticky)."""
    if args.localai_variant is None:
        return tree
    tree.setdefault("", {})["LOCALAI_IMAGE_VARIANT"] = args.localai_variant
    return tree


def resolve_localai_runtime(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Write LOCALAI_RUNTIME and the LocalAI URL that goes with it.

    `native` runs LocalAI as a process on the Mac (ADR 0012): its web UI is reachable there
    only, at http://localhost:<LOCALAI_EXT_PORT>, so the URL is set without asking and no
    OIDC client or proxy host is used for it. Going back to `container` replaces that URL
    with the derivation from the app host, unless the operator gave one. Runs after
    resolve_hostnames. When localai_runtime is None the stored runtime stays (sticky)."""
    from . import localai_native

    root = tree.setdefault("", {})
    before = localai_native.runtime(root)
    if args.localai_runtime is not None:
        root[localai_native.RUNTIME_KEY] = args.localai_runtime
    after = localai_native.runtime(root)
    if after == localai_native.NATIVE:
        root["LOCALAI_PUBLIC_URL"] = localai_native.public_url(root)
    elif before == localai_native.NATIVE and not args.localai_host:
        if root.get("LOCALAI_PUBLIC_URL", "") == localai_native.public_url(root):
            root["LOCALAI_PUBLIC_URL"] = derive_localai_url_default(
                root.get("PAPAIA_HOST", ""), root.get("LOCALAI_EXT_PORT", "8080")
            )
    return tree


def resolve_manager(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `manager` Compose profile based on the operator's choice.

    When `enable_manager` is None the call is a no-op — whatever was
    already written to COMPOSE_PROFILES on a prior run is preserved (sticky)."""
    if args.enable_manager is None:
        return tree
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    profiles = [p for p in profiles if p != "manager"]
    if args.enable_manager:
        profiles.append("manager")
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


# The public host the shipped .env.example carries in its URL defaults.
_SHIPPED_APP_HOST = "http://host.docker.internal"

# Add-ons that ship the same services as the `rag` profile. Both cannot run on one
# host: ports 6333 and 8300 and the service names qdrant-mcp and qdrant-ingest collide.
RAG_CONFLICTING_ADDONS = ("qdrant", "qdrant-connect", "qdrant-ingest")


def sticky_service_url(value: str, derive, port: str) -> str:
    """A stored service URL worth keeping, or "".

    Empty values, GENERATE_ placeholders and the value .env.example ships are not worth
    keeping: `start` appends keys a newer release added from the example, so a stored
    value equal to it was never chosen by the operator. Keeping it would pin a wrong
    default on a host that is not host.docker.internal."""
    if not value or common.is_placeholder(value):
        return ""
    shipped = (derive(_SHIPPED_APP_HOST, port), f"{_SHIPPED_APP_HOST}:{port}")
    return "" if value in shipped else value


def resolve_rag_hosts(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Derive and store QDRANT_PUBLIC_URL.

    Always resolved, also while the `rag` profile is off, so a sticky value survives a
    temporary opt-out and a later opt-in finds the URL ready. A separate pass instead of
    part of resolve_hostnames, which returns early for an already configured external
    OIDC provider and would skip it there.

    Precedence: flag > stored value > derived default. The ingester has no URL of its own:
    it has no web interface, and papaia-manager reaches it over papaia-net."""
    root = tree.setdefault("", {})
    app_host = root.get("PAPAIA_HOST", "")
    port = root.get("QDRANT_EXT_PORT", "6333")
    derived = derive_qdrant_url_default(app_host, port)
    sticky = (
        ""
        if args.fresh_init
        else sticky_service_url(
            root.get("QDRANT_PUBLIC_URL", ""), derive_qdrant_url_default, port
        )
    )
    edge = local_edge(
        app_host,
        root.get("COMPOSE_PROJECT_NAME", ""),
        root,
        provider=root.get("REVERSE_PROXY_PROVIDER") or None,
        allow_direct=args.allow_direct_port_access,
    )
    # The sticky value, not the raw one: what sticky_service_url drops (the value
    # .env.example ships) is no choice of the operator's either.
    edge_qdrant = _edge_default(
        edge,
        "qdrant",
        sticky,
        _legacy_before_browser_host(derive_qdrant_url_default, port, app_host),
    )
    if edge_qdrant:
        derived, sticky = edge_qdrant, ""
    url = args.qdrant_host or sticky or derived
    if not args.qdrant_host and not args.non_interactive and args.prompt is not None:
        url = args.prompt("Public URL of Qdrant (QDRANT_PUBLIC_URL)", sticky or derived)
    root["QDRANT_PUBLIC_URL"] = url
    return tree


def _refuse_conflicting_rag_addons(config_dir: Path) -> None:
    # Local import: deployment imports compat, which nothing else here needs.
    from . import deployment

    active = {a.get("name") for a in deployment.active_addons(deployment.load(config_dir))}
    clash = sorted(active & set(RAG_CONFLICTING_ADDONS))
    if clash:
        names = ", ".join(clash)
        steps = "; ".join(
            f"papaia-ctl addon stop {name} --clean-up && papaia-ctl addon remove {name}"
            for name in clash
        )
        raise SetupError(
            f"The rag profile cannot run next to the add-on(s) {names}: both start services"
            " named qdrant-mcp or qdrant-ingest and publish ports 6333 and 8300."
            f" Stop and deactivate the add-on first ({steps}), then run setup again."
            " Volumes are kept by both commands."
        )


def _toggle_profile(tree: EnvTree, name: str, enabled: bool) -> EnvTree:
    """Add or remove one Compose profile in COMPOSE_PROFILES, keeping the others."""
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p and p != name]
    if enabled:
        profiles.append(name)
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


# Core profiles that are always active and cannot be switched off: the single exit and
# the audit store.
ALWAYS_ON_PROFILES = ("egress", "audit")


def resolve_core_profiles(tree: EnvTree) -> EnvTree:
    """Add every always-on core profile that COMPOSE_PROFILES lacks, after the other
    profiles, so an existing installation picks it up on its next setup or upgrade."""
    profiles = tree.setdefault("", {}).get("COMPOSE_PROFILES", "").split(",")
    for name in ALWAYS_ON_PROFILES:
        if name not in profiles:
            tree = _toggle_profile(tree, name, True)
    return tree


def resolve_me_account(tree: EnvTree, args: SetupArgs) -> list[str]:
    """ME_ACCOUNT_URL in infra/me/.env from `--me-account-url` (an empty value goes back to
    `<issuer>/account`); without the option the stored value stays. Returns the warning
    when an external identity provider leaves the account link of Mein Bereich without a
    target (me_profile.account_url_warning)."""
    if ME_ENV_DIR not in tree:
        return []
    me = tree.setdefault(ME_ENV_DIR, {})
    if args.me_account_url is not None:
        try:
            me["ME_ACCOUNT_URL"] = me_profile.account_url(args.me_account_url)
        except me_profile.MeProfileError as exc:
            raise SetupError(f"Mein Bereich: {exc}") from None
    warning = me_profile.account_url_warning(tree.get("", {}), me)
    return [warning] if warning else []


def resolve_me_mail(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """The settings of prefs for the test message by mail (me_profile.mail_env) in
    infra/me/.env, after the profiles, the relay and ME_PUBLIC_URL are resolved: never
    asked for, never sticky. A value prefs would refuse stops setup before anything is
    written, with the variable named."""
    root = tree.setdefault("", {})
    try:
        values = me_profile.mail_env(
            profiles=common.cluster_profiles(root),
            public_url=root.get("ME_PUBLIC_URL", ""),
            relay=tree.get(smtp.MODULE_DIR, {}),
            installation_name=args.installation_name,
        )
    except me_profile.MeProfileError as exc:
        raise SetupError(f"Mein Bereich: {exc}") from None
    tree.setdefault("infra/me", {}).update(values)
    return tree


def resolve_rag(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `rag` Compose profile based on the operator's choice.

    When `enable_rag` is None the call is a no-op -- whatever was already written to
    COMPOSE_PROFILES on a prior run is preserved (sticky). Enabling is refused while an
    add-on with the same services is active; switching off never is."""
    if args.enable_rag is None:
        return tree
    if args.enable_rag:
        _refuse_conflicting_rag_addons(args.config_dir)
    return _toggle_profile(tree, "rag", args.enable_rag)


# The optional layout extractor of the profile rag (src/ai/rag/docker-compose.yml) and
# the address the ingester reads it from, in ai/rag/.env (its env_file).
RAG_DOCLING_PROFILE = "rag-docling"
RAG_DOCLING_URL = ("ai/rag", "QI_DOCLING_URL", "http://qdrant-ingest-docling:5001")


def resolve_rag_docling(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the profile `rag-docling` (docling-serve beside Tika, docs/rag.md) and
    the ingester's QI_DOCLING_URL with it. Sticky when `enable_rag_docling` is None; it
    needs the profile rag and goes when rag is switched off."""
    profiles = [p for p in tree.setdefault("", {}).get("COMPOSE_PROFILES", "").split(",") if p]
    enabled = args.enable_rag_docling
    if enabled is None:
        if RAG_DOCLING_PROFILE not in profiles or "rag" in profiles:
            return tree
        enabled = False
    if enabled and "rag" not in profiles:
        raise SetupError("--rag-docling needs the RAG system: add --rag.")
    tree = _toggle_profile(tree, RAG_DOCLING_PROFILE, enabled)
    directory, key, url = RAG_DOCLING_URL
    rag_env = tree.setdefault(directory, {})
    if enabled:
        rag_env[key] = url
    else:
        rag_env.pop(key, None)
    return tree


def resolve_voice(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `voice` Compose profile based on the operator's choice.

    When `enable_voice` is None the call is a no-op -- whatever was already written to
    COMPOSE_PROFILES on a prior run is preserved (sticky)."""
    if args.enable_voice is None:
        return tree
    return _toggle_profile(tree, "voice", args.enable_voice)


def resolve_knowledge_map(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `knowledge-map` Compose profile based on the operator's choice.

    When `enable_knowledge_map` is None the call is a no-op -- whatever was already written
    to COMPOSE_PROFILES on a prior run is preserved (sticky). The module's secrets need no
    step of their own: `setup` generates the missing ones of every module before this runs."""
    if args.enable_knowledge_map is None:
        return tree
    return _toggle_profile(tree, "knowledge-map", args.enable_knowledge_map)


def resolve_memory(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `memory` Compose profile (ADR 0052) based on the operator's choice;
    sticky when `enable_memory` is None."""
    if args.enable_memory is None:
        return tree
    return _toggle_profile(tree, "memory", args.enable_memory)


def resolve_sandbox(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `sandbox` Compose profile (ADR 0061) based on the operator's
    choice; sticky when `enable_sandbox` is None."""
    if args.enable_sandbox is None:
        return tree
    return _toggle_profile(tree, "sandbox", args.enable_sandbox)


def resolve_model_gateway(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Which gateway serves the consumers (PAPAIA_MODEL_GATEWAY) and which of the profiles
    `agentgateway` and `litellm` run.

    A first setup chooses agentgateway and leaves LiteLLM off; `--model-gateway=litellm`
    and `--enable-litellm=true` decide otherwise. An installation from before has no value
    and keeps LiteLLM: a repeated setup changes nothing unless it is asked. Switching to
    agentgateway adds its profile and keeps LiteLLM beside it until `--enable-litellm=false`;
    switching back adds LiteLLM's profile and keeps agentgateway.

    A distributed installation runs one of the two, since both answer to the same address
    across nodes: a switch takes the other profile out, and its database stays. A first
    setup of one chooses as above, so `--enable-litellm=true` there means LiteLLM."""
    root = tree.setdefault("", {})
    stored = str(root.get(gateway_address.SETTING) or "").strip()
    if stored and stored not in gateway_address.GATEWAYS:
        raise SetupError(
            f"{gateway_address.SETTING} in $PAPAIA_CONFIG_DIR/.env is not a model gateway: "
            f"it takes {' or '.join(gateway_address.GATEWAYS)}"
        )
    asked = args.model_gateway
    agentgateway, litellm = gateway_address.AGENTGATEWAY, gateway_address.LITELLM
    if args.distributed:
        first = litellm if args.enable_litellm is True else agentgateway
        gateway = asked or stored or (first if args.fresh_init else litellm)
        if gateway == agentgateway and args.enable_litellm is True:
            raise SetupError(
                "LiteLLM and agentgateway do not run side by side on a distributed "
                "installation; --model-gateway=litellm switches back"
            )
        if gateway == litellm and args.enable_litellm is False:
            raise SetupError(
                "LiteLLM serves the consumers and cannot be switched off; switch first "
                "with --model-gateway=agentgateway"
            )
    else:
        gateway = asked or stored or (agentgateway if args.fresh_init else "")

    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    if gateway == agentgateway:
        if agentgateway not in profiles:
            at = profiles.index(litellm) if litellm in profiles else (
                profiles.index("nginx") if "nginx" in profiles else len(profiles))
            profiles.insert(at, agentgateway)
        wanted = args.enable_litellm
        if wanted is None and (args.fresh_init or args.distributed):
            wanted = False
        if wanted is False:
            profiles = [p for p in profiles if p != litellm]
    else:
        wanted = True if asked == litellm else args.enable_litellm
        if args.distributed:
            profiles = [p for p in profiles if p != agentgateway]
        if args.enable_litellm is False and (asked == litellm or litellm in profiles):
            raise SetupError(
                "LiteLLM serves the consumers and cannot be switched off; switch first "
                "with --model-gateway=agentgateway"
            )
    if wanted is True and litellm not in profiles:
        at = profiles.index("nginx") if "nginx" in profiles else len(profiles)
        profiles.insert(at, litellm)
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    if gateway:
        root[gateway_address.SETTING] = gateway
    root[gateway_address.ALIAS_KEY] = gateway_address.litellm_alias(root)
    if args.gateway_forwards_removed:
        root[gateway_address.FORWARDS_KEY] = "true"
    # It holds for agentgateway behind an own proxy only: after anything else, asked again.
    if root.get(gateway_address.FORWARDS_KEY) and (
            gateway != agentgateway
            or root.get("REVERSE_PROXY_PROVIDER") != "external_proxy"):
        root[gateway_address.FORWARDS_KEY] = ""
    return tree


def keep_litellm(tree: EnvTree, *, drop_agentgateway: bool) -> EnvTree:
    """`tree` with LiteLLM serving the consumers, for a move to agentgateway that cannot be
    made. The profile `agentgateway` goes unless it ran before the move was asked for."""
    root = dict(tree.get("", {}))
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p
                and not (drop_agentgateway and p == gateway_address.AGENTGATEWAY)]
    if gateway_address.LITELLM not in profiles:
        at = profiles.index("nginx") if "nginx" in profiles else len(profiles)
        profiles.insert(at, gateway_address.LITELLM)
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    root[gateway_address.SETTING] = gateway_address.LITELLM
    root[gateway_address.ALIAS_KEY] = gateway_address.litellm_alias(root)
    if root.get(gateway_address.FORWARDS_KEY):
        root[gateway_address.FORWARDS_KEY] = ""
    return {**tree, "": root}


# The settings of the profile `me` (src/infra/me/.env.example).
ME_ENV_DIR = "infra/me"


def resolve_me(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Switch the `me` Compose profile (Mein Bereich, ADR 0020) on: it is a mandatory
    component, like the single exit and the audit store. A first setup and an installation
    set up without it alike get it, before the bundled proxy (a profile already listed
    keeps its place, so a later run changes nothing); `--no-me` is refused and `--me`
    changes nothing. Its secrets are generated with every module's secrets before, and
    `ME_PUBLIC_URL` is derived with the other addresses. Without an https address the mail
    channel of Mein Bereich is off (me_profile.mail_env); with an external identity
    provider papaia-ctl writes the allow-list of `prefs` (realm_sync.sync,
    Fidonis/papaia#448). A checkout that ships no settings of the profile is left as it
    is."""
    if args.enable_me is False:
        raise SetupError(
            "Mein Bereich is a mandatory component and cannot be switched off; leave out "
            "--no-me"
        )
    if ME_ENV_DIR not in tree:
        return tree
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    if "me" in profiles:
        return tree
    # Before the bundled proxy, which resolve_reverse_proxy keeps last: behind it, the
    # profile would move on every later run.
    at = profiles.index("nginx") if "nginx" in profiles else len(profiles)
    profiles.insert(at, "me")
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


# The settings of the profile `work` (src/infra/work/.env.example).
WORK_ENV_DIR = "infra/work"


def resolve_work(tree: EnvTree) -> EnvTree:
    """Switch the `work` Compose profile (the workplace papaia-work) on: a mandatory
    component like Mein Bereich, with no option to switch it. A first setup and an
    installation of an earlier release alike get it, before the bundled proxy (a profile
    already listed keeps its place). Its secrets are generated with every module's secrets
    before, `WORK_PUBLIC_URL` is derived with the other addresses, and its key of the model
    gateway is issued on every start (lib/model_gateway.py). A checkout that ships no
    settings of the profile is left as it is."""
    if WORK_ENV_DIR not in tree:
        return tree
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    if "work" in profiles:
        return tree
    at = profiles.index("nginx") if "nginx" in profiles else len(profiles)
    profiles.insert(at, "work")
    root["COMPOSE_PROFILES"] = ",".join(profiles)
    return tree


def resolve_connect(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `connect` Compose profile (the connection registry, ADR 0021)
    based on the operator's choice; None keeps what a prior run wrote (sticky). Its two
    database passwords are generated with every module's secrets before this runs."""
    if args.enable_connect is None:
        return tree
    return _toggle_profile(tree, "connect", args.enable_connect)


CONNECT_ENV_DIR = "infra/connect"


def resolve_connect_key_service(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the profile `connect-keyservice` (OpenBao beside the connection
    registry, ADR 0062) and set the registry's key provider with it. Sticky when
    `enable_connect_key_service` is None. It needs the registry's profile, and the registry
    must not have another key provider chosen; the identity provider may be the bundled one
    or an external one (lib/connect_keys.py, `write_trust`).

    Whether the registry has already run with key files, and whether a store exists that a
    switch-off would strand, are read from Docker by the caller (lib/connect_keys.py):
    nothing here touches the host."""
    from . import connect_keys

    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    have = connect_keys.PROFILE in profiles
    enabled = args.enable_connect_key_service
    if enabled is None:
        if have and connect_keys.REGISTRY_PROFILE not in profiles:
            raise SetupError(
                "the connection registry cannot be switched off while its key service is on "
                "(its store holds the keys of the registry's credentials): see "
                "docs/connect-keys.md, 'Switching off'."
            )
        return tree
    connect_env = tree.setdefault(CONNECT_ENV_DIR, {})
    if not enabled:
        tree = _toggle_profile(tree, connect_keys.PROFILE, False)
        if have:
            connect_env[connect_keys.PROVIDER_KEY] = "file"
            for key in (connect_keys.URL_KEY, connect_keys.TOKEN_FILE_KEY):
                connect_env[key] = ""
        return tree
    if connect_keys.REGISTRY_PROFILE not in profiles:
        raise SetupError("--connect-key-service needs the connection registry: add --connect.")
    conflict = connect_keys.provider_conflict(connect_env)
    if conflict:
        raise SetupError(conflict)
    tree = _toggle_profile(tree, connect_keys.PROFILE, True)
    connect_env.update(connect_keys.settings())
    return tree


def resolve_voice_variant(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Write VOICE_TTS_IMAGE_VARIANT into the root env when the operator chose one.

    Same contract as resolve_localai_variant: only the variant id is stored,
    the image pins stay in ai/voice/docker-compose.yml, and None preserves
    whatever a prior run wrote (sticky)."""
    if args.voice_variant is None:
        return tree
    tree.setdefault("", {})["VOICE_TTS_IMAGE_VARIANT"] = args.voice_variant
    return tree


def _smtp_fields_given(args: SetupArgs) -> bool:
    return args.smtp_no_auth or any(
        value is not None
        for value in (
            args.smtp_host,
            args.smtp_port,
            args.smtp_security,
            args.smtp_user,
            args.smtp_from,
            args.smtp_from_name,
            args.smtp_password,
        )
    )


def _next_revision(value: str) -> str:
    return str((int(value) if value.isdigit() else 0) + 1)


def _resolve_smtp_settings(module: dict[str, str], args: SetupArgs) -> tuple[dict[str, str], str]:
    """The module env values and the upstream password an enabled relay ends up with.

    Precedence per value: flag > stored value > default. Raises SmtpConfigError (or
    SetupError for a combination of values) before anything is written."""
    if args.smtp_no_auth and (args.smtp_user or args.smtp_password):
        raise SetupError("--smtp-no-auth cannot be combined with a login or a password.")

    stored_security = module.get(smtp.KEY_SECURITY, "").strip().lower() or "starttls"
    security = smtp.validate_security(args.smtp_security or stored_security)

    host_value = args.smtp_host if args.smtp_host is not None else module.get(smtp.KEY_HOST, "")
    if not host_value.strip():
        raise SetupError("--smtp-host is required: no mail server is configured yet.")
    host = smtp.validate_host(host_value)

    if args.smtp_port is not None:
        port = smtp.validate_port(args.smtp_port)
    elif args.smtp_security and security != stored_security:
        # The stored port belonged to the old security mode (587 vs 465 vs 25).
        port = smtp.DEFAULT_PORTS[security]
    else:
        stored_port = module.get(smtp.KEY_PORT, "").strip()
        port = smtp.validate_port(stored_port) if stored_port else smtp.DEFAULT_PORTS[security]

    from_value = args.smtp_from if args.smtp_from is not None else module.get(smtp.KEY_FROM, "")
    if not from_value.strip():
        raise SetupError("--smtp-from is required: the sender address of the mails.")
    from_address = smtp.validate_address(from_value)
    from_name = _sender_name(args)

    if args.smtp_no_auth:
        user, password = "", ""
    else:
        user_value = args.smtp_user if args.smtp_user is not None else module.get(smtp.KEY_USER, "")
        user = smtp.validate_user(user_value) if user_value.strip() else ""
        if not user:
            # No login any more: a stored password belongs to the old one and goes.
            if args.smtp_password is not None:
                raise SetupError("A password needs a login: pass --smtp-user.")
            password = ""
        else:
            password = (
                smtp.validate_password(args.smtp_password)
                if args.smtp_password is not None
                else smtp.read_password(args.config_dir)
            )
            if not password:
                raise SetupError(
                    "A login needs its password: pass it in the environment variable"
                    " PAPAIA_SMTP_PASSWORD, or use --smtp-no-auth if the mail server needs no"
                    " login."
                )
    if security == "none" and (user or password):
        raise SetupError(
            "The login would be sent unencrypted: use --smtp-security=starttls or tls, or"
            " --smtp-no-auth for a mail server that needs no login."
        )

    values = {
        smtp.KEY_HOST: host,
        smtp.KEY_PORT: str(port),
        smtp.KEY_SECURITY: security,
        smtp.KEY_USER: user,
        smtp.KEY_FROM: from_address,
        smtp.KEY_FROM_NAME: from_name,
        **smtp.derived_keys(security, from_address, from_name),
    }
    return values, password


def _sender_name(args: SetupArgs) -> str:
    """The relay's sender name: the name of the installation, for every mail (PLT-78
    with Ä-32, ASS-42-A6). `--smtp-from-name` may only repeat it."""
    try:
        name = smtp.validate_display_name(args.installation_name)
    except smtp.SmtpConfigError as exc:
        raise SetupError(
            f"The name of the installation ('{args.installation_name}') is the sender name"
            f" of every mail and cannot be used as it is: {exc} Change `name` in"
            " overlay/platform/branding.yaml."
        ) from None
    if args.smtp_from_name is not None and smtp.validate_display_name(args.smtp_from_name) != name:
        raise SetupError(
            f"Every mail is sent with the name of the installation ('{name}'), not"
            f" '{args.smtp_from_name.strip()}'. Drop --smtp-from-name, or change `name` in"
            " overlay/platform/branding.yaml."
        )
    return name


def _follow_installation_name(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """A stored relay takes over a renamed installation, and one stored before the From
    header existed gets it, on any setup run; nothing else of it changes."""
    module = tree.get(smtp.MODULE_DIR, {})
    from_address = module.get(smtp.KEY_FROM, "").strip()
    if not from_address:
        return tree
    try:
        from_address = smtp.validate_address(from_address)
    except smtp.SmtpConfigError as exc:
        raise SetupError(str(exc)) from exc
    name = _sender_name(args)
    header = smtp.sender_header(name, from_address)
    if (module.get(smtp.KEY_FROM_NAME), module.get(smtp.KEY_FROM_HEADER)) != (name, header):
        module[smtp.KEY_FROM_NAME] = name
        module[smtp.KEY_FROM_HEADER] = header
    return tree


def resolve_smtp(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Add or remove the `smtp` Compose profile and store the relay's configuration.

    Without a flag and without a value whatever a prior run stored is kept (sticky);
    only the sender name and the From header follow the name of the installation.
    Values are stored whether the relay is on or off, so the settings can be prepared
    first and switched on later; they change the profile only
    together with a flag: `enable_smtp=True` adds it, `enable_smtp=False` removes it.
    `enable_smtp=False` on its own only removes the profile: the settings and the
    password stay, so a later opt-in finds them.

    The password is not an env value. It goes to a file the relay mounts, and every
    change of it raises SMTP_RELAY_PASSWORD_REV so that Compose recreates the relay
    (the file is read once, at start, and a changed file does not alter the config
    hash). Nothing is written here: a later check may still refuse the setup, so the
    password waits in `args` for store_smtp_password."""
    if args.enable_smtp is None and not _smtp_fields_given(args):
        return _follow_installation_name(tree, args)
    root = tree.setdefault("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    others = [p for p in profiles if p != smtp.PROFILE]

    if args.enable_smtp is False and not _smtp_fields_given(args):
        root["COMPOSE_PROFILES"] = ",".join(others)
        return _follow_installation_name(tree, args)

    module = tree.setdefault(smtp.MODULE_DIR, {})
    try:
        values, password = _resolve_smtp_settings(module, args)
    except smtp.SmtpConfigError as exc:
        raise SetupError(str(exc)) from exc

    module.update(values)
    args.smtp_password_to_store = password
    if smtp.read_password(args.config_dir) != password:
        module[smtp.KEY_PASSWORD_REV] = _next_revision(module.get(smtp.KEY_PASSWORD_REV, ""))
    if args.enable_smtp is True:
        root["COMPOSE_PROFILES"] = ",".join([*others, smtp.PROFILE])
    elif args.enable_smtp is False:
        root["COMPOSE_PROFILES"] = ",".join(others)
    return tree


def store_smtp_password(args: SetupArgs) -> None:
    """Write the password resolve_smtp settled on. Only for a setup that passed its checks."""
    if args.smtp_password_to_store is not None:
        smtp.write_password(args.config_dir, args.smtp_password_to_store)


def resolve_reranker_model(tree: EnvTree, args: SetupArgs) -> EnvTree:
    """Write RERANKER_MODEL into ai/jinaai when the operator supplied a value.

    When reranker_model is None the call is a no-op — whatever was already
    written on a prior run is preserved (sticky)."""
    if args.reranker_model is None:
        return tree
    tree.setdefault("ai/jinaai", {})["RERANKER_MODEL"] = args.reranker_model
    return tree

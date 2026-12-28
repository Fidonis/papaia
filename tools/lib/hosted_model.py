"""Routes of LiteLLM to a model outside the stack: the inference hosts the operator declared
(docs/model-gateway.md, "An inference host of your own") and the hosted reference model of
the test stack (docs/hosted-test-model.md).

The model the stack ships stays local. A route to a host outside the stack stops the
render unless it is one of the two cases below. "Inside the stack" is decided positively:
an entry of LiteLLM's model_list is local only when a provider that sends to `api_base`
addresses a service the rendered stack defines (core compose services of the active
profiles, services of the active add-ons, their aliases) or the native LocalAI of this
host, and names no other endpoint. Everything else leaves the stack, whichever layer
brought it (repo base, profile or add-on fragment, operator overlay).

Production: `PAPAIA_MODEL_TRUSTED_ENDPOINTS` in the root .env names the inference hosts
the operator vouches for, as `https://host[:port]`, or as `http://address[:port]` for a
host in the LAN without TLS whose address is private (RFC 1918 or RFC 4193, written as an
address: a name cannot be shown to stay private at render time). The render keeps an
entry that leaves the stack when

  * the entry comes from the operator overlay, not from a layer below it;
  * it uses a provider that sends to `api_base` only, and `api_base` is a URL on a
    declared scheme, host and port;
  * its `api_key` is `os.environ/INFERENCE_HOST_<NAME>` or the literal `none`, and no
    other value of its `litellm_params` takes anything but such a variable from the
    environment (LiteLLM resolves `os.environ/` anywhere), so the entry sends no other
    secret of the gateway to that host; each variable is set in
    `$PAPAIA_CONFIG_DIR/ai/litellm/.env`;
  * it leaves the verification of the certificate on.

Its data class is the one the overlay declares, up to the highest; a route over plain http
is marked `model_info.plain_http: true` (the mark from a layer is never trusted) and
receives at most `internal` (lib/model_routes.py).

Test stack only: with `PAPAIA_TEST_EXTERNAL_MODEL=1` the render also keeps other routes
outside the stack, and then only when

  * every hosted entry uses a provider that sends to `api_base` only, names its endpoint
    as an `https://host[:port]` URL there and its key as `os.environ/TEST_HOSTED_<NAME>`,
    never the key itself;
  * all hosted entries share exactly one host and port;
  * the key sits in `$PAPAIA_CONFIG_DIR/ai/litellm/test-hosted.env` (mode 0600, nothing
    but the referenced variables), a file no backup archives, and not in
    `ai/litellm/.env`, which every backup carries.

The render marks each such entry `model_info.test_backend: true`; the mark from a layer
is never trusted.

Either way the route leaves through papaia-egress: it gets one more source, `litellm`,
whose allow list is exactly the hosts and ports of these entries, and a generated override
puts LiteLLM on an internal network of its own with papaia-egress as its HTTP(S) proxy.
The plain-http hosts are the source's `http` targets, to which papaia-egress forwards one
plain-HTTP request per connection instead of a tunnel.
The exit and that network run on the controller. In a distributed installation a declared
inference host is therefore a route only while LiteLLM runs on the controller node, whose
bundle then carries the override (lib/topology.py); the hosted test model is not available
there.

In every installation the configuration may not carry a `credential_list` (a credential
can bring its own `api_base` and key) nor set a proxy variable through
`environment_variables` (it would empty the proxy of the override).
"""

from __future__ import annotations

import ipaddress
import os
import re
import stat
from collections.abc import Iterator, Mapping
from pathlib import Path
from urllib.parse import SplitResult, urlsplit

import yaml

from . import common

FLAG = "PAPAIA_TEST_EXTERNAL_MODEL"
# The inference hosts the operator declared, a comma-separated list of https://host[:port]
# and http://private-address[:port].
TRUSTED_VAR = "PAPAIA_MODEL_TRUSTED_ENDPOINTS"
MAX_TRUSTED = 8
# The render's mark of a route to a declared host over plain http.
PLAIN_HTTP = "plain_http"
# Where a declared host may be reached over plain http: private ranges of the LAN, as an
# address literal. Not `is_private`, which also takes loopback, benchmark and reserved
# ranges. Link-local and IPv4-mapped IPv6 addresses stay refused: papaia-egress never
# reaches them.
_PLAIN_HTTP_RANGES = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_DEFAULT_PORTS = {"https": 443, "http": 80}
# Cloud metadata services with a unique local address, never an inference host; the same
# three papaia-egress blocks.
_METADATA_ADDRESSES = frozenset(
    ipaddress.ip_address(a) for a in ("fd00:ec2::254", "fd20:ce::254", "fd00:c1::a9fe:a9fe")
)
# The api_key of a declared host without authentication.
NO_KEY = "none"
# The installation's trust bundle (platform CA and imported company roots, docs/pki.md) as
# LiteLLM sees it; its compose command adds it to the public roots while the override
# names it here.
CA_BUNDLE_VAR = "PAPAIA_GATEWAY_CA_BUNDLE"
CA_BUNDLE = "/certs/trust/ca-bundle.pem"
KEY_FILE = "ai/litellm/test-hosted.env"
LITELLM_ENV = "ai/litellm/.env"
LITELLM_CONFIG = "ai/litellm/config.yaml"
SERVICE = "litellm"
# The source name of the gateway at papaia-egress; an add-on cannot take it while LiteLLM
# has a route outside the stack. agentgateway reaches the same routes as a source of its own
# (lib/agentgateway.py writes its side of the override).
SOURCE = "litellm"
AGENTGATEWAY_SOURCE = "agentgateway"
# The gateway profiles and their sources.
GATEWAY_SOURCES = (("litellm", SOURCE), ("agentgateway", AGENTGATEWAY_SOURCE))
MARK = "test_backend"
_ENV_REF = re.compile(r"^os\.environ/([A-Z][A-Z0-9_]{0,63})$")
# The namespace of the hosted key: no variable the LiteLLM container sets itself
# (DATABASE_URL, LITELLM_MASTER_KEY, ...) can be sent to the hosted host as its bearer.
_KEY_VAR = re.compile(r"^TEST_HOSTED_[A-Z0-9_]{1,52}$")
# The same for a declared inference host.
_HOST_KEY_VAR = re.compile(r"^INFERENCE_HOST_[A-Z0-9_]{1,48}$")
# A key of the operator for a model server inside the installation.
_MODEL_KEY_VAR = re.compile(r"^MODEL_KEY_[A-Z0-9_]{1,54}$")
# Proxy variables, in any spelling, that environment_variables of the configuration
# may not set: LiteLLM exports them into its process, over the override's values.
_PROXY_VARS = frozenset({"http_proxy", "https_proxy", "no_proxy", "all_proxy"})
_LOCAL_NAMES = ("localhost", "127.0.0.1", "::1")
# A service name in Docker's DNS: a letter first, so never a number or a hex address.
_LABEL = re.compile(r"[a-z](?:[a-z0-9_-]{0,61}[a-z0-9])?")
# Providers whose only endpoint is `api_base`; any other provider may take its endpoint
# from a cloud account, a region or its own default. A local and a hosted entry alike must
# use one of them.
LOCAL_PROVIDERS = frozenset(
    {"openai", "text-completion-openai", "hosted_vllm", "ollama", "ollama_chat"}
)
# litellm_params keys that name or select an endpoint besides `api_base`; a credential
# name pulls api_base and api_key from the credential_list.
_ENDPOINT_KEY = re.compile(
    r"url|endpoint|base|region|location|project|credential|^aws_|^vertex|^azure|^api_version$"
    r"|^watsonx|^databricks|^sagemaker|^bedrock"
)
# litellm_params that send a request, or a copy of it, to another model than the entry's
# own: fallbacks and mirroring. Routing is configured in router_settings and
# litellm_settings, where the class of a route is computed.
_ROUTING_PARAMS = (
    "fallbacks",
    "context_window_fallbacks",
    "content_policy_fallbacks",
    "context_window_fallback_dict",
    "silent_model",
)
# litellm_params.model of a strategy router: not a provider model, LiteLLM picks another
# model name for each request.
_STRATEGY_ROUTER = "auto_router/"
# The endpoints LiteLLM calls itself for its login; the browser-facing ones it never calls.
_LOGIN_KEYS = ("GENERIC_TOKEN_ENDPOINT", "GENERIC_USERINFO_ENDPOINT")
# Where the root .env names the identity provider the installation is configured with.
_IDP_KEYS = ("OIDC_ISSUER", "OIDC_TOKEN_URL")


class HostedModelError(ValueError):
    """A route outside the stack the render refuses; the message never carries a key."""


def enabled(env: dict[str, str]) -> bool:
    """The test switch is on only for the exact value `1`."""
    return env.get(FLAG) == "1"


def _root_env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(config_dir / ".env")


def _native_api_base(env: dict[str, str]) -> str | None:
    from . import localai_native  # imports gen_override, which imports egress

    if localai_native.runtime(env) != localai_native.NATIVE:
        return None
    return localai_native.api_base(env).rstrip("/")


def _compose_names(path: Path, profiles: set[str] | None) -> set[str]:
    """The names a compose file's services answer to in Docker's DNS: the service name,
    `container_name` and network aliases. With `profiles`, only services that are on."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return set()
    services = doc.get("services") if isinstance(doc, dict) else None
    found: set[str] = set()
    for name, body in (services or {}).items() if isinstance(services, dict) else ():
        body = body if isinstance(body, dict) else {}
        wanted = body.get("profiles") or []
        if profiles is not None and wanted and not profiles.intersection(map(str, wanted)):
            continue
        found.add(str(name))
        if isinstance(body.get("container_name"), str):
            found.add(body["container_name"])
        networks = body.get("networks")
        for net in networks.values() if isinstance(networks, dict) else ():
            aliases = net.get("aliases") if isinstance(net, dict) else None
            found.update(str(a) for a in aliases or [] if isinstance(aliases, list))
    return {n.lower() for n in found if _LABEL.fullmatch(n.lower())}


def stack_names(repo_root: Path, config_dir: Path, active_addons: list[dict]) -> frozenset[str]:
    """Every name a service of the rendered stack answers to: the core compose services of
    the active profiles (and those without a profile) and the services of the active
    add-ons. A short name outside this set is not a service of the stack: Docker's DNS
    forwards it to the host's resolver, whose search domains may reach any host."""
    from . import compat, deployment

    raw = _root_env(config_dir).get("COMPOSE_PROFILES", "")
    profiles = {p.strip() for p in raw.split(",") if p.strip()}
    names: set[str] = set()
    root = repo_root / "src" / "docker-compose.yml"
    if root.is_file():
        for path in compat.compose_files(root):
            names |= _compose_names(path, profiles)
    for addon in active_addons:
        if not addon.get("name"):
            continue  # a profile layer: its services are in the core compose
        path = deployment.resolve_addon_path(addon, repo_root) / "docker-compose.yml"
        names |= _compose_names(path, None)
    return frozenset(names)


def _clean_url(value: object) -> SplitResult | None:
    """The parts of an http(s) URL every client reads alike, or None: printable ASCII
    only, no backslash, no user information, a valid port, and urlsplit gives back the
    very same string."""
    if not isinstance(value, str) or not value or "\\" in value:
        return None
    if any(not "\x21" <= char <= "\x7e" for char in value):
        return None
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 -- raises ValueError for a port out of range
    except ValueError:
        return None
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or "@" in parts.netloc
        or parts.geturl() != value
    ):
        return None
    return parts


def _params(entry: object) -> dict | None:
    if not isinstance(entry, dict) or not isinstance(entry.get("litellm_params"), dict):
        return None
    return entry["litellm_params"]


def _provider(params: dict) -> str | None:
    custom = params.get("custom_llm_provider")
    if custom is not None:
        return custom if isinstance(custom, str) else None
    model = params.get("model")
    if not isinstance(model, str) or "/" not in model:
        return None  # LiteLLM would guess the provider from the model name
    return model.split("/", 1)[0]


def _endpoint_keys(params: dict) -> list[str]:
    """Keys besides api_base that name or select an endpoint."""
    return sorted(
        str(key)
        for key in params
        if key != "api_base" and _ENDPOINT_KEY.search(str(key).lower())
    )


def is_local(
    entry: object,
    config_dir: Path,
    env: dict[str, str] | None = None,
    names: frozenset[str] | None = None,
) -> bool:
    """True when the entry routes to a service inside the stack or to the native LocalAI
    of this host. An entry without litellm_params is no route at all.

    Local means all of: a provider whose only endpoint is api_base (LOCAL_PROVIDERS), no
    other endpoint key, and an api_base whose host is one of `names` (stack_names) or the
    exact address of the native LocalAI. With `names` None only the service-name grammar
    is checked; the render, the exit and the override always pass the stack's names.
    Everything else -- no api_base, one from the environment, a name with a domain, an
    address, a short name the stack does not define, a URL clients read differently --
    leaves the stack."""
    params = _params(entry)
    if params is None:
        return True
    if _provider(params) not in LOCAL_PROVIDERS or _endpoint_keys(params):
        return False
    base = params.get("api_base")
    parts = _clean_url(base)
    if parts is None:
        return False
    env = _root_env(config_dir) if env is None else env
    native = _native_api_base(env)
    if native is not None and base.rstrip("/") == native:
        return True
    host = parts.hostname
    if not _LABEL.fullmatch(host):
        return False
    return names is None or host in names


def _name(entry: object) -> str:
    name = entry.get("model_name") if isinstance(entry, dict) else None
    return name if isinstance(name, str) and name else "<unnamed>"


def _endpoint(entry: dict) -> tuple[str, int]:
    """The host and port of a hosted entry, which must be an explicit https URL."""
    from . import egress

    name = _name(entry)
    params = entry["litellm_params"]
    if _provider(params) not in LOCAL_PROVIDERS:
        allowed = ", ".join(f"{p}/" for p in sorted(LOCAL_PROVIDERS))
        raise HostedModelError(
            f"model '{name}': a hosted model needs a provider that sends to api_base only"
            f" ({allowed}), as the model prefix or custom_llm_provider"
        )
    base = params.get("api_base")
    if not isinstance(base, str) or base.startswith("os.environ/"):
        raise HostedModelError(
            f"model '{name}': a hosted model needs api_base as an explicit https://host URL,"
            " so the exit can allow exactly that host"
        )
    others = _endpoint_keys(params)
    if others:
        raise HostedModelError(
            f"model '{name}': litellm_params.{others[0]} names another endpoint; a hosted"
            " model sends only to its api_base"
        )
    parts = _clean_url(base)
    if parts is None or parts.scheme != "https":
        raise HostedModelError(
            f"model '{name}': api_base must be an https://host[:port] URL without user"
            " information"
        )
    if parts.query or parts.fragment:
        # A key in the URL would sit in the rendered file, which every backup carries.
        raise HostedModelError(
            f"model '{name}': api_base must not carry a query or fragment; the key belongs in"
            f" $PAPAIA_CONFIG_DIR/{KEY_FILE}"
        )
    port = parts.port or 443
    try:
        host = egress.allowed_host(parts.hostname)
    except ValueError as exc:
        raise HostedModelError(f"model '{name}': api_base: {exc}") from None
    return host, port


def declared_endpoints(env: dict[str, str]) -> frozenset[tuple[str, str, int]]:
    """The scheme, host and port of each entry of `PAPAIA_MODEL_TRUSTED_ENDPOINTS`;
    HostedModelError for a value that is not a list of `https://host[:port]` addresses
    outside the stack and `http://address[:port]` addresses in a private range."""
    from . import egress

    items = env.get(TRUSTED_VAR, "").replace(",", " ").split()
    if len(items) > MAX_TRUSTED:
        raise HostedModelError(f"{TRUSTED_VAR}: at most {MAX_TRUSTED} endpoints")
    found: set[tuple[str, str, int]] = set()
    for number, item in enumerate(items, 1):
        # The value is never repeated: a URL may carry a password.
        where = f"{TRUSTED_VAR}, entry {number}"
        parts = _clean_url(item)
        if (
            parts is None
            or parts.path not in ("", "/")
            or "?" in item
            or "#" in item
            or parts.port == 0
        ):
            raise HostedModelError(
                f"{where}: must be https://host[:port] or http://address[:port] without user,"
                " path, query or fragment"
            )
        try:
            host = egress.allowed_host(parts.hostname)
        except ValueError as exc:
            raise HostedModelError(f"{where}: {exc}") from None
        address = _address(host)
        if address is not None and (
            address.is_loopback
            or address.is_link_local
            or address.is_unspecified
            or address.is_multicast
            or address in _METADATA_ADDRESSES
        ):
            raise HostedModelError(f"{where}: {host} is not the address of an inference host")
        if parts.scheme == "http" and not _plain_http_address(address):
            raise HostedModelError(
                f"{where}: plain http is allowed only for a private address of the LAN"
                " (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7), written as the"
                " address, not a name, which cannot be shown to stay private; use"
                " https://host[:port] for anything else"
            )
        port = parts.port or _DEFAULT_PORTS[parts.scheme]
        if any((h, p) == (host, port) and sc != parts.scheme for sc, h, p in found):
            raise HostedModelError(f"{where}: {host}:{port} is declared with http and https")
        found.add((parts.scheme, host, port))
    return frozenset(found)


def trusted_endpoints(env: dict[str, str]) -> frozenset[tuple[str, int]]:
    """The hosts and ports of `PAPAIA_MODEL_TRUSTED_ENDPOINTS`, either scheme
    (declared_endpoints)."""
    return frozenset((host, port) for _, host, port in declared_endpoints(env))


def _plain_http_address(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
) -> bool:
    """True for an address of a private range of the LAN, never an IPv4-mapped IPv6
    address (papaia-egress blocks ::ffff:0:0/96)."""
    if address is None:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return False
    return any(address.version == n.version and address in n for n in _PLAIN_HTTP_RANGES)


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _target(entry: object) -> tuple[str, str, int] | None:
    """Scheme, host and port of an entry that sends to an http(s) `api_base` and nowhere
    else, else None. Matched against declared_endpoints with its scheme: a host declared
    for https is not reached over http, nor the other way round."""
    from . import egress

    params = _params(entry)
    if params is None or _provider(params) not in LOCAL_PROVIDERS or _endpoint_keys(params):
        return None
    parts = _clean_url(params.get("api_base"))
    if parts is None or parts.query or parts.fragment:
        return None
    try:
        host = egress.normalise_host(parts.hostname)
    except ValueError:
        return None
    return parts.scheme, host, parts.port or _DEFAULT_PORTS[parts.scheme]


def _destination(entry: object) -> tuple[str, int] | None:
    """Host and port of _target."""
    target = _target(entry)
    return None if target is None else (target[1], target[2])


def _server_hosts(variable: str, env: Mapping[str, str]) -> frozenset[str]:
    """The names under which the stack's own server of the key `variable` answers, while the
    installation runs it; empty for any other variable."""
    from . import localai_native  # imports gen_override, which imports egress

    profiles = common.cluster_profiles(dict(env))
    if variable == "LOCALAI_API_KEY" and "localai" in profiles:
        native = localai_native.runtime(dict(env)) == localai_native.NATIVE
        return frozenset({"host.docker.internal" if native else "localai"})
    if variable == "VOICE_API_KEY" and "voice" in profiles:
        return frozenset({"speaches", "chatterbox"})
    return frozenset()


def may_take_key(variable: str, base: str, local: bool, env: Mapping[str, str]) -> bool:
    """Whether a model at `base` may take its key from `variable`. Outside the installation:
    the key of an inference host or of the hosted test model. Inside it: a MODEL_KEY_ of the
    operator, or the key of one of the stack's own servers for a model on that server.
    `local` is is_local of the entry, `env` the root .env."""
    if not local:
        return bool(_HOST_KEY_VAR.fullmatch(variable) or _KEY_VAR.fullmatch(variable))
    if _MODEL_KEY_VAR.fullmatch(variable):
        return True
    return urlsplit(base).hostname in _server_hosts(variable, env)


def _env_references(value: object) -> Iterator[str]:
    """Every string in `value` that LiteLLM replaces by a variable of its environment; it
    does so at any depth of the configuration."""
    if isinstance(value, str):
        if value.startswith("os.environ/"):
            yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _env_references(item)
    elif isinstance(value, list):
        for item in value:
            yield from _env_references(item)


def _host_key_var(value: object) -> str | None:
    """The variable of `os.environ/INFERENCE_HOST_<NAME>`, else None."""
    match = _ENV_REF.match(value) if isinstance(value, str) else None
    if match is None or not _HOST_KEY_VAR.fullmatch(match.group(1)):
        return None
    return match.group(1)


def _check_host_entry(entry: dict, config_dir: Path) -> None:
    """What an entry to a declared inference host may take from the gateway: the variables
    of that host, or nothing at all. Without a key LiteLLM would fall back to a provider
    variable such as OPENAI_API_KEY and send that to the host. No message repeats a
    value: it may be the key itself."""
    params = entry["litellm_params"]
    name = _name(entry)
    if params.get("ssl_verify", True) is not True:
        raise HostedModelError(
            f"model '{name}': the certificate of a declared inference host is always"
            " verified; remove ssl_verify and import a company root with 'papaia-ctl setup"
            " --ca-bundle=FILE'"
        )
    key = params.get("api_key")
    if key != NO_KEY and _host_key_var(key) is None:
        raise HostedModelError(
            f"model '{name}': api_key must be os.environ/INFERENCE_HOST_<NAME>"
            f" (upper case) with the key in $PAPAIA_CONFIG_DIR/{LITELLM_ENV}, or"
            f" '{NO_KEY}' for a host without authentication"
        )
    keys = common.parse_env_file(config_dir / LITELLM_ENV)
    for reference in _env_references(params):
        variable = _host_key_var(reference)
        if variable is None:
            raise HostedModelError(
                f"model '{name}': litellm_params may take only os.environ/INFERENCE_HOST_<NAME>"
                " from the environment; everything in them goes to the declared host"
            )
        if not keys.get(variable):
            raise HostedModelError(
                f"model '{name}': {variable} is not set in $PAPAIA_CONFIG_DIR/{LITELLM_ENV}"
            )


def _check_host_environment(config: dict) -> None:
    """`environment_variables` would overwrite a host's key with whatever it names, another
    secret of the gateway included."""
    variables = config.get("environment_variables")
    if isinstance(variables, dict) and any(
        str(key).upper().startswith("INFERENCE_HOST_") for key in variables
    ):
        raise HostedModelError(
            f"{LITELLM_CONFIG}: environment_variables may not set INFERENCE_HOST_<NAME>; the"
            f" keys of a declared inference host come from $PAPAIA_CONFIG_DIR/{LITELLM_ENV}"
        )


def layer_entries(config: object) -> list:
    """The entries of a configuration's model_list, as they are now."""
    models = config.get("model_list") if isinstance(config, dict) else None
    return list(models) if isinstance(models, list) else []


def _key_var(entry: dict) -> str:
    key = entry["litellm_params"].get("api_key")
    match = _ENV_REF.match(key) if isinstance(key, str) else None
    if match is None or not _KEY_VAR.fullmatch(match.group(1)):
        # The value is never repeated: it may be the key itself.
        raise HostedModelError(
            f"model '{_name(entry)}': api_key must be os.environ/TEST_HOSTED_<NAME> (upper"
            f" case), with the key in $PAPAIA_CONFIG_DIR/{KEY_FILE}"
        )
    return match.group(1)


def _owners(config_dir: Path) -> set[int]:
    """Who may own the key file: the user running papaia-ctl and the owner of the
    configuration directory (the installing user, when papaia-ctl runs as root)."""
    return {os.geteuid(), config_dir.stat().st_uid}


def _check_key_file(config_dir: Path, variables: set[str]) -> None:
    path = config_dir / KEY_FILE
    try:
        # lstat: a symbolic link is refused, not followed. The backups leave out the
        # link only; a target inside the configuration directory would be archived.
        info = path.lstat()
    except FileNotFoundError:
        raise HostedModelError(
            f"$PAPAIA_CONFIG_DIR/{KEY_FILE} is missing; it holds the key of the hosted model"
        ) from None
    if not stat.S_ISREG(info.st_mode):
        raise HostedModelError(
            f"$PAPAIA_CONFIG_DIR/{KEY_FILE} must be a regular file, not a symbolic link or"
            " anything else"
        )
    if info.st_uid not in _owners(config_dir):
        raise HostedModelError(
            f"$PAPAIA_CONFIG_DIR/{KEY_FILE} must belong to the user who installed papAIa"
        )
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise HostedModelError(f"$PAPAIA_CONFIG_DIR/{KEY_FILE} must have mode 0600")
    keys = common.parse_env_file(path)
    for var in sorted(variables):
        if not keys.get(var):
            raise HostedModelError(f"$PAPAIA_CONFIG_DIR/{KEY_FILE} does not set {var}")
    others = sorted(set(keys) - variables)
    if others:
        # The file is an env_file of LiteLLM: any other variable would change its settings.
        raise HostedModelError(
            f"$PAPAIA_CONFIG_DIR/{KEY_FILE} sets {', '.join(others)}; it may hold only the"
            " keys the hosted models reference"
        )
    backed_up = common.parse_env_file(config_dir / LITELLM_ENV)
    for var in sorted(variables):
        # An empty variable there is no key; the key file, loaded after it, wins.
        if backed_up.get(var):
            raise HostedModelError(
                f"{var} is set in $PAPAIA_CONFIG_DIR/{LITELLM_ENV}, which every backup"
                f" carries; keep it only in $PAPAIA_CONFIG_DIR/{KEY_FILE}"
            )


def _check_settings(config: object) -> None:
    """Keys that would give a request another route than the one of its model entry."""
    if not isinstance(config, dict):
        return
    router = config.get("router_settings")
    if isinstance(router, dict) and router.get("default_litellm_params") not in (None, {}):
        # LiteLLM merges them into the calls of every model, whatever the entry says.
        raise HostedModelError(
            f"{LITELLM_CONFIG}: router_settings.default_litellm_params is not supported; give"
            " each model its parameters in its own litellm_params"
        )
    for entry in layer_entries(config):
        params = _params(entry)
        if params is None:
            continue
        found = [key for key in _ROUTING_PARAMS if key in params]
        if found:
            raise HostedModelError(
                f"model '{_name(entry)}': litellm_params.{found[0]} is not supported; a model"
                " names no other model in its parameters. Fallbacks between models of"
                " model_list go into router_settings.fallbacks"
            )
        if str(params.get("model")).startswith(_STRATEGY_ROUTER):
            raise HostedModelError(
                f"model '{_name(entry)}': {_STRATEGY_ROUTER} models are not supported; a model"
                " of model_list names the provider model it calls"
            )
    if config.get("credential_list"):
        # A credential brings its own api_base and key; an entry would use them over the
        # checked api_base, and a key would sit in the rendered file.
        raise HostedModelError(
            f"{LITELLM_CONFIG}: credential_list is not supported; give each model its"
            " api_base and api_key: os.environ/<VAR>"
        )
    variables = config.get("environment_variables")
    if isinstance(variables, dict):
        found = sorted(str(k) for k in variables if str(k).lower() in _PROXY_VARS)
        if found:
            raise HostedModelError(
                f"{LITELLM_CONFIG}: environment_variables may not set {', '.join(found)}; the"
                " proxy of LiteLLM is set by the render"
            )


def _require_gateway_on_controller(config_dir: Path) -> None:
    """A declared inference host in a distributed installation: papaia-egress and the
    internal network the model gateway reaches it over are on the controller, so the
    gateway must be too."""
    from . import gateway_address, topology

    if not topology.is_distributed(config_dir):
        return
    try:
        topo = topology.load_config(config_dir)
    except topology.TopologyError as exc:
        raise HostedModelError(
            f"a declared inference host: the topology of deployment.yaml is unusable: {exc}"
        ) from exc
    gateway = gateway_address.active(_root_env(config_dir))
    label = "agentgateway" if gateway == gateway_address.AGENTGATEWAY else "LiteLLM"
    node = topo.node_of(gateway)
    if node != topo.controller:
        raise HostedModelError(
            f"a declared inference host needs {label} on the controller node"
            f" '{topo.controller}', where papaia-egress runs; this topology places it on node"
            f" '{node}'. An inference host for a gateway on another node is not supported"
            " (docs/model-gateway.md)"
        )


def guard(
    config: dict,
    config_dir: Path,
    names: frozenset[str],
    overlay: object = None,
    below: list | None = None,
) -> dict:
    """LiteLLM's merged configuration as the render may write it. Raises HostedModelError
    for a route outside the stack that is neither a declared inference host nor allowed by
    the test switch, and for a routing setting that is not supported (_check_settings),
    whichever layer brought it. `names` are the service names of the
    rendered stack (stack_names), `overlay` the operator overlay's own layer and `below` the
    entries of the layers under it (layer_entries): only an entry the overlay adds may
    address a declared inference host."""
    from . import topology

    _check_settings(config)
    models = config.get("model_list") if isinstance(config, dict) else None
    if not isinstance(models, list):
        return config
    env = _root_env(config_dir)
    outside = []
    for entry in models:
        if isinstance(entry, dict) and isinstance(entry.get("model_info"), dict):
            entry["model_info"].pop(MARK, None)  # only the render decides
            entry["model_info"].pop(PLAIN_HTTP, None)
            if not entry["model_info"]:
                del entry["model_info"]
        if not is_local(entry, config_dir, env, names):
            outside.append(entry)
    if not outside:
        return config
    declared = declared_endpoints(env)
    # The aliases are copies of entries under another name, so the parameters decide. A
    # lower layer that copies the overlay's parameters is told apart by its own name.
    own = [_params(e) for e in layer_entries(overlay)]
    lower = [(_name(e), _params(e)) for e in below or []]
    trusted, hosted = [], []
    for entry in outside:
        if (
            _target(entry) in declared
            and _params(entry) in own
            and (_name(entry), _params(entry)) not in lower
        ):
            trusted.append(entry)
        else:
            hosted.append(entry)
    if hosted and not enabled(env):
        listed = ", ".join(f"'{_name(e)}'" for e in hosted)
        raise HostedModelError(
            f"{LITELLM_CONFIG}: model(s) {listed} route outside the stack. An inference host"
            f" of your own is a route when {TRUSTED_VAR} in $PAPAIA_CONFIG_DIR/.env names"
            " its https://host[:port] (or http://address[:port] for a private address of the"
            " LAN) and the overlay addresses it with that scheme (docs/model-gateway.md);"
            f" the shipped model stays local, and a hosted model is allowed only in the"
            f" test stack ({FLAG}=1)"
        )
    if hosted and topology.is_distributed(config_dir):
        raise HostedModelError(
            f"{FLAG}=1: the hosted test model runs on a single host only, not on a distributed"
            " installation"
        )
    if trusted:
        _require_gateway_on_controller(config_dir)
        _check_host_environment(config)
    for entry in trusted:
        _check_host_entry(entry, config_dir)
        if _target(entry)[0] == "http":
            info = entry.get("model_info")
            entry["model_info"] = {**(info if isinstance(info, dict) else {}), PLAIN_HTTP: True}
    if not hosted:
        return config
    endpoints = {_endpoint(e) for e in hosted}
    if len(endpoints) != 1:
        found = ", ".join(f"{h}:{p}" for h, p in sorted(endpoints))
        raise HostedModelError(
            f"{LITELLM_CONFIG}: the hosted models must share one host and port, found {found}"
        )
    _check_key_file(config_dir, {_key_var(e) for e in hosted})
    for entry in hosted:
        info = entry.get("model_info")
        entry["model_info"] = {**(info if isinstance(info, dict) else {}), MARK: True}
    return config


def _rendered_models(config_dir: Path) -> list:
    path = config_dir / LITELLM_CONFIG
    if not path.is_file():
        return []
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        return []
    models = config.get("model_list") if isinstance(config, dict) else None
    return models if isinstance(models, list) else []


def rendered_stack_names(config_dir: Path, repo_root: Path | None) -> frozenset[str]:
    """stack_names of the installation as the render sees it: the active profile layers
    and add-ons of deployment.yaml, add-on paths relative to `repo_root` (else the
    working directory, as gen_override and egress resolve them)."""
    from . import deployment

    base = repo_root if repo_root is not None else Path.cwd()
    addons = deployment.active_addons(deployment.load(config_dir))
    return stack_names(base, config_dir, addons)


def _outside(
    config_dir: Path, names: frozenset[str], env: dict[str, str]
) -> tuple[list[dict], list[dict]]:
    """The rendered entries that leave the stack and may: those of a declared inference
    host, and those of the test stack's hosted model. Read from the rendered file and
    classified again against the stack's `names` and the declared hosts: the rendered file
    is not trusted, a hand edit after the render cannot add a local route."""
    if not enabled(env) and not env.get(TRUSTED_VAR, "").strip():
        return [], []
    outside = [
        e for e in _rendered_models(config_dir) if not is_local(e, config_dir, env, names)
    ]
    if not outside:
        return [], []
    declared = declared_endpoints(env)
    trusted, hosted = [], []
    for entry in outside:
        info = entry.get("model_info") if isinstance(entry, dict) else None
        marked = isinstance(info, dict) and info.get(MARK) is True
        if _target(entry) in declared and not marked:
            trusted.append(entry)
        elif enabled(env):
            hosted.append(entry)
    return trusted, hosted


def outside_entries(config_dir: Path, names: frozenset[str]) -> list[dict]:
    """The rendered entries that leave the stack through papaia-egress."""
    trusted, hosted = _outside(config_dir, names, _root_env(config_dir))
    return trusted + hosted


def _gateway_profiles(env: dict[str, str]) -> set[str]:
    return set(common.cluster_profiles(env))


def declared_routes(config_dir: Path, names: frozenset[str]) -> list[tuple[str, int]]:
    """Those routes of the rendered configuration that go to a declared inference host."""
    trusted, _ = _outside(config_dir, names, _root_env(config_dir))
    return sorted({_destination(e) for e in trusted})


def plain_http_routes(config_dir: Path, names: frozenset[str]) -> list[tuple[str, str, int]]:
    """Model name, host and port of each route of the rendered configuration to a
    declared inference host over plain http, sorted."""
    trusted, _ = _outside(config_dir, names, _root_env(config_dir))
    found = set()
    for entry in trusted:
        scheme, host, port = _target(entry)
        if scheme == "http":
            found.add((_name(entry), host, port))
    return sorted(found)


def routes(config_dir: Path, names: frozenset[str]) -> list[tuple[str, int]]:
    """The hosts and ports outside the stack the rendered configuration sends models to,
    sorted; empty while every route stays inside."""
    trusted, hosted = _outside(config_dir, names, _root_env(config_dir))
    test = {_endpoint(e) for e in hosted}
    if len(test) > 1:
        raise HostedModelError(f"{LITELLM_CONFIG}: the hosted models must share one host")
    return sorted({_destination(e) for e in trusted} | test)


def network(env: dict[str, str], source: str = SOURCE) -> str:
    project = env.get("PAPAIA_PROJECT") or env.get("COMPOSE_PROJECT_NAME") or "papaia"
    return f"{project}-{source}-egress"


def override_path(config_dir: Path) -> Path:
    return config_dir / "overrides" / f"docker-compose.{SERVICE}.hosted-model.override.yml"


def no_proxy_ranges(env: dict[str, str]) -> list[str]:
    """The assigned range of `papaia-net` (PAPAIA_SUBNET_POOL, lib/subnet_pool.py), which
    LiteLLM reaches directly by address as it does by name; never its exit network. []
    without a pool, or with one the render refuses anyway."""
    from . import subnet_pool

    try:
        subnet = subnet_pool.core_subnet(env, "papaia-net")
    except subnet_pool.SubnetPoolError:
        return []
    return [subnet] if subnet else []


def _no_proxy(config_dir: Path, outside: set[str], stack: frozenset[str]) -> str:
    """The names LiteLLM reaches without the proxy: itself, the model services inside the
    stack, and the host of its login -- the token and userinfo endpoints, and only where
    they point at the identity provider the root .env configures (bundled Keycloak or the
    external issuer). Everything else goes to papaia-egress, which allows only the routes
    outside the stack (`outside`, their hosts)."""
    names = set(_LOCAL_NAMES)
    env = _root_env(config_dir)
    idp: set[str] = set()
    for key in _IDP_KEYS:
        parts = _clean_url(env.get(key))
        if parts is not None:
            idp.add(parts.hostname)
    for entry in _rendered_models(config_dir):
        params = _params(entry)
        if params is None or not is_local(entry, config_dir, env, stack):
            continue
        try:
            found = urlsplit(str(params["api_base"])).hostname
        except ValueError:
            continue
        if found:
            names.add(found.lower())
    login = common.parse_env_file(config_dir / LITELLM_ENV)
    for key in _LOGIN_KEYS:
        parts = _clean_url(login.get(key))
        if parts is not None and parts.hostname in idp:
            names.add(parts.hostname)
    names -= outside
    return ",".join(sorted(names))


def generate_override(config_dir: Path, repo_root: Path | None = None) -> Path | None:
    """Write the override that puts LiteLLM behind papaia-egress while a route leaves the
    stack; remove it otherwise."""
    from . import egress

    out = override_path(config_dir)
    names = rendered_stack_names(config_dir, repo_root)
    found = routes(config_dir, names)
    if not found or "litellm" not in _gateway_profiles(_root_env(config_dir)):
        out.unlink(missing_ok=True)
        return None
    env = _root_env(config_dir)
    net = network(env)
    proxy = f"http://{egress.alias(SOURCE)}:{egress.PORT}"
    outside = {host for host, _ in found}
    no_proxy = ",".join(n for n in (_no_proxy(config_dir, outside, names),
                                     *no_proxy_ranges(env)) if n)
    litellm: dict = {}
    trusted, hosted = _outside(config_dir, names, env)
    if hosted:
        litellm["env_file"] = [{"path": f"${{PAPAIA_CONFIG_DIR}}/{KEY_FILE}", "required": True}]
    # HTTP_PROXY as well: plain http to a host outside the stack then goes to the exit,
    # which forwards it to a declared http host only, instead of directly over papaia-net.
    litellm["environment"] = {
        "HTTPS_PROXY": proxy,
        "https_proxy": proxy,
        "HTTP_PROXY": proxy,
        "http_proxy": proxy,
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
    }
    if trusted:
        # A host inside the operator's network usually has a certificate of a company CA.
        litellm["environment"][CA_BUNDLE_VAR] = CA_BUNDLE
    # `papaia-net` is the key of the core network in the compose files.
    litellm["networks"] = {"papaia-net": {}, net: {}}
    override = {
        "services": {
            SERVICE: litellm,
            egress.SERVICE: {
                "networks": {
                    egress.EGRESS_NETWORK: {},
                    net: {"aliases": [egress.alias(SOURCE)]},
                }
            },
        },
        "networks": {net: {"name": net, "internal": True}},
    }
    common.atomic_write(out, common.generated_override_text(override))
    return out


def egress_sources(config_dir: Path, repo_root: Path | None = None) -> list[dict]:
    """The sources of the model gateways at papaia-egress while a route leaves the stack,
    one for each gateway that runs, with the same allow list. A declared inference host
    named by a private address is opened as exactly that address; a name that resolves to
    one needs security/egress-internal-targets.yaml."""
    from . import egress

    names = rendered_stack_names(config_dir, repo_root)
    found = routes(config_dir, names)
    if not found:
        return []
    ports: dict[str, list[int]] = {}
    for host, port in found:
        ports.setdefault(host, []).append(port)
    declared = {host for host, port in found
                if (host, port) in trusted_endpoints(_root_env(config_dir))}
    plain: dict[str, list[int]] = {}
    for _, host, port in plain_http_routes(config_dir, names):
        if port not in plain.setdefault(host, []):
            plain[host].append(port)
    internal = []
    for host in sorted(declared):
        address = _address(host)
        if address is not None and not address.is_global:
            internal.append(f"{address}/{address.max_prefixlen}")
    source = {
        "allow": [{"host": host, "ports": ports[host]} for host in sorted(ports)],
        "internal": internal,
    }
    if plain:
        # The targets papaia-egress forwards plain-HTTP requests to; only while one exists,
        # so the configuration stays readable for a proxy without that support.
        source["http"] = [{"host": host, "ports": sorted(plain[host])} for host in sorted(plain)]
    profiles = _gateway_profiles(_root_env(config_dir))
    return [{"name": name, "alias": egress.alias(name), **source}
            for profile, name in GATEWAY_SOURCES if profile in profiles]

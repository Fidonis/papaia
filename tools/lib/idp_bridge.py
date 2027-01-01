"""The address `keycloak:8443` with an external Keycloak (ADR 0060).

Add-ons reach the identity provider as `https://keycloak:8443`, on networks that may have no
route out of the host. With `AUTH_PROVIDER=external_oidc` the bundled Keycloak does not run
and nothing answers there. While the issuer is the address of a Keycloak realm
(`https://<host>[:port][/<path>]/realms/<realm>`), the profile `idp-bridge` runs an HAProxy
that carries the name: src/infra/idp-bridge/docker-compose.yml. This module decides when it
runs, renders its configuration and settles whom an add-on trusts.

**What passes.** The paths of the one realm, `/realms/<realm>` and `/admin/realms/<realm>`
(the directory papaia Flow reads), with or without the path the issuer has in front of
`/realms`. Everything else is refused, the master realm first of all, and so is a path with a
dot segment, an empty segment, a matrix parameter or an encoded slash, dot or percent sign,
which the provider or a proxy before it could read as another path. The provider judges the
token of every call, as it does for a caller outside. Headers that name a client address or a
client certificate are removed: the provider sees the address of this installation and
nothing a caller made up.

**Whom an add-on trusts.** The certificate of `keycloak:8443` is the platform PKI's; an
add-on that calls the provider at its public address needs the public roots. With an external
provider the core used to clear the variables an add-on lists under `local_ca_env`, which
leaves the public roots alone. For an add-on that attaches `keycloak`, a variable that names
the local CA now names `certs/trust/idp-ca.pem` instead: the trust bundle of the installation
(platform CA and company roots) followed by the public roots of the host papaia-ctl runs on.
Both addresses are trusted with it. An add-on that does not attach `keycloak` keeps the
cleared variables. Without public roots on the host there is no such file, and every variable
is cleared as before; `doctor` says so.

A provider that is no Keycloak gets none of this: its addresses do not have the form the
add-ons call.
"""

from __future__ import annotations

import ipaddress
import os
import re
import ssl
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import addon_core_env, common

PROFILE = "idp-bridge"
SERVICE = "idp-bridge"
# The name and port of the bundled Keycloak on the stack's networks, which the bridge takes.
NAME = "keycloak"
PORT = 8443
ORIGIN = f"https://{NAME}:{PORT}"
CONFIG_FILE = Path("infra") / "idp-bridge" / "haproxy.cfg"
# Inside the container, on its loopback address only: the health check and the question
# `doctor` asks the provider through the bridge.
HEALTH_PORT = 8081
ISSUER_PATH = "/issuer"
# The question as `doctor` asks it in the container. With `nc`: the image's `wget` shows
# nothing of an answer that is an error.
ASK_ISSUER = (
    "sh", "-c",
    f"printf 'GET {ISSUER_PATH} HTTP/1.0\\r\\n\\r\\n' | nc -w 20 127.0.0.1 {HEALTH_PORT}",
)
# HAProxy loads every certificate of the folder: the public roots of the image and the trust
# bundle mounted beside them.
ROOTS_DIR = "/etc/ssl/certs"

LOCAL_CA = "local-ca.crt"
ADDON_CA = Path("certs") / "trust" / "idp-ca.pem"
_PUBLIC_MARK = "# Public roots of the host:"
# Where a host keeps its public roots, besides what Python's OpenSSL names: Debian and
# Ubuntu, Fedora and RHEL, SUSE, macOS and Alpine.
_ROOT_FILES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
)
_MAX_ROOTS_BYTES = 4 * 1024 * 1024
# Variables that name a CA file wherever they are set. Empty, they mean the roots of the
# image, which do not include the platform CA.
_CA_FILE_VARIABLES = frozenset(
    {"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"}
)

# The endpoints of the root `.env` an add-on takes as `default_from_core`.
_ENDPOINTS = {"OIDC_TOKEN_URL": "token", "OIDC_JWKS_URL": "certs"}

_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(\.{_LABEL})*\Z")
_SEGMENT = re.compile(r"[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}\Z")
# `${VAR:?message}`, the form of a value an add-on's compose file insists on.
_INSISTS = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?\?[^}]*\}")
_REALM_IN_ADDRESS = re.compile(
    rf"https://{NAME}:{PORT}(?:/[^/\s\"']+)*?/realms/([^/\s\"'?]+)"
)


class IssuerError(ValueError):
    """An issuer the bridge cannot stand for. The message says why."""


@dataclass(frozen=True)
class Issuer:
    """The parts of a Keycloak realm's address."""

    host: str
    port: int
    prefix: str  # the path in front of /realms, "" or "/auth"
    realm: str

    @property
    def authority(self) -> str:
        return self.host if self.port == 443 else f"{self.host}:{self.port}"

    @property
    def internal(self) -> str:
        """The realm's address inside the stack."""
        return f"{ORIGIN}{self.prefix}/realms/{self.realm}"


def external(root: Mapping[str, str]) -> bool:
    return root.get("AUTH_PROVIDER") == "external_oidc"


def parse(issuer: str) -> Issuer:
    """The parts of `issuer`; IssuerError when it is no Keycloak realm or one the bridge
    cannot reach with a checked certificate."""
    try:
        parts = urlsplit(issuer.strip())
        host, port = (parts.hostname or "").lower(), parts.port or 443
    except ValueError:
        raise IssuerError("it is not a URL") from None
    segments = parts.path.rstrip("/").split("/")[1:]
    if len(segments) < 2 or segments[-2] != "realms":
        raise IssuerError("it is not the address of a Keycloak realm (.../realms/<realm>)")
    if parts.scheme != "https":
        raise IssuerError("it is not https")
    if parts.username is not None or parts.query or parts.fragment:
        raise IssuerError("it carries more than an address")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise IssuerError("it names an IP address, and a certificate is checked for a name")
    if not _HOST.match(host):
        raise IssuerError("its host name cannot be used")
    if host == "localhost" or host.endswith(".localhost") or host == NAME:
        raise IssuerError(f"the name {host} does not lead out of a container")
    *prefix, _realms, realm = segments
    if not all(_SEGMENT.match(part) for part in (*prefix, realm)):
        raise IssuerError("its path has characters the bridge does not pass")
    if realm == "master":
        raise IssuerError("it is the master realm, which administers every other realm")
    return Issuer(host, port, "".join(f"/{part}" for part in prefix), realm)


def target(root: Mapping[str, str]) -> Issuer | None:
    """The realm the bridge stands for in the installation with the root `.env` `root`; None
    with the bundled Keycloak or an issuer it cannot stand for."""
    if not external(root):
        return None
    try:
        return parse(root.get("OIDC_ISSUER", ""))
    except IssuerError:
        return None


def problem(root: Mapping[str, str]) -> str | None:
    """Why an installation with an external provider has no bridge, or None."""
    if not external(root):
        return None
    try:
        parse(root.get("OIDC_ISSUER", ""))
    except IssuerError as exc:
        return f"OIDC_ISSUER={root.get('OIDC_ISSUER', '')}: {exc}"
    return None


def active(root: Mapping[str, str]) -> bool:
    """Whether the bridge is part of the installation, on whichever node it runs."""
    return PROFILE in common.cluster_profiles(dict(root))


def attaches(manifest: Mapping | None) -> bool:
    """Whether an add-on asks for the identity provider on its network."""
    networks = (manifest or {}).get("networks")
    attach = networks.get("attach") if isinstance(networks, dict) else None
    return isinstance(attach, list) and NAME in attach


# ─────────────────────────────────────────────────────────────────────────
# The configuration of the bridge
# ─────────────────────────────────────────────────────────────────────────

# Headers from which a provider, or a proxy before it, may read who is calling. The bridge
# has none of its own to add.
_CALLER_HEADERS = (
    "forwarded", "via", "x-real-ip", "x-client-ip", "x-cluster-client-ip", "true-client-ip",
    "cf-connecting-ip", "fastly-client-ip", "client-ip", "client-cert", "client-cert-chain",
)
_CALLER_PREFIXES = ("x-forwarded-", "x-original-", "x-ssl-", "ssl-client-")


def haproxy_config(issuer: Issuer) -> str:
    """The bridge's configuration. Every value it takes from the issuer has passed `parse`,
    whose characters mean nothing to HAProxy."""
    realm = issuer.realm
    own_path = []
    if issuer.prefix:
        prefix = re.escape(issuer.prefix)
        own_path = [
            f"    http-request replace-path ^{prefix}(/(admin/)?realms/.*)$ \\1",
        ]
    lines = [
        "# The address keycloak:8443 with an external Keycloak (lib/idp_bridge.py, ADR 0060).",
        "# Generated by papaia-ctl -- do not edit; it is rewritten on every render.",
        "global",
        "    log stdout format raw local0 info",
        "    maxconn 1024",
        "    ssl-default-bind-options ssl-min-ver TLSv1.2",
        "    ssl-default-server-options ssl-min-ver TLSv1.2",
        "",
        "# The platform PKI writes the key beside the certificate, not inside it.",
        "crt-store platform",
        '    load crt "/run/papaia/tls/tls.crt" key "/run/papaia/tls/tls.key" alias "server"',
        "",
        "resolvers docker",
        "    nameserver dns 127.0.0.11:53",
        "    accepted_payload_size 4096",
        "    hold valid 10s",
        "",
        "defaults",
        "    mode http",
        "    log global",
        "    # Without the query, which can carry a token hint or the name of a person.",
        '    log-format "%ci %HM %HPO %ST %TR/%Tw/%Tc/%Tr/%Ta %ts %[bc_err_str]'
        ' %[ssl_bc_err_str]"',
        "    timeout http-request 10s",
        "    timeout http-keep-alive 30s",
        "    timeout connect 5s",
        "    timeout client 60s",
        "    timeout server 60s",
        "",
        "frontend keycloak_tls",
        '    bind :8443 ssl crt "@platform/server" alpn http/1.1',
        "    acl own_form path_beg /",
        # In single quotes HAProxy takes every backslash as it is; unquoted it would read
        # `\\|;` as the one alternative `|;`, and both characters would pass.
        "    acl other_reading path_reg -i '(//|\\\\|;|/\\.\\.?(/|$)|%2e|%2f|%5c|%3b|%25|%00)'",
        "    http-request deny deny_status 403 if !own_form or other_reading",
        *own_path,
        f"    acl realm path /realms/{realm} /admin/realms/{realm}",
        f"    acl realm path_beg /realms/{realm}/ /admin/realms/{realm}/",
        "    http-request deny deny_status 403 unless realm",
        "    default_backend provider",
        "",
        "# On the loopback address of the container only.",
        "frontend local",
        f"    bind 127.0.0.1:{HEALTH_PORT}",
        "    http-request set-log-level silent",
        "    http-request return status 200 if { path /healthz }",
        f"    http-request deny unless {{ path {ISSUER_PATH} }}",
        f"    http-request set-path /realms/{realm}/.well-known/openid-configuration",
        "    # Why the provider was not reached, for `papaia-ctl doctor`.",
        '    http-after-response set-header X-Bridge-Error "%[bc_err_str]; %[ssl_bc_err_str]"'
        " if { status 503 }",
        "    default_backend provider",
        "",
        "backend provider",
        *(f"    http-request del-header {name}" for name in _CALLER_HEADERS),
        *(f"    http-request del-header {name} -m beg" for name in _CALLER_PREFIXES),
        f"    http-request set-header Host {issuer.authority}",
    ]
    if issuer.prefix:
        lines.append(f"    http-request replace-path (.*) {issuer.prefix}\\1")
    lines += [
        "    # Resolved at run time: the bridge starts while the name does not resolve yet.",
        f"    server provider {issuer.host}:{issuer.port} ssl verify required"
        f" ca-file {ROOTS_DIR} verifyhost {issuer.host} sni str({issuer.host})"
        " resolvers docker resolve-prefer ipv4 init-addr none",
    ]
    return "\n".join(lines) + "\n"


def render(config_dir: Path) -> Path | None:
    """Write the bridge's configuration while its profile is on, remove it otherwise.
    IssuerError when the stored issuer was changed to one the bridge cannot stand for."""
    path = config_dir / CONFIG_FILE
    root = common.parse_env_file(config_dir / ".env")
    if not active(root):
        path.unlink(missing_ok=True)
        return None
    reason = problem(root) if external(root) else "the provider is not external"
    if reason:
        raise IssuerError(
            f"the profile {PROFILE} is on, but {reason}. Run 'papaia-ctl setup', which"
            " switches the profile to what the provider needs"
        )
    issuer = target(root)
    assert issuer is not None  # noqa: S101 - `problem` found none
    common.ensure_dir(path.parent)
    common.atomic_write(path, haproxy_config(issuer))
    os.chmod(path, 0o644)
    return path


# ─────────────────────────────────────────────────────────────────────────
# Whom an add-on trusts
# ─────────────────────────────────────────────────────────────────────────


def public_roots() -> str:
    """The public roots of the host as PEM text, "" when it has none."""
    paths = ssl.get_default_verify_paths()
    for name in dict.fromkeys(filter(None, (*_ROOT_FILES, paths.openssl_cafile))):
        path = Path(name)
        try:
            if not path.is_file() or path.stat().st_size > _MAX_ROOTS_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found = [ssl.DER_cert_to_PEM_cert(der) for der in _certificates(text)]
        if found:
            return "".join(found)
    return ""


def _certificates(text: str) -> list[bytes]:
    """The certificates of a PEM file that OpenSSL takes as CAs, without its comments."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cadata=text.encode("ascii", "ignore").decode("ascii"))
    except (ssl.SSLError, ValueError):
        return []
    return context.get_ca_certs(binary_form=True)


def write_addon_ca(config_dir: Path) -> Path | None:
    """Write `certs/trust/idp-ca.pem` while the bridge is part of the installation; returns
    it when it is there. A run that finds no public roots (a small container) keeps those an
    earlier run wrote; without any there is no file."""
    path = config_dir / ADDON_CA
    if not active(common.parse_env_file(config_dir / ".env")):
        path.unlink(missing_ok=True)
        return None
    from . import pki  # it imports the realm sync, which imports the render path

    try:
        platform = pki.trust_bundle_path(config_dir).read_text(encoding="utf-8")
    except OSError:
        # Before the first `pki-issue`, which calls this again.
        path.unlink(missing_ok=True)
        return None
    before = path.read_text(encoding="utf-8") if path.is_file() else ""
    roots = public_roots() or before.partition(_PUBLIC_MARK)[2].strip("\n")
    if not roots:
        path.unlink(missing_ok=True)
        return None
    text = (
        "# The platform CA and the company roots of the installation:\n"
        f"{platform.rstrip()}\n{_PUBLIC_MARK}\n{roots.rstrip()}\n"
    )
    if text != before:
        common.atomic_write(path, text)
        os.chmod(path, 0o644)
    return path


def _readable(value: object) -> object:
    """A part of a compose file with `${VAR:?message}` as `${VAR}`."""
    if isinstance(value, dict):
        return {key: _readable(part) for key, part in value.items()}
    if isinstance(value, list):
        return [_readable(part) for part in value]
    return _INSISTS.sub(r"${\1}", value) if isinstance(value, str) else value


def _compose(addon_path: Path) -> dict:
    """The services of an add-on's compose file; {} when it cannot be read."""
    try:
        doc = yaml.safe_load((addon_path / "docker-compose.yml").read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return {}
    return {str(k): _readable(v) for k, v in services.items() if isinstance(v, dict)}


def _addon_env(config_dir: Path, name: str) -> dict[str, str]:
    env = addon_core_env.interpolation_env(
        common.parse_env_file(config_dir / ".env"),
        common.parse_env_file(config_dir / "addons" / name / ".env"),
    )
    return {**env, "PAPAIA_CONFIG_DIR": str(config_dir)}


def addon_trust(
    config_dir: Path, name: str, manifest: Mapping, addon_path: Path
) -> dict[str, dict[str, str]]:
    """Service -> variable -> CA file, for an add-on that attaches `keycloak` while the
    bridge runs: every variable that names the local CA in the mounted `certs/`, listed under
    `local_ca_env` or not (the file is absent with an external provider), and a listed
    CA-file variable the operator emptied. {} without the CA file."""
    if not attaches(manifest) or write_addon_ca(config_dir) is None:
        return {}
    from . import edge_reach  # it imports the realm sync, which imports the render path

    env = _addon_env(config_dir, name)
    listed = manifest.get("local_ca_env")
    listed = listed if isinstance(listed, dict) else {}
    found: dict[str, dict[str, str]] = {}
    for service, body in _compose(addon_path).items():
        mount = edge_reach._certs_target(body, config_dir, env)
        if mount is None:
            continue
        names = listed.get(service) or []
        names = {names} if isinstance(names, str) else {str(n) for n in names}
        for variable, raw in edge_reach._environment(body).items():
            value = edge_reach._expand(raw, env)
            emptied = not value and variable in names & _CA_FILE_VARIABLES
            if value == f"{mount}/{LOCAL_CA}" or emptied:
                ca = ADDON_CA.relative_to("certs").as_posix()
                found.setdefault(service, {})[variable] = f"{mount}/{ca}"
    return found


# ─────────────────────────────────────────────────────────────────────────
# What an add-on is told
# ─────────────────────────────────────────────────────────────────────────


def addon_defaults(root: Mapping[str, str], manifest: Mapping | None) -> dict[str, str]:
    """The endpoints an add-on that attaches `keycloak` is offered in place of the core's own
    (`default_from_core`): the core calls the provider at its public address, which the
    networks of an add-on need not reach. {} without the bridge."""
    issuer = target(root)
    if issuer is None or not active(root) or not attaches(manifest):
        return {}
    return {
        key: f"{issuer.internal}/protocol/openid-connect/{endpoint}"
        for key, endpoint in _ENDPOINTS.items()
    }


def other_realms(config_dir: Path, repo_root: Path, issuer: Issuer) -> dict[str, list[str]]:
    """Add-on -> the realms other than the issuer's that its settings name at
    `keycloak:8443`: an add-on ships with `papaia`, the realm of the bundled Keycloak, and
    the bridge refuses it when the external realm has another name."""
    from . import deployment, edge_reach  # both reach back here

    found: dict[str, list[str]] = {}
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        name = entry.get("name")
        if not isinstance(name, str) or not name or not entry.get("path"):
            continue
        addon_path = deployment.resolve_addon_path(entry, repo_root)
        manifest, _ = deployment.load_addon_manifest(addon_path)
        if not attaches(manifest):
            continue
        env = _addon_env(config_dir, name)
        realms = {
            realm
            for body in _compose(addon_path).values()
            for raw in edge_reach._environment(body).values()
            for realm in _REALM_IN_ADDRESS.findall(edge_reach._expand(raw, env))
        }
        if realms - {issuer.realm}:
            found[name] = sorted(realms - {issuer.realm})
    return found


def warn_without_ca(config_dir: Path, name: str) -> None:
    """Said when an add-on that attaches `keycloak` cannot be given the CA file."""
    if (config_dir / ADDON_CA).is_file():
        return
    print(
        f"WARNING: add-on '{name}' calls {ORIGIN}, but {ADDON_CA.as_posix()} cannot be written:"
        " the platform CA or the public roots of this host are missing (install the package"
        " ca-certificates, then run 'papaia-ctl start').",
        file=sys.stderr,
    )

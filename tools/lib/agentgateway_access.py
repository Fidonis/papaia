"""Who reaches agentgateway besides the callers of models, and what it reaches for itself:

  * its administration UI (port 15002), behind the sign-in of the realm and for the role
    `agentgateway-admin` alone. It changes nothing: the store of the gateway is read-only
    (here) and so is the UI (UI_READ_ONLY, src/ai/agentgateway/docker-compose.yml). Models are
    changed in papaia-manager, with the role `agentgateway-editor`, and the read-only notice
    of the UI says so (ADR 0056);
  * while agentgateway is the model gateway, the public address of the models: `/v1/*` on the
    same port, which the reverse proxy and direct port access reach (`serve_public`);
  * its own login to the request log, a role of the database that is not the superuser
    (db/setup.sql).

The UI is configured only while everything it needs is there (`off_reason`): a gateway with
a sign-in it cannot set up does not start, and no model is served then. The signing keys of
the realm come from a file, written by every `start` (`write_keys`), so no model call
depends on Keycloak.
"""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from . import audit, common

BASE_DIR = Path("ai/agentgateway")
CONFIG_DIR = BASE_DIR / "config"
SECRETS_DIR = BASE_DIR / "secrets"
DB_PASSWORD_FILE = SECRETS_DIR / "server-db-password"
COOKIE_KEY_FILE = SECRETS_DIR / "ui-cookie-key"
# In the folder the gateway has mounted at MOUNT and watches.
KEYS_FILE = CONFIG_DIR / "ui-keys.json"
CA_FILE = CONFIG_DIR / "ca" / "local-ca.crt"
MOUNT = "/etc/agentgateway"
# The folder of CA_FILE as the gateway sees it, one of SSL_CERT_DIR.
CA_FOLDER = f"{MOUNT}/{CA_FILE.parent.name}"
UI_PORT = 15002
# Whether a request comes from inside the installation, for model-guard: the gateway sets it
# on each listener, which replaces what a client sends under the name.
ENTRY_HEADER = "x-papaia-entry"
INTERNAL = "internal"
PUBLIC = "public"
# The names a caller inside asks the gateway by, and what a reverse proxy adds to a request
# it passes on.
INSIDE_HOSTS = ("model-gateway", "litellm", "agentgateway")
PROXY_HEADERS = ("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
                 "forwarded")
CLIENT_ID = "agentgateway"
ADMIN_ROLE = "agentgateway-admin"
# Guards the page of papaia-manager that changes models (ADR 0056); no part of the UI here.
EDITOR_ROLE = "agentgateway-editor"
# The notice of the read-only UI as agentgateway words it, and what it says instead. The
# sentence stands in the script of the built-in UI, which every visitor of the sign-in page
# loads; a test of the running gateway fails when a new version words it differently.
NOTICE_SHIPPED = "The UI is configured as read-only. Editing is disabled."
NOTICE = ("The UI is configured as read-only. Models are changed in papaia-manager, on the "
          f"page Models, with the realm role {EDITOR_ROLE}.")
NOTICE_PATH = "^/ui/assets/index-[A-Za-z0-9_-]+[.]js$"
# The script is larger than the 2 MiB agentgateway buffers by default for a body it changes.
NOTICE_BUFFER = 8 * 1024 * 1024
URL_KEY = "AGENTGATEWAY_PUBLIC_URL"
SECRET_KEY = "KC_AGENTGATEWAY_CLIENT_SECRET"
CALLBACK_PATH = "/api/auth/callback"
_PROVIDER_KEYS = ("OIDC_ISSUER", "OIDC_AUTH_URL", "OIDC_TOKEN_URL")


def apply(config_dir: Path, document: dict, variables: dict[str, str]) -> None:
    """Add to what `render` writes: the gateway's database password and the read-only store,
    and the administration UI when it can work. The variables are set whether it can or not:
    a configuration read again while the gateway runs cannot bring new ones."""
    config_dir = Path(config_dir)
    variables["AGW_DB_PASSWORD"] = _secret(config_dir, DB_PASSWORD_FILE)
    variables["OIDC_COOKIE_SECRET"] = _secret(config_dir, COOKIE_KEY_FILE)
    variables["AGENTGATEWAY_CLIENT_SECRET"] = _client_secret(config_dir)
    document["config"]["storage"] = {"mode": "readOnly"}
    _copy_ca(config_dir)
    if off_reason(config_dir) is None:
        document["gateways"]["ui"] = {"port": UI_PORT}
        document["ui"] = _ui(common.parse_env_file(config_dir / ".env"))
        document["routes"].append(_notice())


def inner_entry() -> str:
    """What the listener inside marks a request with, as an expression of the gateway. A
    reverse proxy can reach that listener too, by the name `litellm` a forward of an earlier
    installation still names: the headers of a proxy, and another name than an inner one,
    mark a request as public. That does not tell every forward apart, so the forwards have
    to go (docs/model-gateway.md, "The public address")."""
    hosts = "|".join(INSIDE_HOSTS)
    return (f'request.host.matches("^({hosts})(:4000)?$") && '
            f'!{json.dumps(list(PROXY_HEADERS))}.exists(h, h in request.headers) '
            f'? "{INTERNAL}" : "{PUBLIC}"')


def serve_public(document: dict, unversioned: tuple[str, ...]) -> None:
    """Take model calls on the port of the UI too, each with a module key: the UI keeps `/`,
    `/ui` and `/api`, every other path there is a model call. The keys that are not judged by
    class are refused on it (model-guard)."""
    models = document["gateways"]["models"]["transformations"]["request"]["set"]
    front = document["gateways"].setdefault("ui", {"port": UI_PORT})
    # A rewritten path carries no query, so no model call passes one on. Every other
    # request keeps its own: the sign-in of the UI reads `code` and `state` from it.
    versioned = json.dumps(list(unversioned))
    path = (f'request.path in {versioned} ? "/v1" + request.path : '
            '(request.path.startsWith("/v1/") ? request.path : request.pathAndQuery)')
    front["transformations"] = {
        "request": {"set": {**models, ":path": path, ENTRY_HEADER: f"'{PUBLIC}'"}},
        # The proxy in front passes a streamed answer on as it arrives.
        "response": {"set": {"x-accel-buffering": "'no'"}},
    }
    document["llm"]["gateways"] = ["models", "ui"]


def upkeep_user(config_dir: Path) -> str:
    """The user agentgateway-db-maintenance runs as: the owner of the configuration
    directory, who owns the password files it reads (0600). Not `UID` of the root .env,
    which a setup run as root may set to 0: without capabilities root reads no file of
    another account."""
    st = os.stat(config_dir)
    return f"{st.st_uid}:{st.st_gid}"


def off_reason(config_dir: Path) -> str | None:
    """Why the administration UI is not configured, or None when it is."""
    config_dir = Path(config_dir)
    env = common.parse_env_file(config_dir / ".env")
    if env.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
        return "it needs the bundled Keycloak (AUTH_PROVIDER=internal_keycloak)"
    for key in (URL_KEY, *_PROVIDER_KEYS):
        if not _is_url(env.get(key, "")):
            return f"{key} is not set in .env (papaia-ctl setup writes it)"
    if not _client_secret(config_dir):
        return f"{SECRET_KEY} is not set in infra/keycloak/.env"
    try:
        audit.signing_keys(json.loads((config_dir / KEYS_FILE).read_bytes()))
    except FileNotFoundError:
        return (f"the signing keys of the realm were not fetched yet ({KEYS_FILE.name} is "
                "missing; 'papaia-ctl start' writes it)")
    except (OSError, ValueError, audit.AuditError):
        return f"{KEYS_FILE.name} holds no usable signing key; 'papaia-ctl start' writes it"
    return None


def write_keys(config_dir: Path, jwks: object) -> None:
    """Store the signing keys of the realm's key set, for the sign-in of the UI to check ID
    tokens against. AuditError when the set holds none. Unchanged keys leave the file."""
    text = json.dumps({"keys": audit.signing_keys(jwks)}, indent=1) + "\n"
    path = Path(config_dir) / KEYS_FILE
    common.ensure_dir(path.parent)
    common.write_if_changed(path, text, mode=0o644)


def _ui(env: dict[str, str]) -> dict:
    return {
        "gateways": ["ui"],
        "policies": {
            "oidc": {
                # The endpoints are named, not discovered: the gateway starts without
                # asking Keycloak.
                "issuer": env["OIDC_ISSUER"],
                "authorizationEndpoint": env["OIDC_AUTH_URL"],
                "tokenEndpoint": env["OIDC_TOKEN_URL"],
                "jwks": {"file": f"{MOUNT}/{KEYS_FILE.name}"},
                "clientId": CLIENT_ID,
                "clientSecret": "$AGENTGATEWAY_CLIENT_SECRET",
                "redirectURI": env[URL_KEY].rstrip("/") + CALLBACK_PATH,
                # A browser's session alone: no bearer token of the realm opens the API.
                "credentials": "session",
            },
            # Over a list alone: `in` would also find the role inside a longer string,
            # should the claim ever be one string. A rule that fails to evaluate denies.
            "authorization": {"rules": [f'jwt.roles.exists(r, r == "{ADMIN_ROLE}")']},
        },
    }


def _notice() -> dict:
    """The route that puts NOTICE into the script of the UI. It serves that script alone,
    which needs no sign-in either way, and every other path stays with the UI's own route."""
    replace = f"string(response.body).replace({json.dumps(NOTICE_SHIPPED)}, {json.dumps(NOTICE)})"
    return {
        "name": "ui-notice",
        "gateways": ["ui"],
        "matches": [{"method": "GET", "path": {"regex": NOTICE_PATH}}],
        "policies": {
            "buffer": {"response": {"maxBytes": NOTICE_BUFFER}},
            "transformations": {"response": {"body": replace}},
        },
        "backends": [{"internal": "forward"}],
    }


def _is_url(value: str) -> bool:
    if common.is_placeholder(value) or "$" in value:
        return False
    parts = urlsplit(value)
    return parts.scheme in ("http", "https") and bool(parts.netloc)


def _client_secret(config_dir: Path) -> str:
    value = common.parse_env_file(config_dir / "infra/keycloak/.env").get(SECRET_KEY, "")
    return "" if common.is_placeholder(value) else value


def _secret(config_dir: Path, rel: Path) -> str:
    path = config_dir / rel
    try:
        value = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        value = ""
    if value:
        return value
    value = secrets.token_hex(32)
    common.ensure_dir(path.parent)
    common.atomic_write(path, value, mode=0o600)
    return value


def _copy_ca(config_dir: Path) -> None:
    """The installation's CA, which signed Keycloak's certificate, in a folder of its own:
    the gateway trusts it besides the public roots of its image (SSL_CERT_DIR)."""
    source, target = config_dir / "certs" / "local-ca.crt", config_dir / CA_FILE
    common.ensure_dir(target.parent)
    target.parent.chmod(0o755)
    if source.is_file():
        common.write_if_changed(target, source.read_text(encoding="utf-8"), mode=0o644)
    else:
        target.unlink(missing_ok=True)

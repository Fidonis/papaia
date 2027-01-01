"""Reaching the Keycloak realm of an external identity provider.

Two ways in, both over the address of `OIDC_ISSUER` (`https://<host>[/prefix]/realms/<realm>`):

- `Access`: the Admin API of that one realm with an access the operator hands over for a
  single run of `papaia-ctl realm external` (lib/external_realm.py). It signs in at the
  realm itself, never at the master realm: with a client that has a service account
  (`client_credentials`, the narrow way) or with an account of the realm. The secret is
  asked for at the terminal or read from a file, a pipe or standard input; it stays in
  memory, and nothing here writes, prints or logs it or a token.
- `sign_in_findings`: what can be told without any access. It asks the authorization
  endpoint for each sign-in client with `prompt=none`: Keycloak checks the client, its
  redirect address and every requested scope before it looks for a session, so the answer
  `login_required` means they are in order and `invalid_scope` that a scope is not assigned.
  No account is involved and no token is issued.

No request follows a redirect: the credentials go to the configured host and nowhere else.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import re
import secrets
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

MAX_SECRET_BYTES = 4096
MAX_ANSWER_BYTES = 64 * 1024 * 1024
TIMEOUT = 15
# Access tokens of a realm may live for a minute only.
REFRESH_AFTER = 30.0
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})
_REALM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_CLIENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")


class AccessError(Exception):
    """The realm cannot be reached or the access is not usable; the message says why and
    never holds a credential."""


class NotKeycloak(AccessError):
    """The issuer is no Keycloak realm."""


@dataclass(frozen=True)
class Realm:
    """The realm behind an issuer: its name and the address of its Keycloak."""

    issuer: str
    base_url: str
    name: str


def realm_of(issuer: str) -> Realm:
    """The realm `issuer` names. NotKeycloak for an address without `/realms/<name>`."""
    issuer = (issuer or "").strip().rstrip("/")
    parts = urllib.parse.urlsplit(issuer)
    base, found, name = issuer.rpartition("/realms/")
    if not found or not _REALM_RE.match(name) or parts.query or parts.fragment:
        raise NotKeycloak(
            f"OIDC_ISSUER {issuer or 'is not set'}: no address of a Keycloak realm "
            "(https://<host>/realms/<realm>)"
        )
    _check_address(issuer, "OIDC_ISSUER")
    return Realm(issuer, base, name)


def _check_address(url: str, label: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname or parts.username is not None:
        raise AccessError(f"{label} {url}: not an address with a host name")
    if parts.scheme != "https" and not (
        parts.scheme == "http" and parts.hostname in _LOOPBACK
    ):
        raise AccessError(f"{label} {url}: https is required")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, not an instruction: urllib would send the bearer token
    along to whatever host it names."""

    def redirect_request(self, *args, **kwargs):
        return None


def _open(req: urllib.request.Request, ctx: ssl.SSLContext | None):
    handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
    if ctx is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers).open(req, timeout=TIMEOUT)


def discover(realm: Realm, ctx: ssl.SSLContext | None) -> dict:
    """The realm's discovery document. NotKeycloak when another product answers."""
    url = f"{realm.issuer}/.well-known/openid-configuration"
    try:
        with _open(urllib.request.Request(url), ctx) as resp:
            doc = json.loads(resp.read(MAX_ANSWER_BYTES))
    except urllib.error.HTTPError as exc:
        raise AccessError(f"{url} answers HTTP {exc.code}") from None
    except (OSError, ValueError) as exc:
        raise AccessError(f"{url} cannot be read: {getattr(exc, 'reason', exc)}") from None
    endpoints = [doc.get(f"{k}_endpoint") for k in ("token", "authorization")] if isinstance(
        doc, dict
    ) else []
    if [str(e).rpartition("/protocol/openid-connect/")[2] for e in endpoints] != ["token", "auth"]:
        raise NotKeycloak(f"{realm.issuer} is served by a provider that is not Keycloak")
    if doc.get("issuer") != realm.issuer:
        raise AccessError(f"{url} names another issuer: {doc.get('issuer')}")
    return doc


# ─────────────────────────────────────────────────────────────────────────
# the access of one run
# ─────────────────────────────────────────────────────────────────────────


def read_secret(source: str | None, label: str, *, stdin: TextIO | None = None) -> str:
    """The secret of the access: from `source` (a file, a pipe such as /dev/fd/3, or `-` for
    standard input), or asked for at the terminal when no source is given."""
    if source is None:
        if not sys.stdin.isatty():
            raise AccessError("no terminal to ask for the secret; use --secret-file=FILE|-")
        try:
            text = getpass.getpass(f"{label}: ")
        except (EOFError, OSError):
            raise AccessError("the secret cannot be asked for here") from None
    else:
        try:
            if source == "-":
                text = (stdin or sys.stdin).read(MAX_SECRET_BYTES + 1)
            else:
                with open(source, encoding="utf-8") as fh:
                    mode = os.fstat(fh.fileno()).st_mode
                    if stat.S_ISREG(mode) and stat.S_IMODE(mode) & 0o077:
                        raise AccessError(
                            f"{source} can be read by other accounts of this host; it must be 0600"
                        )
                    text = fh.read(MAX_SECRET_BYTES + 1)
        except (OSError, UnicodeDecodeError) as exc:
            raise AccessError(f"the secret cannot be read ({type(exc).__name__})") from None
    text = text.rstrip("\r\n")
    if not text or len(text) > MAX_SECRET_BYTES or "\n" in text:
        raise AccessError("the secret must be one line that is not empty")
    return text


class Access:
    """The Admin API of one realm, signed in as `client` (its service account) or as the
    account `user` of the realm. `call` has the form of `realm_sync.AdminApi.call`."""

    def __init__(
        self,
        realm: Realm,
        ctx: ssl.SSLContext | None,
        *,
        client: str | None = None,
        user: str | None = None,
        secret: str,
        admin_url: str | None = None,
    ) -> None:
        if (client is None) == (user is None):
            raise AccessError("name either a client or an account")
        if client is not None and not _CLIENT_RE.match(client):
            raise AccessError("the client id cannot be used")
        admin_url = (admin_url or realm.base_url).rstrip("/")
        _check_address(admin_url, "the address of the Admin API")
        self.realm, self._ctx = realm, ctx
        # What the audit rows name as the client of a write.
        self.azp = client or "admin-cli"
        self._form = (
            {"grant_type": "client_credentials", "client_id": client, "client_secret": secret}
            if client is not None
            else {"grant_type": "password", "client_id": "admin-cli", "username": user or "",
                  "password": secret}
        )
        self._admin = f"{admin_url}/admin/realms/{realm.name}"
        self._token, self._since = "", 0.0

    def sign_in(self) -> None:
        req = urllib.request.Request(
            f"{self.realm.issuer}/protocol/openid-connect/token",
            data=urllib.parse.urlencode(self._form).encode(),
            method="POST",
        )
        try:
            with _open(req, self._ctx) as resp:
                token = json.loads(resp.read(MAX_ANSWER_BYTES)).get("access_token")
        except urllib.error.HTTPError as exc:
            raise AccessError(
                f"the realm {self.realm.name} refuses the sign-in (HTTP {exc.code}"
                f"{_error_code(exc)})"
            ) from None
        except (OSError, ValueError, AttributeError) as exc:
            raise AccessError(f"the sign-in failed: {getattr(exc, 'reason', exc)}") from None
        if not isinstance(token, str) or not token:
            raise AccessError("the sign-in answered without a token")
        self._token, self._since = token, time.monotonic()

    def call(self, method: str, path: str, body: object = None):
        if not self._token or time.monotonic() - self._since > REFRESH_AFTER:
            self.sign_in()
        req = urllib.request.Request(
            self._admin + path,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        with _open(req, self._ctx) as resp:
            raw = resp.read(MAX_ANSWER_BYTES)
            return json.loads(raw) if raw else None


def _error_code(exc: urllib.error.HTTPError) -> str:
    """The OAuth error code of an answer (`, invalid_client`), nothing else of it."""
    try:
        code = json.loads(exc.read(4096)).get("error")
    except (OSError, ValueError, AttributeError):
        return ""
    return f", {code}" if isinstance(code, str) and re.fullmatch(r"[a-z_]{1,64}", code) else ""


# ─────────────────────────────────────────────────────────────────────────
# what can be told without an access
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SignIn:
    """A sign-in client to ask about: an exact redirect address and the scopes it needs."""

    client_id: str
    redirect: str
    scopes: tuple[str, ...]


@dataclass
class Findings:
    asked: int = 0
    # Clients the provider refuses altogether, and (client, scope) it does not give.
    clients: list[str] = field(default_factory=list)
    scopes: list[tuple[str, str]] = field(default_factory=list)
    # Answers that say neither.
    unclear: list[str] = field(default_factory=list)


# (url) -> (status, Location)
Fetch = Callable[[str], tuple[int, str]]


def fetcher(ctx: ssl.SSLContext | None) -> Fetch:
    def fetch(url: str) -> tuple[int, str]:
        try:
            with _open(urllib.request.Request(url), ctx) as resp:
                return resp.status, ""
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Location", "") if exc.headers else ""

    return fetch


def _ask(realm: Realm, client: SignIn, scopes: tuple[str, ...], fetch: Fetch) -> str:
    """The error code the provider sends back to the client; `refused` when it does not
    redirect to the client at all (HTTP 400), `http_<status>` for any other answer."""
    challenge = hashlib.sha256(secrets.token_urlsafe(48).encode("ascii")).digest()
    query = urllib.parse.urlencode(
        {
            "client_id": client.client_id,
            "redirect_uri": client.redirect,
            "response_type": "code",
            "scope": " ".join(("openid", *scopes)),
            "prompt": "none",
            "state": secrets.token_urlsafe(16),
            "nonce": secrets.token_urlsafe(16),
            "code_challenge_method": "S256",
            "code_challenge": base64.urlsafe_b64encode(challenge).rstrip(b"=").decode("ascii"),
        }
    )
    status, location = fetch(f"{realm.issuer}/protocol/openid-connect/auth?{query}")
    if status == 400:
        return "refused"
    if status not in (302, 303) or not location.startswith(client.redirect):
        return f"http_{status}"
    answer = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
    code = (answer.get("error") or [""])[0]
    return code if re.fullmatch(r"[a-z_]{1,64}", code) else "no_error_code"


def sign_in_findings(realm: Realm, clients: list[SignIn], fetch: Fetch) -> Findings:
    """Ask the provider about each client: once with all its scopes and, only when it
    refuses one, once per scope to name it."""
    found = Findings()
    for client in clients:
        found.asked += 1
        code = _ask(realm, client, client.scopes, fetch)
        if code in ("login_required", "interaction_required"):
            continue
        if code == "refused":
            found.clients.append(client.client_id)
        elif code == "invalid_scope":
            missing = [
                s for s in client.scopes if _ask(realm, client, (s,), fetch) == "invalid_scope"
            ]
            found.scopes += [(client.client_id, scope) for scope in missing]
            if not missing:
                found.unclear.append(f"{client.client_id}: invalid_scope")
        else:
            found.unclear.append(f"{client.client_id}: {code}")
    return found


def ssl_context(config_dir: Path) -> ssl.SSLContext:
    """TLS to a public address of the installation, as a browser of the house trusts it: the
    system's store and the installation's own anchors, which are the platform CA, the edge CA
    (lib/edge_pki.py) and the trust bundle with an imported company CA (lib/pki.py)."""
    from . import edge_pki, pki

    context = ssl.create_default_context()
    for path in (
        config_dir / "certs" / "local-ca.crt",
        edge_pki.ca_paths(config_dir)[0],
        pki.trust_bundle_path(config_dir),
    ):
        if path.is_file() and path.stat().st_size:
            context.load_verify_locations(cafile=str(path))
    return context

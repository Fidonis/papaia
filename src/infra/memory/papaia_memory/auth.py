"""Who asks: access tokens of the realm `papaia`, checked here and nowhere else.

Two kinds of callers exist, and neither can take the place of the other:

- Mein Bereich (`papaia-me`) and the Manager (`papaia-manager`) with a token exchanged for
  this service alone (`aud` = `papaia-memory` and nothing else). The Manager reaches the
  entries of the company and of teams, for a person with the role `memory-editor`, and
  nothing of any person.
- The model gateway with the token a person's chat or workplace sent along. That token has
  several audiences, and the chat hands the same one to every tool server it calls. A
  token alone therefore never opens the context: the gateway proves itself with a key only
  it has, and the module comes from the token's `azp`, never from the request.

A run outlives its token (240 seconds). A token that was valid when this process first saw
it still counts for the context for GRACE_SECONDS after its expiry; one that was already
expired then never does, and no expired token opens Mein Bereich.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

AUDIENCE = "papaia-memory"
ME_CLIENT = "papaia-me"
MANAGER_CLIENT = "papaia-manager"
EDITOR_ROLE = "memory-editor"
# azp of the token -> module of the entries.
CONTEXT_CLIENTS: Mapping[str, str] = {"librechat": "chat", "papaia-work": "work"}
MODULES = tuple(CONTEXT_CLIENTS.values())
MAX_TOKEN_BYTES = 8192
CLOCK_SKEW = 60
FRESH_SIGN_IN = 300
GRACE_SECONDS = 3600
MAX_SEEN = 10_000
MIN_RSA_BITS = 2048

_JWT_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_SUBJECT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@|+-]{0,254}")
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


@dataclass(frozen=True)
class Request:
    """A person behind a model request, with what the realm needs to name her groups."""

    person: Person
    module: str
    token: str
    digest: bytes
    expired: bool


class Forbidden(Exception):
    """A valid token without the role the route needs."""


class Unauthenticated(Exception):
    """No valid token for this service. Carries no detail: the caller learns nothing."""


@dataclass(frozen=True)
class Person:
    sub: str
    azp: str
    auth_time: int | None
    groups: tuple[str, ...] = ()

    def fresh(self, now: float) -> bool:
        return self.auth_time is not None and -CLOCK_SKEW <= now - self.auth_time <= FRESH_SIGN_IN


def _b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def rsa_sha256_verify(n: int, e: int, message: bytes, signature: bytes) -> bool:
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017, 8.2.2) by comparing the whole encoding."""
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    value = int.from_bytes(signature, "big")
    if value >= n:
        return False
    tail = b"\x00" + _SHA256_PREFIX + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(tail) - 2) + tail
    return hmac.compare_digest(pow(value, e, n).to_bytes(size, "big"), expected)


def parse_jwks(document: Any) -> dict[str, tuple[int, int]]:
    """kid -> (n, e) of the RS256 signing keys; anything else in the set is left out."""
    keys: dict[str, tuple[int, int]] = {}
    for item in document.get("keys", []) if isinstance(document, dict) else []:
        if not isinstance(item, dict) or item.get("kty") != "RSA":
            continue
        if item.get("use", "sig") != "sig" or item.get("alg", "RS256") != "RS256":
            continue
        try:
            n = int.from_bytes(_b64url(item["n"]), "big")
            e = int.from_bytes(_b64url(item["e"]), "big")
        except (KeyError, TypeError, ValueError):
            continue
        if isinstance(item.get("kid"), str) and n.bit_length() >= MIN_RSA_BITS and e >= 3 and e & 1:
            keys[item["kid"]] = (n, e)
    return keys


class KeySet:
    """The realm's signing keys. Fetched when needed; an unknown key id fetches again, at
    most once per `pause` seconds, so that forged key ids cannot flood the realm."""

    def __init__(self, fetch: Callable[[], Any], *, pause: float = 30, age: float = 3600,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._fetch, self._pause, self._age, self._clock = fetch, pause, age, clock
        self._keys: dict[str, tuple[int, int]] = {}
        self._loaded = self._tried = float("-inf")
        self._lock = threading.Lock()
        self._running: threading.Event | None = None

    def get(self, kid: str) -> tuple[int, int] | None:
        with self._lock:
            now = self._clock()
            stale = now - self._loaded > self._age
            if (stale or kid not in self._keys) and now - self._tried >= self._pause:
                self._tried = now
                mine = self._running = threading.Event()
            else:
                mine = None
            known, running = self._keys.get(kid), self._running
        if mine is None:
            # A known key never waits for the realm; an unknown one waits for the fetch that
            # is under way, such as that of the first request after a start.
            if known is None and running is not None:
                running.wait(5)
                with self._lock:
                    return self._keys.get(kid)
            return known
        keys: dict[str, tuple[int, int]] = {}
        try:
            keys = parse_jwks(self._fetch())
        except (OSError, ValueError):
            pass
        finally:
            with self._lock:
                if keys:
                    self._keys, self._loaded = keys, now
                self._running = None
            mine.set()
        with self._lock:
            return self._keys.get(kid)


class Tokens:
    def __init__(self, issuer: str, keys: KeySet, gateway_key: str,
                 clock: Callable[[], float] = time.time) -> None:
        if not issuer or len(gateway_key) < 32:
            raise ValueError("issuer or gateway key missing")
        self._issuer, self._keys, self._clock = issuer, keys, clock
        self._gateway_key = gateway_key.encode()
        self._seen: OrderedDict[bytes, None] = OrderedDict()
        self._lock = threading.Lock()

    def _claims(self, authorization: str | None) -> tuple[dict[str, Any], bytes]:
        """Signature, issuer and form; the caller judges audience, client and expiry."""
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or len(token) > MAX_TOKEN_BYTES:
            raise Unauthenticated
        if not _JWT_RE.fullmatch(token):
            raise Unauthenticated
        head, body, signature = token.split(".")
        try:
            header, claims = json.loads(_b64url(head)), json.loads(_b64url(body))
            raw = _b64url(signature)
        except ValueError:
            raise Unauthenticated from None
        if not isinstance(header, dict) or header.get("alg") != "RS256" or "crit" in header:
            raise Unauthenticated
        key = self._keys.get(header["kid"]) if isinstance(header.get("kid"), str) else None
        if key is None or not rsa_sha256_verify(*key, f"{head}.{body}".encode(), raw):
            raise Unauthenticated
        if not isinstance(claims, dict) or claims.get("iss") != self._issuer:
            raise Unauthenticated
        now = self._clock()
        times = (claims.get("exp"), claims.get("iat"), claims.get("nbf", 0))
        if not all(type(value) is int for value in times):
            raise Unauthenticated
        if times[1] > now + CLOCK_SKEW or times[2] > now + CLOCK_SKEW:
            raise Unauthenticated
        # Only a person's access token has a session; ID tokens and service accounts do not.
        if claims.get("typ") != "Bearer" or not isinstance(claims.get("sid"), str):
            raise Unauthenticated
        if not isinstance(claims.get("sub"), str) or not _SUBJECT_RE.fullmatch(claims["sub"]):
            raise Unauthenticated
        # The digest is over the signed part alone: a signature has one valid form here, but
        # the base64 text of it may have several.
        return claims, hashlib.sha256(f"{head}.{body}".encode()).digest()

    @staticmethod
    def _person(claims: dict[str, Any]) -> Person:
        auth_time, groups = claims.get("auth_time"), claims.get("memory_groups")
        return Person(claims["sub"], claims["azp"], auth_time if type(auth_time) is int else None,
                      tuple(g for g in groups if isinstance(g, str))
                      if isinstance(groups, list) else ())

    def _alone(self, authorization: str | None, client: str) -> dict[str, Any]:
        """The claims of a token made for this service alone and for this client."""
        claims, _ = self._claims(authorization)
        if claims.get("aud") not in (AUDIENCE, [AUDIENCE]) or claims.get("azp") != client:
            raise Unauthenticated
        if claims["exp"] <= self._clock():
            raise Unauthenticated
        return claims

    def me(self, authorization: str | None) -> Person:
        """The person behind a request of Mein Bereich."""
        return self._person(self._alone(authorization, ME_CLIENT))

    def editor(self, authorization: str | None) -> Person:
        """The person behind a request of the Manager, who must hold the editor's role."""
        claims = self._alone(authorization, MANAGER_CLIENT)
        access = claims.get("realm_access")
        for roles in (claims.get("roles"), access.get("roles") if isinstance(access, dict)
                      else None):
            if isinstance(roles, list) and EDITOR_ROLE in roles:
                return self._person(claims)
        raise Forbidden

    def gateway(self, gateway_key: str | None) -> None:
        """The first check of a request of the gateway, before its body is read."""
        if not hmac.compare_digest((gateway_key or "").encode(), self._gateway_key):
            raise Unauthenticated

    def digest(self, body: bytes) -> bytes:
        """A digest of a body nobody can guess the body from without our key."""
        return hmac.new(self._gateway_key, b"papaia-memory body\0" + body,
                        hashlib.sha256).digest()

    def context(self, authorization: str | None, gateway_key: str | None) -> Request:
        """The person and the module behind a model request the gateway handles."""
        self.gateway(gateway_key)
        claims, digest = self._claims(authorization)
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        module = CONTEXT_CLIENTS.get(claims.get("azp")) if isinstance(claims.get("azp"), str) \
            else None
        if AUDIENCE not in audiences or module is None:
            raise Unauthenticated
        # The workplace exchanges the token of the person for one that opens this service
        # alone; its sign-in token, which other services get as well, counts for nothing.
        if module == "work" and len(audiences) != 1:
            raise Unauthenticated
        now = self._clock()
        with self._lock:
            if claims["exp"] > now:
                self._seen[digest] = None
                self._seen.move_to_end(digest)
                while len(self._seen) > MAX_SEEN:
                    self._seen.popitem(last=False)
            elif digest not in self._seen or now - claims["exp"] > GRACE_SECONDS:
                self._seen.pop(digest, None)
                raise Unauthenticated
        token = (authorization or "").partition(" ")[2]
        return Request(self._person(claims), module, token, digest, claims["exp"] <= now)

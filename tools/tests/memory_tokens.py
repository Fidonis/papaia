"""A realm key and tokens for the tests of papaia-memory, made with openssl."""

from __future__ import annotations

import base64
import json
import subprocess
import time
from pathlib import Path
from typing import Any

ISSUER = "https://keycloak.test/realms/papaia"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Realm:
    def __init__(self, folder: Path, kid: str = "realm-1", bits: int = 2048) -> None:
        self.key, self.kid = folder / f"{kid}.pem", kid
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                        f"rsa_keygen_bits:{bits}", "-out", str(self.key)],
                       check=True, capture_output=True)
        modulus = subprocess.run(["openssl", "rsa", "-in", str(self.key), "-noout", "-modulus"],
                                 check=True, capture_output=True, text=True).stdout
        n = bytes.fromhex(modulus.strip().split("=", 1)[1])
        self.jwks = {"keys": [{"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
                               "n": b64(n), "e": "AQAB"}]}

    def sign(self, signing_input: bytes) -> bytes:
        return subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.key)],
                              input=signing_input, check=True, capture_output=True).stdout

    def token(self, *, now: float | None = None, header: dict[str, Any] | None = None,
              drop: tuple[str, ...] = (), **claims: Any) -> str:
        issued = int(time.time() if now is None else now)
        body = {"iss": ISSUER, "sub": "anna-0001", "aud": "papaia-memory", "azp": "papaia-me",
                "typ": "Bearer", "sid": "session-1", "iat": issued, "exp": issued + 240,
                "auth_time": issued, **claims}
        for name in drop:
            body.pop(name)
        head = {"alg": "RS256", "typ": "JWT", "kid": self.kid, **(header or {})}
        text = ".".join(b64(json.dumps(part).encode()) for part in (head, body))
        return f"{text}.{b64(self.sign(text.encode()))}"

    def chat(self, sub: str = "anna-0001", **claims: Any) -> str:
        """What stands behind a model request: the sign-in token of the chat, or the token the
        workplace exchanged for papaia-memory alone."""
        aud = "papaia-memory" if claims.get("azp") == "papaia-work" else [
            "mcp-qdrant", "papaia-memory", "account"]
        return self.token(**{"sub": sub, "azp": "librechat", "aud": aud, **claims})

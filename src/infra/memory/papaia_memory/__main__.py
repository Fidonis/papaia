"""papaia-memory over HTTP (docs/adr/0050).

    python -I -m papaia_memory schema   creates the store and sets the role passwords
    python -I -m papaia_memory serve    listens on port 8080

    POST /v1/context                 the gateway: the block for one model request
    /api/me/...                      Mein Bereich: the personal-area contract, version 2

Logs carry the route's pattern, the status and the correlation id: no token, no person, no
text, no path a caller made up.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import signal
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql

from papaia_memory.auth import KeySet, Tokens, Unauthenticated
from papaia_memory.service import Call, Memory, Problem, Rejected
from papaia_memory.store import Pool

PORT = 8080
MAX_BODY = 8192
TIMEOUT_SECONDS = 10
SECRETS = Path(os.environ.get("MEMORY_SECRETS_DIR", "/run/secrets"))
ROLES = ("person", "company", "lifecycle")
_CORRELATION_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
_UUID = r"([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"
BASE = "/api/me"
# method, pattern, operation of Memory, status
ROUTES = [
    ("GET", re.compile(BASE), "groups", 200),
    ("GET", re.compile(BASE + "/preview"), "preview", 200),
    ("GET", re.compile(BASE + "/data/summary"), "summary", 200),
    ("GET", re.compile(BASE + "/data/export"), "export", 200),
    ("POST", re.compile(BASE + "/data/memory/erase"), "erase", 200),
    ("PUT", re.compile(BASE + r"/([a-z]{1,32})"), "replace_settings", 200),
    ("GET", re.compile(BASE + r"/([a-z]{1,32})/items"), "items", 200),
    ("POST", re.compile(BASE + r"/([a-z]{1,32})/items"), "create", 201),
    ("POST", re.compile(BASE + r"/([a-z]{1,32})/delete_all"), "delete_all", 200),
    ("POST", re.compile(BASE + r"/([a-z]{1,32})/items/" + _UUID + "/update"), "update", 200),
    ("POST", re.compile(BASE + r"/([a-z]{1,32})/items/" + _UUID + "/delete"), "delete", 200),
]


def log(message: str) -> None:
    print(f"papaia-memory: {message}", file=sys.stderr, flush=True)


def secret(name: str) -> str:
    return (SECRETS / name).read_text(encoding="utf-8").strip()


def connect(role: str) -> psycopg.Connection:
    return psycopg.connect(
        host=os.environ.get("MEMORY_DB_HOST", "memory-db"), dbname="memory", user=role,
        password=secret(f"{role}_password"), connect_timeout=5, autocommit=True,
        application_name="papaia-memory", options="-c statement_timeout=5000",
    )


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "papaia-memory", ""
    timeout = TIMEOUT_SECONDS
    tokens: Tokens
    memory: Memory

    def log_message(self, *args: Any) -> None:
        """The request line may hold anything; `_handle` writes the log."""

    def _send(self, status: int, document: Any, etag: str | None = None) -> None:
        body = json.dumps(document, ensure_ascii=False).encode()
        kind = "application/problem+json" if status >= 400 else "application/json"
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if etag:
            self.send_header("ETag", etag)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> bytes:
        length = self.headers.get("Content-Length", "0")
        if self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]{1,6}", length) \
                or int(length) > MAX_BODY:
            self.close_connection = True
            raise Problem(400, "malformed_request")
        return self.rfile.read(int(length))

    def _single(self, name: str) -> str | None:
        """A header sent twice is a fault of the caller, not a choice for us."""
        values = self.headers.get_all(name) or []
        if len(values) > 1:
            raise Problem(400, "malformed_request")
        return values[0] if values else None

    def _answer(self, correlation: str) -> tuple[int, Any, str]:
        raw = self._body()
        target = urllib.parse.urlsplit(self.path)
        authorization = self._single("Authorization")
        if self.command == "POST" and target.path == "/v1/context":
            person, module = self.tokens.context(
                authorization, self._single("X-Papaia-Gateway-Key"))
            body = self._json(raw)
            if not isinstance(body, dict) or set(body) != {"route_class"}:
                raise Problem(400, "malformed_request")
            block = self.memory.context(person, module, body["route_class"])
            return 200, {"block": block}, "context"
        person = self.tokens.me(authorization)
        for method, pattern, name, status in ROUTES:
            match = pattern.fullmatch(target.path)
            if match and method == self.command:
                try:
                    query = dict(urllib.parse.parse_qsl(target.query, max_num_fields=8))
                except ValueError:
                    raise Problem(400, "malformed_request") from None
                call = Call(person, f"{method} {target.path}", correlation, time.time(),
                            self._json(raw) if raw else None, raw, self._single("If-Match"),
                            self._single("Idempotency-Key"), query)
                return status, getattr(self.memory, name)(call, *match.groups()), name
        raise Problem(404, "unknown_operation")

    @staticmethod
    def _json(raw: bytes) -> Any:
        try:
            return json.loads(raw)
        except (ValueError, RecursionError):
            raise Problem(400, "malformed_request") from None

    def _handle(self) -> None:
        if self.command == "GET" and self.path == "/healthz":
            self._send(200, {"status": "ok"})
            return
        given = self.headers.get("X-Papaia-Correlation-Id", "")
        correlation = given if _CORRELATION_RE.fullmatch(given) else str(uuid.uuid4())
        name, more = "-", {}
        try:
            status, document, name = self._answer(correlation)
        except Unauthenticated:
            status, code = 401, "unauthorized"
        except Problem as problem:
            status, code, more = problem.status, problem.code, problem.more
        except Rejected as error:
            status, code = 422, "invalid"
            more = {"errors": [{"pointer": "" if error.reason == "full" else "/text",
                                "code": "not_allowed"}], "module_code": f"memory.{error.reason}"}
        except Exception as error:  # noqa: BLE001 - the last line of defence, logged by kind
            status, code = 503, "maintenance"
            log(f"fault {type(error).__name__} {correlation}")
        if status >= 400:
            document = {"status": status, "code": code, "correlation_id": correlation, **more}
        log(f"{self.command} {name} {status} {correlation}")
        self._send(status, document,
                   document.get("etag") if status < 400 and "etag" in document else None)

    do_GET = do_POST = do_PUT = _handle


def _fetch_keys() -> Any:
    url = os.environ["OIDC_JWKS_URL"]
    if urllib.parse.urlsplit(url).scheme not in ("https", "http"):
        raise ValueError("OIDC_JWKS_URL")
    context = ssl.create_default_context() if url.startswith("https:") else None
    with urllib.request.urlopen(url, timeout=5, context=context) as answer:  # noqa: S310
        return json.loads(answer.read(1 << 20))


def _switch(name: str) -> bool:
    value = os.environ.get(name, "on")
    if value not in ("on", "off"):
        raise SystemExit(f"papaia-memory: {name} must be on or off")
    return value == "on"


def serve() -> None:
    Handler.tokens = Tokens(os.environ["OIDC_ISSUER"], KeySet(_fetch_keys),
                            secret("memory_gateway_key"))
    Handler.memory = Memory(Pool(lambda: connect("memory_person")),
                            personal=_switch("MEMORY_PERSONAL"), company=_switch("MEMORY_COMPANY"))
    server = http.server.ThreadingHTTPServer(("", PORT), Handler)
    server.daemon_threads = True
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    log(f"listening on {PORT}")
    server.serve_forever()


def schema() -> None:
    with connect("memory_owner") as connection, connection.transaction():
        connection.execute("SELECT pg_advisory_xact_lock(50)")
        if connection.execute("SELECT to_regnamespace('memory')").fetchone()[0] is None:
            text = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
            connection.execute(text.encode())
            log("store created")
        for role in ROLES:
            connection.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                sql.Identifier(f"memory_{role}"), sql.Literal(secret(f"memory_{role}_password"))))


if __name__ == "__main__":
    commands = {"serve": serve, "schema": schema}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        raise SystemExit("usage: python -I -m papaia_memory serve|schema")
    commands[sys.argv[1]]()

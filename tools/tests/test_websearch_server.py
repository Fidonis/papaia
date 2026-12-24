"""The web search server of the profile `web-search-mcp` (`src/ai/websearch/websearch.py`):
who may search, what leaves the installation, what the answer holds and what is recorded.

The server is one program in the core's own image `ghcr.io/fidonis/papaia-websearch`, so it
is imported here straight from the checkout. The check chain, the audit outbox and the halt
guard are the real ones of papaia-kit; tokens are signed with a throwaway RSA key, and
SearXNG and the identity provider's keys are a stand-in on loopback.
"""

from __future__ import annotations

import datetime
import http.client
import json
import logging
import sqlite3
import sys
import threading
import time
import types
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jwt
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

# The audit outbox of the kit checks the owner of its files, which Windows has no notion of.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the audit outbox is POSIX only")

REPO = Path(__file__).resolve().parents[2]
MODULE_DIR = REPO / "src" / "ai" / "websearch"
ISSUER = "https://auth.example.test/realms/papaia"
ANNA = "0b9c7b1e-1c1f-4e55-9a51-2f7c0c3d4e5f"
QUERY = "who maintains the zebra protocol"


def _service_module():
    path = MODULE_DIR / "websearch.py"
    module = types.ModuleType("papaia_websearch_service")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), module.__dict__)
    return module


ws = _service_module()

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(**claims: object) -> str:
    """A person's exchanged access token for the server; a claim of None is left out."""
    now = int(time.time())
    body: dict[str, object] = {
        "iss": ISSUER,
        "sub": ANNA,
        "azp": "papaia-work",
        "aud": "mcp-websearch",
        "iat": now,
        "exp": now + 300,
        "typ": "Bearer",
        "roles": ["work-user"],
        "sid": "session-1",
        "auth_time": now,
    }
    body.update(claims)
    body = {name: value for name, value in body.items() if value is not None}
    return jwt.encode(body, KEY, algorithm="RS256", headers={"kid": "k1"})


class Fake:
    """SearXNG and the key endpoint of the identity provider."""

    def __init__(self) -> None:
        self.searches: list[dict[str, str]] = []
        self.status = 200
        self.answer: object = {
            "results": [
                {
                    "title": "Zebra protocol",
                    "url": "https://example.org/zebra",
                    "content": "The  zebra\nprotocol.",
                    "publishedDate": "2026-05-01T00:00:00",
                }
            ],
            "unresponsive_engines": [],
        }
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
        self.jwks = {"keys": [{**jwk, "kid": "k1", "alg": "RS256", "use": "sig"}]}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self._answer(200, fake.jwks)

            def do_POST(self) -> None:  # noqa: N802
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                fake.searches.append(dict(urllib.parse.parse_qsl(raw.decode())))
                self._answer(fake.status, fake.answer)

            def _answer(self, status: int, body: object) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake():
    server = Fake()
    yield server
    server.close()


@pytest.fixture
def build(tmp_path, fake, monkeypatch):
    """A server over `tmp_path`; `rows` of it are the audit rows it recorded."""
    (tmp_path / "state").mkdir()
    monkeypatch.setenv("PAPAIA_HALT_DIR", str(tmp_path / "state"))

    def make(clients: dict[str, list[str]] | None = None, **env: str):
        allowlist = tmp_path / "azp-allowlist.json"
        if clients is None:
            clients = {"papaia-work": ["read", "check"]}
        audiences = {"mcp-websearch": clients} if clients else {}
        allowlist.write_text(json.dumps({"version": 1, "audiences": audiences}), "utf-8")
        settings = ws.Settings.from_env(
            {
                "WEBSEARCH_HOST": "127.0.0.1",
                "OIDC_ISSUER": ISSUER,
                "OIDC_JWKS_URL": f"{fake.url}/jwks",
                "WEBSEARCH_ALLOWLIST_FILE": str(allowlist),
                "WEBSEARCH_SEARXNG_URL": fake.url,
                "WEBSEARCH_AUDIT_OUTBOX": str(tmp_path / "outbox" / "outbox.db"),
                "WEBSEARCH_AUDIT_URL": "https://papaia-audit:8443/v1/ingest",
                "WEBSEARCH_AUDIT_CERT_FILE": str(tmp_path / "client.crt"),
                "WEBSEARCH_AUDIT_KEY_FILE": str(tmp_path / "client.key"),
                "WEBSEARCH_AUDIT_CA_FILE": str(tmp_path / "ca.crt"),
                **env,
            }
        )
        app = ws.App(settings)
        app.rows = []
        record = app.audit.writer.record

        def keep(row):
            number = record(row)
            app.rows.append(dict(row))
            return number

        app.audit.writer.record = keep
        return app

    return make


def rpc(app, method: str = "tools/call", params: object = None, bearer: str | None = "", **claims):
    """One JSON-RPC message of a person; (HTTP status, reply)."""
    headers = {"X-Papaia-Correlation-Id": "0d4e7f2a-1b3c-4d5e-8f90-a1b2c3d4e5f6"}
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer or token(**claims)}"
    message: dict[str, object] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        message["params"] = params
    return app.handle(headers, message)


def call(app, name: str = "web_search", arguments: object = None, **claims):
    """The reply of one tool call: its `result` or its `error`."""
    if arguments is None:
        arguments = {"query": QUERY}
    status, reply = rpc(app, params={"name": name, "arguments": arguments}, **claims)
    assert status == 200
    return reply


def error_code(reply: dict) -> str:
    return reply["error"]["data"]["code"]


# ── a search ────────────────────────────────────────────────────────────────


def test_search_returns_the_sources_and_marks_the_result_internal(build, fake):
    result = call(build(), arguments={"query": QUERY, "language": "de", "limit": 3})["result"]

    payload = result["structuredContent"]
    assert payload["query"] == QUERY
    assert payload["results"] == [
        {
            "title": "Zebra protocol",
            "url": "https://example.org/zebra",
            "snippet": "The zebra protocol.",
            "published": "2026-05-01T00:00:00",
        }
    ]
    assert json.loads(result["content"][0]["text"]) == payload
    assert result["_meta"] == {"papaia/data_class": "internal"}
    assert fake.searches == [{"q": QUERY, "format": "json", "safesearch": "1", "language": "de"}]


def test_a_search_carries_the_safe_search_value_of_the_chat(build, fake):
    chat = yaml.safe_load(
        (REPO / "src" / "ai" / "librechat" / "librechat.yaml").read_text(encoding="utf-8")
    )
    call(build())
    call(build(WEBSEARCH_SAFE_SEARCH="2"))
    sent = [search["safesearch"] for search in fake.searches]
    assert sent == [str(chat["webSearch"]["safeSearch"]), "2"]
    with pytest.raises(ValueError, match="WEBSEARCH_SAFE_SEARCH"):
        build(WEBSEARCH_SAFE_SEARCH="3")


def test_the_server_names_itself_with_the_version_of_its_image(build, monkeypatch):
    monkeypatch.setenv("WEBSEARCH_VERSION", "9.8.7")
    _, reply = rpc(build(), "initialize", {"protocolVersion": "2025-11-25"})
    assert reply["result"]["serverInfo"] == {"name": "papaia-websearch", "version": "9.8.7"}
    dockerfile = (MODULE_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert 'WEBSEARCH_VERSION="${VERSION}"' in dockerfile


def test_a_search_is_traced_to_the_person_without_its_text(build, caplog):
    app = build()
    with caplog.at_level(logging.DEBUG):
        call(app)

    [row] = app.rows
    assert row["sub"] == ANNA
    assert row["azp"] == "papaia-work"
    assert row["aud"] == "mcp-websearch"
    assert (row["catalog_id"], row["operation"], row["effect"]) == (
        "websearch.web",
        "web_search",
        "read",
    )
    assert (row["event"], row["role"], row["result"]) == ("operation", "server", "allowed")
    recorded = json.dumps(app.rows) + caplog.text
    for part in ("zebra", "example.org", "Zebra protocol"):
        assert part not in recorded


def test_only_http_addresses_and_each_once_are_sources(build, fake):
    fake.answer = {
        "results": [
            {"url": "javascript:alert(1)", "title": "a"},
            {"url": "ftp://example.org/x", "title": "b"},
            {"url": "https://example.org/a", "title": "c\ud800\x07", "content": ["x", "y"]},
            {"url": "https://example.org/a", "title": "again"},
            {"url": "https://example.org/b"},
            "not an object",
        ]
    }
    results = call(build())["result"]["structuredContent"]["results"]

    assert [item["url"] for item in results] == ["https://example.org/a", "https://example.org/b"]
    assert results[0]["title"] == "c?"
    assert results[0]["snippet"] == "x"
    assert results[1]["title"] == "https://example.org/b"


def test_failing_engines_are_an_error_and_not_an_empty_answer(build, fake):
    app = build()
    fake.answer = {"results": [], "unresponsive_engines": [["duckduckgo", "timeout"]]}
    assert error_code(call(app)) == "PK-UPSTREAM-001"
    fake.answer = {"results": [], "unresponsive_engines": []}
    assert call(app)["result"]["structuredContent"]["results"] == []
    assert [row["result"] for row in app.rows] == ["error", "allowed"]


def test_an_unreachable_engine_is_recorded_as_an_error(build, fake):
    app = build()
    fake.status = 500
    assert error_code(call(app)) == "PK-UPSTREAM-001"
    [row] = app.rows
    assert (row["result"], row["error_code"]) == ("error", "PK-UPSTREAM-001")


# ── who may search ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "claims",
    [
        {"aud": "mcp-qdrant"},
        {"aud": ["mcp-websearch", "mcp-qdrant"]},
        {"azp": "librechat", "aud": ["mcp-websearch", "mcp-qdrant"]},
        {"azp": "papaia-studio-gateway"},
        {"roles": ["work-admin"]},
        {"roles": []},
        {"sid": None, "auth_time": None, "azp": "mcp-websearch"},
        {"iss": "https://elsewhere.example.test/realms/papaia"},
        {"exp": int(time.time()) - 600},
        {"typ": "ID"},
    ],
    ids=[
        "another-audience",
        "two-audiences",
        "two-audiences-from-the-chat",
        "a-client-no-pairing-releases",
        "another-role",
        "no-role",
        "no-person",
        "another-issuer",
        "expired",
        "no-access-token",
    ],
)
def test_the_check_chain_refuses_and_nothing_is_searched(build, fake, claims):
    app = build()
    with pytest.raises(ws.AuthzDenied) as denied:
        call(app, **claims)
    assert denied.value.status in (401, 403)
    assert fake.searches == []
    assert all(row["result"] == "denied" for row in app.rows)


def test_a_request_without_a_token_is_unauthenticated(build, fake):
    app = build()
    with pytest.raises(ws.AuthzDenied) as denied:
        rpc(app, method="tools/list", bearer=None)
    assert denied.value.status == 401
    assert app.rows == []  # no identity, no row


@pytest.mark.parametrize("content", ["{}", "not json", None], ids=["empty", "broken", "missing"])
def test_without_a_usable_allow_list_nobody_is_released(build, fake, tmp_path, content):
    app = build()
    path = tmp_path / "azp-allowlist.json"
    path.unlink() if content is None else path.write_text(content, "utf-8")
    with pytest.raises(ws.AuthzDenied):
        call(app)
    assert fake.searches == []


def test_a_changed_allow_list_takes_effect_without_a_restart(build, tmp_path):
    app = build(clients={})
    with pytest.raises(ws.AuthzDenied):
        call(app)
    released = {"version": 1, "audiences": {"mcp-websearch": {"papaia-work": ["read"]}}}
    (tmp_path / "azp-allowlist.json").write_text(json.dumps(released), "utf-8")
    assert "result" in call(app)


def test_a_client_without_the_read_effect_cannot_search(build, fake):
    app = build(clients={"papaia-work": ["check"]})
    with pytest.raises(ws.AuthzDenied) as denied:
        call(app)
    assert denied.value.status == 403
    assert fake.searches == []


# ── the revocation list (profile lifecycle) ─────────────────────────────────


def publish(folder: Path, entries: list[dict], issued_at: int | None = None, seq: int = 1) -> None:
    """The three files papaia-lifecycle writes."""
    key = ed25519.Ed25519PrivateKey.generate()
    document = {
        "seq": seq,
        "issued_at": int(time.time()) if issued_at is None else issued_at,
        "entries": entries,
    }
    data = json.dumps(document).encode()
    folder.mkdir(exist_ok=True)
    (folder / "revocations.json").write_bytes(data)
    (folder / "revocations.json.sig").write_bytes(key.sign(data))
    (folder / "revocations.pub.pem").write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def test_a_revoked_person_is_refused(build, fake, tmp_path):
    now = int(time.time())
    publish(tmp_path / "revocations", [{"sub": ANNA, "since": now + 5, "reason": "disabled"}])
    app = build(WEBSEARCH_REVOCATIONS_DIR=str(tmp_path / "revocations"))
    with pytest.raises(ws.AuthzDenied):
        call(app)
    assert fake.searches == []


@pytest.mark.parametrize("state", ["missing", "old", "forged"])
def test_with_lifecycle_on_an_unusable_list_refuses_every_request(build, fake, tmp_path, state):
    folder = tmp_path / "revocations"
    if state != "missing":
        publish(folder, [], issued_at=int(time.time()) - 3600 if state == "old" else None)
    if state == "forged":
        (folder / "revocations.json.sig").write_bytes(bytes(64))
    app = build(WEBSEARCH_REVOCATIONS_DIR=str(folder))

    with pytest.raises(ws.Refused) as refused:
        rpc(app, method="tools/list")
    assert refused.value.status == 503
    with pytest.raises(ws.Refused):
        call(app)
    assert fake.searches == []
    assert [(row["operation"], row["result"]) for row in app.rows] == [("web_search", "denied")]
    assert app.health()[0] == 503


def test_with_lifecycle_off_no_list_is_asked_for(build):
    app = build()
    assert "result" in call(app)
    assert app.health() == (200, {"status": "ok", "audit": "ok", "revocations": "off"})


# ── what stops an outbound call ─────────────────────────────────────────────


def test_the_platform_halt_stops_every_search(build, fake, tmp_path):
    app = build()
    halt = {"active": True, "since": int(time.time()), "reason": "incident", "by": "operator"}
    (tmp_path / "state" / "halt.json").write_text(json.dumps(halt), "utf-8")

    assert error_code(call(app)) == "PK-HALT-001"
    assert fake.searches == []
    assert [(row["result"], row["error_code"]) for row in app.rows] == [("denied", "PK-HALT-001")]


def test_searches_of_one_person_are_limited(build, fake):
    app = build(WEBSEARCH_CALLS_PER_MINUTE="2")
    assert "result" in call(app)
    assert "result" in call(app)
    refused = call(app)
    assert error_code(refused) == "PK-RATE-001"
    assert 1 <= refused["error"]["data"]["retry_after"] <= 61
    assert "result" in call(app, sub="5d0f6a2b-8e1c-4a7d-b3f2-9c8e7d6a5b4c")
    assert len(fake.searches) == 3


def test_nothing_is_sent_while_the_outbox_cannot_be_written(build, fake, monkeypatch):
    app = build()

    def full(*_: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(ws.os, "fsync", full)
    assert error_code(call(app)) == "PK-UPSTREAM-001"
    assert fake.searches == []
    assert app.health()[0] == 503


def test_no_result_without_a_stored_row(build, fake):
    app = build()

    def broken(_: object) -> int:
        raise sqlite3.OperationalError("database or disk is full")

    app.audit.writer.record = broken
    reply = call(app)

    assert error_code(reply) == "PK-UPSTREAM-001"
    assert "zebra" not in json.dumps(reply).lower()
    assert app.health()[0] == 503


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"query": "   "},
        {"query": "x" * 401},
        {"query": "x", "limit": 11},
        {"query": "x", "language": "german"},
        {"query": "x", "url": "https://example.org"},
        {"query": "x\ud800"},
        "not an object",
    ],
)
def test_invalid_arguments_are_refused_before_anything_is_sent(build, fake, arguments):
    app = build()
    reply = call(app, arguments=arguments)
    assert reply["error"]["code"] == -32602
    assert error_code(reply) == "PK-INPUT-001"
    assert fake.searches == []
    assert [row["result"] for row in app.rows] == ["denied"]


# ── the operations offered ──────────────────────────────────────────────────


def test_the_tools_are_one_reading_search_and_the_two_standard_operations(build, fake):
    app = build()
    tools = rpc(app, method="tools/list")[1]["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["web_search", "describe_access", "check_access"]
    assert all(tool["annotations"]["readOnlyHint"] for tool in tools)
    for name in ("web_fetch", "firecrawl_scrape", "firecrawl_crawl"):
        assert error_code(call(app, name=name, arguments={"url": "https://example.org"})) == (
            "PK-CONTRACT-001"
        )
    assert fake.searches == []


def test_the_tools_are_the_operations_of_the_catalog_entry():
    declared = yaml.safe_load((MODULE_DIR / "exposes.yaml").read_text("utf-8"))["exposes"]
    [entry] = declared
    assert (entry["id"], entry["audience"]) == (ws.CATALOG_ID, ws.AUDIENCE)
    assert entry["identity"] == ["person"]
    operations = {op["name"]: op for op in entry["operations"]}
    assert set(operations) == set(ws.TOOLS)
    for name, operation in operations.items():
        assert operation["input_schema"] == ws.INPUT_SCHEMAS[name], name
        assert operation["effect"] == ws.TOOLS[name].effect.value
        assert operation["data_class_max"] == "internal"


def test_describe_and_check_access_name_what_the_client_is_released_for(build):
    app = build()
    scopes = call(app, "describe_access", {})["result"]["structuredContent"]["scopes"]
    assert scopes == [{"resource_type": "web", "ids_or_pattern": "*", "rights": ["read"]}]
    asked = {"resources": [{"type": "web", "id": "a"}, {"type": "web", "id": "b"}], "right": "read"}
    answered = call(app, "check_access", asked)["result"]["structuredContent"]["results"]
    assert answered == [
        {"type": "web", "id": "a", "allowed": True},
        {"type": "web", "id": "b", "allowed": True},
    ]
    written = call(app, "check_access", {**asked, "right": "write"})["result"]
    assert not any(item["allowed"] for item in written["structuredContent"]["results"])
    # Neither leaves the installation: no audit row.
    assert app.rows == []


# ── over the network ────────────────────────────────────────────────────────


@pytest.fixture
def serving():
    """Starts `ws.Server` for an app on a free loopback port."""
    started = []

    def start(app, tls=None):
        object.__setattr__(app.settings, "port", 0)
        server = ws.Server(app, tls)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        started.append(server)
        return server.server_address[1]

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


def request(port: int, method: str, path: str, body: object = None, **headers: str):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    raw = body if isinstance(body, bytes) else None if body is None else json.dumps(body)
    connection.request(method, path, raw, headers)
    response = connection.getresponse()
    answer = response.status, dict(response.getheaders()), response.read()
    connection.close()
    return answer


def test_the_http_surface(build, serving):
    port = serving(build())
    kind = {"Content-Type": "application/json"}
    signed = {**kind, "Authorization": f"Bearer {token()}"}
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

    status, headers, raw = request(port, "POST", "/mcp", listing, **kind)
    assert status == 401
    assert headers["Content-Type"] == "application/problem+json"
    assert headers["WWW-Authenticate"] == "Bearer"
    assert json.loads(raw)["code"] == "PK-AUTH-001"

    status, _, raw = request(port, "POST", "/mcp", listing, **signed)
    assert status == 200
    assert len(json.loads(raw)["result"]["tools"]) == 3

    hello = {"jsonrpc": "2.0", "id": 2, "method": "initialize"}
    hello["params"] = {"protocolVersion": "2025-11-25"}
    status, _, raw = request(port, "POST", "/mcp", hello, **signed)
    assert json.loads(raw)["result"]["protocolVersion"] == "2025-11-25"

    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    assert request(port, "POST", "/mcp", note, **signed)[0] == 202
    other = {"jsonrpc": "2.0", "id": 3, "method": "resources/list"}
    assert json.loads(request(port, "POST", "/mcp", other, **signed)[2])["error"]["code"] == -32601

    status, headers, _ = request(port, "POST", "/mcp", b'{"a":1,"a":2}', **signed)
    assert (status, headers["Content-Type"]) == (400, "application/problem+json")
    assert request(port, "POST", "/mcp", [listing], **signed)[0] == 400
    assert request(port, "POST", "/mcp", listing)[0] == 415
    assert request(port, "POST", "/mcp", b"x" * (ws.MAX_BODY + 1), **signed)[0] == 413
    assert request(port, "POST", "/other", listing, **signed)[0] == 404
    assert request(port, "GET", "/mcp")[0] == 405
    status, _, raw = request(port, "GET", "/health")
    assert (status, json.loads(raw)["status"]) == (200, "ok")


def test_a_lone_surrogate_of_the_caller_does_not_break_the_answer(build, serving):
    port = serving(build())
    asked = {"resources": [{"type": "web", "id": "\ud800"}], "right": "read"}
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    message["params"] = {"name": "check_access", "arguments": asked}
    status, _, raw = request(
        port,
        "POST",
        "/mcp",
        message,
        **{"Content-Type": "application/json", "Authorization": f"Bearer {token()}"},
    )
    assert status == 200
    assert json.loads(raw)["result"]["structuredContent"]["results"][0]["id"] == "\ud800"


def certificate(folder: Path) -> tuple[Path, Path]:
    """A self-signed certificate for the server's name, its own authority."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mcp-websearch")])
    now = datetime.datetime.now(datetime.timezone.utc)
    signed = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("mcp-websearch")]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    crt, keyfile = folder / "server.crt", folder / "server.key"
    crt.write_bytes(signed.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return crt, keyfile


def test_tls_and_the_health_command(build, serving, tmp_path):
    crt, key = certificate(tmp_path)
    app = build(
        WEBSEARCH_TLS_CERT_FILE=str(crt),
        WEBSEARCH_TLS_KEY_FILE=str(key),
        WEBSEARCH_TLS_CA_FILE=str(crt),
    )
    port = serving(app, ws.TlsContext(crt, key))
    object.__setattr__(app.settings, "port", port)
    assert ws.health(app.settings) == 0
    # A plain request is not answered.
    with pytest.raises((OSError, http.client.HTTPException)):
        request(port, "GET", "/health")


def test_without_a_certificate_only_loopback_is_served():
    with pytest.raises(ValueError, match="loopback"):
        ws.Settings.from_env({"WEBSEARCH_HOST": "0.0.0.0"})  # noqa: S104

"""The gateway of the sandbox (`src/ai/sandbox/gateway/gateway.py`): who may run code, whose
files a caller reaches, what goes to an executor and what is recorded.

The server is imported straight from the checkout. The check chain, the audit outbox and the
halt guard are the real ones of papaia-kit; tokens are signed with a throwaway RSA key, the
identity provider's keys are a stand-in on loopback, and a thread speaking the protocol of
the control socket stands in for an executor (the real one is tried in
test_sandbox_isolation.py).
"""

from __future__ import annotations

import http.client
import json
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jwt
import pytest
import tomllib
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa

# The audit outbox of the kit checks the owner of its files, which Windows has no notion of,
# and the control socket is a Unix socket.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the sandbox is POSIX only")

REPO = Path(__file__).resolve().parents[2]
SANDBOX = REPO / "src" / "ai" / "sandbox"
ISSUER = "https://auth.example.test/realms/papaia"
ANNA = "0b9c7b1e-1c1f-4e55-9a51-2f7c0c3d4e5f"
BOB = "7d1a2b3c-4d5e-4f60-8172-93a4b5c6d7e8"
CODE = "print('the zebra protocol')"


def _service_module():
    # In the image gateway.py and protocol.py lie in one folder.
    sys.path.insert(0, str(SANDBOX))
    path = SANDBOX / "gateway" / "gateway.py"
    module = types.ModuleType("papaia_sandbox_gateway")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), module.__dict__)
    return module


if sys.platform != "win32":
    gw = _service_module()
    protocol = gw.protocol

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(**claims: object) -> str:
    """A person's exchanged access token for the server; a claim of None is left out."""
    now = int(time.time())
    body: dict[str, object] = {
        "iss": ISSUER,
        "sub": ANNA,
        "azp": "papaia-work",
        "aud": "mcp-sandbox",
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


class Keys:
    """The key endpoint of the identity provider."""

    def __init__(self) -> None:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
        raw = json.dumps({"keys": [{**jwk, "kid": "k1", "alg": "RS256", "use": "sig"}]}).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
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


class Executor:
    """Takes jobs from the gateway's socket and answers what `reply` returns."""

    def __init__(self, path: str) -> None:
        self.jobs: list[tuple[dict, list[bytes]]] = []
        self.reply = self.finished
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(path)
        protocol.send_message(self.sock, {"type": "hello", "protocol": protocol.PROTOCOL})
        threading.Thread(target=self._serve, daemon=True).start()

    @staticmethod
    def finished(header: dict, blobs: list[bytes], files: dict | None = None):
        files = files or {}
        return (
            {
                "type": "result",
                "status": "finished",
                "exit_code": 0,
                "duration_ms": 5,
                "files": list(files),
                "notes": [],
            },
            [b"the zebra protocol\n", b"", *files.values()],
        )

    def _serve(self) -> None:
        try:
            while True:
                header, blobs = protocol.receive_message(self.sock, 1 << 30, 1 << 30)
                self.jobs.append((header, blobs))
                answer = self.reply(header, blobs)
                if answer is None:
                    break
                protocol.send_message(self.sock, *answer)
        except (OSError, protocol.ProtocolError):
            pass
        self.sock.close()


@pytest.fixture
def keys():
    server = Keys()
    yield server
    server.close()


@pytest.fixture
def build(tmp_path, keys, monkeypatch):
    """A gateway over `tmp_path`; `rows` of it are the audit rows it recorded."""
    (tmp_path / "state").mkdir()
    monkeypatch.setenv("PAPAIA_HALT_DIR", str(tmp_path / "state"))
    # A Unix socket's path is short; pytest's folders are not.
    sockets = tempfile.TemporaryDirectory(prefix="sbx")
    executors: list[Executor] = []

    def make(clients: dict[str, list[str]] | None = None, executor: bool = True, **env: str):
        allowlist = tmp_path / "azp-allowlist.json"
        if clients is None:
            clients = {"papaia-work": ["read", "check"]}
        audiences = {"mcp-sandbox": clients} if clients else {}
        allowlist.write_text(json.dumps({"version": 1, "audiences": audiences}), "utf-8")
        control = str(Path(sockets.name) / f"c{len(executors)}.sock")
        settings = gw.Settings.from_env(
            {
                "SANDBOX_HOST": "127.0.0.1",
                "OIDC_ISSUER": ISSUER,
                "OIDC_JWKS_URL": f"{keys.url}/jwks",
                "SANDBOX_ALLOWLIST_FILE": str(allowlist),
                "SANDBOX_CONTROL_SOCKET": control,
                "SANDBOX_EGRESS_SOCKET": str(Path(sockets.name) / "egress.sock"),
                "SANDBOX_AUDIT_OUTBOX": str(tmp_path / "outbox" / "outbox.db"),
                "SANDBOX_AUDIT_URL": "https://papaia-audit:8443/v1/ingest",
                "SANDBOX_AUDIT_CERT_FILE": str(tmp_path / "client.crt"),
                "SANDBOX_AUDIT_KEY_FILE": str(tmp_path / "client.key"),
                "SANDBOX_AUDIT_CA_FILE": str(tmp_path / "ca.crt"),
                **env,
            }
        )
        app = gw.App(settings)
        app.start()
        app.rows = []
        record = app.audit.writer.record

        def keep(row):
            number = record(row)
            app.rows.append(dict(row))
            return number

        app.audit.writer.record = keep
        if executor:
            app.executor = Executor(control)
            executors.append(app.executor)
            deadline = time.monotonic() + 5
            while app.pool.connected < 1 or app.pool._idle.empty():
                assert time.monotonic() < deadline
                time.sleep(0.01)
        return app

    yield make
    for executor in executors:
        executor.sock.close()
    sockets.cleanup()


def headers(bearer: str | None = "", **claims) -> dict[str, str]:
    sent = {"X-Papaia-Correlation-Id": "0d4e7f2a-1b3c-4d5e-8f90-a1b2c3d4e5f6"}
    if bearer is not None:
        sent["Authorization"] = f"Bearer {bearer or token(**claims)}"
    return sent


def rpc(app, method: str = "tools/call", params: object = None, extra: dict | None = None,
        **claims):
    """One JSON-RPC message of a person; (HTTP status, reply)."""
    message: dict[str, object] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        message["params"] = params
    return app.handle({**headers(**claims), **(extra or {})}, message)


def call(app, name: str = "run_code", arguments: object = None, session: str | None = "chat-1",
         meta: dict | None = None, extra: dict | None = None, **claims):
    """The reply of one tool call: its `result` or its `error`."""
    if arguments is None:
        arguments = {"code": CODE} if name.startswith("run_code") else {}
    params: dict[str, object] = {"name": name, "arguments": arguments}
    sent = dict(meta or {})
    if session is not None:
        sent["papaia/session"] = session
    if sent:
        params["_meta"] = sent
    status, reply = rpc(app, params=params, extra=extra, **claims)
    assert status == 200
    return reply


def payload(reply: dict) -> dict:
    return reply["result"]["structuredContent"]


def error_code(reply: dict) -> str:
    return reply["error"]["data"]["code"]


def upload(app, name: str = "data.csv", data: bytes = b"a\n1\n", data_class: str = "internal",
           session: str = "chat-1", **claims):
    """A file put into a session the way the HTTP endpoint does it."""
    caller = app.admit(headers(**claims), "upload_file", gw.Effect.READ)
    return app.upload(caller, session, name, data, data_class)


# ── a run ───────────────────────────────────────────────────────────────────


def test_a_run_gets_the_session_files_and_returns_new_ones(build):
    app = build()
    upload(app, data_class="confidential")
    app.executor.reply = lambda h, b: Executor.finished(h, b, {"chart.png": b"png"})
    reply = call(app)
    result = payload(reply)
    assert result["ok"] is True and result["status"] == "finished"
    assert result["stdout"] == "the zebra protocol\n"
    [entry] = result["files"]
    assert entry["name"] == "chart.png" and entry["media_type"] == "image/png"
    # A result is as classified as the files that went into the run.
    assert entry["data_class"] == "confidential"
    assert reply["result"]["_meta"] == {"papaia/data_class": "confidential"}
    [(header, blobs)] = app.executor.jobs
    assert header["files"] == ["data.csv"] and header["network"] is False
    assert blobs == [CODE.encode(), b"a\n1\n"]
    assert header["seconds"] == 60
    listed = payload(call(app, "list_files"))["files"]
    assert [f["name"] for f in listed] == ["data.csv", "chart.png"]


def test_a_session_without_files_gives_an_internal_result(build):
    app = build()
    assert call(app)["result"]["_meta"] == {"papaia/data_class": "internal"}


def test_the_time_of_a_run_is_capped_by_the_operator(build):
    app = build(SANDBOX_TIMEOUT_SECONDS="20")
    call(app, arguments={"code": CODE, "timeout_seconds": 600})
    call(app, arguments={"code": CODE, "timeout_seconds": 5})
    assert [header["seconds"] for header, _ in app.executor.jobs] == [20, 5]


def test_the_audit_names_the_person_and_never_the_content(build, tmp_path):
    app = build()
    upload(app, name="secret-plan.csv", data=b"zebra")
    call(app)
    rows = [row for row in app.rows if row["operation"] == "run_code"]
    assert [(row["result"], row["effect"], row["catalog_id"]) for row in rows] == [
        ("allowed", "read", "sandbox.code")
    ]
    assert rows[0]["sub"] == ANNA and rows[0]["azp"] == "papaia-work"
    stored = sqlite3.connect(tmp_path / "outbox" / "outbox.db")
    dumped = "\n".join(stored.iterdump())
    stored.close()
    assert "zebra" not in dumped and "secret-plan" not in dumped


# ── who may run code, and whose files ───────────────────────────────────────


@pytest.mark.parametrize(
    ("claims", "status"),
    [
        ({"bearer": None}, 401),
        ({"aud": "mcp-websearch"}, 401),
        ({"aud": ["mcp-sandbox", "mcp-websearch"]}, 401),
        ({"exp": int(time.time()) - 120}, 401),
        ({"iss": "https://elsewhere.test"}, 401),
        ({"roles": ["chat-user"]}, 403),
        ({"azp": "papaia-connect"}, 401),
    ],
    ids=["no-token", "audience", "two-audiences", "expired", "issuer", "role", "client"],
)
def test_who_the_check_chain_refuses(build, claims, status):
    app = build()
    with pytest.raises(gw.AuthzDenied) as denied:
        call(app, **claims)
    assert denied.value.status == status
    assert app.executor.jobs == []


def test_one_person_never_reaches_the_files_of_another(build):
    app = build()
    stored = upload(app)
    for claims, session in (({"sub": BOB}, "chat-1"), ({}, "chat-2")):
        caller = app.admit(headers(**claims), "download_file", gw.Effect.READ)
        with pytest.raises(gw.ToolError) as denied:
            app.download(caller, session, stored.file_id)
        assert denied.value.code == "PK-ACCESS-001"
        with pytest.raises(gw.ToolError):
            app.remove(caller, session, stored.file_id)
        assert payload(call(app, "list_files", session=session, **claims))["files"] == []
    owner = app.admit(headers(), "download_file", gw.Effect.READ)
    assert app.download(owner, "chat-1", stored.file_id).data == b"a\n1\n"


@pytest.mark.parametrize("session", [None, "", "a/b", "x" * 65, "with space"])
def test_a_tool_on_files_needs_the_session_of_the_client(build, session):
    app = build()
    assert error_code(call(app, session=session)) == "PK-INPUT-001"
    # The model cannot name a session: it is no argument.
    reply = call(app, arguments={"code": CODE, "session": "chat-1"})
    assert error_code(reply) == "PK-INPUT-001"
    assert app.executor.jobs == []


def test_files_the_client_expects_must_still_be_there(build):
    app = build()
    stored = upload(app)
    gone = "f_" + "0" * 32
    reply = call(app, meta={"papaia/files": [stored.file_id, gone]})
    assert reply["result"]["isError"] is True
    assert payload(reply) == {
        "ok": False,
        "reason": "files_expired",
        "detail": payload(reply)["detail"],
        "missing": [gone],
    }
    assert app.executor.jobs == []
    [row] = [row for row in app.rows if row["operation"] == "run_code"]
    assert (row["result"], row["error_code"]) == ("denied", "PK-ACCESS-001")
    assert payload(call(app, meta={"papaia/files": [stored.file_id]}))["ok"] is True


# ── data classes, network, halt ─────────────────────────────────────────────


def test_the_route_class_of_the_caller_bounds_the_files(build):
    app = build()
    upload(app, data_class="confidential")
    low = {"X-Papaia-Route-Class": "internal"}
    assert error_code(call(app, extra=low)) == "PK-CLASS-001"
    assert payload(call(app, extra={"X-Papaia-Route-Class": "confidential"}))["ok"]
    # A limit that cannot be read is not "no limit".
    with pytest.raises(gw.Refused) as refused:
        call(app, extra={"X-Papaia-Route-Class": "secretish"})
    assert refused.value.envelope.code == "PK-CLASS-001"
    assert len(app.executor.jobs) == 1


def test_without_an_operator_release_there_is_no_network(build):
    app = build({"papaia-work": ["read", "write", "check"]})
    names = [tool["name"] for tool in rpc(app, "tools/list")[1]["result"]["tools"]]
    assert "run_code_online" not in names and "run_code" in names
    assert error_code(call(app, "run_code_online")) == "PK-CONTRACT-001"
    assert app.executor.jobs == []


def test_a_run_with_network_needs_the_write_release_and_low_files(build):
    env = {"SANDBOX_NETWORK_ALLOW": "api.example.org"}
    app = build({"papaia-work": ["read", "check"]}, **env)
    names = [tool["name"] for tool in rpc(app, "tools/list")[1]["result"]["tools"]]
    assert "run_code_online" not in names
    with pytest.raises(gw.AuthzDenied):
        call(app, "run_code_online")

    app = build({"papaia-work": ["read", "write", "check"]}, **env)
    tools = {t["name"]: t for t in rpc(app, "tools/list")[1]["result"]["tools"]}
    assert tools["run_code_online"]["annotations"] == {
        "readOnlyHint": False,
        "openWorldHint": True,
    }
    assert payload(call(app, "run_code_online"))["ok"]
    assert app.executor.jobs[-1][0]["network"] is True
    # Files above the maximum of the operation never go into a run that can send them.
    upload(app, data_class="confidential")
    assert error_code(call(app, "run_code_online")) == "PK-CLASS-001"
    assert len(app.executor.jobs) == 1
    assert payload(call(app))["ok"] and app.executor.jobs[-1][0]["network"] is False


def test_the_halt_stops_the_run_with_network_and_leaves_reading(build, tmp_path):
    app = build(
        {"papaia-work": ["read", "write", "check"]}, SANDBOX_NETWORK_ALLOW="api.example.org"
    )
    (tmp_path / "state" / "halt.json").write_text(
        json.dumps({"active": True, "since": 1, "reason": "test", "by": "host:ops"}), "utf-8"
    )
    with pytest.raises((gw.AuthzDenied, gw.ToolError)) as denied:
        reply = call(app, "run_code_online")
        raise gw.ToolError(error_code(reply))
    assert "PK-HALT-001" in str(getattr(denied.value, "envelope", denied.value))
    assert app.executor.jobs == []


def test_runs_are_limited_per_person(build):
    app = build(SANDBOX_CALLS_PER_MINUTE="2")
    assert [payload(call(app))["ok"] for _ in range(2)] == [True, True]
    assert error_code(call(app)) == "PK-RATE-001"
    assert payload(call(app, sub=BOB))["ok"]


def test_one_person_does_not_take_every_executor(build, monkeypatch):
    monkeypatch.setattr(gw, "QUEUE_SECONDS", 0.2)
    app = build()  # two executors
    second = Executor(app.settings.control)
    deadline = time.monotonic() + 5
    while app.pool._idle.qsize() < 2:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    taken, finish = threading.Semaphore(0), threading.Event()

    def slow(header, blobs):
        taken.release()
        finish.wait(10)
        return Executor.finished(header, blobs)

    app.executor.reply = second.reply = slow
    replies: dict[str, dict] = {}

    def run(person: str) -> threading.Thread:
        def one() -> None:
            replies[person] = call(app, sub=person)

        thread = threading.Thread(target=one)
        thread.start()
        assert taken.acquire(timeout=5)
        return thread

    try:
        first = run(ANNA)
        refused = call(app, sub=ANNA)
        assert error_code(refused) == "PK-RATE-001"
        other = run(BOB)  # finds an executor while the first person's run goes on
        finish.set()
        first.join(10)
        other.join(10)
        assert payload(replies[ANNA])["ok"] and payload(replies[BOB])["ok"]
        assert payload(call(app, sub=ANNA))["ok"]  # the place is free again
        assert [row["result"] for row in app.rows if row["operation"] == "run_code"].count(
            "denied"
        ) == 1
    finally:
        finish.set()
        second.sock.close()


@pytest.mark.parametrize(("executors", "share"), [(1, 1), (2, 1), (4, 3)])
def test_the_places_of_one_person(executors, share):
    places = gw.Places(executors)
    held = [places.held("a", 0) for _ in range(share)]
    for place in held:
        place.__enter__()
    with pytest.raises(gw.Busy), places.held("a", 0):
        pass
    with places.held("b", 0):
        pass
    for place in held:
        place.__exit__(None, None, None)
    with places.held("a", 0):
        pass


def test_a_run_that_cannot_be_recorded_leaves_the_session_as_it_was(build):
    app = build()
    before = upload(app, "data.csv", b"mine")
    app.executor.reply = lambda h, b: Executor.finished(
        h, b, {"data.csv": b"changed", "new.txt": b"x"}
    )
    record = app.audit.writer.record

    def full(row):
        if row["operation"] == "run_code":
            raise OSError("no space left")
        return record(row)

    app.audit.writer.record = full
    assert error_code(call(app)) == "PK-UPSTREAM-001"
    app.audit.writer.record = record
    files = payload(call(app, "list_files"))["files"]
    assert [(f["name"], f["file_id"]) for f in files] == [("data.csv", before.file_id)]


# ── executors ───────────────────────────────────────────────────────────────


def test_without_an_executor_nothing_runs(build):
    app = build(executor=False)
    assert error_code(call(app)) == "PK-UPSTREAM-001"
    assert app.health()[0] == 503 and app.health()[1]["executors"] == 0


@pytest.mark.parametrize(
    "reply",
    [
        lambda h, b: None,
        lambda h, b: Executor.finished(h, b, {"../escape": b"x"}),
        lambda h, b: Executor.finished(h, b, {".hidden": b"x"}),
        lambda h, b: ({"type": "result", "status": "finished"}, []),
        lambda h, b: ({"type": "hello"}, []),
        lambda h, b: ({"type": "result", "status": "unavailable"}, []),
    ],
    ids=["gone", "path", "hidden", "incomplete", "no-result", "unavailable"],
)
def test_a_reply_that_is_not_a_result_is_refused(build, reply):
    app = build()
    app.executor.reply = reply
    assert error_code(call(app)) == "PK-UPSTREAM-001"
    assert payload(call(app, "list_files"))["files"] == []


def test_output_is_cut_and_stripped_of_control_characters(build):
    app = build()

    def noisy(header, blobs):
        answer, attached = Executor.finished(header, blobs)
        attached[0] = b"\x1b[31mred\x00" + b"x" * 60000
        return answer, attached

    app.executor.reply = noisy
    result = payload(call(app))
    assert result["stdout"].startswith("\ufffd[31mred\ufffd")
    assert len(result["stdout"].encode()) < 25 * 1024 and result["stdout_truncated"]


def test_no_more_executors_than_configured_are_taken(build):
    app = build(SANDBOX_EXECUTORS="1")
    extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    extra.settimeout(5)
    extra.connect(app.settings.control)
    assert extra.recv(1) == b""
    extra.close()
    assert app.pool.connected == 1


def test_the_relay_leads_to_the_exit_and_nowhere_else(build, tmp_path):
    proxy = socket.create_server(("127.0.0.1", 0))
    port = proxy.getsockname()[1]
    app = build(
        SANDBOX_NETWORK_ALLOW="api.example.org", SANDBOX_EGRESS_PROXY=f"127.0.0.1:{port}"
    )
    out = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    out.settimeout(5)
    out.connect(app.settings.egress)
    out.sendall(b"CONNECT api.example.org:443 HTTP/1.1\r\n\r\n")
    inbound, _ = proxy.accept()
    assert inbound.recv(100).startswith(b"CONNECT api.example.org:443")
    inbound.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
    assert out.recv(100).startswith(b"HTTP/1.1 200")
    for sock in (out, inbound, proxy):
        sock.close()
    # Without a release there is no socket to reach it by.
    offline = build()
    assert not Path(offline.settings.egress).exists()


# ── the store ───────────────────────────────────────────────────────────────


def test_the_store_bounds_and_forgets(build):
    now = [1000.0]
    store = gw.Store(total=100, per_session=40, per_file=30, ttl=60, clock=lambda: now[0])
    assert store.put("anna", "s1", "big", b"x" * 31, "internal") is None
    first = store.put("anna", "s1", "a", b"x" * 30, "internal")
    assert store.put("anna", "s1", "b", b"x" * 11, "internal") is None
    # The same name replaces; the old id is gone.
    second = store.put("anna", "s1", "a", b"y" * 30, "internal")
    assert store.get("anna", "s1", first.file_id) is None
    assert store.get("anna", "s1", second.file_id).data == b"y" * 30
    # One person holds at most half of the store.
    assert store.put("anna", "s2", "c", b"x" * 30, "internal") is None
    assert store.put("bob", "s1", "c", b"x" * 30, "internal")
    assert store.put("carl", "s1", "c", b"x" * 30, "internal")
    # Full: the session unused the longest goes.
    assert store.put("dora", "s1", "c", b"x" * 30, "internal")
    assert store.files("anna", "s1") == [] and store.files("bob", "s1")
    now[0] += 61
    assert store.files("bob", "s1") == []


def test_a_session_holds_a_bounded_number_of_files(build):
    store = gw.Store(total=10_000, per_session=10_000, per_file=10, ttl=60)
    for number in range(gw.MAX_SESSION_FILES):
        assert store.put("anna", "s1", f"f{number}", b"x", "internal")
    assert store.put("anna", "s1", "one-more", b"x", "internal") is None
    assert store.put("anna", "s1", "f0", b"y", "internal")


# ── HTTP ────────────────────────────────────────────────────────────────────


@pytest.fixture
def served(build):
    app = build(SANDBOX_MAX_FILE_MB="1", SANDBOX_PORT="18443")
    settings = gw.replace(app.settings, port=0)
    app.settings = settings
    server = gw.Server(app, None)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def request(method: str, path: str, body: bytes | None = None, session: str = "chat-1",
                extra: dict | None = None, **claims):
        connection = http.client.HTTPConnection(*server.server_address[:2], timeout=10)
        sent = {**headers(**claims), "X-Papaia-Session": session, **(extra or {})}
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response.status, dict(response.headers), data

    yield app, request
    server.shutdown()
    server.server_close()


def test_a_file_goes_up_is_listed_comes_down_and_is_deleted(served):
    _, request = served
    status, _, body = request(
        "POST", "/files?name=Umsatz%20M%C3%A4rz.csv", b"a;b\n1;2\n",
        extra={"X-Papaia-Data-Class": "confidential"},
    )
    assert status == 201, body
    entry = json.loads(body)
    assert entry["name"] == "Umsatz März.csv" and entry["data_class"] == "confidential"
    status, _, body = request("GET", "/files")
    assert status == 200 and json.loads(body) == {"files": [entry]}
    status, sent, body = request("GET", f"/files/{entry['file_id']}")
    assert status == 200 and body == b"a;b\n1;2\n"
    assert sent["Content-Type"] == "text/csv" and sent["X-Papaia-Data-Class"] == "confidential"
    assert sent["Content-Disposition"] == "attachment; filename*=UTF-8''Umsatz%20M%C3%A4rz.csv"
    assert sent["X-Content-Type-Options"] == "nosniff"
    assert request("DELETE", f"/files/{entry['file_id']}")[0] == 204
    assert request("GET", f"/files/{entry['file_id']}")[0] in (403, 404)


def test_a_file_whose_deletion_cannot_be_recorded_stays(served):
    app, request = served
    status, _, body = request("POST", "/files?name=a.txt", b"x")
    assert status == 201
    file_id = json.loads(body)["file_id"]
    record = app.audit.writer.record

    def full(row):
        if row["operation"] == "delete_file":
            raise OSError("no space left")
        return record(row)

    app.audit.writer.record = full
    status, _, body = request("DELETE", f"/files/{file_id}")
    assert status != 204 and json.loads(body)["code"] == "PK-UPSTREAM-001"
    app.audit.writer.record = record
    assert request("GET", f"/files/{file_id}")[0] == 200
    assert request("DELETE", f"/files/{file_id}")[0] == 204


def test_the_list_of_files_is_bounded_and_recorded_like_the_tool(served):
    app, request = served
    status, _, _ = request(
        "POST", "/files?name=a.csv", b"x", extra={"X-Papaia-Data-Class": "professional_secret"}
    )
    assert status == 201
    status, _, body = request("GET", "/files", extra={"X-Papaia-Route-Class": "internal"})
    assert status == 403 and json.loads(body)["code"] == "PK-CLASS-001"
    assert b"a.csv" not in body
    assert request("GET", "/files")[0] == 200
    listed = [row["result"] for row in app.rows if row["operation"] == "list_files"]
    assert listed == ["denied", "allowed"]


def test_a_file_without_a_class_counts_as_the_highest(served):
    _, request = served
    status, _, body = request("POST", "/files?name=a.txt", b"x")
    assert status == 201 and json.loads(body)["data_class"] == "professional_secret"


@pytest.mark.parametrize(
    "path",
    ["/files", "/files?name=", "/files?name=..%2Fx", "/files?name=.env", "/files?name=a%00b",
     "/files?name=a&name=b"],
)
def test_an_upload_needs_one_plain_name(served, path):
    _, request = served
    status, _, body = request("POST", path, b"x")
    assert status == 400 and json.loads(body)["code"] == "PK-INPUT-001"


def test_the_file_endpoints_refuse_what_the_chain_refuses(served):
    app, request = served
    status, sent, _ = request("POST", "/files?name=a", b"x", bearer=None)
    assert status == 401 and sent["WWW-Authenticate"] == "Bearer"
    assert request("GET", "/files", aud="mcp-websearch")[0] == 401
    assert request("GET", "/files", session="not ok")[0] == 400
    status, _, body = request("POST", "/files?name=a", b"x" * (2 << 20))
    assert status == 422 and json.loads(body)["code"] == "PK-INPUT-001"
    assert request("PUT", "/files?name=a", b"x")[0] == 501
    assert request("GET", "/etc/passwd")[0] == 404


def test_mcp_over_http_and_health(served):
    app, request = served
    message = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
    status, _, body = request(
        "POST", "/mcp", message, extra={"Content-Type": "application/json"}
    )
    assert status == 200
    assert "run_code" in [t["name"] for t in json.loads(body)["result"]["tools"]]
    status, _, body = request("GET", "/health", bearer=None)
    assert status == 200 and json.loads(body)["executors"] == 1


# ── the framing ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "raw",
    [
        (2 << 20).to_bytes(4, "big"),
        b"\x00\x00\x00\x00",
        b"\x00\x00\x00\x02[]",
        b"\x00\x00\x00\x02{{",
        b"\x00\x00\x00\x0f" + b'{"blobs": [99]}',
        b"\x00\x00\x00\x0f" + b'{"blobs": [-1]}',
        b"\x00\x00\x00\x11" + b'{"blobs": [8, 8]}',
        b"\x00\x00\x00\x10" + b'{"blobs": [true]}',
        b"\x00\x00\x00\x05{}",
    ],
    ids=["huge-header", "empty", "list", "no-json", "large-blob", "negative", "total",
         "boolean", "short"],
)
def test_a_message_out_of_bounds_is_refused_before_it_is_read(build, raw):
    left, right = socket.socketpair()
    left.sendall(raw)
    left.close()
    with pytest.raises(protocol.ProtocolError):
        protocol.receive_message(right, 10, 12)
    right.close()


# ── the declarations ────────────────────────────────────────────────────────


def test_the_catalog_entry_matches_the_tools():
    [entry] = yaml.safe_load((SANDBOX / "exposes.yaml").read_text(encoding="utf-8"))["exposes"]
    assert entry["id"] == gw.CATALOG_ID and entry["audience"] == gw.AUDIENCE
    operations = {op["name"]: op for op in entry["operations"]}
    assert set(operations) == set(gw.TOOLS)
    for name, operation in operations.items():
        assert operation["input_schema"] == gw.INPUT_SCHEMAS[name], name
        assert operation["effect"] == gw.TOOLS[name].effect.value, name
    assert operations["run_code_online"]["data_class_max"] == gw.ONLINE_MAX_CLASS


@pytest.mark.parametrize("part", ["gateway", "executor"])
def test_the_image_requirements_are_the_locked_versions(part):
    lock = tomllib.loads((REPO / "tools" / "uv.lock").read_text(encoding="utf-8"))
    locked = {package["name"]: package["version"] for package in lock["package"]}
    lines = (SANDBOX / part / "requirements.txt").read_text(encoding="utf-8").splitlines()
    pins = [line.split()[0] for line in lines if "==" in line]
    assert pins
    for pin in pins:
        name, _, version = pin.partition("==")
        assert locked[name] == version, pin
    assert not any(pin.startswith(("lxml==", "python-docx==")) for pin in pins)


# ── documents ───────────────────────────────────────────────────────────────


def documents_app(build, tmp_path, **env):
    folder = tmp_path / "templates"
    folder.mkdir()
    (folder / "angebot.docx").write_bytes(b"docx template")
    (folder / "brief.pdf").write_bytes(b"%PDF letterhead")
    (folder / "brief.yaml").write_text(
        "title: Briefbogen\nmargins_mm: {top: 50, left: nonsense}\n", "utf-8"
    )
    (folder / "Ignored Name.docx").write_bytes(b"x")
    (folder / "notes.txt").write_text("x", "utf-8")
    return build(SANDBOX_TEMPLATES_DIR=str(folder), **env)


def answers(stdout: object, files: dict | None = None, **result):
    """An executor whose document program prints `stdout`."""

    def reply(header: dict, blobs: list[bytes]):
        answer, parts = Executor.finished(header, blobs, files)
        text = stdout if isinstance(stdout, str) else json.dumps(stdout)
        return {**answer, **result}, [text.encode(), *parts[1:]]

    return reply


def test_the_templates_of_the_installation_are_listed(build, tmp_path, caplog):
    app = documents_app(build, tmp_path)
    assert payload(call(app, "list_templates"))["templates"] == [
        {"id": "angebot", "format": "docx", "title": "angebot", "description": ""},
        {"id": "brief", "format": "pdf", "title": "Briefbogen", "description": ""},
    ]
    assert app.executor.jobs == []
    # A template without a settings file is nothing to warn about.
    assert "cannot be read" not in caplog.text


def test_a_document_gets_its_template_and_only_the_images_it_names(build, tmp_path):
    app = documents_app(build, tmp_path)
    upload(app, name="logo.png", data=b"png", data_class="confidential")
    upload(app, name="other.csv", data=b"x")
    app.executor.reply = answers({"ok": True, "file": "Angebot.pdf", "notes": ["n"]},
                                 {"Angebot.pdf": b"%PDF"})
    reply = call(app, "create_document", {
        "format": "pdf", "name": "Angebot", "template": "brief", "title": "T",
        "content": [{"type": "image", "file": "logo.png"}],
    })
    result = payload(reply)
    assert result["ok"] is True and result["notes"] == ["n"]
    assert result["file"]["name"] == "Angebot.pdf"
    assert result["file"]["data_class"] == "confidential"
    [(header, blobs)] = app.executor.jobs
    assert header["mode"] == "document" and header["network"] is False
    assert header["files"] == ["logo.png"] and header["extra"] == ["template.pdf"]
    request = json.loads(blobs[0])
    assert request["op"] == "create" and request["name"] == "Angebot.pdf"
    assert request["template"] == "template.pdf" and request["margins_mm"] == {"top": 50.0}
    assert blobs[1:] == [b"png", b"%PDF letterhead"]
    [row] = [r for r in app.rows if r["operation"] == "create_document"]
    assert row["result"] == "allowed" and row["effect"] == "read"


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ({"format": "docx", "name": "a", "template": "brief"}, "unknown_template"),
        ({"format": "docx", "name": "a", "template": "absent"}, "unknown_template"),
        ({"format": "docx", "name": "../a"}, "arguments"),
        ({"format": "docx", "name": "a", "sheets": []}, "arguments"),
        ({"format": "xlsx", "name": "a", "content": []}, "arguments"),
        ({"format": "docx", "name": "a", "content": [{"type": "table"}]}, "arguments"),
        ({"format": "docx", "name": "a", "content": [{"type": "image", "file": "no.png"}]},
         "missing_file"),
    ],
)
def test_a_document_that_cannot_be_made_starts_no_run(build, tmp_path, arguments, reason):
    app = documents_app(build, tmp_path)
    reply = call(app, "create_document", arguments)
    assert reply["result"]["isError"] is True and payload(reply)["reason"] == reason
    assert app.executor.jobs == []
    assert [r["result"] for r in app.rows if r["operation"] == "create_document"] == ["denied"]


def test_a_template_with_unreadable_settings_is_still_offered(build, tmp_path, caplog):
    app = documents_app(build, tmp_path)
    # A date that does not exist: the parser raises ValueError, not an error of its own.
    (tmp_path / "templates" / "brief.yaml").write_text("valid_from: 2026-02-30\n", "utf-8")
    listed = payload(call(app, "list_templates"))["templates"]
    assert {"id": "brief", "format": "pdf", "title": "brief", "description": ""} in listed
    assert "settings of the template brief cannot be read" in caplog.text
    app.executor.reply = answers({"ok": True, "file": "a.pdf"}, {"a.pdf": b"%PDF"})
    reply = call(app, "create_document", {"format": "pdf", "name": "a", "template": "brief"})
    assert payload(reply)["ok"] is True


def test_a_full_session_says_why_a_document_is_missing(build, tmp_path):
    app = documents_app(build, tmp_path, SANDBOX_SESSION_MB="1", SANDBOX_MAX_FILE_MB="1")
    upload(app, name="alt.txt", data=bytes(600 * 1024))
    upload(app, name="neu.txt", data=bytes(400 * 1024))
    summary = {"added": 0, "removed": 0, "changed": 0, "unchanged": 1}
    app.executor.reply = answers(
        {"ok": True, "summary": summary, "changes": [], "report": "r.docx", "notes": ["n"]},
        {"r.docx": bytes(100 * 1024)},
    )
    result = payload(call(app, "compare_documents", {"old": "alt.txt", "new": "neu.txt"}))
    assert result["ok"] is True and "report" not in result
    assert result["notes"][0] == "n" and "session is full" in result["notes"][1]
    app.executor.reply = answers({"ok": True, "file": "a.docx"}, {"a.docx": bytes(100 * 1024)})
    reply = call(app, "create_document", {"format": "docx", "name": "a"})
    assert reply["result"]["isError"] is True and payload(reply)["reason"] == "failed"
    assert "session is full" in payload(reply)["detail"]


def test_a_document_operation_takes_a_place_like_a_run(build, tmp_path, monkeypatch):
    monkeypatch.setattr(gw, "QUEUE_SECONDS", 0.1)
    app = documents_app(build, tmp_path)
    upload(app, name="a.txt", data=b"a")
    with app.places.held(ANNA, 0):
        reply = call(app, "compare_documents", {"old": "a.txt", "new": "a.txt"})
        assert error_code(reply) == "PK-RATE-001"
    assert app.executor.jobs == []


def test_two_documents_of_the_conversation_are_compared(build, tmp_path):
    app = documents_app(build, tmp_path)
    upload(app, name="alt.docx", data=b"old")
    upload(app, name="neu.pdf", data=b"new")
    summary = {"added": 1, "removed": 0, "changed": 0, "unchanged": 2}
    app.executor.reply = answers(
        {"ok": True, "summary": summary, "changes": [{"type": "added"}], "truncated": False,
         "report": "compare-alt-neu.docx"},
        {"compare-alt-neu.docx": b"docx"},
    )
    listed = payload(call(app, "list_files"))["files"]
    result = payload(call(app, "compare_documents",
                          {"old": listed[0]["file_id"], "new": "neu.pdf", "language": "en"}))
    assert result["summary"] == summary and result["changes"] == [{"type": "added"}]
    assert result["report"]["name"] == "compare-alt-neu.docx"
    [(header, blobs)] = app.executor.jobs
    assert header["files"] == ["alt.docx", "neu.pdf"] and "extra" not in header
    assert json.loads(blobs[0]) == {
        "op": "compare", "old": "alt.docx", "new": "neu.pdf", "language": "en"
    }


@pytest.mark.parametrize(
    ("new", "reason"), [("absent.pdf", "missing_file"), ("data.csv", "format")]
)
def test_only_documents_of_the_conversation_are_compared(build, tmp_path, new, reason):
    app = documents_app(build, tmp_path)
    upload(app, name="alt.docx", data=b"old")
    upload(app, name="data.csv", data=b"a")
    reply = call(app, "compare_documents", {"old": "alt.docx", "new": new})
    assert payload(reply)["reason"] == reason and app.executor.jobs == []


def test_what_the_document_program_reports_reaches_the_model(build, tmp_path):
    app = documents_app(build, tmp_path)
    upload(app, name="a.pdf", data=b"a")
    app.executor.reply = answers({"ok": False, "reason": "no_text", "detail": "A scan."})
    reply = call(app, "compare_documents", {"old": "a.pdf", "new": "a.pdf"})
    assert reply["result"]["isError"] is True and payload(reply)["reason"] == "no_text"
    app.executor.reply = answers("", status="timeout")
    reply = call(app, "compare_documents", {"old": "a.pdf", "new": "a.pdf"})
    assert payload(reply)["reason"] == "timeout"
    rows = [r["result"] for r in app.rows if r["operation"] == "compare_documents"]
    assert rows == ["allowed", "allowed"]


@pytest.mark.parametrize(
    "stdout",
    ["not json", "[1]", '{"ok": true, "summary": {}, "changes": []}',
     '{"ok": true, "summary": {"added": "1", "removed": 0, "changed": 0, "unchanged": 0},'
     ' "changes": []}'],
    ids=["text", "list", "summary", "types"],
)
def test_an_answer_that_is_none_is_refused(build, tmp_path, stdout):
    app = documents_app(build, tmp_path)
    upload(app, name="a.txt", data=b"a")
    app.executor.reply = answers(stdout)
    reply = call(app, "compare_documents", {"old": "a.txt", "new": "a.txt"})
    assert error_code(reply) == "PK-UPSTREAM-001"

"""The external authorization of the model gateway (src/ai/model-guard/guard.py).

The guard answers what the model gateway asks before it sends a request on, with the halt,
the class guard, the audit outbox and the delivery of `papaia_hooks`:

* the key is named by the header `x-papaia-key-id` (SHA-256 of the key) and looked up in
  the key file, which holds the module, the declared class per alias and whether the key
  is judged;
* the halt refuses every request, then the key, then the class guard judges the model the
  body names (JSON, or multipart form data for a transcription);
* 200 passes, every other answer is the one the client gets; every error refuses.

The requests run against the real server on a loopback port.
"""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from lib import halt, model_gateway, model_routes

REPO = Path(__file__).resolve().parents[2]
GUARD = REPO / "src" / "ai" / "model-guard" / "guard.py"
AUDIT_SCHEMA = json.loads(
    (REPO / "src/infra/audit/papaia_audit/audit.v1.schema.json").read_text("utf-8")
)
MARKER = "MARK-9d41-guard"
CORRELATION = "0f0e0d0c-0b0a-4909-8807-060504030201"


def _key_id(name: str) -> str:
    return hashlib.sha256(f"sk-synthetic-{name}".encode()).hexdigest()


FLOW = _key_id("flow")
CHAT = _key_id("librechat")
ROUTES = {"papaia-chat": "personal", "papaia-structured": "internal", "voice-stt": "special",
          "local-model": "internal"}
KEYS = {
    FLOW: {"module": "flow", "judged": True,
           "need_classes": {"papaia-chat": "personal", "papaia-structured": "confidential",
                            "voice-stt": "special"}},
    CHAT: {"module": "librechat", "judged": False, "need_classes": {}},
}


# ── loading the service ────────────────────────────────────────────────────


def load_guard(monkeypatch):
    """guard.py as the container runs it: its own stand-ins and its own import of the
    hooks. What it adds to the interpreter is taken back after the test."""
    for name in ("litellm", "litellm.integrations", "litellm.integrations.custom_logger",
                 "fastapi", "papaia_hooks"):
        monkeypatch.setitem(sys.modules, name, None)
        del sys.modules[name]
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    spec = importlib.util.spec_from_file_location("model_guard_under_test", GUARD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def guard(monkeypatch):
    monkeypatch.delenv("PAPAIA_AUDIT_URL", raising=False)
    return load_guard(monkeypatch)


class Gateway:
    """The files of an installation, the guard's server and a client that asks it as the
    gateway does."""

    def __init__(self, module, tmp_path: Path):
        self.module = module
        self.config = tmp_path / "config"
        halt.ensure_dir(self.config)
        self.routes = tmp_path / "model-routes.json"
        self.keys = tmp_path / "model-keys.json"
        self.outbox = tmp_path / "outbox" / "litellm.jsonl"
        self.outbox.parent.mkdir()
        self.outbox.touch()
        self.outbox.with_name("litellm.seq").touch()
        self.outbox.with_name("litellm.quarantine.jsonl").touch()
        self.write_routes(ROUTES)
        self.write_keys(KEYS)
        self.server = module.Server(("127.0.0.1", 0), module.Guard(
            keys=str(self.keys), routes=str(self.routes), outbox=str(self.outbox),
            halt=str(halt.state_path(self.config))))
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,),
                                       daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def write_routes(self, routes: dict) -> None:
        self.routes.write_text(json.dumps(
            {"format": model_routes.FORMAT, "generated_at": "2026-12-01T10:00:00Z",
             "routes": routes}), encoding="utf-8")

    def write_keys(self, keys: dict) -> None:
        new = self.keys.with_name("model-keys.new")
        new.write_text(json.dumps(
            {"format": "papaia.model-keys/1", "generated_at": "2026-12-01T10:00:00Z",
             "keys": keys}), encoding="utf-8")
        os.replace(new, self.keys)

    def ask(self, method="POST", path="/v1/chat/completions", body: object = ...,
            key: str | None = FLOW, headers: dict | None = None,
            repeated: tuple = (), model="papaia-chat"):
        """(status, headers, document). `body` is a dict sent as JSON, bytes sent as they
        are, or None; without one a chat request for `model`."""
        if body is ...:
            body = {"model": model,
                    "messages": [{"role": "user", "content": f"private note {MARKER}"}]}
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        sent = [("content-type", "application/json")]
        if headers and "content-type" in headers:
            sent = []
        if key is not None:
            sent.append(("x-papaia-key-id", key))
        # As the gateway sends it with a whole body.
        sent.append(("x-envoy-auth-partial-body", "false"))
        sent += list((headers or {}).items()) + list(repeated)
        if body is not None:
            sent.append(("content-length", str(len(body))))
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=30)
        try:
            conn.putrequest(method, path)
            for name, value in sent:
                conn.putheader(name, value)
            conn.endheaders(body)
            response = conn.getresponse()
            raw = response.read()
            answer = {name.lower(): value for name, value in response.getheaders()}
        finally:
            conn.close()
        return response.status, answer, json.loads(raw) if raw else None

    def passes(self, *args, **kwargs) -> None:
        status, _, document = self.ask(*args, **kwargs)
        assert (status, document) == (200, None)
        assert self.rows() == []

    def rows(self) -> list[dict]:
        text = self.outbox.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines() if line.strip()]


@pytest.fixture
def gw(guard, tmp_path):
    gateway = Gateway(guard, tmp_path)
    yield gateway
    gateway.close()


def _valid_audit(row: dict) -> None:
    validator = Draft202012Validator({"$defs": AUDIT_SCHEMA["$defs"],
                                      "$ref": "#/$defs/submission"})
    assert [e.message for e in validator.iter_errors(row)] == []


def _refused(gw: Gateway, answer, status: int, code: str, data_class,
             alias: str = "papaia-chat", actor: str = "module-flow") -> None:
    """The answer the client gets and exactly one audit row that names it."""
    got, headers, document = answer
    assert (got, document["error"]["code"]) == (status, code)
    assert document["error"]["message"]
    assert document["error"]["provider_specific_fields"]["error"]["code"] == code
    assert headers["x-papaia-error-code"] == code
    assert headers["content-type"] == "application/json"
    assert "server" not in headers
    (row,) = gw.rows()
    _valid_audit(row)
    assert row["correlation_id"] == headers["x-papaia-correlation-id"]
    assert (row["writer"], row["catalog_id"]) == ("litellm/class-guard", "litellm.model_request")
    assert (row["result"], row["error_code"]) == ("denied", code)
    assert row["object_ref"] == {"type": "model_alias", "id": alias}
    assert row["data_class"] == data_class
    assert row["sub"] == row["azp"] == row["service_account"] == actor
    assert MARKER not in json.dumps(row)


def _halted(answer) -> None:
    status, headers, document = answer
    assert (status, document["error"]["code"]) == (503, "platform_halt")
    assert "Not-Halt" in document["error"]["message"]
    assert "x-papaia-error-code" not in headers, "as the model gateway answers it today"


# ── passing requests ───────────────────────────────────────────────────────


@pytest.mark.parametrize("header", [None, "public", "internal", "personal"])
def test_a_request_at_or_below_both_classes_passes(gw, header):
    gw.passes(headers={"x-papaia-data-class": header} if header else {})


@pytest.mark.parametrize("path", ["/v1/embeddings", "/v1/rerank", "/v1/audio/speech"])
def test_every_json_route_is_judged_by_the_model_of_its_body(gw, path):
    gw.passes(path=path, body={"model": "papaia-chat", "input": MARKER})
    status, _, _ = gw.ask(path=path, body={"model": "local-model", "input": MARKER},
                          headers={"x-papaia-data-class": "personal"})
    assert status == 403


@pytest.mark.parametrize("path", ["/v1/models", "/models", "/v1/models?x=1"])
def test_the_listing_without_a_body_passes(gw, path):
    gw.passes("GET", path, body=None)


@pytest.mark.parametrize(
    "method, path, body",
    [
        ("POST", "/v1/models", None),
        ("GET", "/v1/chat/completions", None),
        ("GET", "/v1/files", None),
        ("POST", "/v1/chat/completions", b""),
        ("DELETE", "/v1/models", None),
    ],
)
def test_only_the_listing_passes_without_a_body(gw, method, path, body):
    status, _, document = gw.ask(method, path, body=body)
    assert (status, document["error"]["code"]) == (400, "routing_field_refused")


# ── the classes ────────────────────────────────────────────────────────────


def test_the_header_lowers_the_declared_class(gw):
    """`papaia-structured` is declared confidential and its route internal."""
    gw.passes(model="papaia-structured", headers={"x-papaia-data-class": "internal"})
    answer = gw.ask(model="papaia-structured")
    _refused(gw, answer, 403, "class_exceeded", "confidential", alias="papaia-structured")


def test_the_header_never_raises_the_declared_class(gw):
    """Declared personal, route raised above it: the header stays at the declared class."""
    gw.write_routes({"papaia-chat": "special"})
    answer = gw.ask(headers={"x-papaia-data-class": "confidential",
                             "x-papaia-correlation-id": CORRELATION})
    _refused(gw, answer, 403, "class_exceeded", "confidential")
    assert answer[1]["x-papaia-correlation-id"] == CORRELATION


def test_a_header_above_the_route_class_is_refused(gw):
    answer = gw.ask(model="papaia-structured", headers={"x-papaia-data-class": "personal"})
    _refused(gw, answer, 403, "class_exceeded", "personal", alias="papaia-structured")


def test_an_alias_without_a_declared_class_counts_as_the_highest(gw):
    answer = gw.ask(model="local-model")
    _refused(gw, answer, 403, "class_exceeded", "professional_secret", alias="local-model")


@pytest.mark.parametrize("value", ["secret", "Internal", "internal, personal", "",
                                   "p" * 33, "intern\xe4l"])
def test_a_malformed_header_is_refused(gw, value):
    answer = gw.ask(headers={"x-papaia-data-class": value})
    _refused(gw, answer, 400, "invalid_data_class", None)


def test_a_header_that_arrives_twice_is_refused(gw):
    answer = gw.ask(repeated=(("x-papaia-data-class", "public"),
                              ("X-Papaia-Data-Class", "internal")))
    _refused(gw, answer, 400, "invalid_data_class", None)


def test_a_missing_route_file_refuses(gw):
    gw.routes.unlink()
    _refused(gw, gw.ask(), 503, "route_class_unknown", "personal")


def test_a_model_without_a_route_is_refused(gw):
    answer = gw.ask(model="papaia-other")
    _refused(gw, answer, 503, "route_class_unknown", "professional_secret",
             alias="papaia-other")


@pytest.mark.parametrize("model", [None, ["papaia-chat"], 3])
def test_a_body_without_a_model_name_is_refused(gw, model):
    body = {"messages": []} if model is None else {"model": model}
    status, _, document = gw.ask(body=body)
    assert (status, document["error"]["code"]) == (503, "route_class_unknown")
    assert gw.rows()[0]["object_ref"]["id"] == "unknown"


# ── the body ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("field", ["fallbacks", "api_base", "router_settings_override"])
def test_a_routing_field_is_refused(gw, field):
    answer = gw.ask(body={"model": "papaia-chat", field: None, "messages": []})
    _refused(gw, answer, 400, "routing_field_refused", "personal")


@pytest.mark.parametrize(
    "body",
    [
        b'{"model": "local-model", "model": "papaia-chat"}',
        b'{"model": "papaia-chat", "mod\\u0065l": "local-model"}',
        b'{"model": "papaia-chat", "fallbacks": [], "fallbacks": []}',
    ],
)
@pytest.mark.parametrize("key, actor", [(FLOW, "module-flow"), (CHAT, "module-librechat")])
def test_a_repeated_field_is_refused_for_every_key(gw, body, key, actor):
    status, _, document = gw.ask(body=body, key=key)
    assert (status, document["error"]["code"]) == (400, "routing_field_refused")
    (row,) = gw.rows()
    _valid_audit(row)
    assert (row["sub"], row["object_ref"]["id"]) == (actor, "unknown")


def test_a_name_repeated_below_the_top_level_passes(gw):
    gw.passes(body=b'{"model": "papaia-chat", "metadata": {"model": "a", "model": "b"}}')


@pytest.mark.parametrize(
    "body",
    [
        b"{",
        b"[]",
        b'"papaia-chat"',
        b"\xff\xfe",
        '{"model": "papaia-chat"}'.encode("utf-16"),
        b'\xef\xbb\xbf{"model": "papaia-chat"}',
        b"[" * 100_000,
        b'{"model": "papaia-chat"} {"model": "local-model"}',
    ],
)
def test_a_body_that_cannot_be_read_is_refused(gw, body):
    status, _, document = gw.ask(body=body)
    assert (status, document["error"]["code"]) == (400, "routing_field_refused")
    (row,) = gw.rows()
    _valid_audit(row)


# ── transcriptions ─────────────────────────────────────────────────────────

BOUNDARY = "papaia-test-boundary"
FORM = {"content-type": f"multipart/form-data; boundary={BOUNDARY}"}


def _form(*parts: tuple[str, str], file: bytes = b"RIFF\x00\r\n\r\n--x\xff" + MARKER.encode(),
          disposition: str = 'form-data; name="file"; filename="a b.wav"') -> bytes:
    out = bytearray()
    for name, value in parts:
        out += (f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"'
                f"\r\n\r\n{value}\r\n").encode()
    out += (f"--{BOUNDARY}\r\nContent-Disposition: {disposition}\r\n"
            "Content-Type: audio/wav\r\n\r\n").encode()
    return bytes(out) + file + f"\r\n--{BOUNDARY}--\r\n".encode()


def _transcribe(gw, body, **kwargs):
    return gw.ask(path="/v1/audio/transcriptions", body=body, headers=FORM, **kwargs)


def test_a_transcription_is_judged_by_the_model_field_of_its_form(gw):
    assert _transcribe(gw, _form(("model", "voice-stt"), ("language", "de")))[0] == 200
    assert gw.rows() == []
    answer = _transcribe(gw, _form(("model", "local-model")))
    _refused(gw, answer, 403, "class_exceeded", "professional_secret", alias="local-model")


def test_a_repeated_field_name_that_is_no_routing_field_passes(gw):
    parts = (("model", "voice-stt"), ("timestamp_granularities[]", "word"),
             ("timestamp_granularities[]", "segment"))
    assert _transcribe(gw, _form(*parts))[0] == 200


@pytest.mark.parametrize("key", [FLOW, CHAT])
def test_a_repeated_model_part_is_refused(gw, key):
    status, _, document = _transcribe(
        gw, _form(("model", "voice-stt"), ("model", "local-model")), key=key)
    assert (status, document["error"]["code"]) == (400, "routing_field_refused")


def test_a_routing_field_of_a_form_is_refused(gw):
    status, _, document = _transcribe(gw, _form(("model", "voice-stt"), ("api_base", "x")))
    assert (status, document["error"]["code"]) == (400, "routing_field_refused")


def test_a_form_without_a_model_is_refused(gw):
    status, _, document = _transcribe(gw, _form(("language", "de")))
    assert (status, document["error"]["code"]) == (503, "route_class_unknown")


@pytest.mark.parametrize(
    "body",
    [
        b"preamble\r\n" + _form(("model", "voice-stt")),
        _form(("model", "voice-stt")) + b"epilogue",
        _form(("model", "voice-stt"))[:-8],
        _form(("model", "voice-stt"), disposition='form-data; filename="a"; name="model"'),
        _form(("model", "voice-stt"),
              disposition='form-data; name="file"; filename="a\\"; name=\\"model\\"'),
        _form(("model", "voice-stt"), disposition="form-data; name=model"),
        _form(("model", "voice-stt"), disposition="form-data; name*=utf-8''model"),
        _form(("model", "voice-stt"),
              disposition='form-data; name="file"\r\n filename="a"'),
        _form(("model", "voice-stt"),
              disposition='form-data; name="file"\r\nContent-Disposition: form-data; name="a"'),
    ],
)
def test_a_form_that_reads_in_more_than_one_way_is_refused(gw, body):
    status, _, document = _transcribe(gw, body)
    assert (status, document["error"]["code"]) == (400, "routing_field_refused")


@pytest.mark.parametrize("value", ["", '"a"'])
def test_a_long_header_line_of_a_form_is_refused_at_once(gw, value):
    """A megabyte of blanks: a match that steps back through them would take hours."""
    line = f'form-data; name="file"; filename={value}' + " " * 1_000_000 + '"'
    started = time.monotonic()
    status, _, _ = _transcribe(gw, _form(("model", "voice-stt"), disposition=line))
    assert status == 400
    assert time.monotonic() - started < 20


def test_a_transcription_without_its_content_type_is_refused(gw):
    status, _, document = gw.ask(path="/v1/audio/transcriptions",
                                 body=_form(("model", "voice-stt")))
    assert (status, document["error"]["code"]) == (400, "routing_field_refused")


def test_a_form_on_a_json_route_is_refused(gw):
    status, _, _ = gw.ask(body=_form(("model", "papaia-chat")), headers=FORM)
    assert status == 400


# ── keys ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("key", [_key_id("other"), None, "sk-synthetic-flow", FLOW.upper()])
def test_an_unknown_key_is_refused(gw, key):
    status, headers, document = gw.ask(key=key)
    assert (status, document["error"]["code"]) == (403, "unknown_key")
    assert headers["x-papaia-error-code"] == "unknown_key"
    (row,) = gw.rows()
    _valid_audit(row)
    assert row["sub"].startswith("unidentified-key")
    if key:
        assert key not in json.dumps(row)


def test_a_key_id_that_arrives_twice_is_refused(gw):
    status, _, document = gw.ask(repeated=(("x-papaia-key-id", CHAT),))
    assert (status, document["error"]["code"]) == (403, "unknown_key")


def test_a_key_that_is_not_judged_reaches_every_model(gw):
    gw.write_routes({"papaia-chat": "public"})
    gw.passes(key=CHAT, headers={"x-papaia-data-class": "professional_secret"})
    gw.passes(key=CHAT, model="papaia-unknown")
    gw.passes(key=CHAT, body={"model": "papaia-chat", "fallbacks": []})
    gw.passes(key=CHAT, body=b"not json")


def test_a_changed_key_file_counts_at_the_next_request(gw):
    assert gw.ask(key=CHAT)[0] == 200
    gw.write_keys({FLOW: KEYS[FLOW]})
    assert gw.ask(key=CHAT)[2]["error"]["code"] == "unknown_key"
    gw.write_keys(KEYS)
    assert gw.ask(key=CHAT)[0] == 200


def _key_file(**over) -> bytes:
    doc = {"format": "papaia.model-keys/1", "generated_at": "2026-12-01T10:00:00Z",
           "keys": {FLOW: KEYS[FLOW]}}
    doc.update(over)
    return json.dumps(doc).encode()


def _entry(**over) -> bytes:
    return _key_file(keys={FLOW: {**KEYS[FLOW], **over}})


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"{",
        b"[]",
        b"\xff\xfe",
        _key_file(format="papaia.model-keys/2"),
        _key_file(generated_at=1),
        _key_file(extra=1),
        _key_file(keys=[]),
        _key_file(keys={"module-flow": KEYS[FLOW]}),
        _key_file(keys={FLOW: {"module": "flow", "need_classes": {}}}),
        _entry(judged="false"),
        _entry(judged=0),
        _entry(module="Flow"),
        _entry(module="a" * 65),
        _entry(need_classes=[]),
        _entry(need_classes={"papaia-chat": "secret"}),
        _entry(need_classes={"provider/*": "public"}),
        _entry(extra=1),
        _key_file().replace(b'"judged": true', b'"judged": true, "judged": false'),
        _key_file(pad="x" * (1024 * 1024)),
    ],
)
def test_a_malformed_key_file_refuses(gw, content):
    gw.keys.write_bytes(content)
    status, _, document = gw.ask()
    assert (status, document["error"]["code"]) == (503, "key_file_unavailable")
    (row,) = gw.rows()
    _valid_audit(row)


@pytest.mark.parametrize("state", ["missing", "folder", "symlink"])
def test_a_key_file_that_is_no_file_refuses(gw, state):
    target = gw.keys.with_name("elsewhere.json")
    os.replace(gw.keys, target)
    if state == "folder":
        gw.keys.mkdir()
    elif state == "symlink":
        gw.keys.symlink_to(target)
    status, _, document = gw.ask("GET", "/v1/models", body=None)
    assert (status, document["error"]["code"]) == (503, "key_file_unavailable")


def test_the_module_names_are_those_of_the_core(guard):
    assert guard._MODULE_RE.pattern == model_gateway._MODULE_RE.pattern


# ── the halt ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "request_",
    [
        {},
        {"key": CHAT},
        {"key": _key_id("other")},
        {"method": "GET", "path": "/v1/models", "body": None},
        {"body": b"not json"},
    ],
)
def test_the_halt_refuses_every_request(gw, request_):
    halt.set_halt(gw.config, None)
    _halted(gw.ask(**request_))
    assert gw.rows() == [], "the halt writes no row of its own"


def test_the_halt_ends(gw):
    halt.set_halt(gw.config, None)
    _halted(gw.ask())
    halt.clear_halt(gw.config, "ok")
    gw.passes()


def test_a_missing_halt_folder_counts_as_the_halt(guard, tmp_path):
    check = guard.Guard(halt=str(tmp_path / "not-mounted" / "halt.json")).check
    with pytest.raises(guard.HTTPException) as refused:
        check("GET", "/v1/models", {}, b"")
    assert refused.value.status_code == 503


# ── fail closed, and nothing of the content anywhere ───────────────────────


def test_an_error_inside_the_service_refuses(gw, monkeypatch, capfd):
    def broken(*args, **kwargs):
        raise RuntimeError(MARKER)

    monkeypatch.setattr(gw.server.guard, "keys", broken)
    status, headers, document = gw.ask()
    assert (status, document["error"]["code"]) == (503, "guard_unavailable")
    assert headers["x-papaia-error-code"] == "guard_unavailable"
    err = capfd.readouterr().err
    assert "RuntimeError" in err and MARKER not in err


def test_an_outbox_that_cannot_be_written_leaves_the_request_refused(gw, capfd):
    gw.outbox.with_name("litellm.seq").unlink()
    assert gw.ask(model="local-model")[0] == 403
    assert gw.ask(key=_key_id("other"))[0] == 403
    assert gw.rows() == []
    assert capfd.readouterr().err.count("audit_unavailable") == 2


def test_nothing_of_a_request_is_logged_or_stored(gw, capfd):
    gw.ask(path=f"/v1/chat/completions?{MARKER}")
    gw.ask(model="local-model")
    _transcribe(gw, _form(("model", "local-model")))
    gw.ask(body=f"{{{MARKER}".encode())
    captured = capfd.readouterr()
    assert MARKER not in captured.out + captured.err
    assert MARKER not in gw.outbox.read_text(encoding="utf-8")
    assert len(gw.rows()) == 3


@pytest.mark.parametrize(
    "head, status",
    [
        (b"transfer-encoding: chunked\r\n", 400),
        (b"content-length: 2\r\ncontent-length: 2\r\n", 400),
        (b"content-length: -1\r\n", 400),
        (b"content-length: two\r\n", 400),
        (b"content-length: 67108865\r\n", 413),
        (b"content-length: 2\r\nx-envoy-auth-partial-body: true\r\n", 400),
        (b"content-length: 2\r\nx-envoy-auth-partial-body: false\r\n"
         b"x-envoy-auth-partial-body: true\r\n", 400),
    ],
)
def test_a_body_that_does_not_arrive_whole_is_refused(gw, head, status):
    with socket.create_connection(gw.server.server_address, timeout=30) as conn:
        conn.sendall(b"POST /v1/models HTTP/1.1\r\nx-papaia-key-id: " + CHAT.encode()
                     + b"\r\n" + head + b"\r\n{}")
        answer = b""
        while chunk := conn.recv(4096):
            answer += chunk
    assert answer.startswith(f"HTTP/1.1 {status} ".encode())
    assert b"x-papaia-error-code:" in answer and b"Server:" not in answer


def test_a_method_the_server_does_not_know_is_refused_in_its_own_words(gw):
    status, headers, document = gw.ask("TRACE", "/v1/models", body=None)
    assert (status, document["error"]["code"]) == (501, "invalid_request")
    assert "server" not in headers


def test_one_connection_answers_one_request_after_the_other(gw):
    conn = http.client.HTTPConnection(*gw.server.server_address, timeout=30)
    try:
        for model, status in (("papaia-chat", 200), ("local-model", 403),
                              ("papaia-chat", 200)):
            conn.request("POST", "/v1/chat/completions", json.dumps({"model": model}),
                         {"x-papaia-key-id": FLOW})
            response = conn.getresponse()
            response.read()
            assert response.status == status
    finally:
        conn.close()


# ── delivery ───────────────────────────────────────────────────────────────


def test_the_rows_are_delivered_as_the_gateway_delivers_them(gw):
    gw.ask(model="local-model")
    gw.ask(key=_key_id("other"))
    sent: list[dict] = []

    def send(body: bytes) -> bytes:
        rows = [json.loads(line) for line in body.splitlines()]
        sent.extend(rows)
        return json.dumps({"acknowledged": [
            {"source_seq": row["source_seq"], "seq": row["source_seq"]} for row in rows
        ]}).encode()

    delivery = gw.module.hooks._Delivery(str(gw.outbox), send=send)
    assert delivery.claim()
    try:
        assert delivery.deliver_once() == (2, 2, None)
    finally:
        delivery.close()
    assert [row["source_seq"] for row in sent] == [1, 2]
    assert gw.outbox.read_bytes() == b""


@pytest.mark.parametrize("url, started", [("https://papaia-audit:8443/v1/ingest", 1), ("", 0)])
def test_loading_the_service_starts_the_delivery(monkeypatch, url, started):
    names: list[str] = []
    monkeypatch.setenv("PAPAIA_AUDIT_URL", url)
    monkeypatch.setattr(threading.Thread, "start", lambda self: names.append(self.name))
    load_guard(monkeypatch)
    assert names == ["papaia-audit-delivery"] * started

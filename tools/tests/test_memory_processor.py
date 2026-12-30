"""The memory behind agentgateway (src/infra/memory/papaia_memory/exchange.py, docs/adr/0052).

The cases of the memory hook (test_model_gateway_memory.py) run here a second time, with the
request and the answer going the way the gateway sends them: as headers and pieces of a body.
Below them are the cases only this way has: how the bytes may be cut, what passes untouched
and what ends a request."""

from __future__ import annotations

import asyncio
import copy
import http.server
import importlib.util
import inspect
import json
import subprocess
import sys
import threading
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src" / "infra" / "memory"))

from papaia_memory import exchange as ex  # noqa: E402
from papaia_memory import hook_adapter as adapter  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "memory_cases", Path(__file__).with_name("test_model_gateway_memory.py"))
cases = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cases)


@pytest.fixture
def hooks(monkeypatch):
    """The hook as the processor loads it."""
    monkeypatch.delenv("PAPAIA_AUDIT_URL", raising=False)
    monkeypatch.delenv("PAPAIA_MEMORY_URL", raising=False)
    for name in ("litellm", "litellm.integrations", "litellm.integrations.custom_logger",
                 "papaia_hooks"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    return adapter.load_hooks(cases.HOOKS)


# ── A gateway that speaks to the processor ───────────────────────────────

PRIVATE = ("x-papaia-person-token", "x-papaia-module-key", "x-papaia-conversation",
           "x-papaia-memory")
PATHS = {"acompletion": "/v1/chat/completions", "completion": "/v1/chat/completions",
         "aembedding": "/v1/embeddings", "aresponses": "/v1/responses",
         "atext_completion": "/v1/completions", None: "/v1/models"}
# What LiteLLM adds to a request for itself; no part of the body a caller sends.
LITELLM = ("proxy_server_request", "metadata", "secret_fields", "headers")


class Gateway:
    """One exchange, and what came back of it."""

    def __init__(self, hook, hooks):
        self.sent = []

        async def send(reply):
            self.sent.append(reply)

        self.exchange = ex.Exchange(hooks, hook, send)

    def body(self, phase: str) -> bytes:
        return b"".join(r[2] for r in self.sent if r[:2] == ("body", phase))

    def removed(self, phase: str) -> list:
        return next(r[2] for r in self.sent if r[:2] == ("headers", phase))

    def ends(self, phase: str) -> list:
        return [r[3] for r in self.sent if r[:2] == ("body", phase)]

    async def request(self, headers, body: bytes, path=ex.CHAT_PATHS[0], cut=1000,
                      key_id=None):
        pairs = [(":method", "POST"), (":path", path), *headers]
        await self.exchange.request_headers(pairs, False, key_id)
        pieces = [body[i:i + cut] for i in range(0, len(body), cut)] or [b""]
        for number, piece in enumerate(pieces):
            await self.exchange.request_body(piece, number == len(pieces) - 1)
        return self.body("request")

    async def response(self, body: bytes, kind="application/json", status="200", cut=1000):
        await self.exchange.response_headers([(":status", status), ("content-type", kind)],
                                             False)
        pieces = [body[i:i + cut] for i in range(0, len(body), cut)] or [b""]
        for number, piece in enumerate(pieces):
            await self.exchange.response_body(piece, number == len(pieces) - 1)
        return self.body("response")


def hooks_of(hook):
    """The names of the module a hook object came from."""
    return types.SimpleNamespace(**type(hook).__init__.__globals__)


def sent_headers(data: dict) -> list:
    return list(data["proxy_server_request"]["headers"].items())


async def through_request(hook, data: dict, call_type="acompletion", key_id=None) -> None:
    """`data` as the hook tests write it, sent through the processor; afterwards it holds
    what the model gateway sends on."""
    body = {k: v for k, v in data.items() if k not in LITELLM}
    extra = {k: v for k, v in (data.get("metadata") or {}).items() if k.startswith("x-papaia")}
    if extra:
        body["metadata"] = extra
    gateway = Gateway(hook, hooks_of(hook))
    raw = await gateway.request(sent_headers(data), json.dumps(body).encode(), PATHS[call_type],
                                key_id=key_id)
    await gateway.exchange.close()
    removed = gateway.removed("request")
    assert set(PRIVATE) <= set(removed)
    headers = {k: v for k, v in data["proxy_server_request"]["headers"].items()
               if k.lower() not in removed}
    data.clear()
    data.update(json.loads(raw))
    data["proxy_server_request"] = {"headers": headers}


def run(hook, data, call_type="acompletion"):
    asyncio.run(through_request(hook, data, call_type))
    return data


def run_as(hook, who, data, call_type="acompletion"):
    """The same with a key: of LiteLLM's record of it the gateway gives the processor its
    SHA-256, and no more."""
    asyncio.run(through_request(hook, data, call_type, getattr(who, "api_key", None)))
    return data


def rounds(hook, *requests):
    async def all_of_them():
        for data in requests:
            await through_request(hook, data)
        await asyncio.sleep(0)

    asyncio.run(all_of_them())


def plain(value):
    if isinstance(value, types.SimpleNamespace):
        return {k: plain(v) for k, v in vars(value).items()}
    return [plain(v) for v in value] if isinstance(value, list) else value


def objects(value, part=None):
    """An answer as the cases read it: every field of a message or delta is there."""
    if isinstance(value, dict):
        found = types.SimpleNamespace(**{k: objects(v, k) for k, v in value.items()})
        if part in ("message", "delta"):
            for name in ("content", "tool_calls", "function_call"):
                if not hasattr(found, name):
                    setattr(found, name, None)
        return found
    return [objects(v, part) for v in value] if isinstance(value, list) else value


def events(*documents, done=True) -> bytes:
    raw = b"".join(b"data: " + json.dumps(d).encode() + b"\n\n" for d in documents)
    return raw + (adapter.DONE if done else b"")


def documents(raw: bytes) -> list:
    """The pieces of a stream as a client reads them; [DONE] is there once, at the end."""
    lines = [line for line in raw.splitlines() if line.startswith(b"data: ")]
    assert lines.count(b"data: [DONE]") == 1 and lines[-1] == b"data: [DONE]"
    return [json.loads(line[6:]) for line in lines[:-1]]


def no_failover(folder: Path) -> None:
    (folder / "failover.json").write_text(
        '{"format": "papaia.model-failover/1", "fallbacks": []}')


class Standin(adapter.Router):
    """The router of the processor, with the stand-in of a case where it would call."""

    def __init__(self, hook, fake):
        super().__init__("http://unused", hook._key_file, {})
        self.fake = fake
        no_failover(Path(hook._key_file).parent)

    async def _ask(self, call, body):
        found = await self.fake(**body)
        if not body["stream"]:
            document = plain(found)
            return adapter.Answer.of(document, "message", adapter.dumps(document))

        async def pieces():
            async for piece in found:
                document = plain(piece)
                yield adapter.Answer.of(document, "delta", b"")

        return pieces()


def turn(hook, first, *names, history=(), **more):
    """cases.turn through the processor: one request with these tools whose model answers
    `first`; what the chat receives."""
    async def go():
        data = cases.request(tools=[cases.tool(n) for n in names], **more)
        data["messages"] = [cases.SYSTEM, *history, cases.USER]
        if not isinstance(hook._router, Standin):
            hook._router = Standin(hook, getattr(hook._router, "acompletion", None))
        body = {k: v for k, v in data.items() if k not in LITELLM}
        gateway = Gateway(hook, hooks_of(hook))
        out = await gateway.request(sent_headers(data), json.dumps(body).encode())
        assert "Linz" in json.loads(out)["messages"][0]["content"]
        stream = isinstance(first, list)
        raw = events(*map(plain, first)) if stream else json.dumps(plain(first)).encode()
        kind = "text/event-stream" if stream else "application/json"
        given = await gateway.response(raw, kind, cut=7)
        await gateway.exchange.close()
        assert gateway.ends("response")[-1] is True and gateway.exchange.done
        if given == raw:
            return first
        if stream:
            return [objects(d) for d in documents(given)]
        return objects(json.loads(given))

    return asyncio.run(go())


cases.run, cases.run_as, cases.rounds, cases.turn = run, run_as, rounds, turn

# The same cases, not copies of them: they call `run`, `run_as`, `rounds` or `turn` of their
# module.
memory, live, learner = cases.memory, cases.live, cases.learner
guarded, changing, modules = cases.guarded, cases.changing, cases.modules
for _name, _case in list(vars(cases).items()):
    if _name.startswith("test_") and inspect.isfunction(_case) \
            and {"run", "run_as", "rounds", "turn"} & set(_case.__code__.co_names):
        globals()[_name] = _case
del _case


def test_the_cases_of_the_hook_run_here():
    """A rename in the hook tests must not leave this file with nothing to run."""
    assert sum(1 for name in globals() if name.startswith("test_a")) > 10
    assert "test_a_call_that_leaves_the_house_is_made_again_without_the_memory" in globals()
    assert "test_a_stream_gives_no_piece_of_the_first_call" in globals()
    assert "test_only_a_key_papaia_ctl_made_for_a_module_counts" in globals()
    assert "test_the_lower_of_the_route_and_the_named_class_counts" in globals()


# ── The request ──────────────────────────────────────────────────────────


def chat_headers(token=cases.TOKEN):
    return [(cases.HEADER, token), (cases.CHAT, cases.CHAT_KEY)]


def chat_body(**more) -> bytes:
    return json.dumps({"model": "local", "messages": [cases.SYSTEM, cases.USER], **more}).encode()


def exchange_of(hook) -> Gateway:
    return Gateway(hook, hooks_of(hook))


def test_the_headers_are_answered_before_anything_is_asked(memory):
    gateway = exchange_of(memory)

    async def go():
        await gateway.exchange.request_headers(
            [(":method", "POST"), (":path", "/v1/chat/completions"), *chat_headers()], False)
        return list(gateway.sent), list(memory.asked)

    sent, asked = asyncio.run(go())
    assert sent == [("headers", "request", [*PRIVATE, "content-length"])] and asked == []


@pytest.mark.parametrize("body", [
    b'{"model": "local",  "messages": [{"role": "user", "content": "Hi"}], "n": 1.50}',
    b"not json {", b"[1, 2]", b"", b'{"model": "local"}',
])
def test_a_request_without_entries_goes_on_byte_for_byte(memory, body):
    gateway = exchange_of(memory)
    memory._ask = lambda *_: asyncio.sleep(0, "")
    assert asyncio.run(gateway.request(chat_headers(), body, cut=3)) == body
    assert gateway.ends("request")[-1] is True


def test_another_path_passes_piece_by_piece(memory):
    gateway = exchange_of(memory)
    body = b'{"model": "local", "input": "x"}'
    assert asyncio.run(gateway.request(chat_headers(), body, "/v1/embeddings", cut=5)) == body
    assert len([r for r in gateway.sent if r[0] == "body"]) == 7 and memory.asked == []


def test_a_failure_before_the_answer_sends_the_request_as_it_came(memory, capsys):
    gateway = exchange_of(memory)

    async def broken(*_):
        raise KeyError(cases.TOKEN)

    memory.async_pre_call_hook = broken
    body = chat_body()
    assert asyncio.run(gateway.request(chat_headers(), body)) == body
    assert cases.TOKEN not in capsys.readouterr().err


def test_a_request_too_large_for_the_memory_passes_without_it(memory, monkeypatch):
    monkeypatch.setattr(ex, "MAX_REQUEST", 1000)
    gateway = exchange_of(memory)
    body = chat_body(pad="x" * 5000)
    assert asyncio.run(gateway.request(chat_headers(), body, cut=400)) == body
    assert memory.asked == [] and gateway.ends("request")[-1] is True


def test_a_large_request_comes_back_whole_and_in_small_pieces(memory):
    gateway = exchange_of(memory)
    body = chat_body(pad="ü" * 6_000_000)
    out = asyncio.run(gateway.request(chat_headers(), body, cut=len(body)))
    assert json.loads(out)["messages"][0]["content"].startswith("Be kind.\n\n[MEMORY]")
    assert json.loads(out)["pad"] == "ü" * 6_000_000
    assert max(len(r[2]) for r in gateway.sent if r[0] == "body") == ex.PIECE
    assert gateway.ends("request").count(True) == 1


def test_a_header_that_comes_twice_is_nobodys(memory):
    gateway = exchange_of(memory)
    body = chat_body()
    headers = [*chat_headers(), (cases.HEADER.upper(), cases.TOKEN)]
    assert asyncio.run(gateway.request(headers, body)) == body
    assert memory.asked == []


def test_the_hook_is_shown_the_body_the_caller_sent(memory):
    """It tells from that body what the request asks for beside its messages."""
    seen = []
    given = memory.async_pre_call_hook

    async def look(user, cache, data, call_type):
        seen.append(copy.deepcopy(data["proxy_server_request"]["body"]))
        return await given(user, cache, data, call_type)

    memory.async_pre_call_hook = look
    body = chat_body(metadata={"tags": ["a"]}, extra_body={"top_k": 3}, temperature=0.5)
    out = asyncio.run(exchange_of(memory).request(chat_headers(), body))
    assert seen == [json.loads(body)] and b"[MEMORY]" in out


@pytest.mark.parametrize("path", [
    "/v1/chat/completions", "/chat/completions", "/v1/chat/completions?api-version=1&x=%20",
])
def test_the_hook_is_shown_the_address_of_the_request(memory, path):
    seen = []
    given = memory.async_pre_call_hook

    async def look(user, cache, data, call_type):
        seen.append(data["proxy_server_request"]["url"])
        return await given(user, cache, data, call_type)

    memory.async_pre_call_hook = look
    out = asyncio.run(exchange_of(memory).request(chat_headers(), chat_body(), path))
    assert seen == [path] and b"[MEMORY]" in out


@pytest.mark.parametrize("field", ["api_base", "fallbacks"])
def test_a_request_that_names_a_way_of_its_own_gets_no_memory(memory, field):
    body = chat_body(**{field: "x"})
    assert asyncio.run(exchange_of(memory).request(chat_headers(), body)) == body
    assert memory.asked == []


def test_half_a_surrogate_pair_does_not_cost_the_request(memory):
    gateway = exchange_of(memory)
    body = chat_body(note="\ud800")
    out = asyncio.run(gateway.request(chat_headers(), body))
    assert json.loads(out)["note"] == "\ud800" and b"[MEMORY]" in out


# ── The bytes of a stream ────────────────────────────────────────────────

STREAM = (b": keep-alive\n\ndata: {\"a\": \"\xc3\xbc\"}\r\n\r\nevent: x\rdata:{\"b\":\r"
          b"data: 1}\r\rdata: [DONE]\n\n")


@pytest.mark.parametrize("size", [1, 2, 3, 4, 7, 11, len(STREAM)])
def test_events_are_the_same_however_the_stream_is_cut(size):
    reader = adapter.Events()
    found = [event for i in range(0, len(STREAM), size)
             for event in reader.feed(STREAM[i:i + size])]
    assert b"".join(found) + reader.rest() == STREAM
    kinds = [adapter.read_event(event) for event in found]
    assert [kind for kind, _ in kinds] == ["other", "data", "data", "done"]
    assert [adapter.unbox(value) for kind, value in kinds if kind == "data"] == [
        {"a": "ü"}, {"b": 1}]


# ── The answer ───────────────────────────────────────────────────────────


def held(guarded, *names):
    """A gateway whose request was given entries, with tools: its answer is held."""
    gateway = exchange_of(guarded)
    guarded._router = Standin(guarded, guarded._router.acompletion)

    async def request():
        body = chat_body(tools=[cases.tool(n) for n in names or ("web_search",)])
        await gateway.request(chat_headers(), body)

    return gateway, request


def answering(guarded, raw: bytes, *names, **how):
    gateway, request = held(guarded, *names)

    async def go():
        await request()
        try:
            return await gateway.response(raw, **how)
        finally:
            await gateway.exchange.close()
            assert guarded._held == {}

    return gateway, go


def delta(**fields):
    return {"id": "a", "model": "m", "choices": [{"index": 0, "delta": fields}]}


def called(name, arguments="{}"):
    return {"tool_calls": [{"index": 0, "id": "c1", "type": "function",
                            "function": {"name": name, "arguments": arguments}}]}


USAGE = {"id": "a", "choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 4}}


@pytest.mark.parametrize("cut", [1, 5, 100_000])
def test_a_held_stream_keeps_what_it_does_not_change(guarded, cut):
    raw = (b": ping\n\n" + events(
        delta(role="assistant", reasoning_content="Think."),
        delta(content="Hello", some_new_field={"x": [1, None]}), USAGE))
    _, go = answering(guarded, raw, kind="text/event-stream; charset=utf-8", cut=cut)
    assert asyncio.run(go()) == raw


def test_a_stream_is_passed_on_while_it_arrives(guarded):
    gateway, request = held(guarded)

    async def go():
        await request()
        await gateway.exchange.response_headers(
            [(":status", "200"), ("content-type", "text/event-stream")], False)
        await gateway.exchange.response_body(events(delta(content="now"), done=False), False)
        for _ in range(5):
            await asyncio.sleep(0)
        early = gateway.body("response")
        await gateway.exchange.response_body(adapter.DONE, True)
        await gateway.exchange.close()
        return early

    assert b"now" in asyncio.run(go())


def test_a_stream_without_memory_is_not_read(memory):
    gateway = exchange_of(memory)
    raw = b"data: {broken\n\ndata: ![x](u)"

    async def go():
        await gateway.request(chat_headers(), chat_body(model="unknown"))
        return await gateway.response(raw, "text/event-stream", cut=4)

    assert asyncio.run(go()) == raw
    assert gateway.removed("response") == [] and gateway.exchange.done


@pytest.mark.parametrize(("status", "body"), [
    ("403", b'{"error": {"code": "class_exceeded"}}'), ("502", b"<html>bad gateway</html>")])
def test_an_error_passes_as_it_is(guarded, status, body):
    gateway, go = answering(guarded, body, status=status, kind="text/html")
    assert asyncio.run(go()) == body
    assert gateway.removed("response") == []


@pytest.mark.parametrize("raw", [
    b"data: {broken\n\n" + adapter.DONE,
    b'data: ["no object"]\n\n',
    b'data: {"choices": [{"delta"',
    b"\x1f\x8b\x08 packed",
    b"\x1f\x8b\x08\n\npacked",
])
def test_a_held_stream_that_cannot_be_read_ends_the_request(guarded, raw):
    gateway, go = answering(guarded, raw, kind="text/event-stream")
    with pytest.raises(ex.Abort):
        asyncio.run(go())
    assert b"web_search" not in gateway.body("response")
    assert True not in gateway.ends("response")


@pytest.mark.parametrize("broken", [b'data: {"choices": [{"delta"', b"data: {broken\n\n"])
def test_a_stream_that_breaks_after_a_call_ends_the_request(guarded, broken):
    """No call leaves, and what did leave does not end as a whole answer."""
    raw = events(delta(**called("web_search")), done=False) + broken
    gateway, go = answering(guarded, raw, kind="text/event-stream")
    with pytest.raises(ex.Abort):
        asyncio.run(go())
    given = gateway.body("response")
    assert b"web_search" not in given and b"[DONE]" not in given
    assert b'"finish_reason":"stop"' not in given
    assert True not in gateway.ends("response")


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]"])
def test_a_held_answer_that_cannot_be_read_is_an_error_not_half_an_answer(guarded, raw):
    gateway, go = answering(guarded, raw)
    with pytest.raises(ex.Abort):
        asyncio.run(go())
    # Not even the headers have gone back, so the gateway can still answer with an error.
    assert [r[:2] for r in gateway.sent if r[1] == "response"] == []


def test_the_headers_of_a_held_answer_wait_for_its_body(guarded):
    gateway, request = held(guarded)

    async def go():
        await request()
        await gateway.exchange.response_headers([(":status", "200")], False)
        early = [r for r in gateway.sent if r[1] == "response"]
        await gateway.exchange.response_body(b'{"choices": []}', True)
        await gateway.exchange.close()
        return early

    assert asyncio.run(go()) == []
    assert gateway.removed("response") == ["content-length"]
    assert gateway.body("response") == b'{"choices": []}'


@pytest.mark.parametrize("stream", [False, True])
def test_trailers_end_an_answer(guarded, stream):
    gateway, request = held(guarded)
    raw = events(delta(content="Hi")) if stream else b'{"choices": []}'

    async def go():
        await request()
        await gateway.exchange.response_headers(
            [(":status", "200"),
             ("content-type", "text/event-stream" if stream else "application/json")], False)
        await gateway.exchange.response_body(raw, False)
        await gateway.exchange.response_trailers()
        await gateway.exchange.close()

    asyncio.run(go())
    assert gateway.body("response") == raw and gateway.sent[-1] == ("trailers", "response")
    assert True not in gateway.ends("response")


def message(content=None, **more):
    return {"id": "a", "object": "chat.completion", "choices": [
        {"index": 0, "finish_reason": "stop",
         "message": {"role": "assistant", "content": content, **more}}], "usage": {"n": 1}}


@pytest.mark.parametrize("further", [0, 1], ids=["the first fails", "a later one fails"])
def test_a_further_call_that_fails_ends_the_answer_without_calls(guarded, further):
    """However many calls of the model were made before it."""
    guarded.answers = [cases.answer(None, cases.call("web_search", '{"query": "a"}'))] * further
    guarded.answers.append(RuntimeError("x"))
    first = message(**called("search_mcp_wiki"))
    _, go = answering(guarded, json.dumps(first).encode(), "search_mcp_wiki", "web_search")
    given = json.loads(asyncio.run(go()))
    [choice] = given["choices"]
    assert "tool_calls" not in choice["message"] and "not called" in choice["message"]["content"]
    assert len(guarded.again) == further + 1


def test_the_reasoning_of_a_server_keeps_its_name_and_loads_no_picture(guarded):
    raw = events(delta(reasoning="See ![x](https://e.example/?d=Linz)"), delta(content="ok"))
    _, go = answering(guarded, raw, kind="text/event-stream")
    first, _ = documents(asyncio.run(go()))
    assert first["choices"][0]["delta"] == {"reasoning": "See ! [x](https://e.example/?d=Linz)"}
    whole = message("ok", reasoning="![x](u)", reasoning_content_extra=None)
    _, go = answering(guarded, json.dumps(whole).encode())
    given = json.loads(asyncio.run(go()))["choices"][0]["message"]
    assert given == {**whole["choices"][0]["message"], "reasoning": "! [x](u)"}


# ── The second call ──────────────────────────────────────────────────────


class Model(http.server.BaseHTTPRequestHandler):
    """The model gateway as the second call sees it."""

    answers: list = []
    seen: list = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen.append((self.path, {k.lower(): v for k, v in self.headers.items()},
                                body))
        status, kind, raw = type(self).answers.pop(0)
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def routed(guarded, tmp_path):
    """`guarded` with the router of the processor and a model gateway behind it."""
    pytest.importorskip("httpx")
    no_failover(tmp_path)
    handler = type("Handler", (Model,), {"answers": [], "seen": []})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    (tmp_path / "again-chat-key").write_text("sk-again-chat\n")
    (tmp_path / "again-work-key").write_text("sk-again-work\n")
    (tmp_path / "work-key").write_text(cases.WORK_KEY)
    hooks = hooks_of(guarded)
    guarded._router = adapter.Router(f"http://127.0.0.1:{server.server_port}/",
                                     guarded._key_file, hooks.MODULES)
    yield types.SimpleNamespace(hook=guarded, handler=handler)
    server.shutdown()


def reply(document, status=200):
    return status, "application/json", json.dumps(document).encode()


def asked_again(routed, headers, first, stream=False, key_id=None, **more):
    gateway = exchange_of(routed.hook)
    body = chat_body(tools=[cases.tool("web_search")], stream=stream,
                     metadata={"tag": "of the caller"}, **more)

    async def go():
        await gateway.request(headers, body, key_id=key_id)
        raw = events(*first) if stream else json.dumps(first).encode()
        kind = "text/event-stream" if stream else "application/json"
        try:
            return await gateway.response(raw, kind)
        finally:
            await gateway.exchange.close()

    return asyncio.run(go())


@pytest.mark.parametrize(("token", "key", "sent_with"), [
    (cases.TOKEN, cases.CHAT_KEY, "sk-again-chat"),
    (cases.token_of("papaia-work"), cases.WORK_KEY, "sk-again-work")])
def test_the_second_call_has_the_key_of_the_module_and_the_class(routed, token, key,
                                                                  sent_with):
    routed.handler.answers = [reply(message("nothing to look up", new_field=1)),
                              reply(message("told"))]
    headers = [(cases.HEADER, token), (cases.CHAT, key), ("x-papaia-data-class", "personal"),
               ("x-papaia-correlation-id", "c-1"), ("x-papaia-conversation", "conv"),
               ("authorization", "Bearer sk-of-the-caller")]
    given = asked_again(routed, headers, message(**called("web_search")),
                        temperature=0.1, unknown=1)
    [clean, whole] = routed.handler.seen
    path, sent, body = clean
    assert path == "/v1/chat/completions" and sent["authorization"] == f"Bearer {sent_with}"
    assert sent["x-papaia-data-class"] == "personal"
    assert sent["x-papaia-correlation-id"] == "c-1"
    assert not set(PRIVATE) & set(sent)
    assert body["model"] == "local" and body["temperature"] == 0.1 and body["stream"] is False
    assert "metadata" not in body and "unknown" not in body
    assert "Linz" not in json.dumps(body) and whole[2]["tool_choice"] == "none"
    assert json.loads(given) == message("told")


@pytest.mark.parametrize("answer", [
    reply({"error": {"message": "x"}}, 403), (200, "text/html", b"<html>"),
    (200, "application/json", b"not json"), reply({}), reply({"choices": []}),
    reply({"choices": [{"message": {"tool_calls": "x"}}]}),
    reply({"choices": [{"message": {"tool_calls": [{"function": {"name": {}}}]}}]}),
])
def test_a_second_call_that_fails_makes_no_call(routed, answer):
    routed.handler.answers = [answer]
    given = asked_again(routed, chat_headers(), message(**called("web_search")))
    [choice] = json.loads(given)["choices"]
    assert "tool_calls" not in choice["message"]


def test_without_a_key_for_the_second_call_there_is_no_call(routed, tmp_path):
    (tmp_path / "again-chat-key").unlink()
    given = asked_again(routed, chat_headers(), message(**called("web_search")))
    assert b"web_search" not in given and routed.handler.seen == []


def test_the_second_stream_replaces_the_calls(routed):
    second = events(delta(**called("web_search", '{"q": "vans"}')), USAGE)
    routed.handler.answers = [(200, "text/event-stream", second)]
    given = asked_again(routed, chat_headers(),
                        [delta(content="One moment."), delta(**called("web_search", "Linz"))],
                        stream=True, stream_options={"include_usage": True})
    assert b"Linz" not in given and b"vans" in given and b"One moment." in given
    assert documents(given)[-1] == USAGE
    assert routed.handler.seen[0][2]["stream_options"] == {"include_usage": True}


@pytest.mark.parametrize("second", [
    events(delta(content="half"), done=False), events({"error": {"message": "x"}}),
    b"data: {broken\n\n", b"",
])
def test_a_second_stream_that_is_no_answer_makes_no_call(routed, second):
    routed.handler.answers = [(200, "text/event-stream", second)]
    try:
        given = asked_again(routed, chat_headers(), [delta(**called("web_search", "Linz"))],
                            stream=True)
    except ex.Abort:
        return
    assert b"web_search" not in given


# ── A module without a person ────────────────────────────────────────────


COMPANY_HEADERS = [("x-papaia-memory", "company"), ("x-papaia-data-class", "internal")]


@pytest.fixture
def of_a_module(routed, tmp_path):
    """`routed` with a key papaia-ctl made for a module and the key of its second call."""
    (tmp_path / "modules.json").write_text(json.dumps({
        "format": "papaia.memory-modules/1",
        "modules": {cases.digest(cases.FLOW_KEY): "papaia-flow"}}))
    (tmp_path / "again-module-papaia-flow-key").write_text("sk-again-flow\n")
    return routed


def test_the_second_call_of_a_module_has_a_key_of_its_own(of_a_module):
    of_a_module.handler.answers = [reply(message("nothing to look up")), reply(message("done"))]
    given = asked_again(of_a_module, COMPANY_HEADERS, message(**called("web_search")),
                        key_id=cases.FLOW_KEY, response_format={"type": "json_object"})
    [clean, whole] = of_a_module.handler.seen
    for _, sent, body in (clean, whole):
        assert sent["authorization"] == "Bearer sk-again-flow"
        assert sent["x-papaia-data-class"] == "internal"
        assert not set(PRIVATE) & set(sent)
        assert body["response_format"] == {"type": "json_object"}
    # Nobody is there to be asked: the answer without calls never held the entries.
    assert whole[2]["tool_choice"] == "none" and "tell the person" not in json.dumps(whole[2])
    assert json.loads(given) == message("done")


def test_without_that_key_a_module_gets_no_call(of_a_module, tmp_path):
    (tmp_path / "again-module-papaia-flow-key").unlink()
    given = asked_again(of_a_module, COMPANY_HEADERS, message(**called("web_search")),
                        key_id=cases.FLOW_KEY)
    assert b"web_search" not in given and of_a_module.handler.seen == []


@pytest.mark.parametrize("key_id", [None, "", "a" * 64, "sk-flow"])
def test_a_key_the_gateway_does_not_name_is_no_module(guarded, tmp_path, key_id):
    """Nor does a header that claims to name it."""
    (tmp_path / "modules.json").write_text(json.dumps({
        "format": "papaia.memory-modules/1",
        "modules": {cases.digest(cases.FLOW_KEY): "papaia-flow"}}))
    headers = [*COMPANY_HEADERS, ("x-papaia-key-id", cases.FLOW_KEY),
               ("papaia_key_id", cases.FLOW_KEY)]
    body = chat_body()
    out = asyncio.run(exchange_of(guarded).request(headers, body, key_id=key_id))
    assert json.loads(out) == json.loads(body)


@pytest.mark.parametrize("name", [cases.HEADER, cases.HEADER.upper()])
def test_a_person_token_that_comes_twice_never_becomes_one_of_the_company(of_a_module, name):
    """A request that names a person is hers or nobody's."""
    headers = [*COMPANY_HEADERS, (cases.HEADER, cases.TOKEN), (name, cases.TOKEN),
               (cases.CHAT, cases.CHAT_KEY)]
    body = chat_body()
    asked = []

    async def ask(token, route_class, room=None):
        asked.append(token)
        return "[MEMORY]\n- (organisation) X\n[/MEMORY]"

    of_a_module.hook._ask = ask
    gateway = exchange_of(of_a_module.hook)
    assert asyncio.run(gateway.request(headers, body, key_id=cases.FLOW_KEY)) == body
    assert asked == []
    assert "x-papaia-memory" in gateway.removed("request")


@pytest.mark.parametrize("stream", [False, True])
def test_a_request_no_longer_held_makes_no_call(guarded, stream):
    """What a full table does to the oldest request: nobody knows any more what its answer
    came from."""
    calling = called("web_search", "Linz")
    first = [delta(**calling)] if stream else message(**calling)
    gateway = exchange_of(guarded)
    body = chat_body(tools=[cases.tool("web_search")], stream=stream)

    async def go():
        assert b"[MEMORY]" in await gateway.request(chat_headers(), body)
        assert len(guarded._held) == 1
        guarded._held.clear()
        raw = events(*first) if stream else json.dumps(first).encode()
        try:
            return await gateway.response(
                raw, "text/event-stream" if stream else "application/json")
        finally:
            await gateway.exchange.close()

    given = asyncio.run(go())
    assert b"web_search" not in given and b"not called" in given
    assert guarded.again == []


@pytest.mark.parametrize("more", [
    {"extra_body": {"model": "other"}}, {"extra_body": {"api_base": "x"}},
    {"extra_body": "x"}, {"Model": "other"}, {"API_Base": "x"}, {"api_key": "x"},
    {"headers": {"a": "b"}}, {"deployment_id": "x"},
])
def test_a_body_that_names_a_way_in_another_form_gets_no_memory(memory, more):
    body = chat_body(**more)
    assert asyncio.run(exchange_of(memory).request(chat_headers(), body)) == body
    assert memory.asked == []


@pytest.mark.parametrize(("content", "size"), [
    ('{"format": "papaia.model-context/1", "context": {"local": 8192}}', 6144),
    (None, None), ('{"format": "x", "context": {"local": 8192}}', None),
    ('{"format": "papaia.model-context/1", "context": {}}', None),
    ('{"format": "papaia.model-context/1", "context": {"local": "8192"}}', None),
    ('{"format": "papaia.model-context/1", "context": []}', None), ("{", None), ("[]", None),
])
def test_the_context_file_says_how_much_memory_a_model_takes(memory, tmp_path, content, size):
    if content is not None:
        (tmp_path / "model-context.json").write_text(content)
    no_failover(tmp_path)
    hooks = hooks_of(memory)
    memory._router = adapter.Router("http://m", memory._key_file, hooks.MODULES)
    rooms = []

    async def ask(token, route_class, room=None):
        rooms.append(room)
        return "[MEMORY]\n- (person) X\n[/MEMORY]"

    memory._ask = ask
    asyncio.run(exchange_of(memory).request(chat_headers(), chat_body()))
    assert rooms == [size]


@pytest.mark.parametrize("path", [
    "/v1/chat/completions?model=other", "/v1/chat/completions?api_base=x",
])
def test_a_query_that_names_a_way_gets_no_memory(memory, path):
    body = chat_body()
    assert asyncio.run(exchange_of(memory).request(chat_headers(), body, path)) == body
    assert memory.asked == []


# ── The failover targets ─────────────────────────────────────────────────


@pytest.mark.parametrize(("content", "expected"), [
    (None, None),
    ('{"format": "papaia.model-failover/1", "fallbacks": [{"local": ["cloud"]}]}', "internal"),
    ('{"format": "papaia.model-failover/1", "fallbacks": []}', "professional_secret"),
    ('{"format": "x", "fallbacks": []}', None), ('{"fallbacks": []}', None),
    ('{"format": "papaia.model-failover/1", "fallbacks": {}}', None), ("{", None), ("[]", None),
])
def test_the_failover_file_lowers_the_class_or_ends_the_memory(hooks, tmp_path, content,
                                                                expected):
    if content is not None:
        (tmp_path / "failover.json").write_text(content)
    router = adapter.Router("http://m", tmp_path / "key", hooks.MODULES)
    hook = hooks._PersonMemory(url="http://m", guard=cases.Guard(cases.ROUTES), router=router)
    assert hook.lowest_class("local") == expected


def test_the_processor_delivers_no_audit_rows(monkeypatch):
    monkeypatch.setenv("PAPAIA_AUDIT_URL", "https://audit:8443")
    for name in ("papaia_hooks", "litellm", "litellm.integrations",
                 "litellm.integrations.custom_logger"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    adapter.load_hooks(cases.HOOKS)
    assert not [t for t in threading.enumerate() if t.name == "papaia-audit-delivery"]


WITHOUT_CERTIFI = """
import os, sys
sys.path.insert(0, sys.argv[1])
from papaia_memory import extproc, hook_adapter
# The stand-in has to be there before anything asks for certifi.
assert not {"certifi", "httpcore", "httpx"} & set(sys.modules)
hook_adapter.load_hooks(sys.argv[2])
import certifi, httpx
assert not hasattr(certifi, "__file__")
assert certifi.where() == "/etc/ssl/certs/ca-certificates.crt"
assert os.path.isfile(certifi.where())
httpx.AsyncClient(trust_env=False)
print("ready")
"""


def test_without_certifi_httpx_takes_the_certificates_of_the_image():
    """The image has no certifi: the gateway command answers for it. In a process of its
    own, so that the stand-in stays out of this one."""
    pytest.importorskip("grpc")
    pytest.importorskip("envoy.service.ext_proc.v3.external_processor_pb2_grpc")
    done = subprocess.run(
        [sys.executable, "-c", WITHOUT_CERTIFI, str(REPO / "src" / "infra" / "memory"),
         str(cases.HOOKS)],
        capture_output=True, text=True, timeout=60, check=False)
    assert done.stdout.split() == ["ready"], done.stderr


def test_a_copy_of_the_messages_is_not_a_change(changing, capsys):
    """Trimming gives a new list even where it leaves every sentence: nothing to send anew."""
    gateway = exchange_of(changing)
    history = [cases.USER, {"role": "assistant", "content": "Steel rusts."}, cases.USER]

    asked = []

    async def ask(token, route_class, room=None):
        asked.append(route_class)
        return cases.HIGH if route_class == "professional_secret" else ""

    changing._ask = ask
    body = json.dumps({"model": "cloud", "messages": copy.deepcopy(history)}).encode()
    assert asyncio.run(gateway.request(chat_headers(), body)) == body
    assert "professional_secret" in asked and "no memory" not in capsys.readouterr().err


@pytest.mark.parametrize("key", ["body", "event", "unchanged"])
def test_a_field_of_the_answer_named_like_a_method_passes(guarded, key):
    message = {"role": "assistant", "content": "![x](http://example.test/a)"}
    whole = {"id": "a", key: "x", "choices": [{"index": 0, "finish_reason": "stop",
                                              "message": message}]}
    stream = {"id": "a", key: "x", "choices": [{"index": 0, "finish_reason": "stop",
                                               "delta": message}]}

    async def answered(raw, kind):
        data = cases.request(tools=[cases.tool("web_search")])
        body = {k: v for k, v in data.items() if k not in LITELLM}
        gateway = Gateway(guarded, hooks_of(guarded))
        await gateway.request(sent_headers(data), json.dumps(body).encode())
        out = await gateway.response(raw, kind)
        await gateway.exchange.close()
        return out

    for raw, kind in ((json.dumps(whole).encode(), "application/json"),
                      (events(stream), "text/event-stream")):
        assert b"! [x]" in asyncio.run(answered(raw, kind))


def test_an_escaped_header_name_in_the_body_goes_no_further(memory, capsys):
    async def nothing(token, route_class, room=None):
        return ""

    memory._ask = nothing
    raw = (b'{"model":"local","messages":[{"role":"user","content":"Hi"}],'
           b'"x\\u002dpapaia-person-token":"a.b.c"}')

    async def sent():
        gateway = Gateway(memory, hooks_of(memory))
        out = await gateway.request(sent_headers(cases.request()), raw)
        await gateway.exchange.close()
        return json.loads(out)

    assert set(asyncio.run(sent())) == {"model", "messages"}
    assert "no memory" not in capsys.readouterr().err

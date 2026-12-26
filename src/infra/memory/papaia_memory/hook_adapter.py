"""The memory hook of the model gateway, without LiteLLM (docs/adr/0052).

`_PersonMemory` in papaia_hooks.py is what the memory does to a model request and to its
answer. It is not rewritten here: this module loads it with a stand-in for the one name it
imports from LiteLLM and gives it what LiteLLM gives it, namely

- answers and pieces of a streamed answer as objects with attributes (`Box`), which become
  the same JSON again with every field they came with;
- a router that names the failover targets of a model (`fallbacks`), says how much a model
  reads (`get_model_list`) and asks a model again (`acompletion`), here over HTTP through
  the model gateway with a key of the module.

In the image the hook file lies next to this module.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import types
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

HOOKS_FILE = Path(__file__).with_name("papaia_hooks.py")
# The root certificates of the base image (its package ca-certificates-bundle).
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
# Failover targets of the model gateway, rendered next to the keys.
FAILOVER_FILE = "failover.json"
FAILOVER_FORMAT = "papaia.model-failover/1"
# What LiteLLM's configuration holds as `model_info.papaia_context`: alias -> the smallest
# context of its deployments, rendered next to the keys. Without the file, or without a
# model in it, papaia-memory sends what every model takes.
CONTEXT_FILE = "model-context.json"
CONTEXT_FORMAT = "papaia.model-context/1"
# The key a module's second call is made with: `again-<name of the module's key file>`, and
# `again-module-<module>-key` for a module that asks without a person.
AGAIN_PREFIX = "again-"
_MODULE_RE = re.compile(r"(?=.{1,64}\Z)[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
# Where what the router needs to know about one request travels: a key of `metadata`, the
# one thing the hook hands from a request on to its second call.
CALL = "papaia_memory_gateway"
CHAT_PATH = "/v1/chat/completions"
CLASS_HEADER = "x-papaia-data-class"
CORRELATION_HEADER = "x-papaia-correlation-id"
# The largest answer of a second call, and the longest one a model may take.
MAX_ANSWER = 64 * 1024 * 1024
ANSWER_TIMEOUT = 600.0
# A line end of an event stream. A lone CR at the end of what has arrived may be the first
# half of CRLF, so it only counts once something follows it.
_END = rb"(?:\r\n|\n|\r(?=[^\n]))"
_BLOCK = re.compile(_END + _END)
_LINES = re.compile(rb"\r\n|\r|\n")
DONE = b"data: [DONE]\n\n"
# The fields of an event beside its data; a comment has the empty one.
_OTHER_FIELDS = (b"", b"event", b"id", b"retry")


def load_hooks(path: Path | str = HOOKS_FILE) -> types.ModuleType:
    """papaia_hooks.py as a module of its own. It starts no delivery of audit rows: that is
    the job of the model gateway it was written for."""
    # httpx asks certifi where the root certificates are. The image has no certifi.
    certifi = sys.modules.setdefault("certifi", types.ModuleType("certifi"))
    if not hasattr(certifi, "where"):
        certifi.where = lambda: CA_BUNDLE
    base = None
    for name in ("litellm", "litellm.integrations", "litellm.integrations.custom_logger"):
        base = sys.modules.setdefault(name, types.ModuleType(name))
    if not hasattr(base, "CustomLogger"):
        base.CustomLogger = type("CustomLogger", (), {})
    spec = importlib.util.spec_from_file_location("papaia_hooks", path)
    module = importlib.util.module_from_spec(spec)
    audit = os.environ.pop("PAPAIA_AUDIT_URL", None)
    try:
        spec.loader.exec_module(module)
    finally:
        if audit is not None:
            os.environ["PAPAIA_AUDIT_URL"] = audit
    return module


# ── answers as objects ──


class Box(types.SimpleNamespace):
    """A JSON object with its fields as attributes. A field set to None is taken away, so
    that a call the hook removes leaves no `"tool_calls": null` behind; a None that came
    with the answer stays."""

    def __setattr__(self, name, value):
        if value is None:
            self.__dict__.pop(name, None)
        else:
            self.__dict__[name] = value


def box(value):
    if isinstance(value, dict):
        found = Box()
        found.__dict__.update((key, box(item)) for key, item in value.items())
        return found
    return [box(item) for item in value] if isinstance(value, list) else value


def unbox(value):
    if isinstance(value, types.SimpleNamespace):
        return {key: unbox(item) for key, item in vars(value).items()}
    return [unbox(item) for item in value] if isinstance(value, list) else value


def parts(document, part: str) -> Iterator[dict]:
    """The `message` or `delta` of every choice; a missing one is added, as LiteLLM does."""
    choices = document.get("choices")
    for choice in choices if isinstance(choices, list) else ():
        if isinstance(choice, dict):
            if not isinstance(choice.get(part), dict):
                choice[part] = {}
            yield choice[part]


def _rename(document: dict, part: str, old: str, new: str) -> bool:
    found = False
    for body in parts(document, part):
        if old in body and new not in body:
            body[new] = body.pop(old)
            found = True
    return found


class Answer(Box):
    """An answer or one piece of it, which remembers the bytes it came as: unchanged, it
    goes on exactly as it came. Some servers name the field of the reasoning `reasoning`;
    the hook knows `reasoning_content`, the name LiteLLM gives it, so it has that name
    while the hook sees it."""

    __slots__ = ("_raw", "_document", "_prefix", "_part", "_renamed")

    @classmethod
    def of(cls, document: dict, part: str, raw: bytes, prefix: bytes = b"") -> Answer:
        list(parts(document, part))
        renamed = _rename(document, part, "reasoning", "reasoning_content")
        answer = cls()
        answer.__dict__.update(vars(box(document)))
        for name, value in (("_raw", raw), ("_document", document), ("_prefix", prefix),
                            ("_part", part), ("_renamed", renamed)):
            object.__setattr__(answer, name, value)
        return answer

    def unchanged(self) -> bool:
        return unbox(self) == self._document

    def body(self) -> bytes:
        """The answer as JSON. These three are called on the class: every field of the
        answer is an attribute of the object and would hide a method of the same name."""
        if Answer.unchanged(self):
            return self._raw
        document = unbox(self)
        if self._renamed:
            _rename(document, self._part, "reasoning_content", "reasoning")
        return dumps(document)

    def event(self) -> bytes:
        """The piece as an event of a stream."""
        if Answer.unchanged(self):
            return self._raw
        return self._prefix + b"data: " + Answer.body(self) + b"\n\n"


def dumps(document) -> bytes:
    try:
        return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()
    except UnicodeEncodeError:  # half a surrogate pair, which only its escape can carry
        return json.dumps(document, separators=(",", ":")).encode()


# ── event streams ──


class Events:
    """The events of a stream, however its bytes are cut."""

    def __init__(self):
        self._buffer = bytearray()
        self._seen = 0

    def feed(self, data: bytes) -> Iterator[bytes]:
        """The events `data` completes, each with the blank line that ends it."""
        self._buffer += data
        # A line end that was cut may have begun in what was looked at already.
        at = max(0, self._seen - 3)
        while found := _BLOCK.search(self._buffer, at):
            event = bytes(self._buffer[:found.end()])
            del self._buffer[:found.end()]
            at = 0
            yield event
        self._seen = len(self._buffer)

    def rest(self) -> bytes:
        """What no blank line ended."""
        rest, self._buffer, self._seen = bytes(self._buffer), bytearray(), 0
        return rest


def read_event(raw: bytes):
    """(kind, value) of one event: ("done", None), ("other", raw) for one without data, such
    as a comment, or ("data", Answer). ValueError for data that is no JSON object, and for
    what is no line of an event stream: bytes that cannot be read may hide a call."""
    data, others = [], []
    for line in _LINES.split(raw):
        field = line.partition(b":")[0]
        if field == b"data":
            data.append(line[5:].removeprefix(b" "))
        elif line:
            if field not in _OTHER_FIELDS:
                raise ValueError("no event stream")
            others.append(line + b"\n")
    if not data:
        return "other", raw
    joined = b"\n".join(data)
    if joined.strip() == b"[DONE]":
        return "done", None
    document = json.loads(joined)
    if not isinstance(document, dict):
        raise ValueError("no object")
    return "data", Answer.of(document, "delta", raw, b"".join(others))


# ── the router ──


def _check_answer(document) -> None:
    """A second answer the hook can judge: what it cannot read may hide a call."""
    choices = document.get("choices") if isinstance(document, dict) else None
    if not isinstance(choices, list) or not choices:
        raise ValueError("no choices")
    for choice in choices:
        message = choice.get("message") if isinstance(choice, dict) else None
        if not isinstance(message, dict):
            raise ValueError("no message")
        calls = message.get("tool_calls") or []
        if not isinstance(calls, list):
            raise ValueError("unreadable calls")
        functions = [c.get("function") if isinstance(c, dict) else c for c in calls]
        if message.get("function_call") is not None:
            functions.append(message["function_call"])
        for function in functions:
            name = function.get("name") if isinstance(function, dict) else function
            if function is not None and not isinstance(function, dict) \
                    or name is not None and not isinstance(name, str):
                raise ValueError("unreadable call")


class Router:
    """What the hook asks LiteLLM's router for."""

    context_window_fallbacks: list = []
    content_policy_fallbacks: list = []

    def __init__(self, url: str, key_file: str | Path, modules: dict):
        self._url = url.rstrip("/") + CHAT_PATH
        self._folder = Path(key_file).parent
        self._modules = modules
        self._client = None

    @property
    def fallbacks(self) -> list:
        """The failover targets of the gateway. The file is always there, with an empty
        list without any; a missing or unreadable one gives what the hook cannot follow:
        no memory."""
        try:
            raw = (self._folder / FAILOVER_FILE).read_bytes()
        except OSError:
            return [None]
        try:
            document = json.loads(raw)
            if document["format"] != FAILOVER_FORMAT \
                    or not isinstance(document["fallbacks"], list):
                return [None]
        except (ValueError, KeyError, TypeError):
            return [None]
        return document["fallbacks"]

    def get_model_list(self, *, model_name: str) -> list:
        """The one route of a model as far as the hook reads it: how much it takes."""
        try:
            document = json.loads((self._folder / CONTEXT_FILE).read_bytes())
            if document["format"] != CONTEXT_FORMAT:
                return []
            size = document["context"][model_name]
        except (OSError, ValueError, KeyError, TypeError):
            return []
        return [{"model_info": {"papaia_context": size}}]

    async def acompletion(self, *, messages, stream, metadata=None, **fields):
        call = (metadata or {}).get(CALL) or {}
        try:
            return await self._ask(call, {**fields, "messages": messages, "stream": stream})
        except Exception:
            call["failed"] = True
            raise

    async def _ask(self, call: dict, body: dict):
        import httpx

        company = call.get("company")
        if company is None:
            name = self._modules[call.get("module")][0]
        elif _MODULE_RE.fullmatch(company):
            name = f"module-{company}-key"
        else:
            raise ValueError("no name of a module")
        key = (self._folder / f"{AGAIN_PREFIX}{name}").read_text(encoding="ascii").strip()
        if not key:
            raise ValueError("no key for the second call")
        # Only these: with the headers of the memory the call would come back here.
        headers = {"authorization": f"Bearer {key}", "content-type": "application/json"}
        for header, field in ((CLASS_HEADER, "data_class"), (CORRELATION_HEADER, "correlation")):
            if call.get(field) is not None:
                headers[header] = call[field]
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(ANSWER_TIMEOUT, connect=5.0),
                trust_env=False, follow_redirects=False)
        request = self._client.build_request("POST", self._url, content=dumps(body),
                                             headers=headers)
        response = await self._client.send(request, stream=True)
        try:
            kind = response.headers.get("content-type", "")
            if response.status_code != 200 or ("event-stream" in kind) != body["stream"]:
                raise ValueError(f"status {response.status_code}")
            if body["stream"]:
                return self._pieces(response)
            raw = bytearray()
            async for data in response.aiter_bytes():
                raw += data
                if len(raw) > MAX_ANSWER:
                    raise ValueError("answer too large")
            document = json.loads(bytes(raw))
            _check_answer(document)
        except BaseException:
            await response.aclose()
            raise
        await response.aclose()
        return Answer.of(document, "message", bytes(raw))

    async def _pieces(self, response) -> AsyncIterator[Answer]:
        """The pieces of a second answer. One that ends early is no answer."""
        events, size, ended = Events(), 0, False
        try:
            async for data in response.aiter_bytes():
                size += len(data)
                if size > MAX_ANSWER:
                    raise ValueError("answer too large")
                for event in events.feed(data):
                    kind, value = read_event(event)
                    if kind == "done":
                        return
                    if kind == "data":
                        if "error" in vars(value):
                            raise ValueError("error in the stream")
                        ended = ended or any(
                            getattr(c, "finish_reason", None)
                            for c in getattr(value, "choices", None) or [])
                        yield value
            if not ended:
                raise ValueError("the answer ends early")
        finally:
            await response.aclose()

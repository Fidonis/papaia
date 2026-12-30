"""One model request and its answer as the model gateway shows them to the memory.

The gateway sends headers and body of the request and of the answer in pieces (external
processing, full duplex) and takes back what to send on. This is that conversation without
its wire format, which extproc.py adds. The rules:

- The request never fails for the memory. Whatever goes wrong before the answer, the
  request goes on as it came.
- A request that was given no entries gets its answer through byte for byte.
- Once an answer is held for its tool calls, anything that goes wrong raises `Abort`: the
  gateway then ends the request. Nothing that was not judged goes on.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import types

from papaia_memory.hook_adapter import CALL, DONE, MAX_ANSWER, Answer, Events, dumps, read_event

# The paths of a chat request; any other passes as it is.
CHAT_PATHS = ("/v1/chat/completions", "/chat/completions")
# The largest request the memory reads; a larger one passes without it. The authorization
# of the gateway refuses above 32 MiB.
MAX_REQUEST = 48 * 1024 * 1024
# A JSON escape of an ASCII character, which can spell the name of a header without it.
_ASCII_ESCAPE = re.compile(rb"\\u00[2-7]")
# The largest piece of a body sent back at once.
PIECE = 64 * 1024


class Abort(Exception):
    """The request must not go on. The message names no content."""


def _log(reason: str) -> None:
    print(f"papaia memory gateway: {reason}", file=sys.stderr, flush=True)


def _headers(pairs) -> dict[str, str]:
    """The headers by their lower-case names; a name that comes twice counts as absent,
    because nobody can say which value was meant."""
    found: dict[str, str] = {}
    twice = set()
    for name, value in pairs:
        name = name.lower()
        if name in found:
            twice.add(name)
        found[name] = value
    return {name: value for name, value in found.items() if name not in twice}


class Exchange:
    """`send` takes what goes back to the gateway:
    ("headers", phase, names to remove), ("body", phase, bytes, end of the body) and
    ("trailers", phase), with phase "request" or "response"."""

    def __init__(self, hooks, hook, send):
        self._hooks, self._hook, self._send = hooks, hook, send
        self._private = (hooks.PERSON_TOKEN_HEADER, hooks.MODULE_KEY_HEADER,
                         hooks.CONVERSATION_HEADER, hooks.MEMORY_HEADER)
        self._request_headers: dict[str, str] = {}
        self._key_id = None  # of the key the gateway checked, never anything a caller sent
        self._person_twice = False  # the token of a person came more than once
        self._request = bytearray()
        self._read_request = False
        self._data = None  # what the hook saw of the request, once its answer is held
        self._mode = "through"  # of the answer: through, whole or stream
        self._answer = bytearray()
        self._events = Events()
        self._pieces: asyncio.Queue = asyncio.Queue()
        self._pump = None
        self._size = 0
        self.done = False

    # ── the request ──

    async def request_headers(self, pairs, end: bool, key_id: str | None = None) -> None:
        """`key_id`: the SHA-256 of the key of the request, as the gateway's own
        configuration names it beside the headers."""
        self._key_id = key_id
        # Answered before anything is read or asked: the gateway waits only a moment for
        # the first answer of the service.
        await self._send(("headers", "request", [*self._private, "content-length"]))
        self._request_headers = _headers(pairs)
        self._person_twice = sum(
            name.lower() == self._hooks.PERSON_TOKEN_HEADER for name, _ in pairs) > 1
        path = self._request_headers.get(":path", "").split("?", 1)[0]
        self._read_request = (not end and path in CHAT_PATHS
                              and self._request_headers.get(":method") == "POST")

    async def request_body(self, data: bytes, end: bool) -> None:
        if not self._read_request:
            await self._body("request", data, end)
            return
        self._request += data
        if len(self._request) > MAX_REQUEST:
            _log("no memory (request too large)")
            data, self._request = bytes(self._request), bytearray()
            self._read_request = False
            await self._body("request", data, end)
        elif end:
            await self._body("request", await self._prepared(), True)

    async def request_trailers(self) -> None:
        if self._read_request:
            await self._body("request", await self._prepared(), False)
        await self._send(("trailers", "request"))

    async def _prepared(self) -> bytes:
        """The request as the model gets it."""
        raw, self._request = bytes(self._request), bytearray()
        self._read_request = False
        data = None
        try:
            data, body = await self._remembered(raw)
        except Exception as error:  # noqa: BLE001 - a request never fails for its memory
            _log(f"no memory ({type(error).__name__})")
            return raw
        if (data.get("metadata") or {}).get(self._hooks._HELD_KEY):
            self._data = data
        return body

    async def _remembered(self, raw: bytes):
        request = json.loads(raw)
        if not isinstance(request, dict):
            return {}, raw
        # The hook takes headers of the memory out of the body too, wherever a client put
        # them; only then is it worth remembering what the body was.
        low = raw.lower()
        named = b"x-papaia-" in low or _ASCII_ESCAPE.search(low)
        before = json.loads(raw) if named else None
        headers = {name: value for name, value in self._request_headers.items()
                   if not name.startswith(":")}
        if self._person_twice:
            # A request that names a person is hers or nobody's, never one of the company.
            headers.pop(self._hooks.MEMORY_HEADER, None)
        call = {name: headers.get(header) for name, header in (
            ("data_class", self._hooks.CLASS_HEADER),
            ("correlation", self._hooks.CORRELATION_HEADER))}
        token = headers.get(self._hooks.PERSON_TOKEN_HEADER, "").strip()
        proof = headers.get(self._hooks.MODULE_KEY_HEADER, "").strip()
        if token and proof:
            call["module"] = self._hook._module(proof, token)
        # What the hook knows of the key: the one thing it reads of LiteLLM's record of it.
        key = types.SimpleNamespace(api_key=self._key_id)
        wanted = headers.get(self._hooks.MEMORY_HEADER, "").strip()
        if not token and wanted == self._hooks.COMPANY:
            module = self._hook._module_of_key(key)
            if module is not None:
                call["company"] = str(module)
        data = {**request,
                "proxy_server_request": {"url": self._request_headers.get(":path", ""),
                                         "headers": headers, "body": request},
                "metadata": {CALL: call}}
        messages = request.get("messages")
        data = await self._hook.async_pre_call_hook(key, None, data, "acompletion")
        changed = data.get("messages") != messages
        if before is not None:
            for name in self._private:
                self._hooks.take_header(request, name)
            before.pop("messages", None)
            changed = changed or before != {k: v for k, v in request.items() if k != "messages"}
        if not changed:
            return data, raw
        if "messages" in data:
            request = {**request, "messages": data["messages"]}
        try:
            return data, dumps(request)
        except BaseException:
            self._release(data)
            raise

    # ── the answer ──

    async def response_headers(self, pairs, end: bool) -> None:
        headers = _headers(pairs)
        if self._data is not None and not headers.get(":status", "200").startswith("2"):
            self._release(self._data)  # an error of the gateway or the model calls no tool
            self._data = None
        if self._data is not None and not end:
            stream = "event-stream" in headers.get("content-type", "").lower()
            self._mode = "stream" if stream else "whole"
        if self._mode == "whole":
            return  # answered with the body: until then a failure is an error, not half
        await self._send(("headers", "response",
                          ["content-length"] if self._mode == "stream" else []))
        if self._mode == "stream":
            data, self._data = self._data, None
            self._pump = asyncio.create_task(self._streamed(data))
        self.done = end

    async def response_body(self, data: bytes, end: bool) -> None:
        if self._mode == "through":
            await self._body("response", data, end)
        else:
            self._size += len(data)
            if self._size > MAX_ANSWER:
                raise Abort("answer too large")
            if self._mode == "whole":
                self._answer += data
                if end:
                    await self._whole(True)
            else:
                self._feed(data)
                if end:
                    await self._finish()
                    await self._body("response", b"", True)
                elif self._pump.done():
                    self._pump.result()  # an answer that failed ends the request now
        self.done = self.done or end

    async def response_trailers(self) -> None:
        if self._mode == "whole":
            await self._whole(False)
        elif self._mode == "stream":
            await self._finish()
        await self._send(("trailers", "response"))
        self.done = True

    async def _whole(self, end: bool) -> None:
        data = self._data
        raw, self._answer = bytes(self._answer), bytearray()
        try:
            document = json.loads(raw)
            if not isinstance(document, dict):
                raise ValueError("no object")
            answer = Answer.of(document, "message", raw)
            call = data["metadata"][CALL]
            answer = await self._hook.async_post_call_success_hook(data, None, answer)
            if call.get("failed"):
                self._no_calls(answer)
            body = Answer.body(answer)
        except Exception as error:
            raise Abort(f"answer not judged ({type(error).__name__})") from error
        self._data = None
        await self._send(("headers", "response", ["content-length"]))
        await self._body("response", body, end)

    def _no_calls(self, answer) -> None:
        """A further call failed: the answer ends without calls, whatever the hook gives
        back."""
        for choice in getattr(answer, "choices", None) or []:
            if self._hooks._calls(choice, "message"):
                self._hooks._refuse(choice, choice.message)

    def _feed(self, data: bytes) -> None:
        for event in self._events.feed(data):
            self._pieces.put_nowait(event)

    async def _finish(self) -> None:
        if rest := self._events.rest():
            if rest.strip():
                self._pieces.put_nowait(rest)
        self._pieces.put_nowait(None)
        await self._pump

    async def _streamed(self, data: dict) -> None:
        """Sends the streamed answer as the hook gives it, while it arrives."""
        done = False
        unread = None  # why the answer of the model could not be read

        async def upstream():
            nonlocal done, unread
            while (event := await self._pieces.get()) is not None:
                if done:
                    continue
                try:
                    kind, value = read_event(event)
                except ValueError as error:
                    unread = error
                    raise
                if kind == "done":
                    done = True
                    return
                if kind == "data":
                    yield value
                else:
                    await self._body("response", value, False)

        try:
            async for piece in self._hook.async_post_call_streaming_iterator_hook(
                    None, upstream(), data):
                # The hook ends an unreadable answer with a piece of its own, without the
                # calls. That is not the whole answer, so nothing ends it here.
                if unread is None:
                    await self._body("response", Answer.event(piece), False)
            if unread is not None:
                raise unread
            if done:
                await self._body("response", DONE, False)
        except Exception as error:
            raise Abort(f"answer not judged ({type(error).__name__})") from error
        finally:
            self._release(data)

    # ── both ──

    async def _body(self, phase: str, data: bytes, end: bool) -> None:
        for at in range(0, len(data), PIECE):
            last = at + PIECE >= len(data)
            await self._send(("body", phase, data[at:at + PIECE], end and last))
        if not data and end:
            await self._send(("body", phase, b"", True))

    def _release(self, data) -> None:
        if data is not None:
            self._hook._release(data)

    async def close(self) -> None:
        """The stream is over, however it ended."""
        if self._pump is not None:
            self._pump.cancel()
            # Not `await self._pump`: that would take a cancellation of this task for its.
            await asyncio.wait([self._pump])
            if not self._pump.cancelled():
                self._pump.exception()  # reported as the reason of the abort already
        self._release(self._data)
        self._data = None

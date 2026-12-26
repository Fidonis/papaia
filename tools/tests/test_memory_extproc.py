"""The gRPC side of the memory behind agentgateway (papaia_memory/extproc.py): a stream is
closed cleanly only after the whole answer has been sent back, because the gateway takes a
clean close as leave to pass the rest on unprocessed."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

grpc = pytest.importorskip("grpc")
pytest.importorskip("envoy.service.ext_proc.v3.external_processor_pb2_grpc")

from envoy.config.core.v3 import base_pb2  # noqa: E402
from envoy.service.ext_proc.v3 import external_processor_pb2 as pb  # noqa: E402
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as rpc  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src" / "infra" / "memory"))

from papaia_memory import extproc, hook_adapter  # noqa: E402


def headers(end=False, **found):
    entries = [base_pb2.HeaderValue(key=k, raw_value=v.encode()) for k, v in found.items()]
    return pb.HttpHeaders(headers=base_pb2.HeaderMap(headers=entries), end_of_stream=end)


def request_headers(end=False):
    return pb.ProcessingRequest(request_headers=headers(
        end, **{":method": "POST", ":path": "/v1/chat/completions",
                "x-papaia-person-token": "a.b.c"}))


def body(phase, data, end):
    return pb.ProcessingRequest(**{f"{phase}_body": pb.HttpBody(body=data, end_of_stream=end)})


def answer_headers(end=False):
    return pb.ProcessingRequest(response_headers=headers(
        end, **{":status": "200", "content-type": "application/json"}))


@pytest.fixture(scope="module")
def hooks():
    return hook_adapter.load_hooks(REPO / "src" / "ai" / "litellm" / "papaia_hooks.py")


def talk(hooks, messages, hook=None):
    """(replies, status code) of a stream with these messages."""
    hook = hook or hooks._PersonMemory(url="", key_file="/nonexistent/gateway-key")

    async def go():
        server, port = extproc.server(hooks, hook, "127.0.0.1:0")
        await server.start()
        try:
            async with grpc.aio.insecure_channel(f"127.0.0.1:{port}") as channel:
                call = rpc.ExternalProcessorStub(channel).Process()
                replies = []
                try:
                    for message in messages:
                        await call.write(message)
                    await call.done_writing()
                    async for reply in call:
                        replies.append(reply)
                except (grpc.aio.AioRpcError, asyncio.InvalidStateError):
                    pass
                return replies, await call.code()
        finally:
            await server.stop(None)

    return asyncio.run(asyncio.wait_for(go(), 20))


def sent_back(replies, phase):
    return b"".join(
        getattr(r, f"{phase}_body").response.body_mutation.streamed_response.body
        for r in replies if r.WhichOneof("response") == f"{phase}_body")


def test_a_whole_exchange_is_closed_cleanly(hooks):
    replies, code = talk(hooks, [
        request_headers(), body("request", b'{"model": "m"}', True), answer_headers(),
        body("response", b'{"choices"', False), body("response", b": []}", True)])
    assert code == grpc.StatusCode.OK
    assert [r.WhichOneof("response") for r in replies] == [
        "request_headers", "request_body", "response_headers", "response_body",
        "response_body"]
    removed = replies[0].request_headers.response.header_mutation.remove_headers
    assert list(removed) == ["x-papaia-person-token", "x-papaia-module-key",
                             "x-papaia-conversation", "x-papaia-memory",
                             "content-length"]
    assert sent_back(replies, "request") == b'{"model": "m"}'
    assert sent_back(replies, "response") == b'{"choices": []}'
    last = replies[-1].response_body.response.body_mutation.streamed_response
    assert last.end_of_stream is True


@pytest.mark.parametrize("messages", [
    [],
    [request_headers()],
    [request_headers(), body("request", b"{", False)],
    [request_headers(), body("request", b"{}", True)],
    [request_headers(), body("request", b"{}", True), answer_headers(),
     body("response", b"{", False)],
])
def test_a_stream_that_stops_before_the_end_of_the_answer_is_an_error(hooks, messages):
    _, code = talk(hooks, messages)
    assert code == grpc.StatusCode.INTERNAL


def test_a_failure_inside_is_an_error_and_says_nothing(hooks, capsys, monkeypatch):
    async def broken(*_):
        raise RuntimeError("Linz")

    monkeypatch.setattr(extproc.Exchange, "response_headers", broken)
    _, code = talk(hooks, [request_headers(), body("request", b"{}", True), answer_headers()])
    assert code == grpc.StatusCode.INTERNAL
    said = capsys.readouterr().err
    assert "RuntimeError" in said and "Linz" not in said


def test_a_request_without_a_body_ends_with_the_headers_of_the_answer(hooks):
    _, code = talk(hooks, [request_headers(end=True), answer_headers(end=True)])
    assert code == grpc.StatusCode.OK


def test_the_key_is_named_by_the_attributes_of_the_gateway_alone(hooks, monkeypatch):
    seen = []

    async def note(self, pairs, end, key_id=None):
        seen.append(key_id)
        raise RuntimeError("enough")

    monkeypatch.setattr(extproc.Exchange, "request_headers", note)
    named = pb.ProcessingRequest(request_headers=request_headers().request_headers)
    named.attributes["envoy.filters.http.ext_proc"].update({"papaia_key_id": "a" * 64})
    other = pb.ProcessingRequest(request_headers=request_headers().request_headers)
    other.attributes["envoy.filters.http.ext_proc"].update({"papaia_key_id": 7})
    claimed = pb.ProcessingRequest(request_headers=headers(**{"papaia_key_id": "a" * 64}))
    for message in (named, other, claimed):
        talk(hooks, [message])
    assert seen == ["a" * 64, None, None]


def test_the_service_needs_to_know_both_addresses(monkeypatch, capsys):
    monkeypatch.delenv("PAPAIA_MEMORY_URL", raising=False)
    monkeypatch.delenv("PAPAIA_MODEL_GATEWAY_URL", raising=False)
    assert extproc.main() == 2
    assert "PAPAIA_MEMORY_URL, PAPAIA_MODEL_GATEWAY_URL not set" in capsys.readouterr().err


def test_a_large_body_in_one_message_is_taken(hooks):
    data = json.dumps({"model": "m", "pad": "x" * 6_000_000}).encode()
    replies, code = talk(hooks, [request_headers(), body("request", data, True),
                                 answer_headers(end=True)])
    assert code == grpc.StatusCode.OK and sent_back(replies, "request") == data

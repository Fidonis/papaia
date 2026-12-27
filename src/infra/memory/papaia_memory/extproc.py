"""The memory behind agentgateway: Envoy external processing v3 over gRPC, port 9001.

    python -I -m papaia_memory gateway

    PAPAIA_MEMORY_URL          papaia-memory
    PAPAIA_MODEL_GATEWAY_URL   the model gateway, for the second call of a held answer

Read like the hook in LiteLLM: /run/papaia-memory (gateway-key, chat-key, work-key,
tools.json, modules.json, again-chat-key, again-work-key, again-module-<module>-key,
failover.json, model-context.json) and /app/model-routes.json.

Who a key belongs to is told by the gateway alone: its configuration sends the SHA-256 of
the key it checked as the request attribute `papaia_key_id` (`requestAttributes`).

The one rule of this file: a stream is closed cleanly only after the whole answer has been
sent back. The gateway takes a clean close as leave to pass the rest on unprocessed; any
other end of the stream fails the request or cuts the answer off.
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys

import grpc
from envoy.service.ext_proc.v3 import external_processor_pb2 as pb
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as rpc

from papaia_memory import hook_adapter
from papaia_memory.exchange import Abort, Exchange

PORT = 9001
# The gateway may hand over a whole body in one message: it has read it already for the
# authorization.
MAX_MESSAGE = 64 * 1024 * 1024
# Longer than a stop of compose waits, the container is killed anyway.
GRACE_SECONDS = 8.0
# Where the gateway puts the attributes its configuration names, and the one read here.
ATTRIBUTES = "envoy.filters.http.ext_proc"
KEY_ID = "papaia_key_id"


def _reply(sent) -> pb.ProcessingResponse:
    kind, phase = sent[0], sent[1]
    if kind == "headers":
        common = pb.CommonResponse()
        common.header_mutation.remove_headers.extend(sent[2])
        content = pb.HeadersResponse(response=common)
    elif kind == "body":
        streamed = pb.StreamedBodyResponse(body=sent[2], end_of_stream=sent[3])
        content = pb.BodyResponse(response=pb.CommonResponse(
            body_mutation=pb.BodyMutation(streamed_response=streamed)))
    else:
        content = pb.TrailersResponse()
    return pb.ProcessingResponse(**{f"{phase}_{kind}": content})


def _key_id(message) -> str | None:
    """The id of the key, from the attributes only: a header may be anybody's."""
    if ATTRIBUTES not in message.attributes:
        return None
    fields = message.attributes[ATTRIBUTES].fields
    return fields[KEY_ID].string_value or None if KEY_ID in fields else None


def _pairs(headers):
    return [(h.key, h.raw_value.decode("latin-1") if h.raw_value else h.value)
            for h in headers.headers.headers]


class Processor(rpc.ExternalProcessorServicer):
    def __init__(self, hooks, hook):
        self._hooks, self._hook = hooks, hook

    async def Process(self, request_iterator, context):
        # At once, for the same reason as the first answer in Exchange.request_headers.
        await context.send_initial_metadata(())

        async def send(sent):
            await context.write(_reply(sent))

        exchange = Exchange(self._hooks, self._hook, send)
        reason = None
        try:
            while not exchange.done:
                message = await context.read()
                if message is grpc.aio.EOF:
                    reason = "the stream ended before the answer"
                    break
                await self._handle(exchange, message)
        except Abort as error:
            reason = str(error)
        except Exception as error:  # noqa: BLE001 - never a clean close after a failure
            reason = f"failed ({type(error).__name__})"
        finally:
            await exchange.close()
        if reason is not None:
            print(f"papaia memory gateway: {reason}", file=sys.stderr, flush=True)
            await context.abort(grpc.StatusCode.INTERNAL, "papaia memory gateway")

    @staticmethod
    async def _handle(exchange, message) -> None:
        kind = message.WhichOneof("request")
        if kind == "request_headers":
            headers = message.request_headers
            await exchange.request_headers(_pairs(headers), headers.end_of_stream,
                                           _key_id(message))
        elif kind == "response_headers":
            headers = message.response_headers
            await exchange.response_headers(_pairs(headers), headers.end_of_stream)
        elif kind in ("request_body", "response_body"):
            body = getattr(message, kind)
            await getattr(exchange, kind)(body.body, body.end_of_stream)
        elif kind in ("request_trailers", "response_trailers"):
            await getattr(exchange, kind)()
        else:
            raise Abort("unknown message")


def server(hooks, hook, address: str = f"0.0.0.0:{PORT}"):
    """(server, port), not yet started."""
    built = grpc.aio.server(options=[
        ("grpc.max_receive_message_length", MAX_MESSAGE),
        ("grpc.max_send_message_length", MAX_MESSAGE),
        ("grpc.so_reuseport", 0),
    ])
    rpc.add_ExternalProcessorServicer_to_server(Processor(hooks, hook), built)
    return built, built.add_insecure_port(address)


async def _serve(url: str) -> None:
    hooks = hook_adapter.load_hooks()
    router = hook_adapter.Router(url, hooks.MEMORY_KEY_FILE, hooks.MODULES)
    built, _ = server(hooks, hooks._PersonMemory(router=router))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for name in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(name, stop.set)
    await built.start()
    print(f"papaia memory gateway: listening on port {PORT}", file=sys.stderr, flush=True)
    await stop.wait()
    await built.stop(GRACE_SECONDS)


def main() -> int:
    missing = [name for name in ("PAPAIA_MEMORY_URL", "PAPAIA_MODEL_GATEWAY_URL")
               if not os.environ.get(name)]
    if missing:
        print(f"papaia memory gateway: {', '.join(missing)} not set", file=sys.stderr)
        return 2
    asyncio.run(_serve(os.environ["PAPAIA_MODEL_GATEWAY_URL"]))
    return 0

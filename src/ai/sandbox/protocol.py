"""The framing between the sandbox gateway and its executors (docs/sandbox.md).

One message is a 4-byte big-endian length, a JSON header of that length and the blobs the
header announces in `blobs` (their sizes in bytes), in that order. Both sides bound what
they accept: the gateway treats every byte of an executor as untrusted.

Both images hold a copy of this file (compat/own-images.yaml).
"""

from __future__ import annotations

import json
import socket
import struct
from collections.abc import Sequence
from typing import Any

PROTOCOL = 1
MAX_HEADER = 1024 * 1024
MAX_BLOBS = 256
_LENGTH = struct.Struct(">I")
_CHUNK = 1024 * 1024


class ProtocolError(Exception):
    """A message that does not follow the framing or a bound; the connection is dropped."""


def send_message(
    sock: socket.socket, header: dict[str, Any], blobs: Sequence[bytes] = ()
) -> None:
    raw = json.dumps({**header, "blobs": [len(b) for b in blobs]}).encode("utf-8")
    if len(raw) > MAX_HEADER:
        raise ProtocolError("header too large")
    sock.sendall(_LENGTH.pack(len(raw)) + raw)
    for blob in blobs:
        sock.sendall(blob)


def _read(sock: socket.socket, size: int) -> bytes:
    parts: list[bytes] = []
    while size:
        part = sock.recv(min(size, _CHUNK))
        if not part:
            raise ProtocolError("connection closed")
        parts.append(part)
        size -= len(part)
    return b"".join(parts)


def receive_message(
    sock: socket.socket, max_blob: int, max_total: int
) -> tuple[dict[str, Any], list[bytes]]:
    """The next message; a blob above `max_blob` or all together above `max_total` is
    refused before it is read."""
    (length,) = _LENGTH.unpack(_read(sock, _LENGTH.size))
    if not 0 < length <= MAX_HEADER:
        raise ProtocolError("header length out of bounds")
    try:
        header = json.loads(_read(sock, length).decode("utf-8"))
    except (ValueError, RecursionError):
        raise ProtocolError("header is not JSON") from None
    if not isinstance(header, dict):
        raise ProtocolError("header is not an object")
    sizes = header.get("blobs")
    if (
        not isinstance(sizes, list)
        or len(sizes) > MAX_BLOBS
        or not all(type(s) is int and 0 <= s <= max_blob for s in sizes)
        or sum(sizes) > max_total
    ):
        raise ProtocolError("blobs out of bounds")
    return header, [_read(sock, size) for size in sizes]


def valid_name(name: object) -> bool:
    """A file name of a session: one path component, printable, not hidden."""
    return (
        isinstance(name, str)
        and 0 < len(name) <= 128
        and len(name.encode("utf-8", "replace")) <= 255
        and name.isprintable()
        and not name.startswith(".")
        and "/" not in name
        and "\\" not in name
        and name == name.strip()
    )

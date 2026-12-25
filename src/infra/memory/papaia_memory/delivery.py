"""Delivery of the audit rows to papaia-audit (docs/audit.md) as the source papaia-memory.

papaia-audit wants the rows of a source without a gap and in order. A row therefore gets
its source_seq once, in a transaction of its own, and keeps it over every retry; it leaves
the outbox only after papaia-audit acknowledged it. Logs name reasons and counts only."""

from __future__ import annotations

import http.client
import json
import ssl
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psycopg

BATCH = 200
IDLE_SECONDS = 2.0
LONGEST_PAUSE = 60.0
MAX_ACK_BYTES = 256 * 1024


class Undelivered(Exception):
    pass


def https_ingest(url: str, folder: Path) -> Callable[[bytes], bytes]:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("the ingest address must be https")

    def send(body: bytes) -> bytes:
        try:
            # Read for every batch, so that a replaced certificate counts at the next one.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_verify_locations(folder / "ca.crt")
            context.load_cert_chain(folder / "client.crt", folder / "client.key")
            connection = http.client.HTTPSConnection(parts.hostname, parts.port or 443,
                                                     context=context, timeout=10)
            try:
                connection.request("POST", parts.path, body,
                                   {"Content-Type": "application/x-ndjson"})
                answer = connection.getresponse()
                raw = answer.read(MAX_ACK_BYTES + 1)
            finally:
                connection.close()
        except (OSError, http.client.HTTPException) as error:
            raise Undelivered(type(error).__name__) from None
        if answer.status != 200:
            raise Undelivered(f"status {answer.status}")
        return raw

    return send


def acknowledged(raw: bytes, sent: list[int]) -> int:
    """How many leading rows of `sent` papaia-audit stored."""
    try:
        entries = json.loads(raw)["acknowledged"]
        numbers = [entry["source_seq"] for entry in entries]
    except (ValueError, KeyError, TypeError):
        raise Undelivered("bad acknowledgement") from None
    if len(raw) > MAX_ACK_BYTES or numbers != sent[: len(numbers)]:
        raise Undelivered("bad acknowledgement")
    return len(numbers)


def deliver_once(connection: psycopg.Connection[Any], send: Callable[[bytes], bytes]) -> int:
    """One batch; the number of rows that left the outbox. One process at a time."""
    if not connection.execute("SELECT pg_try_advisory_lock(51)").fetchone()[0]:
        return 0
    try:
        connection.execute("SELECT memory.audit_number(%s)", (BATCH,))
        rows = connection.execute("SELECT source_seq, row FROM memory.audit_outbox "
                                  "WHERE source_seq IS NOT NULL ORDER BY source_seq LIMIT %s",
                                  (BATCH,)).fetchall()
        if not rows:
            return 0
        body = "".join(json.dumps({**row, "source_seq": number}, separators=(",", ":")) + "\n"
                       for number, row in rows)
        sent = [number for number, _ in rows]
        count = acknowledged(send(body.encode()), sent)
        if count:
            connection.execute("DELETE FROM memory.audit_outbox WHERE source_seq <= %s",
                               (sent[count - 1],))
        return count
    finally:
        connection.execute("SELECT pg_advisory_unlock(51)")


def run(connect: Callable[[], psycopg.Connection[Any]], send: Callable[[bytes], bytes],
        log: Callable[[str], None], stop: threading.Event) -> None:
    pause, last = IDLE_SECONDS, ""
    while not stop.is_set():
        try:
            with connect() as connection:
                while not stop.is_set():
                    count = deliver_once(connection, send)
                    if last:
                        log("audit delivery works again")
                    pause, last = IDLE_SECONDS, ""
                    if count < BATCH:
                        stop.wait(IDLE_SECONDS)
        except (Undelivered, psycopg.Error, OSError) as error:
            reason = str(error) if isinstance(error, Undelivered) else type(error).__name__
            if reason != last:
                log(f"audit rows kept: {reason}")
            last, pause = reason, min(pause * 2, LONGEST_PAUSE)
            stop.wait(pause)

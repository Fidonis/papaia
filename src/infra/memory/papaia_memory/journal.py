"""The erasure journal `papaia-memory` at the backup target (docs/lifecycle.md).

One line per erasure in the format every module writes (erasure-journal-entry.v1): what was
erased, by an id, and the person only as an HMAC of her id. A backup brings back what was
erased after it; `replay` erases it again, before the store is used and whenever the file
changed. Only what existed at the time of the erasure goes, so a replay can be repeated and
never touches what the person wrote afterwards.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg

MODULE = "papaia-memory"
MAX_LINE = 4096
MAX_SEQ = 2**53 - 1
IDLE_SECONDS = 2.0
LONGEST_PAUSE = 60.0
_FIELDS = {"id", "module", "seq", "kind", "object_ref", "subject_ref", "at", "reason"}
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
# `person`: papaia-ctl erased her. `memory`: she erased her memory, her switches stay.
_LINE = {
    "id": re.compile(_UUID),
    "object_ref": re.compile(
        rf"person|memory|contributions|(?:entry|suggestion|contribution):{_UUID}"),
    "subject_ref": re.compile(r"[0-9a-f]{64}"),
    "at": re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"),
}


class JournalError(Exception):
    """The journal cannot be read or written. The message names no person."""


# The mount holds the file it was given at the start: one put in its place is never seen.
_REPLACED = "was replaced or removed: restart papaia-memory"


def _line(raw: bytes) -> dict[str, Any]:
    line = json.loads(raw)
    if len(raw) > MAX_LINE or not isinstance(line, dict) \
            or set(line) - {"provisional_seq"} != _FIELDS or line["module"] != MODULE \
            or line["kind"] not in ("erase", "erase_subject") \
            or type(line["seq"]) is not int or not 0 < line["seq"] <= MAX_SEQ \
            or not all(isinstance(line[k], str) and p.fullmatch(line[k])
                       for k, p in _LINE.items()):
        raise ValueError("no entry of this journal")
    return line


class Journal:
    def __init__(self, path: Path, key: bytes) -> None:
        self._path, self._key = path, key

    @classmethod
    def from_env(cls) -> Journal | None:
        """None without the lifecycle profile: then papaia-ctl mounts neither file."""
        path, key = os.environ.get("MEMORY_JOURNAL"), os.environ.get("MEMORY_JOURNAL_KEY")
        if not path or not key:
            return None
        text = Path(key).read_text(encoding="ascii").strip()
        if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}){32,1024}", text):
            raise JournalError("the key erasure-hmac is malformed")
        return cls(Path(path), bytes.fromhex(text))

    def ref(self, sub: str) -> str:
        return hmac.new(self._key, sub.encode(), hashlib.sha256).hexdigest()

    @contextlib.contextmanager
    def _open(self) -> Iterator[tuple[int, dict[str, dict[str, Any]]]]:
        """The file, locked against the other container that writes it, and its entries. It is
        never created here: a missing one is a target that is not mounted."""
        try:
            fd = os.open(self._path, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW)
        except OSError as error:
            raise JournalError(f"cannot be opened ({type(error).__name__})") from None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if not os.fstat(fd).st_nlink:
                raise JournalError(_REPLACED)
            with os.fdopen(os.dup(fd), "rb") as file:
                file.seek(0)
                data = file.read()
            # A last line without its end is a write that never completed.
            whole = data[: data.rfind(b"\n") + 1]
            entries: dict[str, dict[str, Any]] = {}
            for raw in whole.splitlines():
                line = _line(raw)
                entries[line["id"]] = line
            if len(whole) != len(data):
                os.ftruncate(fd, len(whole))
            yield fd, entries
        except (OSError, ValueError, RecursionError) as error:
            raise JournalError(f"cannot be read or written ({type(error).__name__})") from None
        finally:
            os.close(fd)

    def append(self, rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        """Writes the entries that are not there yet; [{"id", "seq"}] of all of them."""
        with self._open() as (fd, entries):
            end = max((e["seq"] for e in entries.values()), default=0)
            done, new = [], []
            for row in rows:
                known = entries.get(row["id"])
                if known is None:
                    end += 1
                    known = {"id": row["id"], "module": MODULE, "seq": end, "kind": row["kind"],
                             "object_ref": row["object_ref"], "subject_ref": row["ref"],
                             "at": row["at"].astimezone(timezone.utc).strftime(
                                 "%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                             "reason": row["reason"]}
                    new.append(json.dumps(known, separators=(",", ":")).encode() + b"\n")
                done.append({"id": known["id"], "seq": known["seq"]})
            rest = memoryview(b"".join(new))
            while rest:
                rest = rest[os.write(fd, rest):]
            os.fsync(fd)
        return done

    def state(self) -> tuple[int, ...]:
        try:
            found = os.stat(self._path)
        except OSError as error:
            raise JournalError(f"cannot be opened ({type(error).__name__})") from None
        if not found.st_nlink:
            raise JournalError(_REPLACED)
        return found.st_ino, found.st_size, found.st_mtime_ns

    def replay(self, connection: psycopg.Connection[Any]) -> int:
        """Erases again what the journal lists; the number of rows that were back."""
        with self._open() as (_, entries):
            lines = [{"ref": e["subject_ref"], "object_ref": e["object_ref"], "at": e["at"]}
                     for e in sorted(entries.values(), key=lambda e: e["seq"])]
            end = max((e["seq"] for e in entries.values()), default=0)
        if not lines:
            return 0
        # The two halves of HMAC-SHA256: the database compares, and no id of a person leaves it.
        key = hashlib.sha256(self._key).digest() if len(self._key) > 64 else self._key
        inner, outer = (bytes(b ^ pad for b in key.ljust(64, b"\0")) for pad in (0x36, 0x5C))
        with connection.transaction():
            connection.execute("SET LOCAL statement_timeout = 0")
            count = int(connection.execute("SELECT memory.replay(%s, %s, %s)", (
                json.dumps(lines), inner, outer)).fetchone()[0])
            if count:
                connection.execute("INSERT INTO memory.audit_outbox (row) VALUES (%s)",
                                   (json.dumps(_replayed(count, end)),))
        return count


def _replayed(count: int, end: int) -> dict[str, Any]:
    return {
        "format": "papaia.audit/1",
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "correlation_id": str(uuid.uuid4()), "writer": "papaia-memory/journal", "role": "server",
        "identity_kind": None, "service_account": None,
        "object_ref": {"type": "erasure_journal", "id": MODULE},
        "result": "allowed", "error_code": None, "detail": {"count": count, "seq": end},
        "event": "erasure_replayed",
    }


def note(cur: Any, journal: Journal | None, sub: str, objects: Iterable[str], reason: str,
         kind: str = "erase") -> None:
    """Keeps the entries of an erasure in its own transaction; `Keeper` takes them to the
    backup target. A person can erase while the target is away."""
    if journal is not None:
        for name in objects:
            cur.execute("INSERT INTO memory.journal_outbox (ref, kind, object_ref, reason) "
                        "VALUES (%s, %s, %s, %s)", (journal.ref(sub), kind, name, reason))


class Keeper:
    """Takes noted erasures to the target, and erases again when the file changed or the
    database was away: an older state can come back without this process starting anew."""

    def __init__(self, journal: Journal, connect: Callable[[], psycopg.Connection[Any]],
                 log: Callable[[str], None]) -> None:
        self._journal, self._connect, self._log = journal, connect, log
        self._seen: tuple[int, ...] = ()
        self.fault, self.waiting = "", 0

    def step(self, connection: psycopg.Connection[Any]) -> None:
        rows = connection.execute("SELECT id::text, ref, kind, object_ref, reason, at "
                                  "FROM memory.journal_outbox ORDER BY at, id").fetchall()
        self.waiting = len(rows)
        state = self._journal.state()
        if state != self._seen:
            count = self._journal.replay(connection)
            self._seen = state
            if count:
                self._log(f"erased again what a restore brought back: {count}")
        if rows:
            names = ("id", "ref", "kind", "object_ref", "reason", "at")
            self._journal.append([dict(zip(names, row, strict=True)) for row in rows])
            connection.execute("DELETE FROM memory.journal_outbox WHERE id = ANY(%s::uuid[])",
                               ([row[0] for row in rows],))
            self.waiting = 0

    def run(self, stop: threading.Event) -> None:
        pause = IDLE_SECONDS
        while not stop.wait(pause):
            try:
                with self._connect() as connection:
                    # A new connection may reach a database that came back older.
                    self._seen = ()
                    while not stop.is_set():
                        self.step(connection)
                        if self.fault:
                            self._log("erasure journal works again")
                        self.fault, pause = "", IDLE_SECONDS
                        stop.wait(IDLE_SECONDS)
            except (JournalError, psycopg.Error, OSError) as error:
                fault = str(error) if isinstance(error, JournalError) else type(error).__name__
                if fault != self.fault:
                    self._log(f"ERASURE JOURNAL: {fault}; {self.waiting} erasures wait. Until "
                              "they are written, a restore can bring the data back")
                self.fault = fault
                # A database that went away serves at once when it is back, so it is tried
                # again without delay; a statement that failed or timed out is not.
                state = getattr(error, "sqlstate", None)
                lost = isinstance(error, psycopg.OperationalError) and (
                    state is None or state.startswith(("08", "57P")))
                pause = IDLE_SECONDS if lost else min(pause * 2, LONGEST_PAUSE)

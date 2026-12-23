"""The database of papaia-memory as `memory_person`: one transaction per request, bound to
one person. There is no way to a cursor without naming the person first."""

from __future__ import annotations

import queue
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row

ERRORS = {
    "PM001": "full",
    "PM002": "full",
    "23514": "invalid",
    "22001": "invalid",
    "22021": "invalid",
}


class Rejected(Exception):
    """The database refused the values; `reason` is `full` or `invalid`."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Pool:
    def __init__(self, connect: Callable[[], psycopg.Connection], size: int = 8) -> None:
        self._connect = connect
        self._free: queue.LifoQueue[psycopg.Connection | None] = queue.LifoQueue()
        for _ in range(size):
            self._free.put(None)

    @contextmanager
    def person(self, sub: str) -> Iterator[psycopg.Cursor[dict[str, Any]]]:
        if not sub:
            raise ValueError("a transaction needs a person")
        connection = self._free.get(timeout=5)
        try:
            if connection is None or connection.closed:
                connection = self._connect()
            with connection.transaction(), connection.cursor(row_factory=dict_row) as cursor:
                # Local to this transaction: the next one starts without a person.
                cursor.execute("SELECT set_config('memory.sub', %s, true)", (sub,))
                yield cursor
        except psycopg.Error as error:
            if connection is not None and connection.broken:
                connection = None
            reason = ERRORS.get(error.sqlstate or "")
            if reason is None:
                raise
            raise Rejected(reason) from None
        finally:
            self._free.put(connection)

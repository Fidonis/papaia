"""The database of papaia-memory: one transaction per request, bound to one person, and for an
editor to the scopes. The one way without a person (`company`) runs as a role that sees the
entries of the company and nothing else."""

from __future__ import annotations

import queue
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row

ERRORS = {
    "PM001": "full",
    "PM002": "full",
    "PM003": "stale",
    "23514": "invalid",
    "22001": "invalid",
    "22021": "invalid",
}


class Rejected(Exception):
    """The database refused the values; `reason` is `full`, `stale` or `invalid`."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Pool:
    def __init__(self, connect: Callable[[], psycopg.Connection], size: int = 8) -> None:
        self._connect = connect
        self._free: queue.LifoQueue[psycopg.Connection | None] = queue.LifoQueue()
        for _ in range(size):
            self._free.put(None)

    def person(self, sub: str, *, teams: Iterable[str] = (),
               scopes: Iterable[str] = ()) -> Any:
        if not sub:
            raise ValueError("a transaction needs a person")
        lists = [",".join(values) for values in (teams, scopes)]
        # Local to this transaction: the next one starts without a person.
        return self._transaction("SELECT set_config('memory.sub', %s, true), "
                                 "set_config('memory.teams', %s, true), "
                                 "set_config('memory.scopes', %s, true)", (sub, *lists))

    def company(self) -> Any:
        return self._transaction("SET LOCAL ROLE memory_module", ())

    @contextmanager
    def _transaction(self, first: str, values: tuple[str, ...]
                     ) -> Iterator[psycopg.Cursor[dict[str, Any]]]:
        connection = self._free.get(timeout=5)
        try:
            if connection is None or connection.closed:
                connection = self._connect()
            with connection.transaction(), connection.cursor(row_factory=dict_row) as cursor:
                cursor.execute(first, values)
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

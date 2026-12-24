"""The database of papaia-memory: one transaction per request, bound to one person. There is
no way to a row without naming the person first, and for an editor the scopes; the role that
gathers names nobody and reaches no row. For a module without a person (`company`) it runs as a
role that sees the entries of the company and nothing else."""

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

    @contextmanager
    def person(self, sub: str, *, teams: Iterable[str] = (),
               scopes: Iterable[str] = ()) -> Iterator[Any]:
        if not sub:
            raise ValueError("a transaction needs a person")
        with self._transaction(sub, teams, scopes) as cur:
            yield cur

    @contextmanager
    def nobody(self) -> Iterator[Any]:
        """For the role that never sees a person: no policy matches a row for it."""
        with self._transaction("", (), ()) as cur:
            yield cur

    @contextmanager
    def company(self) -> Iterator[Any]:
        with self._transaction("", (), ()) as cur:
            cur.execute("SET LOCAL ROLE memory_module")
            yield cur

    @contextmanager
    def _transaction(self, sub: str, teams: Iterable[str],
                     scopes: Iterable[str]) -> Iterator[Any]:
        lists = [",".join(values) for values in (teams, scopes)]
        connection = self._free.get(timeout=5)
        try:
            if connection is None or connection.closed:
                connection = self._connect()
            with connection.transaction(), connection.cursor(row_factory=dict_row) as cur:
                # Local to this transaction: the next one starts without a person.
                cur.execute("SELECT set_config('memory.sub', %s, true), "
                            "set_config('memory.teams', %s, true), "
                            "set_config('memory.scopes', %s, true)", (sub, *lists))
                yield cur
        except psycopg.Error as error:
            if connection is not None and connection.broken:
                connection = None
            reason = ERRORS.get(error.sqlstate or "")
            if reason is None:
                raise
            raise Rejected(reason) from None
        finally:
            self._free.put(connection)

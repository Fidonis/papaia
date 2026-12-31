"""The versions of the memory database (docs/memory.md, "Upgrades").

schema.sql creates version 1, the schema of 1.16.0, and is not changed any more: a store made
by an earlier release never runs it again. Every change is a file
migration_NNNN_<name>.sql beside it, numbered from 0002 without a gap and listed in the
Dockerfile and in compat/own-images.yaml. The schema job applies what a database lacks.
There is no way back: a database above what this program knows is left alone.

A migration that adds a function revokes it from PUBLIC and grants it itself, for schema.sql
does so only for its own. It does not build on journal.sql, which is written to run again
and again and runs after the migrations.

The version is the comment of the schema `memory`: every role reads it, and a dump carries
it with the schema. A store without a comment is version 1.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

FOLDER = Path(__file__).parent
_FILE = re.compile(r"migration_([0-9]{4})_[a-z0-9_]+\.sql")
_COMMENT = re.compile(r"papaia-memory schema ([1-9][0-9]{0,3})")
# COMMENT ON takes no parameter: the version reaches this fixed statement as a setting of the
# transaction, so that no query text is built here (PLT-63).
_NAME_VERSION = (
    "DO $$ BEGIN EXECUTE format('COMMENT ON SCHEMA memory IS %L', "
    "'papaia-memory schema ' || current_setting('papaia.schema_version')); END $$")


class SchemaError(Exception):
    """The database or the migration files are not what this program can work with."""


def steps(folder: Path = FOLDER) -> list[Path]:
    """The migrations in their order, the first making version 2."""
    found = sorted(folder.glob("migration_*.sql"))
    for number, path in enumerate(found, start=2):
        match = _FILE.fullmatch(path.name)
        if match is None or int(match[1]) != number:
            raise SchemaError(f"{path.name}: expected migration_{number:04}_<name>.sql")
    return found


def check(connection: Any, folder: Path = FOLDER) -> int | None:
    """The version of the database, None while it holds no store. Refuses one above what the
    files here make."""
    newest = 1 + len(steps(folder))
    exists, comment = connection.execute(
        "SELECT to_regnamespace('memory') IS NOT NULL, "
        "obj_description(to_regnamespace('memory'), 'pg_namespace')").fetchone()
    if not exists:
        return None
    match = _COMMENT.fullmatch("papaia-memory schema 1" if comment is None else comment)
    if match is None:
        raise SchemaError("the comment of the schema memory names no version")
    version = int(match[1])
    if version > newest:
        raise SchemaError(
            f"the database is at schema version {version}, this papaia-memory knows up to "
            f"{newest}: run the newer release, or restore the point taken before the upgrade")
    return version


def upgrade(connection: Any, folder: Path = FOLDER) -> list[str]:
    """Creates the store or brings it to the newest version, inside the transaction of the
    caller: all of it or nothing. Returns what to log."""
    # The limit of a connection is made for requests; a migration may rewrite a table.
    connection.execute("SET LOCAL statement_timeout = 0")
    connection.execute("SELECT pg_advisory_xact_lock(50)")  # one schema job at a time
    files, version, done = steps(folder), check(connection, folder), []
    if version is None:
        connection.execute((folder / "schema.sql").read_bytes())
        version, done = 1, ["store created"]
    for number, path in enumerate(files[version - 1:], start=version + 1):
        connection.execute(path.read_bytes())
        done.append(f"schema version {number}")
    connection.execute("SELECT set_config('papaia.schema_version', %s, true)",
                       (str(1 + len(files)),))
    connection.execute(_NAME_VERSION)
    return done

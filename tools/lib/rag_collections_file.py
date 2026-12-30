"""`platform/rag-collections.json`: what papaia-manager knows of the RAG collections.

papaia-manager writes the file after a change of a collection's grants or data class and
once an hour (contract `papaia.rag-collections/1`, docs/knowledge-map.md). The knowledge map
takes the data class, the read roles and the last successful ingest run of a collection from
it, so the render needs no running search server and no api-key (Fidonis/papaia#951).
`doctor` reads it through the same function.

The render records what it took from the file in the map's lints.yaml (`record`): the
manager compares that with its file and asks for a render only where they differ.

A file the reader cannot trust as a whole counts as none: nothing of it reaches the map,
whose collection entries then stay visible to the administrators only. So neither a stale
nor a malformed file can lower a data class or open an entry to a role. No problem of the
file stops a render.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

REL_PATH = "platform/rag-collections.json"
FORMAT = "papaia.rag-collections/1"
# The life of a rendered map (knowledge_map.TTL_DAYS): the manager writes the file every
# hour, and `start` renders before the manager is up again, so a shorter limit would drop
# the values after every stop of a weekend.
MAX_AGE = timedelta(days=7)
# A writer's clock a little ahead of the reader's.
CLOCK_SKEW = timedelta(minutes=5)
MAX_BYTES = 4 * 1024 * 1024
MAX_COLLECTIONS = 10_000
MAX_NAME = 255
# Grant holders that are no roles: the map cannot express a group or a person, so the
# writer leaves them out, and a file that names one is not what it claims to be.
NOT_ROLES = ("group:", "user:")

OK = "ok"
MISSING = "missing"
STALE = "stale"
INVALID = "invalid"


@dataclass(frozen=True)
class Collection:
    data_class: str
    read_roles: tuple[str, ...]
    last_success_at: datetime | None


@dataclass(frozen=True)
class Reading:
    state: str
    # Why the file does not count (`stale`, `invalid`); never a value taken from it.
    problem: str = ""
    # Empty unless the state is `ok`.
    collections: dict[str, Collection] = field(default_factory=dict)


class _Invalid(ValueError):
    pass


def _time(value: object, where: str, now: datetime) -> datetime:
    if not isinstance(value, str):
        raise _Invalid(f"{where} is not a time")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise _Invalid(f"{where} names no time zone")
        parsed = parsed.astimezone(timezone.utc)
    except _Invalid:
        raise
    except (ValueError, OverflowError):
        raise _Invalid(f"{where} is not a time") from None
    if parsed - now > CLOCK_SKEW:
        raise _Invalid(f"{where} lies in the future")
    return parsed


def _name(value: object, where: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > MAX_NAME
        or any(unicodedata.category(char).startswith("C") for char in value)
    ):
        raise _Invalid(f"{where} is not a name")
    return value


def _role(value: object, where: str) -> str:
    role = _name(value, where)
    if role.lower().startswith(NOT_ROLES) or "|" in role:
        raise _Invalid(f"{where} is not a role")
    return role


def _collections(document: dict, now: datetime) -> dict[str, Collection]:
    from .chat_optin import DATA_CLASSES  # the platform's scale; it imports the render path

    rows = document.get("collections")
    if not isinstance(rows, list) or len(rows) > MAX_COLLECTIONS:
        raise _Invalid("collections is not a list of collections")
    found: dict[str, Collection] = {}
    for index, row in enumerate(rows):
        where = f"collections[{index}]"
        if not isinstance(row, dict):
            raise _Invalid(f"{where} is not an object")
        name = _name(row.get("collection"), f"{where}.collection")
        if name in found:
            raise _Invalid(f"{where}: a collection is listed twice")
        data_class = row.get("data_class")
        if data_class not in DATA_CLASSES:
            raise _Invalid(f"{where}.data_class is not a data class of the platform")
        roles = row.get("read_roles")
        if not isinstance(roles, list):
            raise _Invalid(f"{where}.read_roles is not a list")
        last = row.get("last_success_at")
        found[name] = Collection(
            data_class=data_class,
            read_roles=tuple(sorted({_role(r, f"{where}.read_roles") for r in roles})),
            last_success_at=(
                None if last is None else _time(last, f"{where}.last_success_at", now)
            ),
        )
    return found


def record(reading: Reading) -> dict:
    """What a render took from the file, as lints.yaml carries it (`rag_collections`)."""
    return {
        "state": reading.state,
        "collections": {
            name: {
                "data_class": entry.data_class,
                "read_roles": list(entry.read_roles),
                "last_success_at": (
                    None if entry.last_success_at is None
                    else f"{entry.last_success_at:%Y-%m-%dT%H:%M:%SZ}"
                ),
            }
            for name, entry in sorted(reading.collections.items())
        },
    }


def read(config_dir: Path, now: datetime | None = None) -> Reading:
    """The file of the installation at *config_dir*, judged as of *now*. Never raises."""
    now = now or datetime.now(timezone.utc)
    path = Path(config_dir) / REL_PATH
    try:
        if not path.is_file():
            return Reading(MISSING)
        if path.stat().st_size > MAX_BYTES:
            return Reading(INVALID, f"is larger than {MAX_BYTES} bytes")
        document = json.loads(path.read_bytes().decode("utf-8"))
        if not isinstance(document, dict) or document.get("format") != FORMAT:
            return Reading(INVALID, f"is no {FORMAT} document")
        written = _time(document.get("generated_at"), "generated_at", now)
        collections = _collections(document, now)
    except _Invalid as exc:
        return Reading(INVALID, f"is not valid: {exc}")
    except (OSError, ValueError, RecursionError) as exc:
        return Reading(INVALID, f"cannot be read ({exc.__class__.__name__})")
    if now - written > MAX_AGE:
        return Reading(
            STALE,
            f"was written on {written:%Y-%m-%d %H:%M} UTC, more than {MAX_AGE.days} days ago",
        )
    return Reading(OK, collections=collections)

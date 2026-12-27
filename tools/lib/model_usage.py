"""The request log of agentgateway as far as it concerns one person (docs/model-gateway.md,
"Usage and personal data").

agentgateway keeps one row of metadata per model request in its own PostgreSQL
(`agentgateway-db`), for the time `PAPAIA_MODEL_USAGE_RETENTION_DAYS` says. A row names a
person only by a pseudonym: the HMAC-SHA-256 of the value of the request's `user` field
under `ai/model-guard/pseudonym-key`, which model-guard computes
(src/ai/model-guard/guard.py). The chat sends the id of the chat account there.

Export and erasure compute the pseudonyms of the ids of a person here and read or delete
the rows that carry one of them, with `psql` inside the database's container.

An erasure deletes the chat account, the only place its id comes from. When the rows cannot
be deleted then (the database does not answer, or the profile is off), their pseudonyms are
noted in `state/model-usage-due.json`, under the pseudonym of the person's `sub`, and the
next request for that person finds them again. A restore leaves `state/` alone.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from pathlib import Path

from . import common

PROFILE = "agentgateway"
DB_SERVICE = "agentgateway-db"
DB_NAME = DB_USER = "agentgateway"
# The role papaia-replay signs in with (db/maintain.sql).
REPLAY_ROLE = "papaia_replay"
VOLUME = "agentgateway-postgresql"
RETENTION_VAR = "PAPAIA_MODEL_USAGE_RETENTION_DAYS"
RETENTION_DEFAULT = 90
RETENTION_MAX = 3650
PSEUDONYM_KEY_FILE = Path("ai/model-guard/pseudonym-key")
REPLAY_PASSWORD_FILE = Path("ai/agentgateway/secrets/replay-db-password")
PSEUDONYM_KEY_MIN = 32
PSEUDONYM_KEY_MAX = 512
OPERATIONS = ("export", "erase", "check")
DUE_FILE = Path("state/model-usage-due.json")
# The columns of public.request_logs (agentgateway) that export, erasure, the trigger of
# db/scrub.sql and the retention read or write.
COLUMNS = ("agentgateway_user", "agentgateway_group", "attributes_json", "completed_at",
           "error", "http_status", "input_tokens", "output_tokens", "total_tokens",
           "user_agent_name")

_PSEUDONYM_RE = re.compile(r"[0-9a-f]{64}")
_DAYS_RE = re.compile(r"[1-9][0-9]{0,3}")
# The columns of an export: what the row says about one request, no id of a session or a
# connection.
_EXPORT_ROW = (
    "json_build_object('at', completed_at, 'status', http_status, "
    "'module', regexp_replace(agentgateway_group, '^module:', ''), "
    "'model', attributes_json->>'agw.ai.original_model', "
    "'input_tokens', input_tokens, 'output_tokens', output_tokens, "
    "'total_tokens', total_tokens)"
)


class ModelUsageError(ValueError):
    """The request log cannot be worked on; the message never names a person."""


def retention_days(env: Mapping[str, str]) -> int:
    """The days a row of the request log is kept, from the root `.env`; ModelUsageError when
    the value is not a whole number of days."""
    value = env.get(RETENTION_VAR, "").strip()
    if not value:
        return RETENTION_DEFAULT
    if not _DAYS_RE.fullmatch(value) or int(value) > RETENTION_MAX:
        raise ModelUsageError(f"{RETENTION_VAR} must be a whole number of days from 1 to "
                              f"{RETENTION_MAX}")
    return int(value)


def read_key(config_dir: Path) -> bytes:
    """The key of the pseudonyms, as model-guard reads it."""
    path = Path(config_dir) / PSEUDONYM_KEY_FILE
    try:
        key = path.read_bytes().strip()
    except OSError:
        raise ModelUsageError(f"{PSEUDONYM_KEY_FILE.as_posix()} cannot be read") from None
    if not PSEUDONYM_KEY_MIN <= len(key) <= PSEUDONYM_KEY_MAX:
        raise ModelUsageError(f"{PSEUDONYM_KEY_FILE.as_posix()} is not a key")
    return key


def pseudonym(key: bytes, user: str) -> str:
    return hmac.new(key, user.encode("utf-8"), hashlib.sha256).hexdigest()


def pseudonyms(key: bytes, ids: list[str]) -> list[str]:
    found = []
    for value in ids:
        try:
            found.append(pseudonym(key, value))
        except UnicodeEncodeError:
            continue  # model-guard records no such value
    return sorted(set(found))


def _all_due(config_dir: Path) -> dict[str, list[str]]:
    try:
        doc = json.loads((Path(config_dir) / DUE_FILE).read_bytes())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        doc = None
    if not isinstance(doc, dict) or not all(
        isinstance(v, list) and all(isinstance(n, str) and _PSEUDONYM_RE.fullmatch(n) for n in v)
        for v in doc.values()
    ):
        raise ModelUsageError(f"{DUE_FILE.as_posix()} cannot be read")
    return doc


def due(config_dir: Path, subject: str) -> list[str]:
    """The pseudonyms an earlier erasure of this person could not delete."""
    return _all_due(config_dir).get(subject, [])


def set_due(config_dir: Path, subject: str, names: list[str]) -> None:
    """Note `names` for `subject`, or with none forget what was noted."""
    doc = _all_due(config_dir)
    if not names and subject not in doc:
        return
    doc.pop(subject, None)
    if names:
        doc[subject] = sorted(set(names))
    common.atomic_write_private(Path(config_dir) / DUE_FILE, json.dumps(doc, sort_keys=True))


def person_sql(operation: str, names: list[str]) -> str:
    """The psql input of one operation on the rows of the pseudonyms `names`. It answers one
    JSON document: `count`, and for an export `rows`. A database agentgateway has not
    written yet counts no row."""
    if operation not in OPERATIONS:
        raise ModelUsageError("unknown operation")
    if not names or not all(_PSEUDONYM_RE.fullmatch(n) for n in names):
        raise ModelUsageError("no pseudonym to look for")
    listed = ", ".join(f"'{n}'" for n in names)
    where = f"agentgateway_user IN ({listed})"
    if operation == "erase":
        query = (f"WITH gone AS (DELETE FROM public.request_logs WHERE {where} RETURNING 1)\n"
                 "SELECT json_build_object('count', count(*)) FROM gone;")
    elif operation == "export":
        query = (f"SELECT json_build_object('count', count(*), 'rows', coalesce(json_agg("
                 f"{_EXPORT_ROW} ORDER BY completed_at), '[]'::json))\n"
                 f"FROM public.request_logs WHERE {where};")
    else:
        query = ("SELECT json_build_object('count', count(*))\n"
                 f"FROM public.request_logs WHERE {where};")
    empty = "'count', 0, 'rows', json_build_array()" if operation == "export" else "'count', 0"
    return (
        "\\set ON_ERROR_STOP on\n"
        "SELECT to_regclass('public.request_logs') IS NOT NULL AS ready \\gset\n"
        "\\if :ready\n"
        f"{query}\n"
        "\\else\n"
        f"SELECT json_build_object({empty});\n"
        "\\endif\n"
    )


def psql_command(container: str) -> list[str]:
    return ["docker", "exec", "-i", container, "psql", "-U", DB_USER, "-d", DB_NAME,
            "-X", "-q", "-At"]


def person_answer(operation: str, stdout: str) -> tuple[int, list[dict]]:
    """(count, rows) of the answer to person_sql, or ModelUsageError."""
    try:
        doc = json.loads(stdout)
        count = doc["count"]
        rows = doc["rows"] if operation == "export" else []
    except (ValueError, KeyError, TypeError):
        raise ModelUsageError("the database answered outside its shape") from None
    if type(count) is not int or count < 0 or not isinstance(rows, list):
        raise ModelUsageError("the database answered outside its shape")
    return count, rows

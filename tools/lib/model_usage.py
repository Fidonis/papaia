"""The request log of agentgateway as far as it concerns one person (docs/model-gateway.md,
"Usage and personal data").

agentgateway keeps one row of metadata per model request in its own PostgreSQL
(`agentgateway-db`), for the time `PAPAIA_MODEL_USAGE_RETENTION_DAYS` says. A row names a
person only by a pseudonym: the HMAC-SHA-256 of the value of the request's `user` field
under `ai/model-guard/pseudonym-key`, which model-guard computes
(src/ai/model-guard/guard.py). The chat sends the id of the chat account there.

Export and erasure compute the pseudonyms of the ids of a person here and read or delete
the rows that carry one of them, with `psql` inside the database's container.

An erasure deletes the chat account, the only place its id comes from, and a restore can
bring deleted rows back. Every erasure therefore keeps the pseudonyms it worked on in the
ledger `state/model-usage/erased.json`, each with the time of the erasure, under the
pseudonym of the person's `sub`. `agentgateway-db-maintenance` reads it (db/maintain.sql)
and deletes the rows under such a pseudonym that were completed up to that time: after a
restore, after a deletion that could not be done, and when the profile is on again. A later
request for the person finds the pseudonyms there. A restore leaves `state/` alone; the
ledger does not survive the loss of the host. An entry older than the retention is dropped
with the next erasure.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import common

PROFILE = "agentgateway"
DB_SERVICE = "agentgateway-db"
DB_NAME = DB_USER = "agentgateway"
# The role the gateway signs in with, the owner of the request log (db/setup.sql).
# Statements on the rows run as this role: never as the superuser, whose rights a
# trigger or a view of the owner would then run with.
DB_ROLE = "agentgateway_server"
# The role papaia-replay signs in with (db/setup.sql).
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
# A folder of its own: agentgateway-db-maintenance mounts it.
LEDGER_DIR = Path("state/model-usage")
LEDGER_FILE = LEDGER_DIR / "erased.json"
# Written once the chat runs beside the request log, and backed up with the configuration
# like the log itself: only then can rows carry the pseudonym of a chat account id.
CHAT_SEEN_FILE = Path("ai/model-guard/chat-beside-request-log")
# Written once the profile litellm was on, and removed when its data is deleted: its database
# can hold records of persons for as long as this file is there.
LITELLM_SEEN_FILE = Path("ai/litellm/database-written")
# The columns of public.request_logs (agentgateway) that export, erasure, the trigger of
# db/scrub.sql and the retention read or write.
COLUMNS = ("agentgateway_user", "agentgateway_group", "attributes_json", "completed_at",
           "error", "http_status", "input_tokens", "output_tokens", "total_tokens",
           "user_agent_name")

_PSEUDONYM_RE = re.compile(r"[0-9a-f]{64}")
_DAYS_RE = re.compile(r"[1-9][0-9]{0,3}")
# The psql input of each operation on the rows of some pseudonyms. They reach the statement
# as the psql variable `names`, which psql quotes (`:'names'`), so none is ever part of the
# statement text. A database agentgateway has not written yet counts no row. An export holds
# every column of each row, also one a later agentgateway adds.
_SCRIPTS = {
    "check": r"""\set ON_ERROR_STOP on
SELECT to_regclass('public.request_logs') IS NOT NULL AS ready \gset
\if :ready
SELECT json_build_object('count', count(*))
FROM public.request_logs WHERE agentgateway_user = ANY(string_to_array(:'names', ','));
\else
SELECT json_build_object('count', 0);
\endif
""",
    "erase": r"""\set ON_ERROR_STOP on
SELECT to_regclass('public.request_logs') IS NOT NULL AS ready \gset
\if :ready
WITH gone AS (
  DELETE FROM public.request_logs
  WHERE agentgateway_user = ANY(string_to_array(:'names', ',')) RETURNING 1)
SELECT json_build_object('count', count(*)) FROM gone;
\else
SELECT json_build_object('count', 0);
\endif
""",
    "export": r"""\set ON_ERROR_STOP on
SELECT to_regclass('public.request_logs') IS NOT NULL AS ready \gset
\if :ready
SELECT json_build_object('count', count(*),
                         'rows', coalesce(json_agg(to_jsonb(r) ORDER BY r.completed_at),
                                          '[]'::json))
FROM public.request_logs AS r
WHERE r.agentgateway_user = ANY(string_to_array(:'names', ','));
\else
SELECT json_build_object('count', 0, 'rows', json_build_array());
\endif
""",
}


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


def _moment(text: object) -> datetime:
    found = datetime.fromisoformat(text) if isinstance(text, str) else None
    if found is None or found.tzinfo is None:
        raise ValueError
    return found


def _ledger(config_dir: Path) -> dict[str, dict[str, str]]:
    """{pseudonym of a `sub`: {pseudonym: the time its rows were erased up to}}."""
    try:
        doc = json.loads((Path(config_dir) / LEDGER_FILE).read_bytes())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        doc = None
    try:
        for rows in doc.values():
            for name, until in rows.items():
                if not _PSEUDONYM_RE.fullmatch(name):
                    raise ValueError
                _moment(until)
    except (AttributeError, ValueError):
        raise ModelUsageError(f"{LEDGER_FILE.as_posix()} cannot be read") from None
    return doc


def check_ledger(config_dir: Path) -> None:
    """ModelUsageError when the ledger is damaged: export and erasure fail then.
    PermissionError when this account may not open it."""
    try:
        with open(Path(config_dir) / LEDGER_FILE, "rb"):
            pass
    except FileNotFoundError:
        return
    _ledger(config_dir)


def chat_ids_possible(config_dir: Path) -> bool:
    """Whether the request log can hold rows under the id of a chat account: the chat ran
    beside it at some time. True as well when that cannot be told."""
    try:
        return (Path(config_dir) / CHAT_SEEN_FILE).exists()
    except OSError:
        return True


def _note_chat(config_dir: Path) -> None:
    profiles = common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))
    path = Path(config_dir) / CHAT_SEEN_FILE
    if PROFILE in profiles and "librechat" in profiles and not path.exists():
        common.write_env_text(path, "")


def note_litellm(config_dir: Path, profiles: set[str]) -> None:
    """Note that LiteLLM runs, or ran, with this installation."""
    path = Path(config_dir) / LITELLM_SEEN_FILE
    if "litellm" in profiles and path.parent.is_dir() and not path.exists():
        common.write_env_text(path, "")


def noted(config_dir: Path, subject: str) -> list[str]:
    """The pseudonyms earlier erasures of this person worked on."""
    return sorted(_ledger(config_dir).get(subject, {}))


def ensure_ledger_dir(config_dir: Path) -> Path:
    """The folder of the ledger, for its owner alone; `render` makes it before `up`, because
    Compose must not create it. Also notes that the chat runs beside the request log
    (CHAT_SEEN_FILE)."""
    from . import halt  # it imports the realm sync; POSIX only

    try:
        halt.ensure_dir(Path(config_dir))
    except halt.HaltError as exc:
        raise OSError(str(exc)) from None
    folder = Path(config_dir) / LEDGER_DIR
    common.ensure_owned_dir(folder)
    common.restrict(folder, 0o700)
    # What an earlier root run may have left to root.
    common.restrict(Path(config_dir) / LEDGER_FILE, 0o600)
    _note_chat(Path(config_dir))
    return folder


def note(config_dir: Path, subject: str, names: list[str], *,
         now: datetime | None = None) -> None:
    """Keep in the ledger that the rows of `names` up to now are erased."""
    if not names:
        return
    import fcntl  # POSIX only, like the run that erases

    now = now or datetime.now(UTC)
    try:
        days = retention_days(common.parse_env_file(Path(config_dir) / ".env"))
    except ModelUsageError:
        days = RETENTION_MAX
    oldest = now - timedelta(days=days)
    folder = ensure_ledger_dir(config_dir)
    lock = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        doc = {}
        for who, rows in _ledger(config_dir).items():
            kept = {name: until for name, until in rows.items() if _moment(until) > oldest}
            if kept:
                doc[who] = kept
        doc.setdefault(subject, {}).update(dict.fromkeys(names, now.isoformat()))
        common.write_env_text(Path(config_dir) / LEDGER_FILE, json.dumps(doc, sort_keys=True))
    finally:
        os.close(lock)


def person_sql(operation: str, names: list[str]) -> str:
    """The psql input of one operation on the rows of the pseudonyms `names`. It answers one
    JSON document: `count`, and for an export `rows`."""
    if operation not in OPERATIONS:
        raise ModelUsageError("unknown operation")
    if not names or not all(_PSEUDONYM_RE.fullmatch(n) for n in names):
        raise ModelUsageError("no pseudonym to look for")
    return f"\\set names '{','.join(names)}'\n" + _SCRIPTS[operation]


def psql_command(container: str) -> list[str]:
    return ["docker", "exec", "-i", container, "psql", "-U", DB_ROLE, "-d", DB_NAME,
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

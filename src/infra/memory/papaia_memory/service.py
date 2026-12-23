"""What papaia-memory does with a person's memory, without HTTP: the operations of the
personal-area contract (version 2) and the context for one model request."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from papaia_memory.auth import MODULES, Person
from papaia_memory.context import Entry, render, select
from papaia_memory.store import Pool, Rejected

EVERYWHERE = "all"
MAX_TEXT = 500
LEARNING = ("off", "ask", "silent")
SETTINGS = {"enabled": True, "learning": "ask", "modules_off": [], "company_patterns": True}
GROUPS = {"memory": "active", "proposals": "proposed"}
_KEY_RE = re.compile(r'"?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"?')
_LIVE = "(valid_until IS NULL OR valid_until > now())"


class Problem(Exception):
    def __init__(self, status: int, code: str, **more: Any) -> None:
        super().__init__(code)
        self.status, self.code, self.more = status, code, more


def _invalid(*errors: tuple[str, str]) -> Problem:
    return Problem(422, "invalid", errors=[{"pointer": p, "code": c} for p, c in errors])


@dataclass(frozen=True)
class Call:
    """One request of a person in Mein Bereich."""

    person: Person
    route: str
    correlation_id: str
    now: float
    body: Any = None
    raw: bytes = b""
    if_match: str | None = None
    key: str | None = None
    query: dict[str, str] = field(default_factory=dict)


def _time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _etag(row: dict[str, Any]) -> str:
    return f'"{row["id"]}-{row["version"]}"'


def _settings_etag(values: dict[str, Any]) -> str:
    text = json.dumps(values, sort_keys=True)
    return f'"s-{hashlib.sha256(text.encode()).hexdigest()[:32]}"'


def _item(row: dict[str, Any]) -> dict[str, Any]:
    kinds = {"manual": ("me", "person"), "said": ("conversation", "person"),
             "learned": ("conversation", "assistant")}
    kind, by = kinds[row["origin"]]
    source = {"kind": kind}
    if row["source_ref"] and kind == "conversation":
        source["ref"] = row["source_ref"]
    return {
        "id": str(row["id"]),
        "etag": _etag(row),
        "state": row["state"],
        "fields": {
            "text": row["text"],
            "kind": row["kind"],
            "scope": row["module"] or EVERYWHERE,
            "origin": {"source": source, "created_at": _time(row["created_at"]),
                       "created_by": by},
        },
        "operations": ["update", "delete"],
    }


def _storable(text: str) -> bool:
    """No NUL and no lone surrogate: neither is text, and the database takes neither."""
    try:
        return b"\0" not in text.encode()
    except UnicodeEncodeError:
        return False


def _fields(body: Any, *, partial: bool) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise Problem(400, "malformed_request")
    errors: list[tuple[str, str]] = []
    for name in body:
        if name == "origin":
            errors.append(("/origin", "read_only"))
        elif name not in ("text", "kind", "scope"):
            # Only the known part of the name goes back, never what the caller sent.
            errors.append(("", "unknown_key"))
    if "text" not in body and not partial:
        errors.append(("/text", "required"))
    if "text" in body:
        if not isinstance(body["text"], str):
            errors.append(("/text", "wrong_type"))
        elif len(body["text"].strip()) > MAX_TEXT:
            errors.append(("/text", "too_long"))
        elif not body["text"].strip():
            errors.append(("/text", "required"))
        elif not _storable(body["text"]):
            errors.append(("/text", "pattern_mismatch"))
    if "kind" in body and body["kind"] not in ("rule", "fact"):
        errors.append(("/kind", "not_an_option"))
    if "scope" in body and body["scope"] not in (EVERYWHERE, *MODULES):
        errors.append(("/scope", "not_an_option"))
    if errors:
        raise _invalid(*errors)
    out: dict[str, Any] = {}
    if "text" in body:
        out["text"] = body["text"].strip()
    if "kind" in body:
        out["kind"] = body["kind"]
    if "scope" in body:
        out["module"] = None if body["scope"] == EVERYWHERE else body["scope"]
    return out


class Memory:
    def __init__(self, pool: Pool, *, personal: bool = True, company: bool = True) -> None:
        self._pool = pool
        # The switches of the installation (Manager); off means: neither used nor written.
        self._personal, self._company = personal, company

    # ── The context of one model request ──────────────────────────────────

    def _entries(self, cur: Any, module: str) -> list[Entry]:
        found: list[Entry] = []
        if self._company:
            cur.execute("SELECT text, kind, binding, data_class FROM memory.company_entry "
                        "WHERE NOT withdrawn ORDER BY created_at, entry_id")
            found += [Entry(r["text"], r["kind"], "company", r["data_class"], r["binding"])
                      for r in cur.fetchall()]
        settings = self._settings(cur)
        if self._personal and settings["enabled"] and module not in settings["modules_off"]:
            cur.execute(f"SELECT text, kind, module FROM memory.entry WHERE state = 'active' "
                        f"AND {_LIVE} AND (module IS NULL OR module = %s) "
                        "ORDER BY created_at, id", (module,))
            found += [Entry(r["text"], r["kind"], "module" if r["module"] else "person")
                      for r in cur.fetchall()]
        return found

    def context(self, person: Person, module: str, route_class: Any) -> str:
        with self._pool.person(person.sub) as cur:
            return render(self._entries(cur, module), route_class)

    def preview(self, call: Call) -> dict[str, Any]:
        """What the model knows: the same selection the gateway receives."""
        module, route_class = call.query.get("module"), call.query.get("class", "personal")
        if module not in MODULES:
            raise _invalid(("/module", "not_an_option"))
        with self._pool.person(call.person.sub) as cur:
            chosen = select(self._entries(cur, module), route_class)
        return {"entries": [{"text": e.text, "kind": e.kind, "level": e.level,
                             "binding": e.binding} for e in chosen]}

    # ── Reading ───────────────────────────────────────────────────────────

    @staticmethod
    def _settings(cur: Any) -> dict[str, Any]:
        cur.execute("SELECT enabled, learning, modules_off, company_patterns "
                    "FROM memory.person_setting")
        return dict(cur.fetchone() or SETTINGS)

    @staticmethod
    def _collection(cur: Any, state: str) -> tuple[str, int]:
        cur.execute("SELECT count(*) AS n, coalesce(md5(string_agg(id || '-' || version, ',' "
                    "ORDER BY id)), 'empty') AS tag FROM memory.entry "
                    f"WHERE state = %s AND {_LIVE}",
                    (state,))
        row = cur.fetchone()
        return f'"c-{row["tag"]}"', row["n"]

    def groups(self, call: Call) -> dict[str, Any]:
        with self._pool.person(call.person.sub) as cur:
            settings = self._settings(cur)
            groups: dict[str, Any] = {
                "learning": {"etag": _settings_etag(settings), "values": settings}}
            for group, state in GROUPS.items():
                etag, count = self._collection(cur, state)
                groups[group] = {"etag": etag, "count": count}
        return {"contract": 2, "module": "papaia-memory", "groups": groups}

    def items(self, call: Call, group: str) -> dict[str, Any]:
        state = self._state(group)
        try:
            limit = int(call.query.get("limit", "20"))
            offset = int(call.query.get("page_token", "0"))
        except ValueError:
            raise Problem(400, "malformed_request") from None
        text = call.query.get("q", "")
        if not 1 <= limit <= 100 or not 0 <= offset <= 1000 or len(text) > 64 \
                or not _storable(text):
            raise Problem(400, "malformed_request")
        with self._pool.person(call.person.sub) as cur:
            etag, _ = self._collection(cur, state)
            cur.execute(f"SELECT * FROM memory.entry WHERE state = %s AND {_LIVE} "
                        "AND strpos(lower(text), lower(%s)) > 0 "
                        "ORDER BY created_at DESC, id LIMIT %s OFFSET %s",
                        (state, text, limit + 1, offset))
            rows = cur.fetchall()
        following = str(offset + limit) if len(rows) > limit else None
        return {"etag": etag, "items": [_item(r) for r in rows[:limit]],
                "next_page_token": following}

    # ── Writing ───────────────────────────────────────────────────────────

    @staticmethod
    def _state(group: str) -> str:
        if group not in GROUPS:
            raise Problem(404, "unknown_group")
        return GROUPS[group]

    def _writable(self) -> None:
        if not self._personal:
            raise Problem(403, "forbidden")

    @staticmethod
    def _fresh(call: Call) -> None:
        if not call.person.fresh(call.now):
            raise Problem(403, "step_up_required", max_age=300)

    @staticmethod
    def _begin(cur: Any, call: Call) -> tuple[str, dict[str, Any] | None]:
        """Claims the Idempotency-Key. Returns the operation id and, for a repeat, what the
        first request did. A second request with the key waits here until the first ends."""
        match = _KEY_RE.fullmatch(call.key or "")
        if not match:
            raise Problem(400, "malformed_request")
        cur.execute("DELETE FROM memory.request WHERE created_at < now() - interval '24 hours'")
        operation = str(uuid.uuid4())
        digest = hashlib.sha256(call.raw).digest()
        cur.execute("INSERT INTO memory.request (sub, key, route, body_hash, operation_id) "
                    "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING 1",
                    (call.person.sub, match.group(1), call.route, digest, operation))
        if cur.fetchone():
            return operation, None
        cur.execute("SELECT * FROM memory.request WHERE key = %s", (match.group(1),))
        first = cur.fetchone()
        if first is None or first["route"] != call.route or bytes(first["body_hash"]) != digest:
            raise Problem(409, "conflict")
        return str(first["operation_id"]), first

    @staticmethod
    def _end(cur: Any, call: Call, operation: str, action: str, effect: str,
             entry: str | None = None, deleted: int | None = None) -> None:
        cur.execute("UPDATE memory.request SET entry_id = %s, deleted = %s WHERE operation_id = %s",
                    (entry, deleted, operation))
        row = {
            "format": "papaia.audit/1",
            "time": datetime.fromtimestamp(call.now, timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "correlation_id": call.correlation_id,
            "writer": "papaia-memory/service",
            "role": "server",
            "sub": call.person.sub,
            "identity_kind": "person",
            "service_account": None,
            "azp": call.person.azp,
            "catalog_id": "memory.me",
            "operation": action,
            "effect": effect,
            "object_ref": {"type": "memory_entry", "id": entry} if entry else None,
            "data_class": "personal",
            "result": "allowed",
            "error_code": None,
            "detail": None if deleted is None else {"count": deleted},
            "event": "operation",
        }
        cur.execute("INSERT INTO memory.audit_outbox (row) VALUES (%s)", (json.dumps(row),))

    @staticmethod
    def _one(cur: Any, entry: Any, state: str) -> dict[str, Any]:
        cur.execute(f"SELECT * FROM memory.entry WHERE id = %s AND state = %s AND {_LIVE} "
                    "FOR UPDATE", (entry, state))
        row = cur.fetchone()
        if row is None:
            raise Problem(404, "unknown_item")
        return row

    def _repeat(self, cur: Any, first: dict[str, Any]) -> dict[str, Any]:
        cur.execute("SELECT * FROM memory.entry WHERE id = %s", (first["entry_id"],))
        row = cur.fetchone()
        if row is None:
            # Created or changed, and deleted since: its text is gone for good.
            raise Problem(409, "conflict")
        return {"operation_id": str(first["operation_id"]), "item": _item(row)}

    @staticmethod
    def _match(call: Call, etag: str) -> None:
        if call.if_match is None:
            raise Problem(428, "precondition_required")
        if call.if_match != etag:
            raise Problem(412, "stale", etag=etag)

    def create(self, call: Call, group: str) -> dict[str, Any]:
        self._writable()
        self._state(group)
        if group != "memory":
            raise Problem(404, "unknown_operation")
        values = {"kind": "fact", "module": None, **_fields(call.body, partial=False)}
        with self._pool.person(call.person.sub) as cur:
            operation, first = self._begin(cur, call)
            if first:
                return self._repeat(cur, first)
            cur.execute("INSERT INTO memory.entry (sub, module, kind, text, origin) "
                        "VALUES (%s, %s, %s, %s, 'manual') RETURNING *",
                        (call.person.sub, values["module"], values["kind"], values["text"]))
            row = cur.fetchone()
            self._end(cur, call, operation, "create", "write", str(row["id"]))
            return {"operation_id": operation, "item": _item(row)}

    def update(self, call: Call, group: str, entry: str) -> dict[str, Any]:
        """Changes an entry. Saving a proposal confirms it, and it takes the place of the
        entry it contradicts; that one stays in the history and no longer counts."""
        self._writable()
        state = self._state(group)
        values = _fields(call.body, partial=True)
        with self._pool.person(call.person.sub) as cur:
            operation, first = self._begin(cur, call)
            if first:
                return self._repeat(cur, first)
            old = self._one(cur, entry, state)
            self._match(call, _etag(old))
            new = {**old, **values}
            if state == "proposed" and old["replaces"]:
                cur.execute("UPDATE memory.entry SET state = 'replaced', replaced_by = %s "
                            "WHERE id = %s AND state = 'active'", (entry, old["replaces"]))
            cur.execute("UPDATE memory.entry SET text = %s, kind = %s, module = %s, "
                        "state = 'active', replaces = NULL, confirmed = true, valid_until = NULL "
                        "WHERE id = %s RETURNING *",
                        (new["text"], new["kind"], new["module"], entry))
            row = cur.fetchone()
            action = "confirm" if state == "proposed" else "update"
            self._end(cur, call, operation, action, "write", entry)
            return {"operation_id": operation, "item": _item(row)}

    def delete(self, call: Call, group: str, entry: str) -> dict[str, Any]:
        state = self._state(group)
        with self._pool.person(call.person.sub) as cur:
            operation, first = self._begin(cur, call)
            if not first:
                self._match(call, _etag(self._one(cur, entry, state)))
                # With its history: what the person deletes leaves no older version behind.
                cur.execute("WITH RECURSIVE line(id) AS (SELECT %s::uuid UNION SELECT e.id "
                            "FROM memory.entry e JOIN line l ON e.replaced_by = l.id) "
                            "DELETE FROM memory.entry WHERE id IN (SELECT id FROM line)", (entry,))
                self._end(cur, call, operation, "delete", "delete", entry, 1)
            return {"operation_id": operation, "receipt_id": operation, "deleted": 1}

    def delete_all(self, call: Call, group: str) -> dict[str, Any]:
        state = self._state(group)
        self._fresh(call)
        with self._pool.person(call.person.sub) as cur:
            operation, first = self._begin(cur, call)
            count = first["deleted"] if first else 0
            if not first:
                self._match(call, self._collection(cur, state)[0])
                states = ["active", "replaced"] if state == "active" else [state]
                cur.execute("DELETE FROM memory.entry WHERE state = ANY(%s)", (states,))
                count = cur.rowcount
                self._end(cur, call, operation, "delete_all", "delete", None, count)
            return {"operation_id": operation, "receipt_id": operation, "deleted": count}

    def replace_settings(self, call: Call, group: str) -> dict[str, Any]:
        if group in GROUPS:
            raise Problem(405, "not_allowed_now")
        if group != "learning":
            raise Problem(404, "unknown_group")
        values = call.body
        if not isinstance(values, dict):
            raise Problem(400, "malformed_request")
        errors = [(f"/{k}", "required") for k in SETTINGS if k not in values]
        errors += [("", "unknown_key") for k in values if k not in SETTINGS]
        for name in ("enabled", "company_patterns"):
            if name in values and not isinstance(values[name], bool):
                errors.append((f"/{name}", "wrong_type"))
        if "learning" in values and values["learning"] not in LEARNING:
            errors.append(("/learning", "not_an_option"))
        off = values.get("modules_off", [])
        if not isinstance(off, list) or any(m not in MODULES for m in off):
            errors.append(("/modules_off", "not_an_option"))
        elif len(set(off)) != len(off):
            errors.append(("/modules_off", "duplicate"))
        if errors:
            raise _invalid(*errors)
        values = {**values, "modules_off": sorted(off)}
        with self._pool.person(call.person.sub) as cur:
            operation, first = self._begin(cur, call)
            if not first:
                self._match(call, _settings_etag(self._settings(cur)))
                cur.execute(
                    "INSERT INTO memory.person_setting (sub, enabled, learning, modules_off, "
                    "company_patterns) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (sub) DO UPDATE "
                    "SET enabled = excluded.enabled, learning = excluded.learning, "
                    "modules_off = excluded.modules_off, "
                    "company_patterns = excluded.company_patterns, changed_at = clock_timestamp()",
                    (call.person.sub, values["enabled"], values["learning"],
                     values["modules_off"], values["company_patterns"]))
                self._end(cur, call, operation, "settings", "write")
            now = self._settings(cur)
            return {"etag": _settings_etag(now), "values": now, "operation_id": operation}

    # ── Data of the person ────────────────────────────────────────────────

    def summary(self, call: Call) -> dict[str, Any]:
        with self._pool.person(call.person.sub) as cur:
            cur.execute("SELECT count(*) AS n FROM memory.entry")
            count = cur.fetchone()["n"]
        return {"contract": 2, "categories": [{
            "id": "memory", "title": {"de": "Gedächtnis", "en": "Memory"}, "count": count,
            "data_class": "personal",
            "purpose": {"de": "Damit Antworten zu Ihnen und Ihrer Arbeit passen.",
                        "en": "So that answers fit you and your work."},
            "retention": {"de": "Bis Sie den Eintrag löschen; Gelerntes ohne Bestätigung 30 Tage.",
                          "en": "Until you delete the entry; unconfirmed learned entries 30 days."},
        }]}

    def export(self, call: Call) -> dict[str, Any]:
        self._fresh(call)
        with self._pool.person(call.person.sub) as cur:
            cur.execute("SELECT * FROM memory.entry ORDER BY created_at, id")
            entries = [{**_item(r), "operations": []} for r in cur.fetchall()]
            settings = self._settings(cur)
        return {"format": "papaia.memory-export/1", "entries": entries, "settings": settings}

    def erase(self, call: Call) -> dict[str, Any]:
        self._fresh(call)
        with self._pool.person(call.person.sub) as cur:
            operation, first = self._begin(cur, call)
            count = first["deleted"] if first else 0
            if not first:
                cur.execute("DELETE FROM memory.entry")
                count = cur.rowcount
                self._end(cur, call, operation, "erase", "delete", None, count)
        return {"receipt_id": operation, "operation_id": operation, "mode": "self",
                "state": "done", "deleted": count}


__all__ = ["Call", "Memory", "Problem", "Rejected"]

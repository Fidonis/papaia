"""The entries of the company and of teams: who may change them, and how.

One scope is the company (`company`) or one team (the id of its group). Two kinds of people
edit, and both go through the same code:

- in the Manager, whoever holds the role `memory-editor`: every scope, and naming the
  editors of a team;
- in Mein Bereich, a named editor of a team: that team and the groups below it, as long as
  she is a member. The right is found again on every request, so it ends with the
  membership.

While changes need a second person, a change waits until another editor of the scope
approves it. The database checks the scope and the signature of every version again.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from papaia_memory.auth import MANAGER_CLIENT, Person
from papaia_memory.context import LIMITS
from papaia_memory.gather import modes
from papaia_memory.journal import Journal, note
from papaia_memory.judge import WAITING_SECONDS, Judge, Unavailable
from papaia_memory.service import (
    MAX_TEXT,
    Call,
    Problem,
    _invalid,
    _time,
    claim,
    finish,
    record,
    unknown,
)
from papaia_memory.settings import Settings
from papaia_memory.store import Pool
from papaia_memory.teams import Groups, Team
from papaia_memory.text import acceptable, clean

COMPANY = "company"
CLASSES = ("public", "internal", "confidential")
# Topics no shared entry holds. Unions, beliefs and claimed rights can be a matter of the
# organisation ("works agreements are in ..."); statements about one person never are.
REFUSED = frozenset({"other_person", "secret", "health", "sex", "origin", "crime"})
_TEAM_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
_SUB_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@|+-]{0,254}")
_CATALOG = "memory.shared"


def _etag(row: dict[str, Any]) -> str:
    return f'"{row["entry_id"]}-{row["version"]}"'


def _entry(row: dict[str, Any]) -> dict[str, Any]:
    return {"id": str(row["entry_id"]), "etag": _etag(row), "version": row["version"],
            "text": row["text"], "kind": row["kind"], "binding": row["binding"],
            "data_class": row["data_class"], "changed_at": _time(row["created_at"]),
            # Came about by itself; ends on that day unless an editor saves it.
            "gathered": row["source"] == "gathered",
            "expires": row["valid_until"].strftime("%Y-%m-%d") if row["valid_until"] else None}


def _suggestion(row: dict[str, Any], me: str) -> dict[str, Any]:
    return {"id": str(row["id"]), "source": row["source"], "from": row["sub"],
            "mine": row["sub"] == me, "text": row["text"], "kind": row["kind"],
            "binding": row["binding"], "data_class": row["data_class"],
            "entry_id": str(row["entry_id"]) if row["entry_id"] else None,
            # Somebody said otherwise, or an entry does.
            "contested": row["contested"],
            "withdraws": row["withdrawn"], "created_at": _time(row["created_at"])}


def fields(body: Any, *, partial: bool, member: bool = False) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise Problem(400, "malformed_request")
    known = ("text", "kind") if member else ("text", "kind", "binding", "data_class")
    errors = [(unknown(name), "unknown_key") for name in body if name not in known]
    text = body.get("text")
    if "text" in body or not partial:
        if not isinstance(text, str):
            errors.append(("/text", "required" if text is None else "wrong_type"))
        elif not text.strip():
            errors.append(("/text", "required"))
        elif len(text.strip()) > MAX_TEXT:
            errors.append(("/text", "too_long"))
        elif not acceptable(clean(text)):
            errors.append(("/text", "pattern_mismatch"))
    if "kind" in body and body["kind"] not in ("rule", "fact"):
        errors.append(("/kind", "not_an_option"))
    if "binding" in body and not isinstance(body["binding"], bool):
        errors.append(("/binding", "wrong_type"))
    if "data_class" in body and body["data_class"] not in CLASSES:
        errors.append(("/data_class", "not_an_option"))
    if errors:
        raise _invalid(*errors)
    return {**body, "text": clean(text)} if isinstance(text, str) else dict(body)


class Shared:
    def __init__(self, people: Pool, editors: Pool, settings: Callable[[], Settings],
                 groups: Groups, judge: Judge, journal: Journal | None = None) -> None:
        self._people, self._editors, self._settings = people, editors, settings
        self._groups, self._judge, self._journal = groups, judge, journal

    # ── Rights ────────────────────────────────────────────────────────────

    def _mine(self, person: Person) -> list[Team]:
        return self._groups.of(person.groups) if self._settings().teams else []

    def _editable(self, person: Person) -> set[str]:
        """The scopes the person may edit now."""
        now = self._settings()
        if person.azp == MANAGER_CLIENT:  # the role was checked with the token
            every = {t.id for t in self._groups.all()} if now.teams else set()
            return every | ({COMPANY} if now.company else set())
        mine = {team.id: team for team in self._mine(person)}
        with self._people.person(person.sub) as cur:
            cur.execute("SELECT team FROM memory.team_editor")
            named = [mine[r["team"]] for r in cur.fetchall() if r["team"] in mine]
        return {team.id for team in self._groups.all() for own in named
                if team.id == own.id or team.path.startswith(own.path + "/")}

    def _scope(self, person: Person, scope: str) -> str | None:
        """The team of the scope, None for the company. A scope the person may not edit
        looks like one that does not exist."""
        if scope not in self._editable(person):
            raise Problem(404, "unknown_group")
        return None if scope == COMPANY else scope

    def _work(self, person: Person, team: str | None) -> Any:
        return self._editors.person(person.sub, scopes=[team or "*"])

    def _judged(self, text: str, data_class: str) -> None:
        try:
            # Sent as `personal` at least: the check looks for statements about persons. A
            # confidential entry goes as such, so the gateway refuses a route below it.
            found = self._judge.category(text, WAITING_SECONDS, *(
                (data_class,) if data_class == "confidential" else ()))
        except Unavailable:
            # Many read it and nobody checked it: then it waits.
            raise Problem(503, "maintenance", module_code="memory.check_unavailable") from None
        if found in REFUSED:
            raise Problem(422, "invalid", module_code=f"memory.topic.{found}",
                          errors=[{"pointer": "/text", "code": "not_allowed"}])

    # ── For every person ──────────────────────────────────────────────────

    def mine(self, call: Call) -> dict[str, Any]:
        """The company and her teams with their entries, and her own open suggestions."""
        now, teams = self._settings(), self._mine(call.person)
        editable = self._editable(call.person)
        with self._people.person(call.person.sub, teams=[t.id for t in teams]) as cur:
            cur.execute("SELECT * FROM memory.shared_entry WHERE NOT withdrawn "
                        "ORDER BY binding DESC, kind DESC, created_at, entry_id")
            rows = cur.fetchall()
            cur.execute("SELECT * FROM memory.suggestion ORDER BY created_at DESC")
            open_ones = [{**_suggestion(r, call.person.sub), "scope": r["team"] or COMPANY}
                         for r in cur.fetchall()]

        def entries(team: str | None) -> list[dict[str, Any]]:
            return [_entry(r) for r in rows if r["team"] == team]

        return {
            # So that the page can say what the installation has switched off.
            "installation": {"personal": now.personal, "learning": now.learning,
                             "gather": modes(now)},
            "company": {"on": now.company, "entries": entries(None) if now.company else []},
            "teams": [{"id": t.id, "name": t.name, "path": t.path, "depth": t.depth,
                       "can_edit": t.id in editable, "entries": entries(t.id)} for t in teams],
            "also_editable": [{"id": t.id, "name": t.name, "path": t.path}
                              for t in self._groups.all()
                              if t.id in editable and t.id not in {m.id for m in teams}],
            "suggestions": open_ones,
        }

    def suggest(self, call: Call, scope: str) -> dict[str, Any]:
        now, team = self._settings(), None if scope == COMPANY else scope
        teams = [t.id for t in self._mine(call.person)]
        if (team is None and not now.company) or (team is not None and team not in teams):
            raise Problem(404, "unknown_group")
        values = {"kind": "rule", **fields(call.body, partial=False, member=True)}
        self._judged(values["text"], "internal")  # the class of every suggestion of a member
        with self._people.person(call.person.sub, teams=teams) as cur:
            operation, first = claim(cur, call)
            entry = str(first["entry_id"]) if first else None
            if not first:
                cur.execute("INSERT INTO memory.suggestion (team, source, sub, kind, text) "
                            "VALUES (%s, 'member', %s, %s, %s) RETURNING id",
                            (team, call.person.sub, values["kind"], values["text"]))
                entry = str(cur.fetchone()["id"])
                finish(cur, operation, entry)
                self._record(cur, call, "suggest", entry)
        return {"operation_id": operation, "id": entry}

    def take_back(self, call: Call, suggestion: str) -> dict[str, Any]:
        with self._people.person(call.person.sub) as cur:
            operation, first = claim(cur, call)
            if not first:
                cur.execute("DELETE FROM memory.suggestion WHERE id = %s RETURNING id",
                            (suggestion,))
                if cur.fetchone() is None:
                    raise Problem(404, "unknown_item")
                note(cur, self._journal, call.person.sub, [f"suggestion:{suggestion}"],
                     "person_deleted")
                finish(cur, operation, suggestion, 1)
                self._record(cur, call, "suggest_withdraw", suggestion)
        return {"operation_id": operation, "deleted": 1}

    @staticmethod
    def _record(cur: Any, call: Call, action: str, entry: str | None,
                detail: dict[str, Any] | None = None) -> None:
        record(cur, call.person, call.correlation_id, call.now, action, "write", entry,
               catalog=_CATALOG, data_class="internal", detail=detail)

    # ── For editors ───────────────────────────────────────────────────────

    def scopes(self, call: Call) -> dict[str, Any]:
        editable, now = self._editable(call.person), self._settings()
        teams = [t for t in self._groups.all() if t.id in editable]
        named: dict[str, list[str]] = {}
        manager = call.person.azp == MANAGER_CLIENT
        counts: dict[str, int] = {}
        with self._editors.person(call.person.sub,
                                  scopes=["*" if s == COMPANY else s for s in editable]) as cur:
            cur.execute("SELECT coalesce(team, 'company') AS scope, count(*) AS n "
                        "FROM memory.suggestion GROUP BY 1")
            counts = {r["scope"]: r["n"] for r in cur.fetchall()}
            if manager:
                cur.execute("SELECT team, sub FROM memory.team_editor ORDER BY team, sub")
                for r in cur.fetchall():
                    named.setdefault(r["team"], []).append(r["sub"])
        out: dict[str, Any] = {
            "four_eyes": now.four_eyes,
            "teams_on": now.teams,
            "company": {"on": now.company, "can_edit": COMPANY in editable,
                        "waiting": counts.get(COMPANY, 0)},
            "teams": [{"id": t.id, "name": t.name, "path": t.path, "depth": t.depth,
                       "waiting": counts.get(t.id, 0),
                       **({"editors": named.get(t.id, [])} if manager else {})} for t in teams],
        }
        return out

    def read(self, call: Call, scope: str) -> dict[str, Any]:
        team = self._scope(call.person, scope)
        with self._work(call.person, team) as cur:
            cur.execute("SELECT * FROM memory.shared_entry WHERE NOT withdrawn "
                        "AND team IS NOT DISTINCT FROM %s "
                        "ORDER BY binding DESC, kind DESC, created_at, entry_id", (team,))
            entries = [_entry(r) for r in cur.fetchall()]
            cur.execute("SELECT * FROM memory.suggestion WHERE team IS NOT DISTINCT FROM %s "
                        "ORDER BY created_at, id", (team,))
            versions = {e["id"]: e["version"] for e in entries}
            # `stale`: the entry changed since, so the change can no longer be approved.
            waiting = [{**_suggestion(r, call.person.sub),
                        "stale": r["entry_id"] is not None
                        and versions.get(str(r["entry_id"])) != r["base_version"]}
                       for r in cur.fetchall()]
        most, characters = LIMITS["company" if team is None else "team"]
        return {"scope": scope, "four_eyes": self._settings().four_eyes, "entries": entries,
                "suggestions": waiting,
                "characters": sum(len(e["text"]) for e in entries),
                "limits": {"entries": most, "characters": characters}}

    def history(self, call: Call, scope: str, entry: str) -> dict[str, Any]:
        team = self._scope(call.person, scope)
        with self._work(call.person, team) as cur:
            cur.execute("SELECT * FROM memory.shared_version WHERE entry_id = %s "
                        "AND team IS NOT DISTINCT FROM %s ORDER BY version DESC", (entry, team))
            rows = cur.fetchall()
        if not rows:
            raise Problem(404, "unknown_item")
        return {"versions": [{**_entry(r), "withdrawn": r["withdrawn"], "author": r["author"],
                              "approved_by": r["approved_by"]} for r in rows]}

    def _stored_class(self, person: Person, team: str | None, query: str, ident: str) -> str:
        """The class of what a change replaces, read before its new text goes to a model. A
        change of the class in between makes a new version, which If-Match then refuses."""
        with self._work(person, team) as cur:
            cur.execute(query, (ident, team))
            row = cur.fetchone()
        return row["data_class"] if row else "internal"

    def _current(self, cur: Any, call: Call, team: str | None, entry: str) -> dict[str, Any]:
        cur.execute("SELECT * FROM memory.shared_entry WHERE entry_id = %s AND NOT withdrawn "
                    "AND team IS NOT DISTINCT FROM %s", (entry, team))
        row = cur.fetchone()
        if row is None:
            raise Problem(404, "unknown_item")
        if call.if_match is None:
            raise Problem(428, "precondition_required")
        if call.if_match != _etag(row):
            raise Problem(412, "stale", etag=_etag(row))
        return dict(row)

    def _write(self, cur: Any, call: Call, operation: str, action: str, team: str | None,
               values: dict[str, Any], old: dict[str, Any] | None,
               withdrawn: bool = False) -> dict[str, Any]:
        """A new version, or a change that waits for a second person."""
        if self._settings().four_eyes:
            cur.execute(
                "INSERT INTO memory.suggestion (team, source, sub, kind, text, binding, "
                "data_class, entry_id, base_version, withdrawn) "
                "VALUES (%s, 'change', %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                (team, call.person.sub, values["kind"], values["text"], values["binding"],
                 values["data_class"], old["entry_id"] if old else None,
                 old["version"] if old else None, withdrawn))
            entry = str(cur.fetchone()["id"])
            finish(cur, operation, entry)
            self._record(cur, call, f"{action}_request", entry)
            return {"operation_id": operation, "pending": True, "id": entry}
        row = self._version(cur, team, values, old["entry_id"] if old else None,
                            (old["version"] if old else 0) + 1, withdrawn, call.person.sub, None)
        finish(cur, operation, str(row["entry_id"]))
        self._record(cur, call, action, str(row["entry_id"]))
        return {"operation_id": operation, "pending": False, "id": str(row["entry_id"]),
                "entry": None if withdrawn else _entry(row)}

    @staticmethod
    def _version(cur: Any, team: str | None, values: dict[str, Any], entry: Any, version: int,
                 withdrawn: bool, author: str, approved_by: str | None) -> dict[str, Any]:
        cur.execute(
            "INSERT INTO memory.shared_version (entry_id, version, team, kind, text, binding, "
            "data_class, withdrawn, author, approved_by) VALUES (coalesce(%s, "
            "gen_random_uuid()), %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
            (entry, version, team, values["kind"], values["text"], values["binding"],
             values["data_class"], withdrawn, author, approved_by))
        return dict(cur.fetchone())

    @staticmethod
    def _again(first: dict[str, Any]) -> dict[str, Any]:
        return {"operation_id": str(first["operation_id"]), "repeated": True,
                "id": str(first["entry_id"])}

    def create(self, call: Call, scope: str) -> dict[str, Any]:
        team = self._scope(call.person, scope)
        values = {"kind": "rule", "binding": False, "data_class": "internal",
                  **fields(call.body, partial=False)}
        self._consistent(values)
        self._judged(values["text"], values["data_class"])
        with self._work(call.person, team) as cur:
            operation, first = claim(cur, call)
            return self._again(first) if first else self._write(
                cur, call, operation, "shared_create", team, values, None)

    @staticmethod
    def _consistent(values: dict[str, Any]) -> None:
        if values["binding"] and values["kind"] != "rule":
            raise _invalid(("/binding", "not_allowed"))

    def update(self, call: Call, scope: str, entry: str) -> dict[str, Any]:
        team = self._scope(call.person, scope)
        changed = fields(call.body, partial=True)
        if "text" in changed:
            self._judged(changed["text"], changed.get("data_class") or self._stored_class(
                call.person, team, "SELECT data_class FROM memory.shared_entry "
                "WHERE entry_id = %s AND team IS NOT DISTINCT FROM %s", entry))
        with self._work(call.person, team) as cur:
            operation, first = claim(cur, call)
            if first:
                return self._again(first)
            old = self._current(cur, call, team, entry)
            values = {**old, **changed}
            self._consistent(values)
            return self._write(cur, call, operation, "shared_update", team, values, old)

    def withdraw(self, call: Call, scope: str, entry: str) -> dict[str, Any]:
        team = self._scope(call.person, scope)
        with self._work(call.person, team) as cur:
            operation, first = claim(cur, call)
            if first:
                return self._again(first)
            old = self._current(cur, call, team, entry)
            return self._write(cur, call, operation, "shared_withdraw", team, old, old, True)

    def _waiting(self, cur: Any, team: str | None, suggestion: str) -> dict[str, Any]:
        cur.execute("DELETE FROM memory.suggestion WHERE id = %s "
                    "AND team IS NOT DISTINCT FROM %s RETURNING *", (suggestion, team))
        row = cur.fetchone()
        if row is None:
            raise Problem(404, "unknown_item")
        return dict(row)

    def accept(self, call: Call, scope: str, suggestion: str) -> dict[str, Any]:
        """Takes the idea of a member, with changes if the body names some, or approves the
        change of another editor exactly as it is."""
        team = self._scope(call.person, scope)
        changed = fields(call.body or {}, partial=True)
        if "text" in changed:
            self._judged(changed["text"], changed.get("data_class") or self._stored_class(
                call.person, team, "SELECT data_class FROM memory.suggestion "
                "WHERE id = %s AND team IS NOT DISTINCT FROM %s", suggestion))
        with self._work(call.person, team) as cur:
            operation, first = claim(cur, call)
            if first:
                return self._again(first)
            row = self._waiting(cur, team, suggestion)
            if row["source"] in ("member", "gathered"):
                values = {**row, **changed}
                self._consistent(values)
                return self._write(cur, call, operation, "shared_accept", team, values, None)
            if row["sub"] == call.person.sub:
                raise Problem(403, "forbidden", module_code="memory.second_person")
            if changed:
                raise Problem(422, "invalid", errors=[{"pointer": "", "code": "read_only"}])
            new = self._version(cur, team, row, row["entry_id"], (row["base_version"] or 0) + 1,
                                row["withdrawn"], row["sub"], call.person.sub)
            finish(cur, operation, str(new["entry_id"]))
            self._record(cur, call, "shared_approve", str(new["entry_id"]))
            return {"operation_id": operation, "pending": False, "id": str(new["entry_id"]),
                    "entry": None if row["withdrawn"] else _entry(new)}

    def reject(self, call: Call, scope: str, suggestion: str) -> dict[str, Any]:
        team = self._scope(call.person, scope)
        with self._work(call.person, team) as cur:
            operation, first = claim(cur, call)
            if not first:
                self._waiting(cur, team, suggestion)
                finish(cur, operation, suggestion, 1)
                self._record(cur, call, "shared_reject", suggestion)
        return {"operation_id": operation, "deleted": 1}

    def name_editors(self, call: Call, scope: str) -> dict[str, Any]:
        """Replaces the editors of a team; only in the Manager."""
        if call.person.azp != MANAGER_CLIENT:
            raise Problem(404, "unknown_operation")
        if self._scope(call.person, scope) is None:
            raise Problem(404, "unknown_group")
        subs = call.body.get("editors") if isinstance(call.body, dict) else None
        if not isinstance(subs, list) or set(call.body) != {"editors"} or len(subs) > 50 \
                or not all(isinstance(s, str) and _SUB_RE.fullmatch(s) for s in subs):
            raise _invalid(("/editors", "wrong_type"))
        with self._editors.person(call.person.sub, scopes=["*"]) as cur:
            operation, first = claim(cur, call)
            if not first:
                cur.execute("DELETE FROM memory.team_editor WHERE team = %s", (scope,))
                for sub in sorted(set(subs)):
                    cur.execute("INSERT INTO memory.team_editor (team, sub) VALUES (%s, %s)",
                                (scope, sub))
                finish(cur, operation)
                self._record(cur, call, "team_editors", None, {"count": len(set(subs))})
            cur.execute("SELECT sub FROM memory.team_editor WHERE team = %s ORDER BY sub",
                        (scope,))
            return {"operation_id": operation, "editors": [r["sub"] for r in cur.fetchall()]}

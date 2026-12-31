"""What papaia-memory does with a person's memory, without HTTP: the operations of the
personal-area contract (version 2), the context for one model request, and learning."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any

from papaia_memory.audit import audit_row
from papaia_memory.auth import MODULES, Person, Request
from papaia_memory.context import (
    DEFAULT_ROOM,
    Entry,
    choose,
    lines,
    render,
    render_company,
)
from papaia_memory.gather import Gather, closest
from papaia_memory.journal import Journal, note
from papaia_memory.judge import WAITING_SECONDS, Item, Judge, Unavailable
from papaia_memory.settings import Settings
from papaia_memory.store import Pool, Rejected
from papaia_memory.teams import Groups, Membership, Team
from papaia_memory.text import (
    acceptable,
    asks_to_forget,
    asks_to_keep,
    clean,
    own_words,
    said_plainly,
    without_others,
)

EVERYWHERE = "all"
MAX_TEXT = 500
LEARNING = ("off", "ask", "silent")
# So many characters of her entries a message is compared with, else only the closest ones.
MAX_COMPARED = 6000
NEAR = 40
SETTINGS = {"enabled": True, "learning": "ask", "modules_off": [], "contribute": True}
# What she said about the company and her teams, while it waits for other persons.
CONTRIBUTIONS = "contributions"
# More than this in one message is no single thing that ended.
MAX_ENDS = 3
GROUPS = {"memory": "active", "proposals": "proposed"}
_KEY_RE = re.compile(r'"?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"?')
SILENT_DAYS = 30
MAX_MESSAGE = 4000
# The chat writes the text of attached files into the message of the person, in front of
# what she typed. A file can contain anything, also the end of its own block, so nothing is
# learned from such a message.
FILE_MARK = "Attached document(s):"
_LIVE = "(valid_until IS NULL OR valid_until > now())"
# With its older versions, and with an open proposal that says it ended.
_WITH_HISTORY = ("WITH RECURSIVE line(id) AS (SELECT %s::uuid UNION SELECT e.id "
                 "FROM memory.entry e JOIN line l ON e.replaced_by = l.id "
                 "OR (e.ends AND e.replaces = l.id)) "
                 "DELETE FROM memory.entry WHERE id IN (SELECT id FROM line) "
                 "RETURNING 'entry:' || id AS name")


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
    # A keyed digest of the body: the body itself may be guessed from a plain one.
    digest: bytes = b""
    if_match: str | None = None
    key: str | None = None
    query: dict[str, str] = field(default_factory=dict)


def claim(cur: Any, call: Call) -> tuple[str, dict[str, Any] | None]:
    """Claims the Idempotency-Key. Returns the operation id and, for a repeat, what the
    first request did. A second request with the key waits here until the first ends."""
    match = _KEY_RE.fullmatch(call.key or "")
    if not match:
        raise Problem(400, "malformed_request")
    cur.execute("DELETE FROM memory.request WHERE created_at < now() - interval '24 hours'")
    operation = str(uuid.uuid4())
    cur.execute("INSERT INTO memory.request (sub, key, route, body_hash, operation_id) "
                "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING 1",
                (call.person.sub, match.group(1), call.route, call.digest, operation))
    if cur.fetchone():
        return operation, None
    cur.execute("SELECT * FROM memory.request WHERE key = %s", (match.group(1),))
    first = cur.fetchone()
    if first is None or first["route"] != call.route or bytes(first["body_hash"]) != call.digest:
        raise Problem(409, "conflict")
    return str(first["operation_id"]), first


def record(cur: Any, person: Person, correlation_id: str, now: float, action: str, effect: str,
           entry: str | None = None, *, catalog: str = "memory.me", data_class: str = "personal",
           detail: dict[str, Any] | None = None) -> None:
    """One audit row in the transaction of the change."""
    cur.execute("INSERT INTO memory.audit_outbox (row) VALUES (%s)", (json.dumps(audit_row(
        person, correlation_id, now, action, effect, entry, catalog=catalog,
        data_class=data_class, detail=detail)),))


def finish(cur: Any, operation: str, entry: str | None = None, deleted: int | None = None) -> None:
    cur.execute("UPDATE memory.request SET entry_id = %s, deleted = %s WHERE operation_id = %s",
                (entry, deleted, operation))


def unknown(key: str) -> str:
    """The pointer to a key nobody declared; a key of no usual form is not repeated."""
    return f"/{key}" if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key) else ""


def _time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _etag(row: dict[str, Any]) -> str:
    return f'"{row["id"]}-{row["version"]}"'


def _settings_etag(values: dict[str, Any]) -> str:
    text = json.dumps(values, sort_keys=True)
    return f'"s-{hashlib.sha256(text.encode()).hexdigest()[:32]}"'


def _item(row: dict[str, Any], replaced: dict[Any, str] | None = None) -> dict[str, Any]:
    kinds = {"manual": ("me", "person"), "said": ("conversation", "person"),
             "learned": ("conversation", "assistant")}
    kind, by = kinds[row["origin"]]
    source = {"kind": kind}
    if row["source_ref"] and kind == "conversation":
        source["ref"] = row["source_ref"]
    return {
        "id": str(row["id"]),
        "etag": _etag(row),
        # A proposal is told by its collection; the contract knows no state for it.
        "state": "active",
        "fields": {
            "text": row["text"],
            "kind": row["kind"],
            "scope": row["module"] or EVERYWHERE,
            "origin": {"source": source, "created_at": _time(row["created_at"]),
                       "created_by": by},
            **({"expires": row["valid_until"].astimezone(timezone.utc).strftime("%Y-%m-%d")}
               if row["valid_until"] else {}),
            # Saving a proposal as it is replaces the entry it names, or removes it (`ends`):
            # the field says which, so that a page can ask before something is deleted.
            **({"removes" if row["ends"] else "instead_of": replaced[row["replaces"]]}
               if replaced and row["replaces"] in replaced else {}),
        },
        "operations": ["update", "delete"],
    }


def _many(rows: list[dict[str, Any]]) -> str:
    text = ",".join(sorted(str(r["id"]) for r in rows))
    return f'"n-{hashlib.sha256(text.encode()).hexdigest()[:32]}"'


def _contribution(row: dict[str, Any]) -> dict[str, Any]:
    return {"id": str(row["id"]), "etag": f'"{row["id"]}-1"', "state": "active",
            "fields": {"text": row["text"],
                       "expires": row["valid_until"].astimezone(timezone.utc)
                       .strftime("%Y-%m-%d")},
            "operations": ["delete"]}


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
        if name in ("origin", "expires", "instead_of", "removes"):
            errors.append((f"/{name}", "read_only"))
        elif name not in ("text", "kind", "scope"):
            errors.append((unknown(name), "unknown_key"))
    if "text" not in body and not partial:
        errors.append(("/text", "required"))
    if "text" in body:
        if not isinstance(body["text"], str):
            errors.append(("/text", "wrong_type"))
        elif len(body["text"].strip()) > MAX_TEXT:
            errors.append(("/text", "too_long"))
        elif not body["text"].strip():
            errors.append(("/text", "required"))
        elif not acceptable(clean(body["text"])):
            errors.append(("/text", "pattern_mismatch"))
    if "kind" in body and body["kind"] not in ("rule", "fact"):
        errors.append(("/kind", "not_an_option"))
    if "scope" in body and body["scope"] not in (EVERYWHERE, *MODULES):
        errors.append(("/scope", "not_an_option"))
    if errors:
        raise _invalid(*errors)
    out: dict[str, Any] = {}
    if "text" in body:
        out["text"] = clean(body["text"])
    if "kind" in body:
        out["kind"] = body["kind"]
    if "scope" in body:
        out["module"] = None if body["scope"] == EVERYWHERE else body["scope"]
    return out


def _batches(rows: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """The rows in their order, in groups a small model can read at once (MAX_COMPARED)."""
    groups: list[list[dict[str, Any]]] = []
    size = MAX_COMPARED
    for row in rows:
        if size + len(row["text"]) > MAX_COMPARED:
            groups.append([])
            size = 0
        groups[-1].append(row)
        size += len(row["text"])
    return groups


class Memory:
    def __init__(self, pool: Pool, settings: Callable[[], Settings], groups: Groups,
                 membership: Membership, judge: Judge, gather: Gather,
                 journal: Journal | None = None) -> None:
        self._pool, self._settings_now, self._groups = pool, settings, groups
        self._gather = gather
        self._membership, self._judge, self._journal = membership, judge, journal

    # ── The context of one model request ──────────────────────────────────

    def teams_of_request(self, request: Request) -> list[Team]:
        return self._belongs(request) if self._settings_now().teams else []

    def _belongs(self, request: Request) -> list[Team]:
        """Her teams for what she reads: what cannot be told is no membership."""
        if request.module == "work":  # its token is made for this service and names the groups
            return [] if request.expired else self._groups.of(request.person.groups)
        return self._groups.of(self._membership.paths(
            request.person.sub, request.digest, request.token, expired=request.expired))

    def gather_teams(self, request: Request, message: str) -> list[Team] | None:
        """Her teams, asked before the models are: a token may run out while they answer. None
        when nothing of the message is to be taken up, or her teams cannot be told for certain:
        with none she would count as somebody who shares no team with the others."""
        if not self.may_learn(message) or not self._gather.wanted(own_words(message)):
            return None
        if request.module == "work":
            paths = None if request.expired else request.person.groups
        else:
            paths = self._membership.known_paths(
                request.person.sub, request.digest, request.token, expired=request.expired)
        return None if paths is None else self._groups.known_of(paths)

    def my_teams(self, person: Person) -> list[Team]:
        return self._groups.of(person.groups) if self._settings_now().teams else []

    def _entries(self, cur: Any, module: str, teams: list[Team]
                 ) -> tuple[list[Entry], bool, bool]:
        """Everything that counts for the person in the module, whether her own memory is on
        there, and whether it learns there."""
        now, found = self._settings_now(), []
        names = {team.id: team for team in teams}
        cur.execute("SELECT team, text, kind, binding, data_class FROM memory.shared_entry "
                    "WHERE NOT withdrawn ORDER BY created_at, entry_id")
        for r in cur.fetchall():
            if r["team"] is None and now.company:
                found.append(Entry(r["text"], r["kind"], "company", r["data_class"], r["binding"]))
            elif r["team"] in names:
                team = names[r["team"]]
                found.append(Entry(r["text"], r["kind"], "team", r["data_class"], r["binding"],
                                   team.name, team.depth))
        settings = self._settings(cur)
        own = bool(now.personal and settings["enabled"] and module not in settings["modules_off"])
        if own:
            found += self._own(cur, module)
        return found, own, own and now.learning and settings["learning"] != "off"

    @staticmethod
    def _own(cur: Any, module: str) -> list[Entry]:
        """Her own entries that count in the module."""
        cur.execute(f"SELECT text, kind, module FROM memory.entry WHERE state = 'active' "
                    f"AND {_LIVE} AND (module IS NULL OR module = %s) "
                    "ORDER BY created_at, id", (module,))
        return [Entry(r["text"], r["kind"], "module" if r["module"] else "person")
                for r in cur.fetchall()]

    def context(self, request: Request, route_class: Any,
                room: int = DEFAULT_ROOM) -> dict[str, str]:
        """The block for one request, and what a switch holds back of her own entries, so that
        the gateway finds it in earlier answers."""
        teams = self.teams_of_request(request)
        with self._pool.person(request.person.sub, teams=[t.id for t in teams]) as cur:
            entries, own, learns = self._entries(cur, request.module, teams)
            held = [] if own else self._own(cur, request.module)
        return {"block": render(entries, route_class, remember=own, learns=learns, room=room),
                "withheld": lines(held)}

    def company(self, module: str, route_class: Any, room: int = DEFAULT_ROOM) -> str:
        """The entries of the company for a request of a module without a person."""
        now = self._settings_now()
        if not (now.company and now.modules) or module in now.modules_off:
            return ""
        with self._pool.company() as cur:
            cur.execute("SELECT text, kind, binding, data_class FROM memory.shared_entry "
                        "WHERE team IS NULL AND NOT withdrawn ORDER BY created_at, entry_id")
            entries = [Entry(r["text"], r["kind"], "company", r["data_class"], r["binding"])
                       for r in cur.fetchall()]
        return render_company(entries, route_class, room)

    def preview(self, call: Call) -> dict[str, Any]:
        """What the model knows: the same selection the gateway receives."""
        module, route_class = call.query.get("module"), call.query.get("class", "personal")
        if module not in MODULES:
            raise _invalid(("/module", "not_an_option"))
        teams = self.my_teams(call.person)
        with self._pool.person(call.person.sub, teams=[t.id for t in teams]) as cur:
            entries, _, _ = self._entries(cur, module, teams)
        chosen, left_out = choose(entries, route_class)

        def shown(entry: Entry) -> dict[str, Any]:
            return {"text": entry.text, "kind": entry.kind, "level": entry.level,
                    "binding": entry.binding, "team": entry.team or None}

        return {"entries": [shown(e) for e in chosen], "left_out": [shown(e) for e in left_out]}

    # ── Learning ──────────────────────────────────────────────────────────

    def may_learn(self, message: Any) -> bool:
        now = self._settings_now()
        return (now.personal and now.learning and isinstance(message, str)
                and len(message) <= MAX_MESSAGE and FILE_MARK not in message
                and _storable(message) and len(own_words(message)) >= 8)

    def learn(self, request: Request, message: str, source: str | None, correlation_id: str,
              now: float, handed_in: float | None = None) -> dict[str, int]:
        """Takes up what a message of the person says about herself. Returns counts only.
        `handed_in`: when the message came; what she erased since then stays erased."""
        counts = {"kept": 0, "proposed": 0, "removed": 0, "refused": 0}
        if not self.may_learn(message):
            return counts
        sub, module, message = request.person.sub, request.module, own_words(message)
        since = datetime.fromtimestamp(now if handed_in is None else handed_in, timezone.utc)
        with self._pool.person(sub) as cur:
            cur.execute("DELETE FROM memory.entry WHERE valid_until < now()")
            if self._learns(cur, module, since) is None:
                return counts
            cur.execute("SELECT id, text, state, replaces FROM memory.entry "
                        "WHERE state IN ('active', 'proposed') ORDER BY created_at, id")
            known = cur.fetchall()
        if sum(len(row["text"]) for row in known) > MAX_COMPARED:
            # A small model cannot read them all: those closest to the message by their words.
            near = closest(message, [row["text"] for row in known], limit=NEAR)
            known = [known[i] for i in near]
        # The models are asked outside of any transaction.
        texts = [row["text"] for row in known]
        items = self._judge.extract(message, texts)
        asked, forget = asks_to_keep(message), asks_to_forget(message)
        # A new value replaces an entry; unless she asked to forget it, that is all it needs.
        changed = set() if forget else {item.replaces for item in items}
        hers, plainly = without_others(message), said_plainly(message)
        ends = [end for end in (self._judge.ended(hers, texts) if hers else [])
                if end.entry not in changed]
        # Asked on its own: next to the entries a model takes a colleague for the person.
        hold = {words: forget or self._judge.about_her(hers, words)
                for words in {end.words for end in ends}}
        ends = [end for end in ends if hold[end.words]]
        if len(ends) > MAX_ENDS:
            ends = []  # "forget everything" is done in Mein Bereich
        gone = {end.entry for end in ends} if forget else set()
        for end in ends:
            entry, text = known[end.entry - 1], clean(end.text)
            if not forget and not (acceptable(text) and self._judge.category(text) == "ok"):
                text = entry["text"]  # the sentence of the model says more than it should
            try:
                done = self._end_entry(sub, module, since, entry, text, forget,
                                       plainly, source, request.person, correlation_id, now)
            except Rejected:  # too many proposals wait already; the rest is still taken up
                counts["refused"] += 1
                continue
            if done:
                counts[done] += 1
        made: set[str] = set()
        for item in items:
            explicit = item.explicit and asked
            old = known[item.replaces - 1] if item.replaces and item.replaces not in gone \
                else None
            item = replace(item, text=clean(item.text))
            if not acceptable(item.text) or self._judge.category(item.text) != "ok":
                counts["refused"] += 1
                continue
            try:
                with self._pool.person(sub) as cur:
                    # Asked again: the models took their time, and an erasure counts first.
                    mode = self._learns(cur, module, since)
                    if mode is None:
                        return counts
                    # What a request to forget brings along is only proposed.
                    done = self._take_up(cur, sub, item, old, explicit,
                                         "ask" if forget else mode, source)
                    if done:
                        counts[done[0]] += 1
                        record(cur, request.person, correlation_id, now, done[1],
                               "write", done[2])
                        made.add(done[2])
            except Rejected:
                counts["refused"] += 1
        if forget:
            try:
                self._ask_about_rest(request, since, message, made, source, correlation_id,
                                     now, counts)
            except Unavailable:
                counts["unchecked"] = 1  # what is left stays in Mein Bereich, as before
        return counts

    def _ask_about_rest(self, request: Request, since: datetime, message: str, made: set[str],
                        source: str | None, correlation_id: str, now: float,
                        counts: dict[str, int]) -> None:
        """After a request to forget: a second look at all her entries and open suggestions for
        the same matter. A suggestion it finds is dropped, as it is no memory yet. An entry it
        finds is not deleted; she is asked in Mein Bereich, one proposal per entry. `made`: the
        entries this message brought itself."""
        sub = request.person.sub
        with self._pool.person(sub) as cur:
            if self._learns(cur, request.module, since) is None:
                return
            # Suggestions first: what is dropped there makes room for the questions.
            cur.execute("SELECT id, text FROM memory.entry e "
                        "WHERE state IN ('active', 'proposed') AND NOT ends "
                        f"AND {_LIVE} AND NOT EXISTS (SELECT 1 FROM memory.entry p "
                        "WHERE p.replaces = e.id AND p.ends) "
                        "ORDER BY state <> 'proposed', created_at, id")
            left = [row for row in cur.fetchall() if str(row["id"]) not in made]
        for batch in _batches(left):
            for number in self._judge.same_matter(message, [row["text"] for row in batch]):
                entry = batch[number - 1]
                try:
                    with self._pool.person(sub) as cur:
                        if self._learns(cur, request.module, since) is None:
                            return
                        cur.execute("SELECT * FROM memory.entry WHERE id = %s "
                                    "AND state <> 'replaced' AND NOT ends FOR UPDATE",
                                    (entry["id"],))
                        old = cur.fetchone()
                        if old is None or old["text"] != entry["text"]:
                            continue  # changed while the model was thinking
                        if old["state"] == "proposed":
                            self._drop(cur, sub, old, "person_forgot", request.person,
                                       correlation_id, now)
                            counts["removed"] += 1
                            continue
                        new = self._propose_end(cur, sub, old, old["text"], source)
                        if new:
                            record(cur, request.person, correlation_id, now, "propose", "write",
                                   new)
                            counts["proposed"] += 1
                except Rejected:  # too many proposals wait already
                    counts["refused"] += 1
                    return

    @staticmethod
    def _propose_end(cur: Any, sub: str, old: dict[str, Any], text: str,
                     source: str | None) -> str | None:
        """A proposal to drop the entry, unless one is open; its id. It ends when the entry does:
        it holds the entry's words, which must not stay longer than the entry."""
        cur.execute("SELECT 1 FROM memory.entry WHERE replaces = %s AND ends", (old["id"],))
        if cur.fetchone():
            return None
        cur.execute("INSERT INTO memory.entry (sub, kind, text, origin, source_ref, state, "
                    "replaces, ends, valid_until) "
                    "VALUES (%s, %s, %s, 'learned', %s, 'proposed', %s, true, %s) RETURNING id",
                    (sub, old["kind"], text, source, old["id"], old["valid_until"]))
        return str(cur.fetchone()["id"])

    def _drop(self, cur: Any, sub: str, old: dict[str, Any], reason: str, person: Person,
              correlation_id: str, now: float) -> None:
        """Deletes the entry with its history, for good also after a restore."""
        cur.execute(_WITH_HISTORY, (old["id"],))
        note(cur, self._journal, sub, [r["name"] for r in cur.fetchall()], reason)
        record(cur, person, correlation_id, now, "forget", "delete", str(old["id"]))

    def _end_entry(self, sub: str, module: str, since: datetime, entry: dict[str, Any],
                   text: str, forget: bool, plainly: bool, source: str | None, person: Person,
                   correlation_id: str, now: float) -> str | None:
        """An entry that no longer holds: gone with its history when she asked to forget it,
        or when nobody but the assistant ever stood for it and she said so plainly; else a
        proposal to drop it."""
        with self._pool.person(sub) as cur:
            mode = self._learns(cur, module, since)
            cur.execute("SELECT * FROM memory.entry WHERE id = %s FOR UPDATE", (entry["id"],))
            old = cur.fetchone()
            if mode is None or old is None or old["state"] == "replaced" \
                    or old["text"] != entry["text"]:
                return None  # changed while the model was thinking
            own = old["origin"] != "learned" or old["confirmed"]
            if old["state"] == "proposed" and not forget and not plainly:
                return None
            if forget or old["state"] == "proposed" or (mode == "silent" and plainly and not own):
                self._drop(cur, sub, old, "person_forgot" if forget else "ended", person,
                           correlation_id, now)
                return "removed"
            new = self._propose_end(cur, sub, old, text, source)
            if new is None:
                return None
            record(cur, person, correlation_id, now, "propose", "write", new)
            return "proposed"

    def gather(self, request: Request, message: str, handed_in: float,
               teams: list[Team] | None) -> None:
        """Takes up what the message says about the company or a team of the person. Says
        nothing about it: a count in the log would lead from a new entry to who spoke."""
        if teams is None:
            return
        own = own_words(message)
        sub, since = request.person.sub, datetime.fromtimestamp(handed_in, timezone.utc)

        def allowed(cur: Any) -> bool:
            return self._learns(cur, request.module, since) is not None \
                and bool(self._settings(cur)["contribute"])

        self._gather.take_up(sub, [t.id for t in teams], own, allowed)

    def _learns(self, cur: Any, module: str, since: datetime) -> str | None:
        """How the person lets it learn now, or None. Holds back an erasure until the end of
        the transaction, and sees one that ended before."""
        cur.execute("SELECT memory.erased_since(%s) AS erased", (since,))
        erased = cur.fetchone()["erased"]
        settings, now = self._settings(cur), self._settings_now()
        if erased or not (now.personal and now.learning and settings["enabled"]) \
                or settings["learning"] == "off" or module in settings["modules_off"]:
            return None
        return str(settings["learning"])

    def _take_up(self, cur: Any, sub: str, item: Item, old: dict[str, Any] | None,
                 explicit: bool, mode: str, source: str | None) -> tuple[str, str, str] | None:
        """(count, audit action, entry id), or None when nothing was left to do."""
        if old is not None:
            cur.execute("SELECT * FROM memory.entry WHERE id = %s FOR UPDATE", (old["id"],))
            old = cur.fetchone()
            if old is None or old["state"] == "replaced":
                return None  # changed while the model was thinking
        replaces = None
        if old is not None:
            if old["state"] == "proposed":
                # A newer proposal takes the place of an open one.
                replaces = old["replaces"]
                cur.execute("DELETE FROM memory.entry WHERE id = %s", (old["id"],))
            else:
                replaces = old["id"]
        direct = explicit or mode == "silent"
        # An entry the person wrote or confirmed is never replaced without her.
        if direct and not explicit and old is not None and old["state"] == "active" \
                and (old["origin"] != "learned" or old["confirmed"]):
            direct = False
        if direct and replaces:  # first, so that a full memory can still change
            cur.execute("UPDATE memory.entry SET state = 'replaced' WHERE id = %s "
                        "AND state = 'active'", (replaces,))
        cur.execute(
            "INSERT INTO memory.entry (sub, kind, text, origin, source_ref, state, replaces, "
            "valid_until) VALUES (%s, %s, %s, %s, %s, %s, %s, CASE WHEN %s THEN now() + "
            "make_interval(days => %s) END) RETURNING id",
            (sub, item.kind, item.text, "said" if explicit else "learned", source,
             "active" if direct else "proposed", None if direct else replaces,
             direct and not explicit, SILENT_DAYS))
        new = str(cur.fetchone()["id"])
        if direct and replaces:
            cur.execute("UPDATE memory.entry SET replaced_by = %s WHERE id = %s "
                        "AND state = 'replaced'", (new, replaces))
        return ("kept" if direct else "proposed"), ("remember" if direct else "propose"), new

    # ── Reading ───────────────────────────────────────────────────────────

    def _settings(self, cur: Any) -> dict[str, Any]:
        cur.execute("SELECT enabled, learning, modules_off, contribute "
                    "FROM memory.person_setting")
        found = dict(cur.fetchone() or {**SETTINGS, "contribute": None})
        if found["contribute"] is None:  # she did not choose
            found["contribute"] = self._settings_now().gather_consent == "opt_out"
        return found

    @staticmethod
    def _contributions(cur: Any) -> list[dict[str, Any]]:
        cur.execute("SELECT id, kind, text, created_at, valid_until FROM memory.observation "
                    "WHERE valid_until > now() ORDER BY created_at DESC, id")
        return cur.fetchall()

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
            mine = self._contributions(cur)
            groups[CONTRIBUTIONS] = {"etag": _many(mine), "count": len(mine)}
        return {"contract": 2, "module": "papaia-memory", "groups": groups}

    def items(self, call: Call, group: str) -> dict[str, Any]:
        state = "" if group == CONTRIBUTIONS else self._state(group)
        try:
            limit = int(call.query.get("limit", "20"))
            offset = int(call.query.get("page_token", "0"))
        except ValueError:
            raise Problem(400, "malformed_request") from None
        text = call.query.get("q", "")
        if not 1 <= limit <= 100 or not 0 <= offset <= 1000 or len(text) > 64 \
                or not _storable(text):
            raise Problem(400, "malformed_request")
        if not state:
            with self._pool.person(call.person.sub) as cur:
                mine = self._contributions(cur)
            found = [_contribution(r) for r in mine if text.lower() in r["text"].lower()]
            return {"etag": _many(mine), "items": found[offset:offset + limit],
                    "next_page_token": str(offset + limit) if len(found) > offset + limit
                    else None}
        with self._pool.person(call.person.sub) as cur:
            etag, _ = self._collection(cur, state)
            cur.execute(f"SELECT * FROM memory.entry WHERE state = %s AND {_LIVE} "
                        "AND strpos(lower(text), lower(%s)) > 0 "
                        "ORDER BY created_at DESC, id LIMIT %s OFFSET %s",
                        (state, text, limit + 1, offset))
            rows = cur.fetchall()
            cur.execute("SELECT id, text FROM memory.entry WHERE id = ANY(%s)",
                        ([r["replaces"] for r in rows if r["replaces"]],))
            replaced = {r["id"]: r["text"] for r in cur.fetchall()}
        following = str(offset + limit) if len(rows) > limit else None
        return {"etag": etag, "items": [_item(r, replaced) for r in rows[:limit]],
                "next_page_token": following}

    # ── Writing ───────────────────────────────────────────────────────────

    @staticmethod
    def _state(group: str) -> str:
        if group not in GROUPS:
            raise Problem(404, "unknown_group")
        return GROUPS[group]

    def _writable(self) -> None:
        if not self._settings_now().personal:
            raise Problem(403, "forbidden")

    def _own_words(self, text: str) -> None:
        """What a person writes about herself by hand is judged too. Without a model it is
        kept: she alone sees it, and she wants it."""
        try:
            found = self._judge.category(text, WAITING_SECONDS)
        except Unavailable:
            return
        if found != "ok":
            raise Problem(422, "invalid", module_code=f"memory.topic.{found}",
                          errors=[{"pointer": "/text", "code": "not_allowed"}])

    @staticmethod
    def _fresh(call: Call) -> None:
        if not call.person.fresh(call.now):
            raise Problem(403, "step_up_required", max_age=300)

    @staticmethod
    def _end(cur: Any, call: Call, operation: str, action: str, effect: str,
             entry: str | None = None, deleted: int | None = None) -> None:
        finish(cur, operation, entry, deleted)
        record(cur, call.person, call.correlation_id, call.now, action, effect, entry,
               detail=None if deleted is None else {"count": deleted})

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
        self._own_words(values["text"])
        with self._pool.person(call.person.sub) as cur:
            operation, first = claim(cur, call)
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
        if "text" in values:
            self._own_words(values["text"])
        with self._pool.person(call.person.sub) as cur:
            operation, first = claim(cur, call)
            if first:
                return self._repeat(cur, first)
            old = self._one(cur, entry, state)
            self._match(call, _etag(old))
            new = {**old, **values}
            if old["ends"] and new["text"] == old["text"]:
                shown = _item(old)
                for gone in (old["replaces"], entry):
                    if gone:
                        cur.execute(_WITH_HISTORY, (gone,))
                        self._note(cur, call)
                self._end(cur, call, operation, "confirm", "delete", entry)
                return {"operation_id": operation, "item": shown}
            if state != "proposed" and new["text"] != old["text"]:
                # What was to end is the sentence she has just replaced.
                cur.execute("DELETE FROM memory.entry WHERE replaces = %s AND ends "
                            "RETURNING 'entry:' || id AS name", (entry,))
                self._note(cur, call)
            if state == "proposed" and old["replaces"]:
                cur.execute("UPDATE memory.entry SET state = 'replaced', replaced_by = %s "
                            "WHERE id = %s AND state = 'active'", (entry, old["replaces"]))
            cur.execute("UPDATE memory.entry SET text = %s, kind = %s, module = %s, "
                        "state = 'active', replaces = NULL, ends = false, confirmed = true, "
                        "valid_until = NULL "
                        "WHERE id = %s RETURNING *",
                        (new["text"], new["kind"], new["module"], entry))
            row = cur.fetchone()
            action = "confirm" if state == "proposed" else "update"
            self._end(cur, call, operation, action, "write", entry)
            return {"operation_id": operation, "item": _item(row)}

    def delete(self, call: Call, group: str, entry: str) -> dict[str, Any]:
        state = "" if group == CONTRIBUTIONS else self._state(group)
        with self._pool.person(call.person.sub) as cur:
            operation, first = claim(cur, call)
            if not first and not state:
                cur.execute("SELECT memory.hold_person()")
                self._match(call, f'"{entry}-1"')
                cur.execute("DELETE FROM memory.observation WHERE id = %s", (entry,))
                if not cur.rowcount:
                    raise Problem(404, "unknown_item")
                note(cur, self._journal, call.person.sub, [f"contribution:{entry}"],
                     "person_deleted")
                self._end(cur, call, operation, "contribution_delete", "delete", None, 1)
            elif not first:
                self._match(call, _etag(self._one(cur, entry, state)))
                # With its history: what the person deletes leaves no older version behind.
                cur.execute(_WITH_HISTORY, (entry,))
                self._note(cur, call)
                self._end(cur, call, operation, "delete", "delete", entry, 1)
            return {"operation_id": operation, "receipt_id": operation, "deleted": 1}

    def _note(self, cur: Any, call: Call) -> None:
        """The rows the last statement deleted, for the erasure journal."""
        note(cur, self._journal, call.person.sub, [r["name"] for r in cur.fetchall()],
             "person_deleted")

    def delete_all(self, call: Call, group: str) -> dict[str, Any]:
        state = "" if group == CONTRIBUTIONS else self._state(group)
        self._fresh(call)
        with self._pool.person(call.person.sub) as cur:
            operation, first = claim(cur, call)
            count = first["deleted"] if first else 0
            if not first and not state:
                self._match(call, _many(self._contributions(cur)))
                # What still waits to be learned from an earlier message is dropped as well.
                cur.execute("SELECT memory.note_erasure()")
                cur.execute("DELETE FROM memory.observation")
                count = cur.rowcount
                note(cur, self._journal, call.person.sub, [CONTRIBUTIONS], "person_deleted")
                self._end(cur, call, operation, "contribution_delete", "delete", None, count)
            elif not first:
                self._match(call, self._collection(cur, state)[0])
                cur.execute("SELECT memory.note_erasure()")
                states = ["active", "replaced"] if state == "active" else [state]
                cur.execute("DELETE FROM memory.entry WHERE state = ANY(%s) OR (ends AND %s) "
                            "RETURNING 'entry:' || id AS name", (states, state == "active"))
                count = cur.rowcount
                self._note(cur, call)
                self._end(cur, call, operation, "delete_all", "delete", None, count)
            return {"operation_id": operation, "receipt_id": operation, "deleted": count}

    def replace_settings(self, call: Call, group: str) -> dict[str, Any]:
        if group in GROUPS or group == CONTRIBUTIONS:
            raise Problem(405, "not_allowed_now")
        if group != "learning":
            raise Problem(404, "unknown_group")
        values = call.body
        if not isinstance(values, dict):
            raise Problem(400, "malformed_request")
        errors = [(f"/{k}", "required") for k in SETTINGS if k not in values]
        errors += [(unknown(k), "unknown_key") for k in values if k not in SETTINGS]
        if "enabled" in values and not isinstance(values["enabled"], bool):
            errors.append(("/enabled", "wrong_type"))
        if "contribute" in values and not isinstance(values["contribute"], bool):
            errors.append(("/contribute", "wrong_type"))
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
            operation, first = claim(cur, call)
            if not first:
                cur.execute("SELECT memory.hold_person()")
                before = self._settings(cur)
                self._match(call, _settings_etag(before))
                # A no she saw and saved stays a no, also when the installation changes its
                # default; a yes is hers only when she set it herself.
                chosen = True if values["contribute"] and not before["contribute"] else (
                    None if values["contribute"] else False)
                cur.execute(
                    "INSERT INTO memory.person_setting (sub, enabled, learning, modules_off, "
                    "contribute) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (sub) DO UPDATE "
                    "SET enabled = excluded.enabled, learning = excluded.learning, "
                    "modules_off = excluded.modules_off, contribute = "
                    "coalesce(excluded.contribute, person_setting.contribute), "
                    "changed_at = clock_timestamp()",
                    (call.person.sub, values["enabled"], values["learning"],
                     values["modules_off"], chosen))
                if not (values["contribute"] and values["enabled"]
                        and values["learning"] != "off"):
                    # What she said so far goes with it, before anybody saw it.
                    cur.execute("DELETE FROM memory.observation")
                    if cur.rowcount:
                        note(cur, self._journal, call.person.sub, [CONTRIBUTIONS],
                             "person_stepped_out")
                self._end(cur, call, operation, "settings", "write")
            now = self._settings(cur)
            return {"etag": _settings_etag(now), "values": now, "operation_id": operation}

    # ── Data of the person ────────────────────────────────────────────────

    def summary(self, call: Call) -> dict[str, Any]:
        with self._pool.person(call.person.sub) as cur:
            cur.execute("SELECT (SELECT count(*) FROM memory.entry) + "
                        "(SELECT count(*) FROM memory.observation) AS n")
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
            cur.execute("SELECT team, kind, text, created_at FROM memory.suggestion "
                        "ORDER BY created_at")
            handed_in = [{**r, "created_at": _time(r["created_at"])} for r in cur.fetchall()]
            cur.execute("SELECT memory.my_part() AS part")
            part = cur.fetchone()["part"]
        return {"format": "papaia.memory-export/1", "entries": entries, "settings": settings,
                "suggestions": handed_in, **part}

    def erase(self, call: Call) -> dict[str, Any]:
        self._fresh(call)
        with self._pool.person(call.person.sub) as cur:
            operation, first = claim(cur, call)
            count = first["deleted"] if first else 0
            if not first:
                # Her switches stay: what she switched off must not come back on by this.
                cur.execute("SELECT memory.note_erasure()")
                cur.execute("DELETE FROM memory.entry")
                count = cur.rowcount
                cur.execute("DELETE FROM memory.suggestion")
                cur.execute("DELETE FROM memory.observation")
                cur.execute("DELETE FROM memory.request WHERE operation_id <> %s", (operation,))
                note(cur, self._journal, call.person.sub, ["memory"], "person_erased",
                     "erase_subject")
                self._end(cur, call, operation, "erase", "delete", None, count)
        return {"receipt_id": operation, "operation_id": operation, "mode": "self",
                "state": "done", "deleted": count}


__all__ = ["Call", "Memory", "Problem", "Rejected", "claim", "finish", "record", "unknown"]

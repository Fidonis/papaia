"""Knowledge of the company and of teams that comes about by itself (docs/memory.md).

What a person says about the organisation waits as a candidate, unseen by anybody, until
enough different persons said the same. Once a night the model then writes one sentence that
holds only what all of them said, and it goes to the editors, or counts where the installation
wants that. Who said it is forgotten in the same step. All that is due is handed on in one run:
neither the list of a person nor the calls of the model tell who spoke last.

It reads the message the gateway hands in for learning anyway, and only while the person
lets it learn there. No conversation is stored for it.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import date, datetime, timezone
from typing import Any

from papaia_memory.audit import audit_row
from papaia_memory.judge import SHARED_CLASS, Judge, Unreadable
from papaia_memory.settings import Settings
from papaia_memory.store import Pool, Rejected
from papaia_memory.text import acceptable, clean, contains, marks, tells_to_know

NIGHT = 2  # the hour (UTC) from which the run of the day may start
# So many words a statement about the organisation takes at least.
MIN_WORDS = 4
_WORD_RE = re.compile(r"\w{4,}")
# How much the model compares a statement with, of the entries and of the candidates: the
# closest by their words.
MAX_KNOWN = 30
PER_SPEAKER = 5
# With one odd statement among them there is no common sentence; up to so many statements
# are tried again without one of them.
MAX_TRIED = 8


def says_something(own: str) -> bool:
    """A message that tells the platform what to know is no mention. Else nothing but the length
    tells without a model: "gate 3 only, please" says as much about
    the organisation as "we use gate 3"."""
    return len(own.split()) >= MIN_WORDS and not tells_to_know(own)


def closest(text: str, lines: list[str], speakers: list[int | None] | None = None,
            limit: int = MAX_KNOWN) -> list[int]:
    """The places of the lines that share the most beginnings of words with the text, in
    their old order. No speaker has more than PER_SPEAKER of them: nobody fills the list."""
    def stems(line: str) -> set[str]:
        return {w[:6] for w in _WORD_RE.findall(line.lower())}

    mine, chosen, taken = stems(text), [], Counter[int]()
    for i in sorted(range(len(lines)), key=lambda i: (-len(mine & stems(lines[i])), i)):
        speaker = speakers[i] if speakers else None
        if speaker is not None:
            if taken[speaker] >= PER_SPEAKER:
                continue
            taken[speaker] += 1
        chosen.append(i)
        if len(chosen) == limit:
            break
    return sorted(chosen)


def modes(now: Settings) -> dict[str, str]:
    """`off`, `review` or `auto` per level. A change that needs a second person elsewhere is
    never made without any person here."""
    if not now.learning:
        return {"company": "off", "team": "off"}
    found = {"company": now.gather_company if now.company else "off",
             "team": now.gather_teams if now.teams else "off"}
    return {k: "review" if v == "auto" and now.four_eyes else v for k, v in found.items()}


class Gather:
    def __init__(self, people: Pool, gatherers: Pool, settings: Callable[[], Settings],
                 judge: Judge, key: bytes) -> None:
        self._people, self._gatherers = people, gatherers
        self._settings, self._judge, self._key = settings, judge, key

    def wanted(self, own: str) -> bool:
        return says_something(own) and any(m != "off" for m in modes(self._settings()).values())

    def take_up(self, sub: str, belongs: list[str], own: str,
                allowed: Callable[[Any], bool]) -> None:
        """`belongs`: her teams, the outermost first, also where teams have no memory: what
        only one team says is not the company's. `allowed` asks inside a transaction of the
        person whether she still lets it; her answer counts until that transaction ends."""
        teams = belongs if self._settings().teams else []
        if not self.wanted(own):
            return
        with self._people.person(sub, teams=teams) as cur:
            if not allowed(cur):
                return
        # The models are asked outside of any transaction.
        for said in self._judge.about_us(own):
            mode, text = modes(self._settings())[said.level], clean(said.text)
            if mode == "off" or said.person or said.risky or said.heard \
                    or not acceptable(text) or len(text) > 500 \
                    or (said.level == "team" and not teams) \
                    or self._judge.category(text) != "ok":
                continue
            known = self._known(sub, teams, text)
            relation, place = self._compare(text, known)
            other = known[place][1] if place is not None else None
            if relation == "same" and other is None:
                continue  # an entry she can read
            met = other["id"] if other else None
            try:
                with self._people.person(sub, teams=teams) as cur:
                    if not allowed(cur):
                        return
                    cur.execute("SELECT memory.gather_note(%s, %s, %s, %s, %s, %s, %s::text[], "
                                "%s, %s, %s)",
                                (met if relation == "same" else None,
                                 met if relation == "contradicts" else None, said.level,
                                 said.kind, text, relation == "contradicts", belongs,
                                 marks(own, self._key, 1), marks(own, self._key, 4),
                                 marks(own, self._key, 10)))
            except Rejected:
                continue

    def _compare(self, text: str, known: list[tuple[str, dict[str, Any] | None]]
                 ) -> tuple[str, int | None]:
        """The model's comparison. Among many lines a small model misses a statement that only
        adds a clause to a waiting one, so such a pair is put to it once more, alone. The model
        still decides, and at night the shared sentence holds only what all of them said."""
        relation, place = self._judge.compare(text, [line for line, _ in known])
        if relation != "new" or len(known) < 2:
            return relation, place
        for place, (line, row) in enumerate(known):
            if row is not None and not row["handed_on"] and contains(text, line, MIN_WORDS):
                if self._judge.compare(text, [line])[0] == "same":
                    return "same", place
                break
        return "new", None

    def _known(self, sub: str, teams: list[str],
               text: str) -> list[tuple[str, dict[str, Any] | None]]:
        """The entries she reads, and the candidates, each with its row."""
        with self._people.person(sub, teams=teams) as cur:
            cur.execute("SELECT text FROM memory.shared_entry WHERE NOT withdrawn "
                        "ORDER BY created_at, entry_id")
            entries = [str(r["text"]) for r in cur.fetchall()]
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT * FROM memory.gather_open(%s)", (teams,))
            rows = cur.fetchall()
        near = closest(text, [r["text"] for r in rows], [r["speaker"] for r in rows])
        return [*((entries[i], None) for i in closest(text, entries)),
                *((rows[i]["text"], rows[i]) for i in near)]

    def _common(self, said: list[dict[str, str]], need: int) -> tuple[str, list[str], bool]:
        """The sentence, the ids of the statements it was written from, and whether a person has
        to look at it in any case. One odd statement
        does not hold up the others when enough of them are left."""
        tries = [said]
        if need < len(said) <= MAX_TRIED:
            tries += [[s for s in said if s is not odd] for odd in said]
        for some in tries:
            found, careful = self._judge.common([s["text"] for s in some])
            text = clean(found)
            if text and acceptable(text) and len(text) <= 500 \
                    and self._judge.category(text, data_class=SHARED_CLASS) == "ok":
                return text, [s["id"] for s in some], careful
        return "", [], True

    def night(self, day: date) -> bool:
        """The run of this day: whether there was one. A model that does not answer leaves it
        undone, and the next round tries again, with what was said before the night."""
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT memory.gather_due(%s) AS due", (day,))
            if not cur.fetchone()["due"]:
                return False
        self.hand_on(datetime(day.year, day.month, day.day, NIGHT, tzinfo=timezone.utc))
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT memory.gather_done(%s)", (day,))
        return True

    def hand_on(self, before: datetime | None = None) -> None:
        """Hands on everything enough persons said. `before`: whoever spoke since then waits
        for the next run, so that nothing follows on the last one who spoke."""
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT memory.gather_waiting() AS id")
            waiting = [r["id"] for r in cur.fetchall()]
        for candidate in waiting:
            try:
                self._hand_on(candidate, before)
            except Unreadable:
                continue  # what the model cannot do for this one holds up no other

    def _hand_on(self, candidate: Any, before: datetime | None) -> None:
        settings = self._settings()
        on = modes(settings)
        rules = (settings.gather_min_company if on["company"] != "off" else None,
                 settings.gather_min_team if on["team"] != "off" else None,
                 settings.gather_consent == "opt_out")
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT memory.gather_ready(%s, %s, %s, %s, %s) AS found",
                        (candidate, *rules, before))
            ready = cur.fetchone()["found"]
        if ready is None:
            return
        text, used, careful = self._common(ready["said"], ready["need"])
        if not text:
            return
        # The entries may have changed while it waited, and the sentence is a new one.
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT memory.gather_entries(%s) AS text", (ready["team"],))
            entries = [str(r["text"]) for r in cur.fetchall()]
        entries = [entries[i] for i in closest(text, entries)]
        relation, _ = self._judge.compare(text, entries)
        mode = modes(self._settings())["team" if ready["team"] else "company"]
        if relation == "same" or mode == "off":
            return
        try:
            with self._gatherers.nobody() as cur:
                cur.execute(
                    "SELECT memory.gather_hand_on(%s, %s::uuid[], %s, %s, %s, %s, %s, %s, %s)",
                    (candidate, used, ready["team"], *rules, text,
                     mode == "auto" and relation == "new" and not careful,
                     relation == "contradicts"))
        except Rejected:
            return  # the editors have enough to do; it waits for another night

    # ── Now and then ──────────────────────────────────────────────────────

    def forget(self) -> None:
        """Deletes what may no longer wait, also when nobody speaks: a switch of the
        installation or of a person counts for what was said before it as well."""
        now = self._settings()
        on = modes(now)
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT memory.gather_forget(%s, %s, %s)",
                        (on["company"] != "off", on["team"] != "off",
                         now.gather_consent == "opt_out"))

    def audit(self, now: float) -> None:
        """One row for everything that came about since the last time. The service did it; no
        row names a person, and its time and correlation id lead to nobody."""
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT * FROM memory.gather_unaudited()")
            for done in cur.fetchall():
                cur.execute("INSERT INTO memory.audit_outbox (row) VALUES (%s)", (json.dumps(
                    audit_row(None, str(uuid.uuid4()), now,
                              "gather_entry" if done["direct"] else "gather_suggest", "write",
                              str(done["id"]), catalog="memory.shared",
                              data_class="confidential")),))

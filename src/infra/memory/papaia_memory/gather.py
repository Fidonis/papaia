"""Knowledge of the company and of teams that comes about by itself (docs/memory.md).

What a person says about the organisation waits as a candidate, unseen by anybody, until
enough different persons said the same. Then the model writes one sentence that holds only
what all of them said, and it goes to the editors, or counts at once where the installation
wants that. Who said it is forgotten in the same step.

It reads the message the gateway hands in for learning anyway, and only while the person
lets it learn there. No conversation is stored for it.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from typing import Any

from papaia_memory.audit import audit_row
from papaia_memory.judge import Judge
from papaia_memory.settings import Settings
from papaia_memory.store import Pool, Rejected
from papaia_memory.text import acceptable, clean, marks

# Without one of these words a message says nothing about the organisation, and no model is
# asked.
_US_RE = re.compile(
    r"\b(?:wir|uns|unser\w*|firma|firmen\w*|unternehmen\w*|betrieb\w*|abteilung\w*|team\w*|"
    r"we|us|our|ours|company|department)\b", re.IGNORECASE)
_WORD_RE = re.compile(r"\w{4,}")
# How much the model compares a statement with: the closest by their words.
MAX_KNOWN = 60


def about_us(own: str) -> bool:
    return bool(_US_RE.search(own))


def closest(text: str, texts: list[str], limit: int = MAX_KNOWN) -> list[int]:
    """The places of the texts that share the most beginnings of words with this one, in
    their old order."""
    def stems(line: str) -> set[str]:
        return {w[:6] for w in _WORD_RE.findall(line.lower())}

    mine = stems(text)
    ranked = sorted(range(len(texts)), key=lambda i: (-len(mine & stems(texts[i])), i))
    return sorted(ranked[:limit])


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
        return about_us(own) and any(m != "off" for m in modes(self._settings()).values())

    def take_up(self, sub: str, teams: list[str], own: str, now: float,
                allowed: Callable[[Any], bool]) -> dict[str, int]:
        """`teams`: hers, the outermost first. `allowed` asks inside a transaction of the
        person whether she still lets it; her answer counts until that transaction ends."""
        counts = {"noted": 0, "handed_on": 0}
        if not self.wanted(own):
            return counts
        with self._people.person(sub, teams=teams) as cur:
            if not allowed(cur):
                return counts
        # The models are asked outside of any transaction.
        for said in self._judge.about_us(own):
            mode, text = modes(self._settings())[said.level], clean(said.text)
            if mode == "off" or said.person or said.risky \
                    or not acceptable(text) or len(text) > 500 \
                    or (said.level == "team" and not teams) \
                    or self._judge.category(text) != "ok":
                continue
            known = self._known(sub, teams, text)
            relation, place = self._judge.compare(text, [line for line, _ in known])
            other = known[place][1] if place is not None else None
            if relation == "same" and (other is None or other["handed_on"]
                                       or other["level"] != said.level):
                continue  # an entry, or handed on before: nothing to take up
            met = other["id"] if other else None
            try:
                with self._people.person(sub, teams=teams) as cur:
                    if not allowed(cur):
                        return counts
                    cur.execute("SELECT memory.gather_note(%s, %s, %s, %s, %s, %s, %s) AS id",
                                (met if relation == "same" else None,
                                 met if relation == "contradicts" else None, said.level,
                                 said.kind, text, relation == "contradicts",
                                 marks(own, self._key)))
                    candidate = cur.fetchone()["id"]
            except Rejected:
                continue
            if candidate is None:
                continue
            counts["noted"] += 1
            counts["handed_on"] += self._hand_on(candidate, teams, now)
        return counts

    def _known(self, sub: str, teams: list[str],
               text: str) -> list[tuple[str, dict[str, Any] | None]]:
        """The entries she reads and the candidates of the company and her teams that are
        closest to the text, each candidate with its row."""
        with self._people.person(sub, teams=teams) as cur:
            cur.execute("SELECT text FROM memory.shared_entry WHERE NOT withdrawn "
                        "ORDER BY created_at, entry_id")
            known: list[tuple[str, dict[str, Any] | None]] = [
                (r["text"], None) for r in cur.fetchall()]
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT * FROM memory.gather_open(%s)", (teams,))
            known += [(r["text"], r) for r in cur.fetchall()]
        return [known[i] for i in closest(text, [line for line, _ in known])]

    def _hand_on(self, candidate: Any, teams: list[str], now: float) -> int:
        settings = self._settings()
        limits = (settings.gather_min_company, settings.gather_min_team)
        with self._gatherers.nobody() as cur:
            cur.execute("SELECT memory.gather_ready(%s, %s, %s, %s) AS found",
                        (candidate, teams, *limits))
            ready = cur.fetchone()["found"]
        if ready is None:
            return 0
        text = clean(self._judge.common(ready["said"]))
        if text and (not acceptable(text) or len(text) > 500
                     or self._judge.category(text) != "ok"):
            text = ""
        mode = modes(self._settings())["team" if ready["team"] else "company"]
        if mode == "off":
            return 0
        try:
            with self._gatherers.nobody() as cur:
                cur.execute("SELECT memory.gather_hand_on(%s, %s, %s, %s, %s, %s) AS done",
                            (candidate, teams, *limits, text or None, mode == "auto"))
                done = cur.fetchone()["done"]
                if done is None:
                    return 0
                _record(cur, now, done)
        except Rejected:
            return 0  # the editors have enough to do; it waits until somebody says it again
        return 1


def _record(cur: Any, now: float, done: dict[str, Any]) -> None:
    """The service did it; the row names nobody who said it. Its correlation id is one of its
    own, because the one of the request leads to the person who spoke last."""
    cur.execute("INSERT INTO memory.audit_outbox (row) VALUES (%s)", (json.dumps(audit_row(
        None, str(uuid.uuid4()), now, "gather_entry" if done["direct"] else "gather_suggest",
        "write", done["id"], catalog="memory.shared", data_class="confidential")),))

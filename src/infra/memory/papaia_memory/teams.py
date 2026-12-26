"""The teams of a person: groups of the identity provider, with the groups above them.

A team is a group of `platform/groups.json` that is not technical. Entries hang on the id
of the group, so a renamed group keeps its memory and a new group of the same name gets
nothing. Two sources tell the membership:

- for a model request the userinfo endpoint of the realm, asked with the person's token.
  The groups are not in the token itself: the chat hands that token to every tool server.
  An answer counts for CACHE_SECONDS; a run that outlives its token keeps the last one
  for GRACE_SECONDS.
- for Mein Bereich the claim `memory_groups` of the token made for this service alone.

What cannot be read is no membership: then a person has no team entries, and keeps her own.
Gathering has to know more than that. "No team" there means that she shares none with the
others who said the same, so `known_paths` and `known_of` say None where nobody can tell.
"""

from __future__ import annotations

import http.client
import json
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FORMAT = "papaia.platform-groups/1"
CLAIM = "memory_groups"
CACHE_SECONDS = 60
# How long a run that outlives its token keeps the teams it had: somebody who left a team
# gets nothing of it after that, whatever still runs in her name.
GRACE_SECONDS = 600
MAX_CACHED = 10_000
MAX_GROUPS = 200


@dataclass(frozen=True)
class Team:
    id: str
    name: str
    path: str
    depth: int


class Groups:
    """groups.json, read again when it was replaced."""

    def __init__(self, path: Path) -> None:
        self._path, self._stamp = path, None
        self._by_path: dict[str, Team | None] = {}
        self._lock = threading.Lock()

    def _load(self) -> dict[str, Team | None]:
        with self._lock:
            try:
                stat = os.stat(self._path)
                stamp = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
                if stamp != self._stamp:
                    self._by_path = self._parse(json.loads(self._path.read_bytes()))
                    self._stamp = stamp
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self._by_path, self._stamp = {}, None
            return self._by_path

    @staticmethod
    def _parse(document: Any) -> dict[str, Team | None]:
        if document["format"] != FORMAT:
            raise ValueError
        found: dict[str, Team | None] = {}
        for row in document["groups"]:
            names = row.get("display_name") or {}
            path = row["path"]
            team = Team(row["id"], str(names.get("de") or names.get("en") or
                                       path.rsplit("/", 1)[-1]), path, path.count("/"))
            # A technical group is no team, but the groups below it may be.
            found[path] = None if row.get("technical") else team
        return found

    def all(self) -> list[Team]:
        return sorted((t for t in self._load().values() if t), key=lambda t: t.path)

    def known_of(self, paths: Iterable[Any]) -> list[Team] | None:
        """As `of`, or None where the list cannot be read or lacks one of the groups."""
        listed, known = list(paths), self._load()
        if self._stamp is None or len(listed) > MAX_GROUPS \
                or any(not isinstance(p, str) or p not in known for p in listed):
            return None
        return self.of(listed)

    def of(self, paths: Iterable[Any]) -> list[Team]:
        """The teams behind group paths, with every group above them, outermost first."""
        known, found = self._load(), {}
        for path in list(paths)[:MAX_GROUPS]:
            if not isinstance(path, str) or path not in known:
                # Nothing is derived from a group the platform does not know, also not the
                # groups its path claims to be in.
                continue
            parts = path.split("/")
            for end in range(2, len(parts) + 1):
                team = known.get("/".join(parts[:end]))
                if team:
                    found[team.id] = team
        return sorted(found.values(), key=lambda t: (t.depth, t.path))


class Membership:
    """The group paths behind a token, asked at the realm."""

    def __init__(self, ask: Callable[[str], Any],
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._ask, self._clock = ask, clock
        self._known: OrderedDict[tuple[str, bytes], tuple[float, tuple[str, ...]]] = OrderedDict()
        self._lock = threading.Lock()

    def paths(self, sub: str, digest: bytes, token: str, *, expired: bool) -> tuple[str, ...]:
        return self.known_paths(sub, digest, token, expired=expired) or ()

    def known_paths(self, sub: str, digest: bytes, token: str, *,
                    expired: bool) -> tuple[str, ...] | None:
        """Her group paths, empty when the realm names none, None when it did not say."""
        key, now = (sub, digest), self._clock()
        with self._lock:
            known = self._known.get(key)
        if known and now - known[0] < (GRACE_SECONDS if expired else CACHE_SECONDS):
            return known[1]
        if expired:
            return None
        try:
            answer = self._ask(token)
            # A realm that leaves the claim out says that she is in no group.
            groups = answer.get(CLAIM, []) if answer.get("sub") == sub else None
        except (OSError, ValueError, AttributeError, http.client.HTTPException):
            groups = None
        if not isinstance(groups, list):
            # Refused or unreachable: no team now, and no answer is remembered.
            with self._lock:
                self._known.pop(key, None)
            return None
        paths = tuple(p for p in groups if isinstance(p, str))
        with self._lock:
            self._known[key] = (now, paths)
            self._known.move_to_end(key)
            while len(self._known) > MAX_CACHED:
                self._known.popitem(last=False)
        return paths

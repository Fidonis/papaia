"""The switches of the installation, a file papaia-ctl writes (tools/lib/memory_profile.py).
Read again when it was replaced, so a switch counts at the next request. A file that is
missing or malformed switches everything off: nothing is used, nothing is learned."""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, fields
from pathlib import Path

FORMAT = "papaia.memory-settings/1"


@dataclass(frozen=True)
class Settings:
    company: bool = False
    teams: bool = False
    personal: bool = False
    learning: bool = False
    # Changes to the company and to teams need a second person.
    four_eyes: bool = True
    # Modules get the entries of the company for requests without a person, all but these.
    modules: bool = False
    modules_off: tuple[str, ...] = ()
    # What several persons say about the company or a team: `off`, `review` (an editor decides)
    # or `auto` (a plain fact counts at once). Only while `learning` is on.
    gather_company: str = "off"
    gather_teams: str = "off"
    # How many different persons have to say it, never fewer than two.
    gather_min_company: int = 3
    gather_min_team: int = 3
    # Whether persons take part until they step out (`opt_out`) or once they join (`opt_in`).
    gather_consent: str = "opt_in"


_CHOICES = {"gather_company": ("off", "review", "auto"), "gather_teams": ("off", "review", "auto"),
            "gather_consent": ("opt_out", "opt_in")}
_NUMBERS = ("gather_min_company", "gather_min_team")


class SettingsFile:
    def __init__(self, path: Path) -> None:
        self._path, self._stamp, self._value = path, None, Settings()
        self._lock = threading.Lock()

    def __call__(self) -> Settings:
        with self._lock:
            try:
                stat = os.stat(self._path)
                stamp = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
                if stamp != self._stamp:
                    self._value, self._stamp = self._parse(), stamp
            except (OSError, ValueError, TypeError):
                self._value, self._stamp = Settings(), None
            return self._value

    def _parse(self) -> Settings:
        data = json.loads(self._path.read_bytes())
        if not isinstance(data, dict):
            raise ValueError
        names = {f.name for f in fields(Settings)}
        if data.pop("format", None) != FORMAT or set(data) != names:
            raise ValueError
        off = data.pop("modules_off")
        if not isinstance(off, list) or not all(isinstance(name, str) for name in off):
            raise ValueError
        for name, value in data.items():
            if name in _CHOICES:
                fits = value in _CHOICES[name]
            elif name in _NUMBERS:
                fits = type(value) is int and 2 <= value <= 100
            else:
                fits = isinstance(value, bool)
            if not fits:
                raise ValueError
        return Settings(**data, modules_off=tuple(off))

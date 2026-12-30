"""Names of one first-party add-on the vendored kit release does not list yet.

The kit's naming register is the source of the platform's names, and the core carries it as
an unchanged snapshot (`names_register.json`, the schemas under `schemas/kit/`). An add-on
of the platform that is ready before the next kit release cannot be installed: its names
start with `papaia-`, which no add-on may bring by itself (ADR 0049). This module adds its
names from a file of the core, `names_supplement.json`, to what the core reads from the
snapshot. The snapshot files are never changed.

What the file may do is fixed here, not in the file: one owner (OWNER), names in that
owner's own form, no removed name, no network, service or test client. It adds and never
replaces: a snapshot that lists one of the names or the owner counts alone. Any other name
starting with `papaia-` is refused as before.

The file goes when the vendored kit lists the names; tests/test_names_supplement.py fails
from then on.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

FORMAT = "papaia.names-supplement/1"
PATH = Path(__file__).with_name("names_supplement.json")
# The one add-on whose names the core may add, and its module prefix. Another one needs a
# change of this line, not of the data alone.
OWNER = "papaia-messenger"
ROLE_MODULE = "messenger"

_KEYS = frozenset(
    {"format", "kit", "owner", "role_module", "delegation_purposes", "entries", "exchange_scopes"}
)
_ENTRY_KEYS = frozenset({"name", "kind", "owner"})
_SEG = "[a-z0-9]+(?:-[a-z0-9]+)*"
_FORMS = {
    "audience": re.compile(rf"{OWNER}-{_SEG}"),
    "client": re.compile(rf"{OWNER}-{_SEG}"),
    "role": re.compile(rf"{ROLE_MODULE}-{_SEG}"),
    "service-account": re.compile(rf"svc-{ROLE_MODULE}-{_SEG}"),
}
_PURPOSE = re.compile(rf"{ROLE_MODULE}\.[a-z]+(?:-[a-z]+)*")


class InvalidSupplement(ValueError):
    """The file names something the core may not add."""


@dataclass(frozen=True)
class Supplement:
    # The kit release the names are missing in.
    kit: str
    purposes: tuple[str, ...]
    entries: tuple[Mapping, ...]
    scopes: tuple[Mapping, ...]

    @property
    def names(self) -> frozenset[str]:
        return frozenset(entry["name"] for entry in self.entries)


def parse(document: object) -> Supplement:
    """The supplement in `document`, or InvalidSupplement for anything beyond the rules."""
    if not isinstance(document, dict) or set(document) != _KEYS:
        raise InvalidSupplement(f"names supplement: exactly the fields {', '.join(sorted(_KEYS))}")
    if document["format"] != FORMAT:
        raise InvalidSupplement(f"names supplement: format is not {FORMAT}")
    if document["owner"] != OWNER or document["role_module"] != ROLE_MODULE:
        raise InvalidSupplement(f"names supplement: only names of {OWNER} may be added")
    if not isinstance(document["kit"], str):
        raise InvalidSupplement("names supplement: kit must be a version")
    for key in ("delegation_purposes", "entries", "exchange_scopes"):
        if not isinstance(document[key], list):
            raise InvalidSupplement(f"names supplement: {key} must be a list")
    seen: set[tuple[str, str]] = set()
    for entry in document["entries"]:
        _check_entry(entry)
        if (entry["name"], entry["kind"]) in seen:
            raise InvalidSupplement(f"names supplement: {entry['name']!r} is listed twice")
        seen.add((entry["name"], entry["kind"]))
    for purpose in document["delegation_purposes"]:
        if not isinstance(purpose, str) or not _PURPOSE.fullmatch(purpose):
            raise InvalidSupplement(f"names supplement: {purpose!r} is no purpose of {OWNER}")
    audiences = {name for name, kind in seen if kind == "audience"}
    rows = document["exchange_scopes"]
    if any(not isinstance(r, dict) or set(r) != {"audience", "scope"} for r in rows) or sorted(
        str(r["audience"]) for r in rows
    ) != sorted(audiences):
        raise InvalidSupplement("names supplement: one exchange scope for every audience")
    if sorted(str(r["scope"]) for r in rows) != sorted(n for n, kind in seen if kind == "scope"):
        raise InvalidSupplement("names supplement: the scopes are those of its audiences")
    return Supplement(
        document["kit"], tuple(document["delegation_purposes"]), tuple(document["entries"]),
        tuple(rows),
    )


def _check_entry(entry: object) -> None:
    if (
        not isinstance(entry, dict)
        or not _ENTRY_KEYS <= set(entry) <= _ENTRY_KEYS | {"token_exchange"}
        or not all(isinstance(entry[key], str) for key in _ENTRY_KEYS)
    ):
        raise InvalidSupplement("names supplement: an entry has name, kind and owner")
    name, kind = entry["name"], entry["kind"]
    if entry["owner"] != OWNER:
        raise InvalidSupplement(f"names supplement: {name!r} does not belong to {OWNER}")
    if kind == "scope":  # compared with the exchange scopes in parse(), their form in extend()
        if "token_exchange" in entry:
            raise InvalidSupplement(f"names supplement: {name!r}: only a client exchanges tokens")
        return
    form = _FORMS.get(kind)
    if form is None or len(name) > 60 or not form.fullmatch(name):
        raise InvalidSupplement(f"names supplement: {name!r} is no {kind} of {OWNER}")
    if "token_exchange" in entry and (kind != "client" or entry["token_exchange"] is not True):
        raise InvalidSupplement(f"names supplement: {name!r}: only a client exchanges tokens")


def load(path: Path = PATH) -> Supplement:
    return parse(json.loads(path.read_text(encoding="utf-8")))


SUPPLEMENT = load()
ROLE_MODULES = frozenset({ROLE_MODULE})


def superseded(register: Mapping) -> bool:
    """Whether the register snapshot lists the owner or one of the names itself. Then it
    counts alone, whatever it says about them."""
    names = SUPPLEMENT.names
    return any(
        row.get("owner") == OWNER or row["name"] in names
        for section in ("entries", "builtin", "removed")
        for row in register.get(section) or ()
    )


def extend(register: Mapping) -> dict:
    """The register snapshot document with the names of the supplement behind its own; a
    copy, or the document as it is when it lists them itself. The scopes have the form the
    snapshot gives (`exchange_scopes.prefix`, written by the kit), or InvalidSupplement."""
    if superseded(register):
        return dict(register)
    table = register.get("exchange_scopes")
    if not isinstance(table, dict) or not isinstance(table.get("scopes"), list):
        raise InvalidSupplement("names supplement: the register has no exchange scopes")
    for row in SUPPLEMENT.scopes:
        if row["scope"] != f"{table.get('prefix')}{row['audience']}":
            raise InvalidSupplement(
                f"names supplement: {row['scope']!r} is not the exchange scope of "
                f"{row['audience']!r}"
            )
    return {
        **register,
        "entries": [*register["entries"], *map(dict, SUPPLEMENT.entries)],
        "exchange_scopes": {**table, "scopes": [*table["scopes"], *map(dict, SUPPLEMENT.scopes)]},
    }


def extend_exposes_schema(schema: Mapping) -> dict:
    """The kit's `exposes.v1` schema that also knows the delegation purposes of the
    supplement. Who may hold one is the realm sync's check (`realm_sync.HOLDERS`)."""
    result = copy.deepcopy(dict(schema))
    known = result["$defs"]["DelegationPurpose"]["enum"]
    known.extend(p for p in SUPPLEMENT.purposes if p not in known)
    return result

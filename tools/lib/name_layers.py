"""Names outside the platform register, and what the core records about them (ADR 0049).

The platform register (`names_register.json`, a snapshot of the kit's) lists the names of
the core, the platform modules and the first-party add-ons. An add-on of another publisher
brings names of its own, all in a namespace `<ns>`:

- role `<ns>-<role>`
- service account `svc-<ns>-<purpose>`
- audience `mcp-<ns>` or `mcp-<ns>-<surface>`

Two formats of the kit describe them: the register a catalog ships
(`papaia.catalog-names/1`) and the register of the names an installation confirmed
(`papaia.names-installation/1`). The rules are those of `papaia_kit.names.layers`; the
vendored kit release does not carry that module, so the core has its own reader, and
tests/test_name_layers.py compares the two as soon as the vendored kit does.

Neither format has a field for token exchange, a chain holder or a test profile, and
neither may use a platform name or a platform namespace. This module only reads and
judges; which add-on is installed and what the realm gets is decided by its callers.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
from pathlib import Path

import yaml

from . import names_supplement

CATALOG_FORMAT = "papaia.catalog-names/1"
INSTALLATION_FORMAT = "papaia.names-installation/1"
TOMBSTONES_FORMAT = "papaia.names-tombstones/1"
PROVENANCE_FORMAT = "papaia.addon-provenance/1"

REGISTER_PATH = Path(__file__).with_name("names_register.json")
# The module prefixes of the kit's naming rule (`papaia_kit.names.ROLE_MODULES`), which the
# snapshot does not carry; tests/test_name_layers.py compares them with the vendored kit.
ROLE_MODULES = frozenset(
    {"assist", "connect", "data", "flow", "manager", "me", "messenger", "prefs", "studio", "work"}
)
# With the prefix of the add-on the core adds to the register (lib/names_supplement.py).
MODULE_PREFIXES = ROLE_MODULES | names_supplement.ROLE_MODULES
# First segments no namespace may take.
RESERVED_PREFIXES = frozenset({"papaia", "svc", "mcp", "aud"})
# Roles of the platform a service account of any module may hold.
SHARED_SERVICE_ACCOUNT_ROLES = frozenset({"prefs-read"})
# The only kinds named outside the platform register.
KINDS = ("role", "service-account", "audience")
LAYERS = ("catalog", "addon")

MAX_NAMESPACE_LENGTH = 40
MAX_NAME_LENGTH = 64
# Leaves room for the exchange scope of the audience.
MAX_AUDIENCE_LENGTH = 60
MAX_NAMESPACES = 20
MAX_ENTRIES = 500
MAX_CATALOG_BYTES = 256 * 1024
MAX_STATE_BYTES = 1024 * 1024

MODULE_NAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_TAIL = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_SVC_PREFS = re.compile(r"svc-[a-z0-9]+-prefs")
_CONTENT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64}|sha256:[0-9a-f]{64})")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# Unicode categories a text shown to the operator never carries: control, format
# (bidirectional and zero-width marks), surrogates, private use.
_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Co"})

# An add-on whose names are all platform names, from the platform's catalog or a directory:
# the platform register binds those names to the module, wherever the files lie.
PLATFORM_IDENTITY = "platform"
# An add-on with names of its own from a directory that belongs to no attached catalog.
PATH_IDENTITY = "path"
# The name lists of a tombstone and of a provenance record.
_NAME_LISTS = ("roles", "service_accounts", "audiences")
_CATALOG_PREFIX = "catalog:"
_LOCAL_PREFIX = "local:"


class InvalidRegister(ValueError):  # noqa: N818 - the kit's name for it
    """A register or a state file is not acceptable as a whole."""


class InvalidName(ValueError):  # noqa: N818 - the kit's name for it
    """A name may not be brought outside the platform register."""


class StateError(Exception):
    """A state file cannot be used, or another command holds the lock."""


class LockHeld(StateError):
    """Another command holds the lock."""


# ─── the platform register ───────────────────────────────────────────────


@dataclass(frozen=True)
class Platform:
    """What the platform register holds and the other layers stay clear of."""

    # Module names the platform holds: owners, declarers, the systems of its audiences and
    # clients, the module prefixes with and without `papaia-`.
    modules: frozenset[str]
    # name -> kinds, the Keycloak built-ins included.
    kinds: Mapping[str, frozenset[str]]
    # removed name -> the kinds it was removed for, None for all of them.
    removed: Mapping[str, frozenset[str] | None]

    def lists(self, name: str, kind: str) -> bool:
        return kind in self.kinds.get(name, ())

    def was_removed(self, name: str, kind: str) -> bool:
        if kind == "service-account" and _SVC_PREFS.fullmatch(name):
            return True
        if name not in self.removed:
            return False
        kinds = self.removed[name]
        return kinds is None or kind in kinds


def platform_from(document: Mapping) -> Platform:
    """The `Platform` of a register snapshot document."""
    modules = set(MODULE_PREFIXES) | {f"papaia-{m}" for m in MODULE_PREFIXES}
    kinds: dict[str, set[str]] = {}
    for entry in document["entries"]:
        name, kind, owner = entry["name"], entry["kind"], entry["owner"]
        modules.add(owner)
        modules.update(entry.get("modules") or ())
        # `wiki` for `mcp-wiki`: no namespace poses as the system behind an audience.
        if kind in ("audience", "client") and not name.startswith("svc-"):
            modules.add(name.removeprefix("mcp-"))
        kinds.setdefault(name, set()).add(kind)
    for entry in document["builtin"]:
        if entry["kind"] == "client":
            modules.add(entry["name"])
        kinds.setdefault(entry["name"], set()).add(entry["kind"])
    removed: dict[str, frozenset[str] | None] = {}
    for row in document["removed"]:
        removed[row["name"]] = frozenset(row["kinds"]) if "kinds" in row else None
    return Platform(
        frozenset(m for m in modules if MODULE_NAME.fullmatch(m)),
        {name: frozenset(found) for name, found in kinds.items()},
        removed,
    )


@lru_cache(maxsize=4)
def platform(path: Path = REGISTER_PATH) -> Platform:
    document = json.loads(path.read_text(encoding="utf-8"))
    return platform_from(names_supplement.extend(document))


def core_reserved(repo_root: Path) -> frozenset[str]:
    """Module names the core holds beyond the platform register: the components of the
    compatibility matrix, the add-ons that serve a platform audience and the services and
    profiles of the core. Never read from installation or catalog data."""
    from . import realm_sync, suite, topology  # realm_sync imports the render path

    names: set[str] = set()
    matrix = suite.load_matrix(repo_root)
    if matrix:
        names.update(str(component) for component in matrix["components"])
    for serving in realm_sync.AUDIENCE_ADDONS.values():
        names.update(serving)
    names.update(realm_sync.CORE_PROFILE_NAMES)
    for service, spec in topology.CATALOGUE.items():
        names.add(service)
        names.update(spec.profiles)
    return frozenset(names)


# ─── rules ───────────────────────────────────────────────────────────────


def overlaps(a: str, b: str) -> bool:
    """Whether two module names overlap at a hyphen boundary: `acme` and `acme-crm` do,
    `acme` and `acmecrm` do not."""
    return a == b or a.startswith(f"{b}-") or b.startswith(f"{a}-")


def within(module: str, namespace: str) -> bool:
    return module == namespace or module.startswith(f"{namespace}-")


def namespace_failure(
    namespace: object, known: Platform, reserved: Iterable[str] = ()
) -> str | None:
    """Why `namespace` cannot be a namespace outside the platform, or None. `reserved` are
    the names taken besides the platform register's: `core_reserved`, the namespaces of
    other catalogs and add-ons, tombstones of other identities."""
    if (
        not isinstance(namespace, str)
        or len(namespace) > MAX_NAMESPACE_LENGTH
        or not MODULE_NAME.fullmatch(namespace)
    ):
        return (
            f"{namespace!r} is not a module name (lower-case ASCII letters and digits in "
            f"segments joined by '-', at most {MAX_NAMESPACE_LENGTH} characters)"
        )
    first = namespace.split("-", 1)[0]
    if first in RESERVED_PREFIXES:
        return f"{namespace!r} falls into the reserved namespace {first!r}"
    for module in sorted(known.modules):
        if overlaps(namespace, module):
            return f"{namespace!r} overlaps the platform module {module!r}"
    for module in sorted(set(reserved)):
        if overlaps(namespace, module):
            return f"{namespace!r} overlaps {module!r}, which is taken"
    return None


def _follows(name: str, kind: str, namespace: str) -> bool:
    if kind == "audience":
        if name == f"mcp-{namespace}":
            return True
        start = f"mcp-{namespace}-"
    elif kind == "role":
        start = f"{namespace}-"
    else:
        start = f"svc-{namespace}-"
    return name.startswith(start) and bool(_TAIL.fullmatch(name[len(start) :]))


def validate_installation(
    name: object, kind: str, namespace: str, known: Platform, reserved: Iterable[str] = ()
) -> str:
    """`name` if a module in `namespace` may name it outside the platform register,
    InvalidName otherwise."""
    if kind not in KINDS:
        raise InvalidName(
            f"{name!r}: outside the platform register only roles, service accounts and "
            f"audiences can be named, not {kind!r}"
        )
    limit = MAX_AUDIENCE_LENGTH if kind == "audience" else MAX_NAME_LENGTH
    if not isinstance(name, str) or len(name) > limit or not MODULE_NAME.fullmatch(name):
        raise InvalidName(f"{name!r}: not a {kind} name of at most {limit} characters")
    problem = namespace_failure(namespace, known, reserved)
    if problem is not None:
        raise InvalidName(f"{name!r}: namespace {problem}")
    if name in known.kinds:
        raise InvalidName(f"{name!r}: a name of the platform register")
    if known.was_removed(name, kind):
        raise InvalidName(f"{name!r}: a removed name")
    if not _follows(name, kind, namespace):
        raise InvalidName(f"{name!r}: not a {kind} of the namespace {namespace!r}")
    return name


def may_hold(account_module: str, role: str, role_owner: str | None) -> bool:
    """Whether a service account of an installed add-on may hold `role`."""
    return role in SHARED_SERVICE_ACCOUNT_ROLES or role_owner == account_module


# ─── strict parsing ──────────────────────────────────────────────────────


def _printable(text: str) -> str:
    """`text`, which quotes a foreign file, with what a terminal would act on escaped."""
    return "".join(
        c
        if c == "\n" or unicodedata.category(c) not in _HIDDEN
        else c.encode("unicode_escape").decode("ascii")
        for c in text
    )


class _StrictLoader(yaml.SafeLoader):
    """No aliases and no repeated keys: every reader sees one file the same way."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise InvalidRegister("catalog register: aliases are not allowed")
        return super().compose_node(parent, index)


def _strict_mapping(loader: _StrictLoader, node: yaml.MappingNode) -> dict:
    seen: set[str] = set()
    for key_node, _ in node.value:
        if key_node.tag != "tag:yaml.org,2002:str" or key_node.value in seen:
            raise InvalidRegister(f"catalog register: repeated or non-text key {key_node.value!r}")
        seen.add(key_node.value)
    return loader.construct_mapping(node, deep=True)


_StrictLoader.add_constructor("tag:yaml.org,2002:map", _strict_mapping)


def parse_yaml(raw: bytes) -> object:
    """The document in the bytes of a `names.yaml`."""
    if len(raw) > MAX_CATALOG_BYTES:
        raise InvalidRegister(f"catalog register: larger than {MAX_CATALOG_BYTES} bytes")
    try:
        loader = _StrictLoader(raw.decode("utf-8"))
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except InvalidRegister:
        raise
    # A tagged value makes the constructors raise whatever the conversion raises
    # (KeyError, IndexError, AttributeError, TypeError), not only YAMLError.
    except Exception as exc:
        raise InvalidRegister(f"catalog register: not readable: {_printable(str(exc))}") from None


def parse_json(raw: bytes, where: str) -> object:
    def pairs(items: list[tuple[str, object]]) -> dict:
        if len({key for key, _ in items}) != len(items):
            raise InvalidRegister(f"{where}: a key is repeated")
        return dict(items)

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except InvalidRegister:
        raise
    except (RecursionError, ValueError) as exc:
        raise InvalidRegister(f"{where}: not readable: {_printable(str(exc))}") from None


def _text(value: object, where: str, limit: int = 200) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise InvalidRegister(f"{where}: a text of 1 to {limit} characters")
    if any(unicodedata.category(c) in _HIDDEN for c in value):
        raise InvalidRegister(f"{where}: no control, format or private-use characters")
    return value


def _fields(data: object, required: set[str], where: str, optional: set[str] = frozenset()):
    if not isinstance(data, Mapping):
        raise InvalidRegister(f"{where}: a mapping")
    if unknown := sorted(str(k) for k in set(data) - required - optional):
        raise InvalidRegister(f"{where}: unknown field {', '.join(map(repr, unknown))}")
    if missing := sorted(required - set(data)):
        raise InvalidRegister(f"{where}: missing field {', '.join(missing)}")
    return data


def _integer(value: object, where: str, least: int = 1) -> int:
    if type(value) is not int or value < least:  # bool is no number here
        raise InvalidRegister(f"{where}: an integer of at least {least}")
    return value


def _module(value: object, where: str) -> str:
    if not isinstance(value, str) or len(value) > 64 or not MODULE_NAME.fullmatch(value):
        raise InvalidRegister(f"{where}: {value!r} is not a module name")
    return value


def _addon_name(value: object, where: str) -> str:
    """The name an installed add-on is recorded under. It need not be a module name of the
    naming rule (`acme_tools` can be installed), but it is never a path."""
    name = _text(value, where, MAX_NAME_LENGTH)
    if name.startswith(".") or "/" in name or "\\" in name:
        raise InvalidRegister(f"{where}: {name!r} is not an add-on name")
    return name


def _matching(value: object, pattern: re.Pattern, where: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvalidRegister(f"{where}: not a commit or sha256 hash of the expected form")
    return value


def _names(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_ENTRIES:
        raise InvalidRegister(f"{where}: a list of at most {MAX_ENTRIES} names")
    return tuple(_text(name, where, MAX_NAME_LENGTH) for name in value)


# ─── catalog registers ───────────────────────────────────────────────────


@dataclass(frozen=True)
class CatalogEntry:
    name: str
    kind: str
    owner: str
    purpose: str
    modules: frozenset[str] = frozenset()


@dataclass(frozen=True)
class CatalogRegister:
    publisher: str
    contact: str
    serial: int
    namespaces: frozenset[str]
    entries: tuple[CatalogEntry, ...]

    def lookup(self, name: str, kind: str) -> CatalogEntry | None:
        return next((e for e in self.entries if e.name == name and e.kind == kind), None)

    def namespace_of(self, module: str) -> str | None:
        return next((ns for ns in self.namespaces if within(module, ns)), None)


def load_catalog_register(
    data: object, known: Platform, reserved: Iterable[str] = ()
) -> CatalogRegister:
    """The register in `data` (parsed `names.yaml`). Every owner, declaring module and name
    lies in the register's own namespaces; anything else refuses the register as a whole.
    `reserved`: what `namespace_failure` describes; the default reserves nothing beyond the
    platform register, so a command passes at least `core_reserved`."""
    top = _fields(
        data,
        {"format", "publisher", "contact", "serial", "namespaces", "entries"},
        "catalog register",
    )
    if top["format"] != CATALOG_FORMAT:
        raise InvalidRegister(f"catalog register: format is not {CATALOG_FORMAT}")
    publisher = _text(top["publisher"], "catalog register: publisher")
    contact = _text(top["contact"], "catalog register: contact")
    serial = _integer(top["serial"], "catalog register: serial")
    claimed = top["namespaces"]
    if not isinstance(claimed, list) or not claimed or len(claimed) > MAX_NAMESPACES:
        raise InvalidRegister(f"catalog register: namespaces: a list of 1 to {MAX_NAMESPACES}")
    reserved = frozenset(reserved)
    namespaces: list[str] = []
    for namespace in claimed:
        if problem := namespace_failure(namespace, known, reserved):
            raise InvalidRegister(f"catalog register: namespace {problem}")
        if other := next((n for n in namespaces if overlaps(namespace, n)), None):
            raise InvalidRegister(
                f"catalog register: namespaces {other!r} and {namespace!r} overlap"
            )
        namespaces.append(namespace)
    rows = top["entries"]
    if not isinstance(rows, list) or len(rows) > MAX_ENTRIES:
        raise InvalidRegister(f"catalog register: entries: a list of at most {MAX_ENTRIES}")
    register = CatalogRegister(publisher, contact, serial, frozenset(namespaces), ())
    entries: list[CatalogEntry] = []
    seen: set[tuple[str, str]] = set()
    for number, row in enumerate(rows):
        where = f"catalog register: entries/{number}"
        entry = _catalog_entry(row, where, register, known, reserved)
        if (entry.name, entry.kind) in seen:
            raise InvalidRegister(f"{where}: {entry.name!r} is listed twice")
        seen.add((entry.name, entry.kind))
        entries.append(entry)
    return CatalogRegister(publisher, contact, serial, frozenset(namespaces), tuple(entries))


def _catalog_entry(
    row: object,
    where: str,
    register: CatalogRegister,
    known: Platform,
    reserved: frozenset[str],
) -> CatalogEntry:
    row = _fields(row, {"name", "kind", "owner"}, where, {"purpose", "modules"})
    owner = _module(row["owner"], f"{where}: owner")
    modules = row.get("modules", [])
    if not isinstance(modules, list):
        raise InvalidRegister(f"{where}: modules: a list of module names")
    for module in (owner, *modules):
        if register.namespace_of(_module(module, where)) is None:
            raise InvalidRegister(f"{where}: {module!r} is no module in this register's namespaces")
    try:
        name = validate_installation(
            row["name"], row["kind"], register.namespace_of(owner), known, reserved
        )
    except InvalidName as exc:
        raise InvalidRegister(f"{where}: {exc}") from None
    purpose = _text(row.get("purpose", name), f"{where}: purpose")
    return CatalogEntry(name, row["kind"], owner, purpose, frozenset(modules))


@dataclass(frozen=True)
class Update:
    """What a new state of a catalog register means for the accepted one."""

    # Why it may never replace the accepted state.
    refusal: str | None = None
    # What the operator has to confirm again before it does.
    confirm: tuple[str, ...] = ()


def check_update(current: CatalogRegister | None, update: CatalogRegister) -> Update:
    """The serial never goes back and a changed register carries a higher one; a change of
    namespaces, publisher or contact needs the operator's confirmation again."""
    if current is None:
        return Update(confirm=("register",))
    if update.serial < current.serial:
        return Update(f"serial {update.serial} is lower than the accepted {current.serial}")
    if update.serial == current.serial and update != current:
        return Update(f"the register changed but kept serial {current.serial}")
    return Update(
        confirm=tuple(
            field
            for field in ("namespaces", "publisher", "contact")
            if getattr(current, field) != getattr(update, field)
        )
    )


# ─── installation register ───────────────────────────────────────────────


@dataclass(frozen=True)
class InstalledName:
    """One confirmed name of an installed add-on."""

    name: str
    kind: str
    owner: str
    namespace: str
    # `addon`: the namespace is the add-on's module name; `catalog`: one its catalog claims.
    layer: str
    catalog: str  # the identity the add-on was installed from
    ref: str
    content: str  # commit or content hash
    confirmation: str  # the hash the operator confirmed


@dataclass(frozen=True)
class InstallationRegister:
    entries: tuple[InstalledName, ...] = ()

    def of(self, module: str) -> tuple[InstalledName, ...]:
        return tuple(e for e in self.entries if e.owner == module)

    def modules(self) -> frozenset[str]:
        return frozenset(e.owner for e in self.entries)

    def document(self) -> dict:
        rows = sorted(self.entries, key=lambda e: (e.owner, e.kind, e.name))
        document = {"format": INSTALLATION_FORMAT, "entries": [asdict(e) for e in rows]}
        load_installation_register(document, platform())  # never write what cannot be read
        return document


_INSTALLED = set(InstalledName.__dataclass_fields__)


def load_installation_register(
    data: object, known: Platform, reserved: Iterable[str] = ()
) -> InstallationRegister:
    """The register in `data` (parsed `names-installation.json`). Every entry is checked on
    its own and the entries against each other; one namespace belongs to one catalog.
    `reserved`: names the core holds (`core_reserved`), never from installation data."""
    top = _fields(data, {"format", "entries"}, "installation register")
    if top["format"] != INSTALLATION_FORMAT:
        raise InvalidRegister(f"installation register: format is not {INSTALLATION_FORMAT}")
    if not isinstance(top["entries"], list):
        raise InvalidRegister("installation register: entries: a list")
    reserved = frozenset(reserved)
    entries: list[InstalledName] = []
    claims: dict[str, str] = {}  # namespace -> catalog
    for number, row in enumerate(top["entries"]):
        where = f"installation register: entries/{number}"
        entry = _installed(row, where, known, reserved)
        if any(e.name == entry.name and e.kind == entry.kind for e in entries):
            raise InvalidRegister(f"{where}: {entry.name!r} is listed twice")
        for namespace, catalog in claims.items():
            if namespace == entry.namespace and catalog != entry.catalog:
                raise InvalidRegister(f"{where}: {namespace!r} belongs to another catalog")
            if namespace != entry.namespace and overlaps(namespace, entry.namespace):
                raise InvalidRegister(f"{where}: {entry.namespace!r} overlaps {namespace!r}")
        claims[entry.namespace] = entry.catalog
        entries.append(entry)
    return InstallationRegister(tuple(entries))


def _installed(row: object, where: str, known: Platform, reserved: frozenset[str]):
    row = _fields(row, _INSTALLED, where)
    for key in ("name", "kind", "owner", "namespace", "layer", "catalog", "ref"):
        _text(row[key], f"{where}: {key}", 512)
    owner, namespace, layer = _module(row["owner"], where), row["namespace"], row["layer"]
    if layer not in LAYERS:
        raise InvalidRegister(f"{where}: layer: one of {', '.join(LAYERS)}")
    if not within(owner, namespace) or (layer == "addon" and owner != namespace):
        raise InvalidRegister(f"{where}: {owner!r} does not fit the namespace {namespace!r}")
    _matching(row["content"], _CONTENT, f"{where}: content")
    _matching(row["confirmation"], _DIGEST, f"{where}: confirmation")
    try:
        validate_installation(row["name"], row["kind"], namespace, known, reserved)
    except InvalidName as exc:
        raise InvalidRegister(f"{where}: {exc}") from None
    return InstalledName(**row)


# ─── where an add-on came from ───────────────────────────────────────────


def catalog_identity(source: str, fingerprint: str | None, *, local: bool = False) -> str:
    """The identity of a catalog: its normalised URL, or its directory for a local one, and
    the fingerprint of its publisher key. Never its display name."""
    prefix = _LOCAL_PREFIX if local else _CATALOG_PREFIX
    return f"{prefix}{source}#{fingerprint or 'unsigned'}"


def is_weak(identity: str) -> bool:
    """A directory says nothing about who wrote its content."""
    return identity == PATH_IDENTITY or identity.startswith(_LOCAL_PREFIX)


def install_identity(
    *, own_names: bool, catalog: str | None = None, platform_catalog: bool = False
) -> str:
    """The identity an add-on is installed under. `own_names`: it names something the
    platform register does not list; `catalog`: the identity of the attached catalog."""
    if not own_names and (catalog is None or platform_catalog):
        return PLATFORM_IDENTITY
    return catalog or PATH_IDENTITY


def _identity(value: object, where: str) -> str:
    text = _text(value, where, 512)
    if text in (PLATFORM_IDENTITY, PATH_IDENTITY):
        return text
    if text.startswith((_CATALOG_PREFIX, _LOCAL_PREFIX)) and "#" in text:
        return text
    raise InvalidRegister(f"{where}: {text!r} is not an identity")


# ─── tombstones ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Tombstone:
    """A module name an uninstalled add-on still holds. A lifted record stays as the trace
    of `forget`; a restore of a state that held the name holds it again
    (`merge_tombstones`)."""

    identity: str
    changed_at: int
    lifted: bool = False
    # Realm roles of the module that still wait to be deleted.
    roles: tuple[str, ...] = ()
    # What `forget` has to check and remove beside the name; empty for a detached catalog.
    service_accounts: tuple[str, ...] = ()
    audiences: tuple[str, ...] = ()


def load_tombstones(data: object) -> dict[str, Tombstone]:
    top = _fields(data, {"format", "modules"}, "tombstones")
    if top["format"] != TOMBSTONES_FORMAT or not isinstance(top["modules"], Mapping):
        raise InvalidRegister(f"tombstones: not a {TOMBSTONES_FORMAT} document")
    records = {}
    for module, row in top["modules"].items():
        where = f"tombstones: {_addon_name(module, 'tombstones')}"
        row = _fields(row, set(Tombstone.__dataclass_fields__), where)
        if not isinstance(row["lifted"], bool):
            raise InvalidRegister(f"{where}: lifted: true or false")
        records[module] = Tombstone(
            _identity(row["identity"], where),
            _integer(row["changed_at"], where),
            row["lifted"],
            *(_names(row[key], where) for key in _NAME_LISTS),
        )
    return records


def tombstones_document(records: Mapping[str, Tombstone]) -> dict:
    document = {"format": TOMBSTONES_FORMAT, "modules": _with_lists(records)}
    load_tombstones(document)  # never write what cannot be read
    return document


def _with_lists(records: Mapping[str, Tombstone] | Mapping[str, Provenance]) -> dict:
    return {
        module: {**asdict(r), **{key: list(getattr(r, key)) for key in _NAME_LISTS}}
        for module, r in records.items()
    }


def merge_tombstones(
    current: Mapping[str, Tombstone], restored: Mapping[str, Tombstone]
) -> dict[str, Tombstone]:
    """The records after a restore; `restored` are those of the restore point. The realm
    comes back with that point, so a name it held is held again, also when it was released
    since: by the identity of the restored record, with what both records list. Otherwise
    the record changed last wins, and at the same time `current`."""
    merged = dict(restored)
    for module, record in current.items():
        other = merged.get(module)
        if other is None:
            merged[module] = record
        elif not other.lifted:
            both = {
                key: tuple(dict.fromkeys(getattr(other, key) + getattr(record, key)))
                for key in _NAME_LISTS
            }
            latest = max(other.changed_at, record.changed_at)
            merged[module] = replace(other, changed_at=latest, **both)
        elif record.changed_at >= other.changed_at:
            merged[module] = record
    return merged


def tombstone_refusal(
    records: Mapping[str, Tombstone], module: str, identity: str
) -> str | None:
    """Why an add-on of `identity` may not take the module name `module`, or None."""
    record = records.get(module)
    if record is None or record.lifted:
        return None
    if record.identity == identity and not is_weak(identity):
        return None
    source = (
        "a local source, which cannot be told apart from another one"
        if is_weak(record.identity)
        else record.identity
    )
    return (
        f"'{module}' was uninstalled and came from {source}; "
        f"'papaia-ctl addon forget {module}' releases the name"
    )


def tombstoned_modules(records: Mapping[str, Tombstone], identity: str) -> frozenset[str]:
    """Held module names no namespace of `identity` may overlap."""
    return frozenset(
        module
        for module, record in records.items()
        if not record.lifted and (record.identity != identity or is_weak(identity))
    )


# ─── provenance ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Provenance:
    """What an installed add-on was installed from and which names it declared then."""

    identity: str
    ref: str
    content: str
    version: str
    roles: tuple[str, ...] = ()
    service_accounts: tuple[str, ...] = ()
    audiences: tuple[str, ...] = ()
    # The confirmed hash; None for an add-on that needed no confirmation.
    confirmation: str | None = None


def load_provenance(data: object) -> dict[str, Provenance]:
    top = _fields(data, {"format", "modules"}, "provenance")
    if top["format"] != PROVENANCE_FORMAT or not isinstance(top["modules"], Mapping):
        raise InvalidRegister(f"provenance: not a {PROVENANCE_FORMAT} document")
    records = {}
    for module, row in top["modules"].items():
        where = f"provenance: {_addon_name(module, 'provenance')}"
        row = _fields(row, set(Provenance.__dataclass_fields__), where)
        if row["confirmation"] is not None:
            _matching(row["confirmation"], _DIGEST, where)
        records[module] = Provenance(
            _identity(row["identity"], where),
            _text(row["ref"], where, 512),
            _matching(row["content"], _CONTENT, where),
            # "" for a manifest that names no version.
            "" if row["version"] == "" else _text(row["version"], where, 64),
            *(_names(row[key], where) for key in _NAME_LISTS),
            confirmation=row["confirmation"],
        )
    return records


def provenance_document(records: Mapping[str, Provenance]) -> dict:
    document = {"format": PROVENANCE_FORMAT, "modules": _with_lists(records)}
    load_provenance(document)  # never write what cannot be read
    return document


# ─── state files ─────────────────────────────────────────────────────────


def installation_register_path(config_dir: Path) -> Path:
    """Alone in its folder: the folder is what other services mount."""
    return Path(config_dir) / "security" / "names" / "names-installation.json"


def tombstones_path(config_dir: Path) -> Path:
    return Path(config_dir) / "security" / "names-tombstones.json"


def provenance_path(config_dir: Path) -> Path:
    return Path(config_dir) / "security" / "addon-provenance.json"


def catalogs_state_dir(config_dir: Path) -> Path:
    return Path(config_dir) / "security" / "catalogs"


def catalog_content_dir(config_dir: Path) -> Path:
    """The core's own copies of catalog content, one directory per commit or hash."""
    return Path(config_dir) / "catalogs"


def _open_folder(
    config_dir: Path, path: Path, *, create: bool
) -> tuple[int, tuple[int, int] | None] | None:
    """The descriptor of the folder `path` lies in, and for a root run the owner of the
    configuration directory, who gets whatever is created (lib/config_owner.py, which also
    refuses a link on the way). None when the folder is missing and `create` is off."""
    from . import config_owner  # POSIX only

    parts = path.relative_to(config_dir).parts[:-1]
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    fd = None
    try:
        if os.geteuid() == 0:
            fd, owner = config_owner.open_config_dir(Path(config_dir))
        else:
            fd, owner = os.open(config_dir, flags), None
        for depth, part in enumerate(parts, 1):
            label = Path(config_dir, *parts[:depth])
            if owner is not None:
                below = config_owner.open_folder(fd, part, owner, label, create=create)
            else:
                if create:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, 0o700, dir_fd=fd)
                below = os.open(part, flags, dir_fd=fd)
            if below is None:
                raise FileNotFoundError(label)
            os.close(fd)
            fd = below
            if owner is not None:
                config_owner.check_folder(fd, (0, owner[0]), label)
    except (OSError, config_owner.OwnerError) as exc:
        if fd is not None:
            os.close(fd)
        if isinstance(exc, FileNotFoundError) and not create:
            return None
        raise StateError(f"{path.parent} cannot be used: {exc}") from None
    return fd, owner


def _open_at(
    folder: int, owner: tuple[int, int] | None, path: Path, flags: int, *, new: bool = False
) -> int:
    """Open the file of `path` in its `folder` for writing, never through a link; a missing
    one is created 0600, and handed to `owner` when there is one."""
    from . import config_owner

    try:
        if owner is not None:
            return config_owner.open_file(folder, path.name, flags, owner, path, exclusive=new)
        flags |= os.O_NOFOLLOW | os.O_CLOEXEC | (os.O_EXCL if new else 0)
        return os.open(path.name, flags, 0o600, dir_fd=folder)
    except (OSError, config_owner.OwnerError) as exc:
        raise StateError(f"{path} cannot be written: {exc}") from None


def read_state(config_dir: Path, path: Path) -> bytes | None:
    """The content of a state file, None when it is missing. Refused: a link, a file that
    group or others may write, and one of another account than the caller, root or the
    owner of the configuration directory."""
    found = _open_folder(config_dir, path, create=False)
    if found is None:
        return None
    folder = found[0]
    try:
        # Without O_NONBLOCK a FIFO in place of the file would block the command for good.
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try:
            fd = os.open(path.name, flags, dir_fd=folder)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StateError(f"{path} cannot be read (a link is refused): {exc}") from None
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise StateError(f"{path} is not a regular file")
            if st.st_mode & 0o022:
                raise StateError(f"{path} is writable by group or others")
            if st.st_uid not in (0, os.geteuid(), os.stat(config_dir).st_uid):
                raise StateError(f"{path} belongs to another account")
            data = handle.read(MAX_STATE_BYTES + 1)
    finally:
        os.close(folder)
    if len(data) > MAX_STATE_BYTES:
        raise StateError(f"{path} is larger than {MAX_STATE_BYTES} bytes")
    return data


def write_state(config_dir: Path, path: Path, document: Mapping, *, mode: int = 0o600) -> str:
    """Replace a state file below `config_dir` atomically; returns `sha256:<hex>` of it,
    for the audit row. The caller holds `lock`."""
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    data = text.encode("utf-8")
    if len(data) > MAX_STATE_BYTES:
        raise StateError(f"{path} would be larger than {MAX_STATE_BYTES} bytes")
    if path == installation_register_path(config_dir):
        ensure_shared_folder(config_dir)
    folder, owner = _open_folder(config_dir, path, create=True)
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary.name, dir_fd=folder)
        fd = _open_at(folder, owner, temporary, os.O_WRONLY | os.O_CREAT, new=True)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(temporary.name, path.name, src_dir_fd=folder, dst_dir_fd=folder)
    except OSError as exc:
        raise StateError(f"{path} cannot be written: {exc}") from None
    finally:
        os.close(folder)
    return "sha256:" + hashlib.sha256(data).hexdigest()


def ensure_shared_folder(config_dir: Path) -> None:
    """The folder of the installation register, readable for the service that mounts it,
    whatever the umask says. Made before Compose would create it as root."""
    path = installation_register_path(config_dir)
    folder, _ = _open_folder(config_dir, path, create=True)
    try:
        # Only where the mode differs: Compose makes a missing folder 0755 as root, and
        # changing the mode of another account's folder is refused even to the same one.
        if stat.S_IMODE(os.fstat(folder).st_mode) != 0o755:
            os.fchmod(folder, 0o755)
    except OSError as exc:
        raise StateError(f"{path.parent} cannot be made readable: {exc}") from None
    finally:
        os.close(folder)


@contextlib.contextmanager
def lock(config_dir: Path) -> Iterator[None]:
    """One command at a time reads and rewrites the state files; a second one is refused."""
    import fcntl  # POSIX only

    path = Path(config_dir) / "security" / "names.lock"
    folder, owner = _open_folder(config_dir, path, create=True)
    try:
        fd = _open_at(folder, owner, path, os.O_RDWR | os.O_CREAT)
    finally:
        os.close(folder)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise LockHeld(
                "another papaia-ctl command is changing catalogs or add-on names; "
                "run this one again when it has ended"
            ) from None
        yield
    finally:
        os.close(fd)

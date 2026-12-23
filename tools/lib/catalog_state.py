"""Attached catalogs as core state (ADR 0049).

A catalog is a Git repository or a directory with add-ons. Its publisher may ship a name
register (`names.yaml`, `papaia.catalog-names/1`) that claims namespaces, optionally
signed (`names.yaml.sig`). `papaia-ctl catalog add | confirm | refresh | detach`
(lib/cli_catalog.py) is the only writer of what lies below:

    security/catalogs/<handle>.json                   what was accepted last
    security/catalogs/<handle>.files/<content>.json   one accepted content: its files, its
                                                     name register and its platform standing
    security/catalogs/_serials.json                   highest accepted serial per identity
    catalogs/<handle>/<content>/                      the core's own copy of that content

`<content>` is the commit, or `sha256-<hex>` of the files of a directory. A copy is never
removed or replaced: an installed add-on runs from it and may keep data in it.

For the add-on commands:

- `attached(config_dir)`, `load(config_dir, handle)` -> `CatalogState` (`identity`,
  `fingerprint`, `platform`, `namespaces`, `register()`, `content`)
- `confirmed_namespaces(config_dir)` -> namespace -> handle
- `origin_of(config_dir, path)` -> `Origin(state, content, relative, platform, ref,
  names)`: the attached catalog an add-on directory lies in, None outside the copies. An
  older copy keeps the standing and the names it was accepted with
- `content_root(config_dir, handle, content)` and `verify(config_dir, handle, content,
  relative)`: whether the files of a copy are still those that were accepted
- `installed_from(config_dir, handle, identity)`: modules installed from a catalog
- `accepted_serials(config_dir)` and `raise_serials(config_dir, serials)`: for a restore

Functions that write expect the caller to hold `name_layers.lock` (not re-entrant).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from . import catalog_fetch as cf
from . import config_owner, deployment, suite
from . import name_layers as nl

STATE_FORMAT = "papaia.catalog-state/1"
FILES_FORMAT = "papaia.catalog-files/1"
SERIALS_FORMAT = "papaia.catalog-serials/1"
CONFIRMATION_FORMAT = "papaia.catalog-confirmation/1"
NAMES_FILE = "names.yaml"
SIGNATURE_FILE = "names.yaml.sig"
# The exit code of a command that stops because a confirmation is missing.
EXIT_CONFIRMATION_REQUIRED = 4
# The catalog of the platform's own add-ons, recognised by its address and ref.
PLATFORM_CATALOG_URLS = frozenset(
    {
        "https://github.com/Fidonis/papaia-addons",
        "https://github.com/Fidonis/papaia-addons.git",
    }
)
# A commit named by its hash: the address of a catalog can serve one of a fork under it.
_OBJECT_ID = re.compile(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")
# A namespace shorter than this claims a lot of possible names; `catalog add` says so.
SHORT_NAMESPACE = 4
MAX_HANDLE_LENGTH = 40
WRITER = "papaia-ctl/catalog"
_REFUSED_CODE = "PK-INPUT-001"
_HANDLE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


class CatalogError(Exception):
    """A catalog command is refused, or catalog state cannot be used."""


# ─── state ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class CatalogState:
    handle: str  # the display name; never part of the identity
    identity: str
    source: str  # normalised URL, or the directory of a local catalog
    local: bool
    ref: str | None
    token_env: str | None
    key: str | None  # PEM of the publisher key the catalog is signed with
    content: str  # commit, or sha256 of the files of a directory
    names: Mapping | None  # the accepted names.yaml
    confirmation: str
    updated_at: int = 0

    @property
    def fingerprint(self) -> str | None:
        return None if self.key is None else suite.key_fingerprint(self.key)

    @property
    def platform(self) -> bool:
        return (
            not self.local
            and self.source in PLATFORM_CATALOG_URLS
            and _publisher_ref(self.ref)
        )

    @property
    def namespaces(self) -> frozenset[str]:
        return frozenset() if self.names is None else frozenset(self.names["namespaces"])

    @property
    def serial(self) -> int | None:
        return None if self.names is None else self.names["serial"]

    def register(self) -> nl.CatalogRegister | None:
        """The accepted name register, checked against the platform register of this core
        (InvalidRegister when a newer release holds one of its names)."""
        if self.names is None:
            return None
        return nl.load_catalog_register(dict(self.names), nl.platform())

    def document(self) -> dict:
        return {
            "format": STATE_FORMAT,
            "handle": self.handle,
            "identity": self.identity,
            "source": self.source,
            "local": self.local,
            "ref": self.ref,
            "token_env": self.token_env,
            "key": self.key,
            "content": self.content,
            "names": None if self.names is None else dict(self.names),
            "confirmation": self.confirmation,
            "updated_at": self.updated_at,
        }


def _publisher_ref(ref: str | None) -> bool:
    """Whether what `ref` names can only be put there by who publishes the repository: the
    default branch, a branch or a tag. Not a commit hash and not the ref of a pull request,
    under which the same address serves what others pushed."""
    if ref is None:
        return True
    if _OBJECT_ID.fullmatch(ref):
        return False
    if ref.startswith("refs/"):
        return ref.startswith(("refs/heads/", "refs/tags/"))
    return not ref.startswith("pull/")


def check_handle(handle: str) -> str:
    if len(handle) > MAX_HANDLE_LENGTH or not _HANDLE.fullmatch(handle):
        raise CatalogError(
            f"'{handle}' is not a catalog name (lower-case letters and digits in segments "
            f"joined by '-', at most {MAX_HANDLE_LENGTH} characters)"
        )
    return handle


def default_handle(source: cf.Source) -> str:
    """A name from the last segment of the address or directory."""
    last = source.value.rstrip("/").rsplit("/", 1)[-1].lower().removesuffix(".git")
    handle = re.sub(r"[^a-z0-9]+", "-", last).strip("-")[:MAX_HANDLE_LENGTH].strip("-")
    if not handle:
        raise CatalogError("no name can be taken from the source; give one with --name")
    return handle


def state_path(config_dir: Path, handle: str) -> Path:
    return nl.catalogs_state_dir(config_dir) / f"{check_handle(handle)}.json"


def _files_path(config_dir: Path, handle: str, content: str) -> Path:
    folder = nl.catalogs_state_dir(config_dir) / f"{check_handle(handle)}.files"
    return folder / f"{_folder_name(content)}.json"


def _serials_path(config_dir: Path) -> Path:
    return nl.catalogs_state_dir(config_dir) / "_serials.json"


def _folder_name(content: str) -> str:
    """Without the ':', which separates the parts of a Compose volume."""
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}|sha256:[0-9a-f]{64}", content):
        raise CatalogError(f"'{content}' is no commit or content hash")
    return content.replace(":", "-")


def content_root(config_dir: Path, handle: str, content: str) -> Path:
    """The folder of the core's copy of one content of a catalog."""
    return nl.catalog_content_dir(config_dir) / check_handle(handle) / _folder_name(content)


def _document(config_dir: Path, path: Path) -> object | None:
    try:
        raw = nl.read_state(config_dir, path)
        return None if raw is None else nl.parse_json(raw, path.name)
    except (nl.InvalidRegister, nl.StateError) as exc:
        raise CatalogError(str(exc)) from None


def load(config_dir: Path, handle: str) -> CatalogState | None:
    """The attached catalog `handle`, or None."""
    path = state_path(config_dir, handle)
    data = _document(config_dir, path)
    if data is None:
        return None
    fields = set(CatalogState.__dataclass_fields__) | {"format"}
    if (
        not isinstance(data, dict)
        or set(data) != fields
        or data["format"] != STATE_FORMAT
        or data["handle"] != handle
        or not isinstance(data["local"], bool)
        or type(data["updated_at"]) is not int
        or not all(isinstance(data[k], str) for k in ("identity", "source", "content",
                                                     "confirmation"))  # fmt: skip
        or not all(data[k] is None or isinstance(data[k], str)
                   for k in ("ref", "token_env", "key"))  # fmt: skip
    ):
        raise CatalogError(f"{path} is not a {STATE_FORMAT} document")
    state = CatalogState(**{k: v for k, v in data.items() if k != "format"})
    try:
        _folder_name(state.content)
        state.fingerprint  # noqa: B018 - a key that is none raises
        if state.names is not None:
            if not isinstance(state.names.get("namespaces"), list):
                raise CatalogError(f"{path}: names without namespaces")
    except (suite.SuiteError, AttributeError) as exc:
        raise CatalogError(f"{path}: {exc}") from None
    return state


def handles(config_dir: Path) -> list[str]:
    folder = nl.catalogs_state_dir(config_dir)
    try:
        # Not glob(): it takes a folder that cannot be read for an empty one.
        found = os.listdir(folder)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise CatalogError(f"{folder} cannot be read: {exc}") from None
    stems = (name.removesuffix(".json") for name in found if name.endswith(".json"))
    return sorted(stem for stem in stems if _HANDLE.fullmatch(stem))


def attached(config_dir: Path) -> dict[str, CatalogState]:
    """Every attached catalog by handle. One state that cannot be read refuses all: the
    namespaces it claims would be unknown."""
    found = {handle: load(config_dir, handle) for handle in handles(config_dir)}
    return {handle: state for handle, state in found.items() if state is not None}


def confirmed_namespaces(config_dir: Path) -> dict[str, str]:
    """namespace -> handle of the catalog that claims it."""
    return {
        namespace: handle
        for handle, state in attached(config_dir).items()
        for namespace in state.namespaces
    }


# ─── what the installation holds ─────────────────────────────────────────


def _provenance(config_dir: Path) -> dict[str, nl.Provenance]:
    data = _document(config_dir, nl.provenance_path(config_dir))
    return {} if data is None else _checked(nl.load_provenance, data)


def _tombstones(config_dir: Path) -> dict[str, nl.Tombstone]:
    data = _document(config_dir, nl.tombstones_path(config_dir))
    return {} if data is None else _checked(nl.load_tombstones, data)


def _installation(config_dir: Path) -> nl.InstallationRegister:
    data = _document(config_dir, nl.installation_register_path(config_dir))
    if data is None:
        return nl.InstallationRegister()
    return _checked(nl.load_installation_register, data, nl.platform())


def _checked(loader, *args):
    try:
        return loader(*args)
    except nl.InvalidRegister as exc:
        raise CatalogError(str(exc)) from None


def _addon_entries(config_dir: Path) -> list[dict]:
    deployed = deployment.load(config_dir)
    return [a for a in deployed.get("addons") or [] if isinstance(a, dict) and a.get("name")]


def installed_from(config_dir: Path, handle: str, identity: str) -> frozenset[str]:
    """Modules installed from the catalog: by their records, and by the directory they are
    registered at or can be rolled back to."""
    modules = {m for m, r in _provenance(config_dir).items() if r.identity == identity}
    modules |= {e.owner for e in _installation(config_dir).entries if e.catalog == identity}
    copies = os.path.realpath(nl.catalog_content_dir(config_dir) / check_handle(handle))
    for entry in _addon_entries(config_dir):
        previous = entry.get("previous")
        for record in (entry, previous if isinstance(previous, dict) else {}):
            path = record.get("path")
            if isinstance(path, str) and os.path.realpath(path).startswith(copies + os.sep):
                modules.add(str(entry["name"]))
    return frozenset(modules)


@dataclass(frozen=True)
class Origin:
    """An add-on directory inside the core's copy of an attached catalog."""

    state: CatalogState
    content: str  # of the copy the directory lies in, not necessarily the accepted one
    relative: str
    # As the copy was accepted: the catalog may be attached with another ref by now.
    platform: bool
    ref: str | None
    names: Mapping | None

    def register(self) -> nl.CatalogRegister | None:
        if self.names is None:
            return None
        return nl.load_catalog_register(dict(self.names), nl.platform())


def origin_of(config_dir: Path, path: Path) -> Origin | None:
    copies = os.path.realpath(nl.catalog_content_dir(config_dir))
    real = os.path.realpath(path)
    if not real.startswith(copies + os.sep):
        return None
    parts = real[len(copies) + 1 :].split(os.sep)
    if len(parts) < 2 or not _HANDLE.fullmatch(parts[0]):
        raise CatalogError(f"{path} lies among the catalog copies but in none of them")
    state = load(config_dir, parts[0])
    if state is None:
        raise CatalogError(f"{path} belongs to the catalog '{parts[0]}', which is not attached")
    content = parts[1].replace("sha256-", "sha256:", 1)
    _folder_name(content)
    relative = "/".join(parts[2:])
    accepted = _accepted(config_dir, state, content)
    platform = accepted.get("platform") is True and state.source in PLATFORM_CATALOG_URLS
    if content == state.content:
        return Origin(
            state, content, relative, state.platform or platform, state.ref, state.names
        )
    names = accepted.get("names")
    # A namespace the catalog has given up since is not claimed for an older copy either.
    if names is not None and not set(names.get("namespaces") or ()) <= state.namespaces:
        names = None
    return Origin(state, content, relative, platform, accepted.get("ref"), names)


def _accepted(config_dir: Path, state: CatalogState, content: str) -> dict:
    """What was kept about one content when it was accepted; empty where it is unknown or
    was accepted from another address."""
    data = _document(config_dir, _files_path(config_dir, state.handle, content))
    if (
        not isinstance(data, dict)
        or data.get("content") != content
        or data.get("source") != state.source
        or not isinstance(data.get("names"), (dict, type(None)))
    ):
        return {}
    return data


@dataclass(frozen=True)
class Verification:
    missing: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()
    # Files added next to shipped ones; folders an add-on created are not listed.
    extra: tuple[str, ...] = ()

    @property
    def intact(self) -> bool:
        return not self.missing and not self.changed


def _manifest(config_dir: Path, handle: str, content: str) -> list[cf.Entry]:
    path = _files_path(config_dir, handle, content)
    data = _document(config_dir, path)
    if (
        not isinstance(data, dict)
        or data.get("format") != FILES_FORMAT
        or data.get("content") != content
        or not isinstance(data.get("files"), dict)
    ):
        raise CatalogError(f"the list of files of the catalog '{handle}' is missing or invalid")
    entries = []
    for name, value in data["files"].items():
        mode, _, digest = str(value).partition(":")
        if mode not in (cf.FILE, cf.EXECUTABLE, cf.LINK) or ".." in name.split("/"):
            raise CatalogError(f"{path} holds an entry that is not acceptable")
        entries.append(cf.Entry(name, mode, digest))
    return entries


def verify(config_dir: Path, handle: str, content: str, relative: str = "") -> Verification:
    """Compare the shipped files of a copy below `relative` with what was accepted. Files
    of an installation (`.env`, data folders) are not part of it."""
    root = content_root(config_dir, handle, content)
    prefix = f"{relative.strip('/')}/" if relative.strip("/") else ""
    entries = [e for e in _manifest(config_dir, handle, content) if e.path.startswith(prefix)]
    if prefix and not entries:
        raise CatalogError(f"the catalog '{handle}' ships nothing below '{relative}'")
    missing, changed, extra = [], [], []
    for entry in entries:
        if not os.path.lexists(root / entry.path):
            missing.append(entry.path)
        elif cf.current_digest(root, entry) != entry.digest:
            changed.append(entry.path)
    shipped = {e.path for e in entries}
    for folder in sorted({e.path.rpartition("/")[0] for e in entries}):
        below = root / folder
        with contextlib.suppress(OSError):
            for item in os.scandir(below):
                name = f"{folder}/{item.name}" if folder else item.name
                if name.startswith(prefix) and name not in shipped and not (
                    item.name.startswith(".env") or item.is_dir(follow_symlinks=False)
                ):
                    extra.append(name)
    return Verification(tuple(sorted(missing)), tuple(sorted(changed)), tuple(sorted(extra)))


def accepted_serials(config_dir: Path) -> dict[str, int]:
    data = _document(config_dir, _serials_path(config_dir))
    if data is None:
        return {}
    if (
        not isinstance(data, dict)
        or data.get("format") != SERIALS_FORMAT
        or not isinstance(data.get("serials"), dict)
        or not all(type(v) is int and v > 0 for v in data["serials"].values())
    ):
        raise CatalogError(f"{_serials_path(config_dir)} is not a {SERIALS_FORMAT} document")
    return dict(data["serials"])


def _highest(*serials: Mapping[str, int]) -> dict[str, int]:
    merged: dict[str, int] = {}
    for table in serials:
        for identity, serial in table.items():
            merged[identity] = max(serial, merged.get(identity, 0))
    return merged


def raise_serials(config_dir: Path, serials: Mapping[str, int]) -> None:
    """Keep the higher serial per identity, so that a restored older state does not let an
    older register back in. The caller holds the lock."""
    current = accepted_serials(config_dir)
    merged = _highest(current, serials)
    if merged != current:
        with _audit_log(config_dir) as audit:
            _write_serials(audit, config_dir, merged)


# ─── proposals ───────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Proposal:
    """What a command would accept. `reasons` names what needs a confirmation; without
    one the proposal may be applied as it is."""

    action: str  # add | confirm | refresh
    current: CatalogState | None
    state: CatalogState
    fetched: cf.Fetched
    register: nl.CatalogRegister | None
    reasons: tuple[str, ...]
    changes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    unchanged: bool = False

    @property
    def confirmation(self) -> str:
        return self.state.confirmation


def confirmation_hash(identity: str, ref: str | None, content: str, names: object) -> str:
    """The hash the operator accepts: who, from where, which content, which names."""
    data = json.dumps(
        {"format": CONFIRMATION_FORMAT, "identity": identity, "ref": ref,
         "content": content, "names": names},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")  # fmt: skip
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _names_of(
    repo_root: Path, fetched: cf.Fetched, key: str | None
) -> tuple[object | None, nl.CatalogRegister | None, list[str]]:
    """The name register of the fetched content: the document, the checked register and
    what to tell the operator. With a key the signature holds before a byte is parsed."""
    found = {e.path: e for e in fetched.entries if e.path in (NAMES_FILE, SIGNATURE_FILE)}
    if any(e.mode == cf.LINK for e in found.values()):
        raise CatalogError(f"{NAMES_FILE} and {SIGNATURE_FILE} are files, not links")
    read = cf.copy_reader(fetched.folder)
    if NAMES_FILE not in found:
        if key is not None:
            raise CatalogError(f"the catalog is signed but ships no {NAMES_FILE}")
        return None, None, []
    path = fetched.folder / NAMES_FILE
    if path.stat().st_size > nl.MAX_CATALOG_BYTES:
        raise CatalogError(f"{NAMES_FILE} is larger than {nl.MAX_CATALOG_BYTES} bytes")
    raw = read(found[NAMES_FILE])
    warnings = []
    if key is not None:
        if SIGNATURE_FILE not in found:
            raise CatalogError(f"the catalog is signed but {SIGNATURE_FILE} is missing")
        try:
            suite.verify_blob(raw, read(found[SIGNATURE_FILE]), key)
        except suite.SuiteError as exc:
            raise CatalogError(f"{NAMES_FILE}: {exc}") from None
    elif SIGNATURE_FILE in found:
        warnings.append(
            f"the catalog ships {SIGNATURE_FILE}, but no publisher key is registered, so it "
            "is not verified (--key)"
        )
    try:
        document = nl.parse_yaml(raw)
        register = nl.load_catalog_register(document, nl.platform(), nl.core_reserved(repo_root))
    except nl.InvalidRegister as exc:
        raise CatalogError(str(exc)) from None
    return document, register, warnings


def _ref_warnings(state: CatalogState) -> list[str]:
    if state.local or state.source not in PLATFORM_CATALOG_URLS or state.platform:
        return []
    return [
        f"the ref '{state.ref}' is a commit hash or the ref of a pull request, which others "
        "than the publisher of the platform catalog can supply: it is attached like any "
        "other catalog; name a branch or a tag for the platform catalog"
    ]


def _claim_warnings(register: nl.CatalogRegister | None) -> list[str]:
    if register is None:
        return []
    used = {m for e in register.entries for m in (e.owner, *e.modules)}
    warnings = []
    for namespace in sorted(register.namespaces):
        if len(namespace) < SHORT_NAMESPACE:
            warnings.append(
                f"short namespace '{namespace}': it claims every module and name starting "
                f"'{namespace}-'"
            )
        if namespace not in used:
            warnings.append(
                f"broad claim: nothing of the register is in the module '{namespace}' itself, "
                f"yet the whole namespace '{namespace}' is claimed"
            )
    return warnings


def _entry_lines(register: nl.CatalogRegister | None) -> dict[tuple[str, str], str]:
    if register is None:
        return {}
    lines = {}
    for entry in register.entries:
        declarers = f", also {', '.join(sorted(entry.modules))}" if entry.modules else ""
        lines[entry.kind, entry.name] = (
            f"{entry.kind} {entry.name} (module {entry.owner}{declarers}): {entry.purpose}"
        )
    return lines


def _differences(
    old: nl.CatalogRegister | None, new: nl.CatalogRegister | None
) -> list[str]:
    before, after = _entry_lines(old), _entry_lines(new)
    lines = []
    for field in ("publisher", "contact", "serial", "namespaces"):
        was = getattr(old, field, None)
        now = getattr(new, field, None)
        if old is not None and was != now:
            show = lambda v: ", ".join(sorted(v)) if isinstance(v, frozenset) else v  # noqa: E731
            lines.append(f"{field}: {show(was)} -> {show(now)}")
    for key in sorted(set(before) | set(after)):
        if before.get(key) == after.get(key):
            continue
        if key not in after:
            lines.append(f"- {before[key]}")
        elif key not in before:
            lines.append(f"+ {after[key]}")
        else:
            lines.append(f"~ {after[key]}")
    return lines


def _taken(
    config_dir: Path, repo_root: Path, handle: str, identity: str
) -> dict[str, str]:
    """Module names a newly claimed namespace may not overlap, each with the reason."""
    taken = {name: "a name of the core" for name in nl.core_reserved(repo_root)}
    for other, state in attached(config_dir).items():
        if other != handle:
            taken.update({ns: f"claimed by the catalog '{other}'" for ns in state.namespaces})
    own = installed_from(config_dir, handle, identity)
    deployed = {str(e["name"]) for e in _addon_entries(config_dir)}
    installed = deployed | set(_provenance(config_dir)) | _installation(config_dir).modules()
    for module in installed - own:
        taken.setdefault(module, "an installed add-on")
    records = _tombstones(config_dir)
    for module in nl.tombstoned_modules(records, identity):
        # A record of an add-on that is registered again is left over, not a hold.
        if module not in deployed:
            taken.setdefault(
                module,
                f"held for an uninstalled add-on ('papaia-ctl addon forget {module}' "
                "releases it)",
            )
    return taken


def _check_claims(
    config_dir: Path,
    repo_root: Path,
    state: CatalogState,
    current: CatalogState | None,
    register: nl.CatalogRegister | None,
) -> None:
    """A newly claimed namespace overlaps nothing that is taken, and a dropped one is no
    longer used."""
    claimed = frozenset() if register is None else register.namespaces
    previous = frozenset() if current is None else current.namespaces
    if new := claimed - previous:
        taken = _taken(config_dir, repo_root, state.handle, state.identity)
        for namespace in sorted(new):
            for name, why in sorted(taken.items()):
                if nl.overlaps(namespace, name):
                    raise CatalogError(f"namespace '{namespace}' overlaps '{name}', {why}")
    if current is not None and (dropped := previous - claimed):
        used = sorted(
            {
                e.owner
                for e in _installation(config_dir).entries
                if e.catalog == current.identity and e.namespace in dropped
            }
        )
        if used:
            raise CatalogError(
                f"the catalog no longer claims {', '.join(sorted(dropped))}, which the "
                f"installed add-ons {', '.join(used)} use; uninstall them first"
            )


def _propose(
    config_dir: Path,
    repo_root: Path,
    action: str,
    handle: str,
    source: cf.Source,
    current: CatalogState | None,
    work: Path,
    *,
    ref: str | None,
    token_env: str | None,
    key: str | None,
) -> Proposal:
    fingerprint = None if key is None else suite.key_fingerprint(key)
    identity = nl.catalog_identity(source.value, fingerprint, local=source.local)
    try:
        fetched = cf.fetch(source, work, ref=ref, token_env=token_env)
    except cf.CatalogSourceError as exc:
        raise CatalogError(str(exc)) from None
    document, register, warnings = _names_of(repo_root, fetched, key)
    serials = accepted_serials(config_dir)
    floor = max(
        serials.get(identity, 0), serials.get(current.identity, 0) if current else 0
    )
    if register is not None and register.serial < floor:
        raise CatalogError(
            f"serial {register.serial} is lower than the accepted {floor}; a register never "
            "goes back"
        )
    reasons: list[str] = []
    before = None
    if current is None:
        reasons.append("new catalog")
    else:
        if current.names is not None and register is None:
            raise CatalogError(
                f"the catalog no longer ships {NAMES_FILE}; detach it and add it again"
            )
        before = _checked(current.register)
        if register is not None:
            update = nl.check_update(before, register)
            if update.refusal:
                raise CatalogError(update.refusal)
            reasons += ["names" if r == "register" else r for r in update.confirm]
        if fingerprint != current.fingerprint:
            reasons.append("publisher key")
        if ref != current.ref:
            reasons.append("ref")
    state = CatalogState(
        handle, identity, source.value, source.local, ref, token_env, key, fetched.content,
        document, confirmation_hash(identity, ref, fetched.content, document),
    )  # fmt: skip
    _check_claims(config_dir, repo_root, state, current, register)
    unchanged = (
        current is not None
        and not reasons
        and (state.content, state.token_env) == (current.content, current.token_env)
        and content_root(config_dir, handle, state.content).is_dir()
    )
    changes = [] if current is None else _differences(before, register)
    if current is not None and fingerprint != current.fingerprint:
        changes.insert(0, f"publisher key: {current.fingerprint or 'unsigned'} -> {fingerprint}")
    if current is not None and ref != current.ref:
        changes.insert(0, f"ref: {current.ref or 'default branch'} -> {ref or 'default branch'}")
    if current is not None and state.content != current.content:
        changes.append(f"content: {current.content} -> {state.content}")
    return Proposal(
        action, current, state, fetched, register, tuple(reasons), tuple(changes),
        tuple(warnings + _ref_warnings(state) + _claim_warnings(register)), unchanged,
    )  # fmt: skip


def propose_add(
    config_dir: Path,
    repo_root: Path,
    value: str,
    work: Path,
    *,
    handle: str | None = None,
    ref: str | None = None,
    key_file: Path | None = None,
    token_env: str | None = None,
) -> Proposal:
    """What attaching `value` would accept; writes nothing. `work` is an empty temporary
    directory that must outlive `apply`."""
    try:
        source = cf.parse_source(value)
        if ref is not None:
            cf.check_ref(ref)
    except cf.CatalogSourceError as exc:
        raise CatalogError(str(exc)) from None
    if source.local:
        _check_directory(config_dir, source.value)
    name = check_handle(handle or default_handle(source))
    _check_new(config_dir, name, source.value, source.local)
    return _propose(
        config_dir, repo_root, "add", name, source, None, work,
        ref=ref, token_env=token_env, key=_public_key(key_file),
    )  # fmt: skip


def _check_directory(config_dir: Path, directory: str) -> None:
    """A catalog copy is readable for everyone: never take one of a directory that holds
    the configuration, its keys and state, or the core's own copies."""
    config = os.path.realpath(config_dir)
    private = [os.path.join(config, name) for name in ("security", "catalogs")]
    if os.path.commonpath([config, directory]) == directory or any(
        os.path.commonpath([directory, folder]) == folder for folder in private
    ):
        raise CatalogError(
            f"{directory} holds the configuration of this installation or belongs to its "
            "state; it is no catalog"
        )


def _check_new(config_dir: Path, handle: str, source: str, local: bool) -> None:
    for other, state in attached(config_dir).items():
        if (state.source, state.local) == (source, local):
            raise CatalogError(f"that catalog is attached already, as '{other}'")
        if other == handle:
            raise CatalogError(
                f"a catalog named '{handle}' is attached already; give another with --name"
            )
    # The copies of a detached catalog stay under its name. Another source must not take
    # the name over, or those files would count as its own.
    for path in sorted((nl.catalogs_state_dir(config_dir) / f"{handle}.files").glob("*.json")):
        listed = _document(config_dir, path)
        if not isinstance(listed, dict) or listed.get("source") != source:
            raise CatalogError(
                f"'{handle}' still has copies of another catalog; give another name with --name"
            )


def _public_key(key_file: Path | None) -> str | None:
    if key_file is None:
        return None
    try:
        return suite.load_public_key(key_file)
    except suite.SuiteError as exc:
        raise CatalogError(str(exc)) from None


def propose_change(
    config_dir: Path,
    repo_root: Path,
    handle: str,
    work: Path,
    *,
    action: str,
    ref: str | None = None,
    key_file: Path | None = None,
    token_env: str | None = None,
) -> Proposal:
    """What `refresh` or `confirm` would accept for the attached catalog `handle`; writes
    nothing. Without `ref`, `key_file` and `token_env` the accepted ones are used; a
    catalog once signed stays signed."""
    current = load(config_dir, check_handle(handle))
    if current is None:
        raise CatalogError(f"no catalog named '{handle}' is attached")
    if ref is not None:
        try:
            cf.check_ref(ref)
        except cf.CatalogSourceError as exc:
            raise CatalogError(str(exc)) from None
    source = cf.Source(current.source, current.local)
    if source.local:
        # What held at `add` may not hold any more: the directory is someone else's.
        if not os.path.isdir(source.value) or os.path.realpath(source.value) != source.value:
            raise CatalogError(
                f"the directory {source.value} of the catalog is gone or is a link by now"
            )
        _check_directory(config_dir, source.value)
    return _propose(
        config_dir, repo_root, action, handle, source, current, work,
        ref=ref if ref is not None else current.ref,
        token_env=token_env if token_env is not None else current.token_env,
        key=_public_key(key_file) or current.key,
    )  # fmt: skip


# ─── writing ─────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _audit_log(config_dir: Path) -> Iterator[object]:
    """An open audit log before the first write: an outbox that cannot be appended to
    stops the command."""
    from . import audit_outbox
    from . import realm_sync as rs  # it imports the render path

    try:
        with audit_outbox.owned_folder(config_dir) as (folder, owner):
            log = rs.AuditLog(
                rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER,
                folder=folder, owner=owner,
            )  # fmt: skip
            with log:
                yield log
    except (audit_outbox.OutboxError, rs.RealmSyncError) as exc:
        raise CatalogError(f"the audit outbox cannot be written: {exc}") from None


def _row(audit, kind: str, name: str, what: str, operation: str, result: str, **detail):
    from .realm_sync import Change

    effect = "delete" if operation == "detach" else "write"
    error = None if result == "allowed" else _REFUSED_CODE if result == "denied" else "io"
    audit.write(
        Change(kind, name, what, operation, effect=effect), result, error, host=True,
        detail=detail or None,
    )  # fmt: skip


def _write_state(
    audit, config_dir: Path, path: Path, document: Mapping, operation: str, mode: int = 0o600
) -> None:
    name = path.relative_to(config_dir).as_posix()
    try:
        digest = nl.write_state(config_dir, path, document, mode=mode)
    except nl.StateError as exc:
        _row(audit, "file", name, "not written", operation, "error")
        raise CatalogError(str(exc)) from None
    _row(audit, "file", name, "written", operation, "allowed", statement_hash=digest)


def _write_serials(audit, config_dir: Path, serials: Mapping[str, int]) -> None:
    _write_state(
        audit, config_dir, _serials_path(config_dir),
        {"format": SERIALS_FORMAT, "serials": dict(serials)}, "serials_write",
    )  # fmt: skip


def record_refusal(config_dir: Path, handle: str, action: str) -> None:
    """An audit row for a refused command, best effort: nothing was changed."""
    if not _HANDLE.fullmatch(handle) or len(handle) > MAX_HANDLE_LENGTH:
        return
    with contextlib.suppress(CatalogError, OSError), _audit_log(config_dir) as audit:
        _row(audit, "catalog", handle, "refused", action, "denied")


@contextlib.contextmanager
def _config_fd(config_dir: Path) -> Iterator[tuple[int, tuple[int, int] | None]]:
    """The configuration directory, and for a run as root its owner, who gets what is
    created (lib/config_owner.py)."""
    owner = None
    try:
        if os.geteuid() == 0:
            fd, owner = config_owner.open_config_dir(Path(config_dir))
        else:
            fd = os.open(config_dir, os.O_RDONLY | os.O_DIRECTORY)
    except (OSError, config_owner.OwnerError) as exc:
        raise CatalogError(f"{config_dir} cannot be used: {exc}") from None
    try:
        yield fd, owner
    finally:
        os.close(fd)


def _install_content(config_dir: Path, state: CatalogState, fetched: cf.Fetched) -> None:
    """Put the fetched files into the core's copy. A copy of the same content that exists
    is kept as it is: an installed add-on may run from it."""
    name = _folder_name(state.content)
    with _config_fd(config_dir) as (config, owner):
        try:
            with cf.folder_at(config, ["catalogs", state.handle], owner) as folder:
                if _exists(folder, name):
                    return
                staging = f".staging-{secrets.token_hex(8)}"
                try:
                    with cf.folder_at(folder, [staging], owner) as target:
                        cf.write_tree(
                            target, fetched.entries, cf.copy_reader(fetched.folder),
                            owner=owner,
                        )  # fmt: skip
                    os.rename(staging, name, src_dir_fd=folder, dst_dir_fd=folder)
                finally:
                    if _exists(folder, staging):
                        shutil.rmtree(staging, dir_fd=folder)
        except (OSError, cf.CatalogSourceError) as exc:
            raise CatalogError(f"the content cannot be copied: {exc}") from None


def _exists(folder: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def apply(config_dir: Path, repo_root: Path, proposal: Proposal) -> list[str]:
    """Accept `proposal`; the caller holds the lock. Everything is checked again against
    the state as it is now. Returns warnings. Writes the catalog state last, so that a
    run that stops half way is completed by the next one."""
    state = proposal.state
    current = load(config_dir, state.handle)
    if current != proposal.current:
        raise CatalogError("the catalog was changed by another command; run this one again")
    if current is None:
        _check_new(config_dir, state.handle, state.source, state.local)
    _check_claims(config_dir, repo_root, state, current, proposal.register)
    serials = accepted_serials(config_dir)
    old = None if current is None else current.identity
    if state.serial is not None:
        floor = max(serials.get(state.identity, 0), serials.get(old, 0))
        if state.serial < floor:
            raise CatalogError(f"serial {state.serial} is lower than the accepted {floor}")

    manifest = {
        "format": FILES_FORMAT,
        "source": state.source,
        "content": state.content,
        "files": {e.path: f"{e.mode}:{e.digest}" for e in proposal.fetched.entries},
    }
    # What an add-on of this copy keeps when the catalog moves on. A content once accepted
    # from a ref of the platform's publisher stays one, whatever names it later.
    earlier = _accepted(config_dir, state, state.content)
    kept = earlier.get("platform") is True and not state.platform
    manifest["platform"] = state.platform or kept
    manifest["ref"] = earlier.get("ref") if kept else state.ref
    manifest["names"] = None if state.names is None else dict(state.names)
    operation = proposal.action
    state = replace(state, updated_at=int(time.time()))
    with _audit_log(config_dir) as audit:
        _install_content(config_dir, state, proposal.fetched)
        _write_state(
            audit, config_dir, _files_path(config_dir, state.handle, state.content),
            manifest, "files_write",
        )  # fmt: skip
        if old is not None and old != state.identity:
            _move_identity(audit, config_dir, old, state.identity)
        updated = _highest(
            serials,
            {state.identity: state.serial} if state.serial is not None else {},
            {state.identity: serials[old]} if old in serials else {},
        )
        if updated != serials:
            _write_serials(audit, config_dir, updated)
        _write_state(
            audit, config_dir, state_path(config_dir, state.handle), state.document(),
            "state_write",
        )  # fmt: skip
        _row(
            audit, "catalog", state.handle, "accepted", operation, "allowed",
            statement_hash=state.confirmation,
        )  # fmt: skip
    verification = verify(config_dir, state.handle, state.content)
    if verification.intact:
        return []
    paths = ", ".join([*verification.missing, *verification.changed][:5])
    return [
        f"the copy of this content existed already and differs from the catalog ({paths}); "
        "it is kept. Add-ons are not deployed from changed files."
    ]


def _move_identity(audit, config_dir: Path, old: str, new: str) -> None:
    """A confirmed new publisher key: the records of the old identity are the new one's."""
    records = _tombstones(config_dir)
    held = [m for m, r in records.items() if r.identity == old]
    if held:
        for module in held:
            records[module] = replace(records[module], identity=new, changed_at=int(time.time()))
        _write_state(
            audit, config_dir, nl.tombstones_path(config_dir),
            nl.tombstones_document(records), "tombstones_write",
        )  # fmt: skip
    provenance = _provenance(config_dir)
    if any(r.identity == old for r in provenance.values()):
        moved = {
            m: replace(r, identity=new) if r.identity == old else r
            for m, r in provenance.items()
        }
        _write_state(
            audit, config_dir, nl.provenance_path(config_dir),
            nl.provenance_document(moved), "provenance_write",
        )  # fmt: skip
    register = _installation(config_dir)
    if any(e.catalog == old for e in register.entries):
        entries = tuple(
            replace(e, catalog=new) if e.catalog == old else e for e in register.entries
        )
        _write_state(
            audit, config_dir, nl.installation_register_path(config_dir),
            nl.InstallationRegister(entries).document(), "names_installation_write",
            mode=0o644,
        )  # fmt: skip


@dataclass(frozen=True)
class Detached:
    held: tuple[str, ...]  # namespaces now held by a tombstone
    copies: Path  # the core's copies, which are kept


def detach(config_dir: Path, handle: str) -> Detached:
    """Forget the attached catalog `handle`; the caller holds the lock. Refused while an
    add-on of it is installed. Its namespaces stay held for its identity, its accepted
    serial and its copies stay."""
    state = load(config_dir, check_handle(handle))
    if state is None:
        raise CatalogError(f"no catalog named '{handle}' is attached")
    if used := installed_from(config_dir, handle, state.identity):
        raise CatalogError(
            f"add-ons of the catalog '{handle}' are installed: {', '.join(sorted(used))}; "
            "uninstall them first"
        )
    records = _tombstones(config_dir)
    held = []
    for namespace in sorted(state.namespaces):
        record = records.get(namespace)
        if record is not None and not record.lifted:
            continue  # held already, with what `forget` still has to remove
        records[namespace] = (
            nl.Tombstone(state.identity, int(time.time()))
            if record is None
            else replace(record, identity=state.identity, changed_at=int(time.time()),
                         lifted=False)  # fmt: skip
        )
        held.append(namespace)
    with _audit_log(config_dir) as audit:
        if held:
            _write_state(
                audit, config_dir, nl.tombstones_path(config_dir),
                nl.tombstones_document(records), "tombstones_write",
            )  # fmt: skip
        _remove_state(config_dir, state_path(config_dir, handle))
        _row(audit, "catalog", handle, "detached", "detach", "allowed")
    return Detached(tuple(held), nl.catalog_content_dir(config_dir) / handle)


def _remove_state(config_dir: Path, path: Path) -> None:
    parts = path.relative_to(config_dir).parts
    with _config_fd(config_dir) as (config, owner):
        try:
            with cf.folder_at(config, parts[:-1], owner) as folder:
                os.unlink(parts[-1], dir_fd=folder)
        except OSError as exc:
            raise CatalogError(f"{path} cannot be removed: {exc}") from None

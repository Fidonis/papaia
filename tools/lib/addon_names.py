"""What an add-on brings outside the platform register: work it out, have the operator confirm
it and record it (ADR 0049). Nothing here talks to Keycloak or Docker.

An add-on needs a confirmation when it declares a name the platform register does not list,
comes from an attached catalog other than the platform catalog, or changes its source. Every
installed add-on gets a provenance record; only the other ones are stopped by a record that
cannot be read or written.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import stat
import sys
from collections.abc import Iterator, Mapping
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

import yaml

from . import (
    addon_upgrade,
    backup,
    catalog_state,
    client_bounds,
    common,
    deployment,
    service_grants,
)
from . import catalog_fetch as cf
from . import name_layers as nl
from . import realm_sync as rs

CONFIRMATION_FORMAT = "papaia.addon-confirmation/1"
WRITER = "papaia-ctl/addon-names"
# The contract generation an add-on with names of its own declares, so that an older core
# refuses it at the compatibility gate.
CONTRACT_GENERATION = 30
# What the content hash of one add-on reads at most.
MAX_FILES = 20_000
MAX_BYTES = 512 * 1024 * 1024


class NamesError(Exception):
    """The names of an add-on cannot be checked or recorded, or the request is refused."""


class Unconfirmed(Exception):  # noqa: N818 - an outcome, not a fault
    """The operator has not confirmed the names; nothing was changed."""


def _warn(message: str) -> None:
    print(f"WARNING: {message}", file=sys.stderr, flush=True)


def _mappings(value: object) -> list[Mapping]:
    return [v for v in value if isinstance(v, Mapping)] if isinstance(value, list) else []


def _strings(value: object) -> list[str]:
    return sorted(str(v) for v in value) if isinstance(value, list) else []


def declared(module: str, manifest: Mapping) -> set[tuple[str, str]]:
    """The roles, service accounts and audiences a manifest declares, as (name, kind)."""
    return rs.declared_names(rs.Module(module, _mappings(manifest.get("exposes"))))


def register_path(repo_root: Path) -> Path:
    """The platform register of the core at `repo_root`. Stage 0 of `upgrade` judges the new
    checkouts of add-ons by the register of the release they are moved for."""
    path = Path(repo_root) / "tools" / "lib" / "names_register.json"
    return path if path.is_file() else rs.REGISTER_PATH


# ─── where an add-on comes from and what it ships ────────────────────────


def origin_of(config_dir: Path, addon_path: Path) -> catalog_state.Origin | None:
    try:
        return catalog_state.origin_of(config_dir, addon_path)
    except (catalog_state.CatalogError, nl.StateError) as exc:
        raise NamesError(str(exc)) from None


def _environments(root: Path, config_dir: Path, module: str) -> tuple[dict, dict]:
    """The values the Compose file is read with: the shipped defaults, and these under the
    installed `.env`."""
    defaults = common.parse_env_file(root / ".env.example")
    installed = common.parse_env_file(config_dir / "addons" / module / ".env")
    return defaults, {**defaults, **installed}


def data_folders(addon_path: Path, config_dir: Path, module: str) -> frozenset[str]:
    """The directories below the add-on that its Compose file mounts writable, relative to
    it: they change at run time and are not part of what the add-on ships. Read with the
    shipped defaults and with the installed `.env`, so a value set at install time does not
    change what was confirmed."""
    shipped, installed = writable_folders(addon_path, config_dir, module)
    return frozenset(shipped) | frozenset(installed)


def writable_folders(
    addon_path: Path, config_dir: Path, module: str
) -> tuple[dict[str, str], dict[str, str]]:
    """The directories below the add-on its Compose file mounts writable, as (read with the
    shipped defaults, read with the installed `.env`): path relative to the add-on, every
    link resolved -> the path as the mount names it."""
    root = Path(addon_path).resolve()
    found: list[dict[str, str]] = []
    for env in _environments(root, config_dir, module):
        folders: dict[str, str] = {}
        try:
            binds = backup.addon_bind_sources(root, env, config_dir)
        except (OSError, yaml.YAMLError, AttributeError, TypeError, ValueError):
            return {}, {}  # nothing is left out of a file that cannot be read
        for bind in binds:
            with contextlib.suppress(OSError):
                if root in bind.path.parents and not bind.path.is_file():
                    folders[bind.path.relative_to(root).as_posix()] = bind.source
        found.append(folders)
    return found[0], found[1]


def _under(path: str, folders: frozenset[str]) -> bool:
    return any(path == folder or path.startswith(f"{folder}/") for folder in folders)


def _file_digest(path: str) -> str:
    digest = hashlib.sha256()
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError as exc:
        raise NamesError(f"{path} cannot be read: {exc.strerror}") from None
    return digest.hexdigest()


def _env_file(name: str) -> bool:
    """Whether a file of this name holds the operator's values, which change at any time."""
    return name.lower().startswith(".env") and name.lower() != ".env.example"


def shipped_files(root: Path, skip: frozenset[str]) -> list[cf.Entry]:
    """The files and links an add-on ships: everything below `root` but the Git folder,
    `.env` files (`.env.example` counts) and the directories in `skip`. No link is
    followed."""
    entries: list[cf.Entry] = []
    total = 0
    pending = [""]
    while pending:
        prefix = pending.pop()
        try:
            with os.scandir(root / prefix) as scan:
                found = sorted(scan, key=lambda e: e.name)
            for item in found:
                lowered = item.name.lower()
                path = prefix + item.name
                if lowered == ".git" or path in skip:
                    continue
                info = item.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    pending.append(f"{path}/")
                    continue
                if _env_file(lowered):
                    continue
                if stat.S_ISLNK(info.st_mode):
                    target = os.fsencode(os.readlink(item.path))
                    entries.append(cf.Entry(path, cf.LINK, hashlib.sha256(target).hexdigest()))
                elif stat.S_ISREG(info.st_mode):
                    total += info.st_size
                    if total <= MAX_BYTES:
                        mode = cf.EXECUTABLE if info.st_mode & 0o100 else cf.FILE
                        entries.append(cf.Entry(path, mode, _file_digest(item.path)))
                if len(entries) > MAX_FILES or total > MAX_BYTES:
                    raise NamesError(
                        f"{root} holds more than {MAX_FILES} files or {MAX_BYTES >> 20} MiB "
                        "outside its data directories"
                    )
        except OSError as exc:
            raise NamesError(f"{root / prefix} cannot be read: {exc.strerror}") from None
    return entries


def _tree_digest(entries: list[cf.Entry]) -> str:
    try:
        return cf.tree_digest(entries)
    except UnicodeError:
        raise NamesError("a file name of the add-on is not valid UTF-8") from None


def _strings_below(document: object) -> Iterator[str]:
    """Every string a parsed document holds as a value."""
    todo, seen = [document], set()
    while todo:
        value = todo.pop()
        if isinstance(value, str):
            yield value
        elif isinstance(value, Mapping | list) and id(value) not in seen:  # YAML may recurse
            seen.add(id(value))
            todo += value.values() if isinstance(value, Mapping) else value


def _listed(value: object) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def _compose_references(compose: object) -> Iterator[tuple[object, bool]]:
    """What a Compose file reads besides itself, as written, each with whether it defines
    what runs (`include`, `extends`, `build`) and so has to be shipped with the add-on."""
    if not isinstance(compose, Mapping):
        return
    for entry in _listed(compose.get("include")):
        if not isinstance(entry, Mapping):
            yield entry, True
            continue
        yield from ((path, True) for path in _listed(entry.get("path")))
        yield from ((path, False) for path in _listed(entry.get("env_file")))
    for section in ("configs", "secrets"):
        named = compose.get(section)
        for entry in _mappings(list(named.values()) if isinstance(named, Mapping) else []):
            yield entry.get("file"), False
    services = compose.get("services")
    for service in _mappings(list(services.values()) if isinstance(services, Mapping) else []):
        extends = service.get("extends")
        if isinstance(extends, Mapping):
            yield extends.get("file"), True
        for entry in _listed(service.get("env_file")):
            yield entry.get("path") if isinstance(entry, Mapping) else entry, False
        build = service.get("build")
        if isinstance(build, str):
            yield build, True
        elif isinstance(build, Mapping):
            context, dockerfile = build.get("context", "."), build.get("dockerfile")
            yield context, True
            if isinstance(context, str) and isinstance(dockerfile, str):
                yield f"{context}/{dockerfile}", True
            more = build.get("additional_contexts")
            if isinstance(more, Mapping):
                yield from ((path, True) for path in more.values())
            else:
                yield from ((str(item).partition("=")[2], True) for item in _listed(more))


def _unhashed_references(
    root: Path, config_dir: Path, module: str, manifest: Mapping, folders: frozenset[str]
) -> Iterator[str]:
    """The files the manifest and the Compose file name that the content hash leaves out."""

    def place(written: str) -> tuple[Path, str | None]:
        target = (root / written).resolve()
        inside = target == root or root in target.parents
        return target, target.relative_to(root).as_posix() if inside else None

    def left_out(relative: str) -> bool:
        return _under(relative, folders) or ".git" in relative.lower().split("/")

    for written in _strings_below(manifest):
        try:
            target, relative = place(written)
            if relative is not None and target.is_file() and left_out(relative):
                yield relative
        except (OSError, RuntimeError, ValueError):
            continue  # a value that is no path
    path = root / "docker-compose.yml"
    if not path.is_file():
        return
    try:
        compose = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError):
        yield path.name
        return
    references = list(_compose_references(compose))
    for env in _environments(root, config_dir, module):
        for reference, defines in references:
            if not isinstance(reference, str) or "://" in reference:
                continue  # nothing, or an address the Compose file itself fixes
            written = backup.expand(reference, env)
            if not written or written.startswith("git@"):
                continue
            try:
                _, relative = place(written)
            except (OSError, RuntimeError, ValueError):
                yield written
                continue
            if relative is not None:
                if left_out(relative):
                    yield relative
            elif defines and not written.startswith(("/", "~")):
                yield written


def uncovered(
    addon_path: Path, config_dir: Path, module: str, manifest: Mapping
) -> str | None:
    """Why the content hash does not stand for the add-on: a file the core or Compose reads
    lies where the hash does not look, or a link leads there or out of the add-on."""
    root = Path(addon_path).resolve()
    folders = data_folders(root, config_dir, module)

    def left_out(path: str) -> bool:
        try:
            target = (root / path).resolve()
        except (OSError, RuntimeError, ValueError):  # RuntimeError: a loop of links
            return True
        if target == root:
            return False
        if root not in target.parents:
            return True
        relative = target.relative_to(root)
        return (
            _under(relative.as_posix(), folders)
            or ".git" in (part.lower() for part in relative.parts)
            or (_env_file(relative.name) and not target.is_dir())
        )

    read = ["papaia-app.yaml", "docker-compose.yml", ".env.example"]
    read += client_bounds.export_paths(manifest)
    links = []
    for folder, directories, files in os.walk(root):  # follows no link
        below = Path(folder).relative_to(root)
        links += [
            (below / name).as_posix()
            for name in (*directories, *files)
            if os.path.islink(os.path.join(folder, name))
            and not (name in files and _env_file(name))
        ]
        directories[:] = [
            name
            for name in directories
            if name.lower() != ".git" and (below / name).as_posix() not in folders
        ]
    found = {path for path in [*read, *links] if left_out(path)}
    found.update(_unhashed_references(root, config_dir, module, manifest, folders))
    if not found:
        return None
    return (
        f"the content hash does not cover {', '.join(sorted(found)[:5])}: what the add-on is "
        "read from lies within it and outside its data directories, and no link leads into "
        "one or out of the add-on"
    )


def content_digest(addon_path: Path, config_dir: Path, module: str) -> str:
    """`sha256:<hex>` over every shipped file of an add-on."""
    folders = data_folders(addon_path, config_dir, module)
    return _tree_digest(shipped_files(Path(addon_path).resolve(), folders))


def _catalog_content(
    config_dir: Path, addon_path: Path, module: str, origin: catalog_state.Origin
) -> str:
    """The content of an add-on in a catalog copy, once the copy is still what was fetched:
    the commit of a Git catalog, else the digest of its files."""
    handle = origin.state.handle
    folders = data_folders(addon_path, config_dir, module)
    root = catalog_state.content_root(config_dir, handle, origin.content)
    prefix = f"{origin.relative}/" if origin.relative else ""
    walked = shipped_files(Path(addon_path).resolve(), folders)
    try:
        listed = {
            e.path[len(prefix) :]: e
            for e in catalog_state._manifest(config_dir, handle, origin.content)
            if e.path.startswith(prefix)
        }
        changed = {e.path for e in walked} - set(listed)
        changed |= {
            path
            for path, entry in listed.items()
            if not _under(path, folders)
            and (
                not os.path.lexists(root / entry.path)
                or cf.current_digest(root, entry) != entry.digest
            )
        }
    except (catalog_state.CatalogError, cf.CatalogSourceError, OSError) as exc:
        raise NamesError(str(exc)) from None
    if changed:
        raise NamesError(
            f"the copy of catalog '{handle}' was changed after it was fetched: "
            f"{', '.join(sorted(changed)[:5])}"
        )
    return _tree_digest(walked) if origin.content.startswith("sha256:") else origin.content


def images(addon_path: Path) -> tuple[str, ...]:
    """The images the Compose file of an add-on names, with its shipped defaults."""
    try:
        text = (Path(addon_path) / "docker-compose.yml").read_text(encoding="utf-8")
        services = (yaml.safe_load(text) or {}).get("services") or {}
        items = services.items()
    except (OSError, yaml.YAMLError, AttributeError):
        return ()
    env = common.parse_env_file(Path(addon_path) / ".env.example")
    found = set()
    for service, spec in items:
        if not isinstance(spec, Mapping):
            continue
        image, build = spec.get("image"), spec.get("build")
        if build is not None:
            context = build.get("context") if isinstance(build, Mapping) else build
            found.add(f"{service}: built on this host from {context or '.'}")
        elif image:
            found.add(f"{service}: {backup.expand(str(image), env) or image}")
    return tuple(sorted(found))


# ─── what an add-on brings ───────────────────────────────────────────────


@dataclass(frozen=True)
class Offer:
    """An add-on as the operator is asked to accept it."""

    module: str
    version: str
    identity: str
    source: str  # what the operator reads: the directory or the catalog
    ref: str
    content: str
    catalog_content: str  # accepted content of its catalog, "" outside one
    catalog: str  # handle of its catalog, "" outside one
    foreign: bool  # from an attached catalog other than the platform catalog
    layer: str  # of its own names: `catalog` or `addon`
    declared: tuple[tuple[str, str], ...]  # (name, kind)
    own: tuple[tuple[str, str], ...]  # those the platform register does not list
    namespaces: tuple[tuple[tuple[str, str], str], ...]  # own name -> its namespace
    roles: tuple[dict, ...]
    accounts: tuple[dict, ...]
    audiences: tuple[dict, ...]
    images: tuple[str, ...]
    catalog_register: nl.CatalogRegister | None = field(default=None, compare=False)

    @property
    def restricted(self) -> bool:
        return bool(self.own) or self.foreign

    @property
    def confirmation(self) -> str:
        """The hash the operator accepts: from where, which content, which names."""
        data = json.dumps(
            {
                "format": CONFIRMATION_FORMAT,
                "module": self.module,
                "identity": self.identity,
                "content": self.content,
                "catalog_content": self.catalog_content,
                "layer": self.layer,
                "declared": self.declared,
                "namespaces": self.namespaces,
                "roles": self.roles,
                "service_accounts": self.accounts,
                "audiences": self.audiences,
                "images": self.images,
            },
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8", "surrogateescape")
        return "sha256:" + hashlib.sha256(data).hexdigest()

    def rows(self, confirmation: str) -> list[nl.InstalledName]:
        namespaces = dict(self.namespaces)
        return [
            nl.InstalledName(
                name, kind, self.module, namespaces[(name, kind)], self.layer, self.identity,
                self.ref, self.content, confirmation,
            )  # fmt: skip
            for name, kind in self.own
        ]

    def provenance(self, confirmation: str | None) -> nl.Provenance:
        def of(kind: str) -> tuple[str, ...]:
            return tuple(sorted(n for n, k in self.declared if k == kind))

        return nl.Provenance(
            self.identity, self.ref, self.content, self.version,
            of("role"), of("service-account"), of("audience"), confirmation,
        )  # fmt: skip


def _details(manifest: Mapping, register: rs.Register) -> tuple[tuple, tuple, tuple]:
    roles: dict[str, dict] = {}
    accounts: dict[str, dict] = {}
    audiences: dict[str, dict] = {}
    for entry in _mappings(manifest.get("exposes")):
        audience = entry.get("audience")
        if isinstance(audience, str) and audience:
            row = audiences.setdefault(
                audience, {"audience": audience, "effects": set(), "tools": set()}
            )
            for operation in _mappings(entry.get("operations")):
                row["tools"].add(f"{operation.get('name')} ({operation.get('effect') or '?'})")
                row["effects"].add(str(operation.get("effect") or "?"))
        for role in _mappings(entry.get("roles")):
            name = role.get("name")
            if isinstance(name, str) and name:
                roles[name] = {"name": name, "admin": name.endswith("-admin")}
        for account in _mappings(entry.get("service_accounts")):
            name = account.get("id")
            if isinstance(name, str) and name:
                accounts[name] = {"id": name} | {
                    key: _strings(account.get(key))
                    for key in ("roles", "audiences", "effects", "realm_management_roles")
                }
    for name, row in roles.items():
        row["platform"] = register.platform_lists(name, "role")
    for name, row in accounts.items():
        row["platform"] = register.platform_lists(name, "service-account")
    for name, row in audiences.items():
        row["platform"] = register.platform_lists(name, "audience")
        row["effects"], row["tools"] = sorted(row["effects"]), sorted(row["tools"])
    return tuple(
        tuple(found[name] for name in sorted(found)) for found in (roles, accounts, audiences)
    )


def _namespace(
    name: str, kind: str, module: str, register: nl.CatalogRegister | None, platform: nl.Platform
) -> str:
    if register is None:
        return module
    for namespace in sorted(register.namespaces, key=len, reverse=True):
        with contextlib.suppress(nl.InvalidName):
            nl.validate_installation(name, kind, namespace, platform)
            return namespace
    return register.namespace_of(module) or module


def offer(
    config_dir: Path, repo_root: Path, module: str, addon_path: Path, manifest: Mapping
) -> Offer:
    register = rs.load_register(register_path(repo_root))
    platform = nl.platform(register_path(repo_root))
    names = sorted(declared(module, manifest), key=lambda n: (n[1], n[0]))
    own = tuple(n for n in names if not register.platform_lists(*n))
    origin = origin_of(config_dir, addon_path)
    identity = nl.install_identity(
        own_names=bool(own),
        catalog=None if origin is None else origin.state.identity,
        platform_catalog=origin is not None and origin.platform,
    )
    foreign = origin is not None and not origin.platform
    version = addon_upgrade.manifest_version(manifest) or ""
    catalog_register = None
    if origin is None:
        try:
            content = content_digest(addon_path, config_dir, module)
        except NamesError as exc:
            if own or foreign:
                raise
            # An add-on that needs no confirmation is not stopped by what lies next to it.
            _warn(f"'{module}' is not recorded: {exc}")
            content = ""
        source, ref = str(addon_path), version or f"path:{Path(addon_path).name}"
        catalog_content = handle = ""
    else:
        handle = origin.state.handle
        content = _catalog_content(config_dir, addon_path, module, origin)
        source = f"catalog '{handle}' ({origin.state.source})"
        ref, catalog_content = origin.ref or origin.content, origin.content
        if own or foreign:
            try:
                catalog_register = origin.register()
            except nl.InvalidRegister as exc:
                raise NamesError(f"the names of catalog '{handle}': {exc}") from None
    roles, accounts, audiences = _details(manifest, register)
    return Offer(
        module, version, identity, source, ref, content, catalog_content, handle, foreign,
        "addon" if catalog_register is None else "catalog", tuple(names), own,
        tuple((n, _namespace(*n, module, catalog_register, platform)) for n in own),
        roles, accounts, audiences, images(addon_path), catalog_register,
    )  # fmt: skip


# ─── what is recorded ────────────────────────────────────────────────────


@dataclass(frozen=True)
class Records:
    register: nl.InstallationRegister
    provenance: dict[str, nl.Provenance]
    tombstones: dict[str, nl.Tombstone]


def read_records(config_dir: Path) -> Records:
    def read(path: Path, loader, empty):
        try:
            raw = nl.read_state(config_dir, path)
            return empty if raw is None else loader(nl.parse_json(raw, str(path)))
        except (nl.StateError, nl.InvalidRegister, OSError) as exc:
            raise NamesError(str(exc)) from None

    return Records(
        read(
            nl.installation_register_path(config_dir),
            lambda data: nl.load_installation_register(data, nl.platform()),
            nl.InstallationRegister(),
        ),
        read(nl.provenance_path(config_dir), nl.load_provenance, {}),
        read(nl.tombstones_path(config_dir), nl.load_tombstones, {}),
    )


def held_modules(records: Records | None) -> list[str]:
    """The names uninstalled add-ons still hold: a client one of them left behind stays
    its own, so no other add-on may export it."""
    return [] if records is None else [m for m, r in records.tombstones.items() if not r.lifted]


def snapshot(records: Records | None, module: str) -> dict | None:
    """What was confirmed of `module`, in the form `addon upgrade` keeps for the way back.
    None where nothing was confirmed: the way back records the old version anew then."""
    if records is None:
        return None
    found = records.provenance.get(module)
    if not records.register.of(module) and (found is None or found.confirmation is None):
        return None
    return recorded(records, module)


def recorded(records: Records | None, module: str) -> dict | None:
    """What is recorded of `module`, confirmed or not, as `Writer.restore` takes it: rows and
    provenance exactly. None where the records cannot be read."""
    if records is None:
        return None
    found = records.provenance.get(module)
    if found is not None:
        found = {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(found).items()}
    return {"provenance": found, "rows": [asdict(r) for r in records.register.of(module)]}


@contextlib.contextmanager
def _audit_log(config_dir: Path, correlation_id: str) -> Iterator[rs.AuditLog]:
    """The audit log, open for one write only: the file is locked while it is open, and the
    render of the same command writes to it too."""
    from . import audit_outbox

    with audit_outbox.owned_folder(config_dir) as (folder, owner), rs.AuditLog(
        rs.audit_path(config_dir), correlation_id, writer=WRITER, folder=folder, owner=owner
    ) as log:
        yield log


@dataclass
class Writer:
    """The state files, under their lock. `ready` is False where they cannot be written and
    the add-on needs no record."""

    config_dir: Path
    ready: bool
    correlation_id: str = field(default_factory=rs.new_correlation_id)

    def record(self, o: Offer, confirmation: str | None, operation: str) -> None:
        if not self.ready or not (o.content or confirmation):
            return
        rows = o.rows(confirmation) if confirmation and o.own else []
        try:
            self._replace(o.module, rows, o.provenance(confirmation), operation)
        except (NamesError, nl.InvalidRegister) as exc:
            if o.restricted or confirmation:
                raise NamesError(str(exc)) from None
            _warn(f"'{o.module}' is not recorded: {exc}")

    def restore(self, module: str, kept: Mapping, operation: str) -> None:
        """Put back what `snapshot` kept."""
        if not self.ready:
            return
        try:
            rows = [nl.InstalledName(**row) for row in kept["rows"]]
            record = kept["provenance"]
            if record is not None:
                record = nl.Provenance(
                    **{k: tuple(v) if isinstance(v, list) else v for k, v in record.items()}
                )
            self._replace(module, rows, record, operation)
        except (KeyError, TypeError, AttributeError, nl.InvalidRegister) as exc:
            raise NamesError(f"what was recorded of '{module}' before cannot be put back: {exc}") \
                from None  # fmt: skip

    def _replace(
        self, module: str, rows: list, record: nl.Provenance | None, operation: str
    ) -> None:
        records = read_records(self.config_dir)
        others = [r for r in records.register.entries if r.owner != module]
        register = None
        if rows or len(others) != len(records.register.entries):
            register = nl.InstallationRegister(tuple(others + rows)).document()
        modules = dict(records.provenance)
        if record is None:
            modules.pop(module, None)
        else:
            modules[module] = record
        provenance = None
        if modules != records.provenance:
            provenance = nl.provenance_document(modules)
        # The register first: a confirmation that is recorded without its rows stops the sync.
        if register is not None:
            path = nl.installation_register_path(self.config_dir)
            self.write(path, register, operation, mode=0o644)
        if provenance is not None:
            self.write(nl.provenance_path(self.config_dir), provenance, operation)

    def write(self, path: Path, document: Mapping, operation: str, mode: int = 0o600) -> None:
        from . import audit_outbox

        name = path.relative_to(self.config_dir).as_posix()
        operation = f"addon_names.{operation}"
        try:
            with _audit_log(self.config_dir, self.correlation_id) as log:
                try:
                    digest = nl.write_state(self.config_dir, path, document, mode=mode)
                except nl.StateError:
                    log.write(rs.Change("file", name, "not written", operation), "error", "io",
                              host=True)  # fmt: skip
                    raise
                log.write(rs.Change("file", name, "written", operation), "allowed", host=True,
                          detail={"statement_hash": digest})  # fmt: skip
        except (nl.StateError, audit_outbox.OutboxError, rs.RealmSyncError, OSError) as exc:
            raise NamesError(str(exc)) from None


def _register_unwritable(config_dir: Path) -> str | None:
    """Why the installation register cannot be written, with what repairs it."""
    folder = nl.installation_register_path(config_dir).parent
    if folder.is_dir() and not os.access(folder, os.W_OK | os.X_OK):
        return (
            f"{folder} is not writable for this account (Docker creates a missing bind mount "
            f"source as root); run: sudo chown -R {os.getuid()}:{os.getgid()} {folder}"
        )
    try:
        nl.ensure_shared_folder(config_dir)  # for a root run: no folder the group may write
    except nl.StateError as exc:
        return str(exc)
    return None


@contextlib.contextmanager
def writing(
    config_dir: Path, *, required: bool, offer: Offer | None = None
) -> Iterator[Writer]:
    """The lock of the state files. Where they or the audit log cannot be had, an add-on that
    needs a record (`required`) is refused, before any change, and any other goes on without
    one. A lock another command holds refuses both. `offer`: what is about to be recorded."""
    from . import audit_outbox

    config_dir = Path(config_dir)
    writer = Writer(config_dir, True)
    with contextlib.ExitStack() as held:
        try:
            held.enter_context(nl.lock(config_dir))
            with _audit_log(config_dir, writer.correlation_id):
                pass
        except nl.LockHeld as exc:
            raise NamesError(str(exc)) from None
        except (nl.StateError, audit_outbox.OutboxError, rs.RealmSyncError, OSError) as exc:
            if required:
                raise NamesError(str(exc)) from None
            _warn(f"the names of add-ons are not recorded: {exc}")
            writer.ready = False
        if required:
            # What would refuse the write refuses before any change.
            records = read_records(config_dir)
            if offer is not None and (
                offer.own or any(r.owner == offer.module for r in records.register.entries)
            ):
                if problem := _register_unwritable(config_dir):
                    raise NamesError(problem)
        yield writer


# ─── review ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Review:
    offer: Offer
    previous_identity: str | None  # the source of the version installed now
    confirmed: bool  # the recorded confirmation is this very one
    refusals: tuple[str, ...]
    # Refused at install and upgrade; on the way back the sync leaves such a client out.
    export_refusals: tuple[str, ...]
    records: Records | None  # None: the state cannot be read
    # What the add-on's service accounts ask to be granted; recorded with the confirmation
    # (ADR 0060).
    requests: tuple[service_grants.Request, ...] = ()

    @property
    def required(self) -> bool:
        if self.confirmed:
            return False
        return self.offer.restricted or self.previous_identity not in (None, self.offer.identity)


def installed_identity(
    config_dir: Path, repo_root: Path, module: str, addon_path: Path
) -> str | None:
    """The identity of the version in `addon_path`, for an add-on without a record."""
    manifest, _ = deployment.load_addon_manifest(addon_path)
    if manifest is None:
        return None
    register = rs.load_register(register_path(repo_root))
    own = any(not register.platform_lists(*n) for n in declared(module, manifest))
    origin = origin_of(config_dir, addon_path)
    return nl.install_identity(
        own_names=own,
        catalog=None if origin is None else origin.state.identity,
        platform_catalog=origin is not None and origin.platform,
    )


def review(
    config_dir: Path,
    repo_root: Path,
    module: str,
    addon_path: Path,
    manifest: Mapping,
    *,
    current_path: Path | None = None,
    way_back: bool = False,
) -> Review:
    """What registering `addon_path` as `module` means. Changes nothing. `current_path`: the
    directory the add-on is registered at, when it is installed. `way_back`: a rollback to a
    version that was installed before."""
    o = offer(config_dir, repo_root, module, addon_path, manifest)
    try:
        records = read_records(config_dir)
    except NamesError as exc:
        if o.restricted:
            raise
        _warn(f"the record of add-on names cannot be used: {exc}")
        records = None
    recorded = records.provenance.get(module) if records else None
    previous = None if recorded is None else recorded.identity
    if previous is None and current_path is not None:
        try:
            previous = installed_identity(config_dir, repo_root, module, current_path)
        except NamesError:
            if o.restricted:
                raise
    installed = _installed_modules(config_dir)
    # An uninstall that was cut off leaves its records behind; they confirm nothing.
    uninstalled = module not in installed and module in held_modules(records)
    confirmed = (
        not uninstalled and recorded is not None and recorded.confirmation == o.confirmation
    )
    exports = client_bounds.export_refusals(
        addon_path, manifest, module,
        client_bounds.bounds(repo_root, [*installed, *held_modules(records)]),
        restricted=o.restricted,
    )  # fmt: skip
    refusals = tuple(
        _refusals(
            config_dir, repo_root, o, addon_path, manifest, records, previous, installed,
            way_back,
        )  # fmt: skip
    )
    requests = tuple(grant_requests(config_dir, repo_root, o, records))
    return Review(o, previous, confirmed, refusals, tuple(exports), records, requests)


def check_again(
    config_dir: Path,
    repo_root: Path,
    before: Review,
    addon_path: Path,
    *,
    current_path: Path | None = None,
    way_back: bool = False,
) -> None:
    """The review once more, under the lock and right before the add-on is registered: it
    is still what was confirmed, and nothing that came up since refuses it. An export the
    sync would leave out does not close a way back."""
    manifest, reason = deployment.load_addon_manifest(addon_path)
    if manifest is None:
        raise NamesError(reason)
    again = review(
        config_dir, repo_root, before.offer.module, addon_path, manifest,
        current_path=current_path, way_back=way_back,
    )  # fmt: skip
    if again.offer.confirmation != before.offer.confirmation:
        raise NamesError(f"{addon_path} changed while it was being registered; run this again")
    refusals = [*again.refusals, *(() if way_back else again.export_refusals)]
    if refusals:
        raise NamesError("; ".join(refusals))


def _declares_generation(manifest: Mapping) -> bool:
    requires = manifest.get("requires")
    value = requires.get("addon_api") if isinstance(requires, Mapping) else None
    items = value if isinstance(value, list) else [value]
    return bool(items) and all(
        type(item) is int and item >= CONTRACT_GENERATION for item in items
    )


def _installed_modules(config_dir: Path) -> list[str]:
    deployed = deployment.load(config_dir) or {}
    return [
        a["name"]
        for a in deployed.get("addons") or []
        if isinstance(a, Mapping) and isinstance(a.get("name"), str)
    ]


def _refusals(
    config_dir: Path,
    repo_root: Path,
    o: Offer,
    addon_path: Path,
    manifest: Mapping,
    records: Records | None,
    previous: str | None,
    installed: list[str],
    way_back: bool,
) -> Iterator[str]:
    module = o.module
    strong = previous not in (None, nl.PLATFORM_IDENTITY) and not nl.is_weak(previous)
    if strong and previous != o.identity:
        yield (
            f"'{module}' was installed from {previous}, and an add-on does not move to "
            "another source. Uninstall it, release its name with 'papaia-ctl addon forget "
            f"{module}', then install it."
        )
    held = {}
    if records is not None:
        # A held name of an add-on that is installed does not count.
        held = {m: r for m, r in records.tombstones.items() if m not in installed}
        refusal = nl.tombstone_refusal(held, module, o.identity)
        if refusal:
            yield refusal
    if module in rs.CORE_PROFILE_NAMES:
        yield f"'{module}' is a module of the core; an add-on takes another name"
    register = rs.load_register(register_path(repo_root))
    if not o.restricted:
        yield from _core_profile_refusals(o, register)
        return
    # A version from before the contract generation cannot declare it.
    if o.own and not way_back and not _declares_generation(manifest):
        yield (
            f"'{module}' brings names of its own, so its manifest declares "
            f"requires.addon_api: [{CONTRACT_GENERATION}]"
        )
    if o.restricted and (gap := uncovered(addon_path, config_dir, module, manifest)):
        yield gap
    platform = nl.platform(register_path(repo_root))
    if o.foreign and module in platform.modules | nl.core_reserved(repo_root):
        yield (
            f"'{module}' is a module of the platform; an add-on of an attached catalog takes "
            "another name"
        )
    yield from _platform_name_refusals(o, installed, register)
    if o.layer == "catalog":
        for name, kind in o.own:
            entry = o.catalog_register.lookup(name, kind)
            if entry is None or (module != entry.owner and module not in entry.modules):
                yield f"the name register of its catalog gives {module} no {kind} '{name}'"
    if records is not None:
        yield from _layer_refusals(config_dir, repo_root, o, records, held)


def _core_profile_refusals(o: Offer, register: rs.Register) -> Iterator[str]:
    """Names the platform register gives a profile of the core and the add-on declares."""
    lookup = {
        "role": register.roles.get,
        "service-account": register.service_accounts.get,
        "audience": register.audience,
    }
    for name, kind in o.declared:
        entry = lookup[kind](name)
        if (
            entry is not None
            and entry.owner in rs.CORE_PROFILE_NAMES
            and not entry.declared_by(o.module)
        ):
            yield (
                f"{kind.replace('-', ' ')} '{name}' belongs to the core ({entry.owner}), "
                f"not to {o.module}"
            )


def _platform_name_refusals(
    o: Offer, installed: list[str], register: rs.Register
) -> Iterator[str]:
    """Platform names an add-on with names of its own, or from another catalog, declares
    without the platform register giving them to it."""
    rows = o.rows(o.confirmation)
    candidate = register.with_installation(nl.InstallationRegister(tuple(rows)))
    for name, kind in o.declared:
        if (name, kind) in o.own:
            continue
        if kind == "audience":
            refusal = rs.audience_claim_refusal(candidate, o.module, name, frozenset(installed))
            entry = register.audience(name)
            if (
                refusal is None
                and entry is not None
                and not entry.declared_by(o.module)
                and o.module not in rs.AUDIENCE_ADDONS.get(name, ())
            ):
                refusal = f"audience '{name}' belongs to {entry.owner}, not to {o.module}"
        else:
            entries = register.roles if kind == "role" else register.service_accounts
            entry = entries.get(name)
            refusal = None
            if entry is not None and not entry.declared_by(o.module):
                refusal = f"{kind.replace('-', ' ')} '{name}' {entry.refusal()}, not {o.module}"
        if refusal:
            yield refusal


def grant_requests(
    config_dir: Path, repo_root: Path, o: Offer, records: Records | None
) -> list[service_grants.Request]:
    """What the service accounts of `o` ask the operator to grant: the audiences outside
    their namespace that other modules serve for services (lib/service_grants.py)."""
    rows = o.rows(o.confirmation)
    if records is None or not rows:
        return []
    others = [r for r in records.register.entries if r.owner != o.module]
    try:
        candidate = rs.load_register(register_path(repo_root)).with_installation(
            nl.InstallationRegister(tuple(others + rows))
        )
    except nl.InvalidRegister:
        return []
    return service_grants.requests(
        candidate, service_grants.offers(config_dir, repo_root, candidate), o.accounts
    )


def _layer_refusals(
    config_dir: Path,
    repo_root: Path,
    o: Offer,
    records: Records,
    held: Mapping[str, nl.Tombstone],
) -> Iterator[str]:
    """What the own names are refused for against the other add-ons, catalogs and holds."""
    rows = o.rows(o.confirmation)
    if not rows:
        return
    platform, reserved = nl.platform(register_path(repo_root)), nl.core_reserved(repo_root)
    try:
        for row in rows:
            nl.validate_installation(row.name, row.kind, row.namespace, platform, reserved)
        others = [r for r in records.register.entries if r.owner != o.module]
        nl.InstallationRegister(tuple(others + rows)).document()
    except (nl.InvalidName, nl.InvalidRegister) as exc:
        yield str(exc)
        return
    namespaces = sorted({row.namespace for row in rows})
    try:
        claimed = catalog_state.confirmed_namespaces(config_dir)
    except (catalog_state.CatalogError, nl.StateError) as exc:
        raise NamesError(str(exc)) from None
    for namespace in namespaces:
        for other, handle in sorted(claimed.items()):
            if handle != o.catalog and nl.overlaps(namespace, other):
                yield f"the namespace '{namespace}' belongs to the attached catalog '{handle}'"
    for module in sorted(nl.tombstoned_modules(held, o.identity)):
        if module != o.module and any(nl.overlaps(ns, module) for ns in namespaces):
            yield (
                f"'{module}' is held for an uninstalled add-on; 'papaia-ctl addon forget "
                f"{module}' releases it"
            )
    register = rs.load_register(register_path(repo_root))
    candidate = register.with_installation(nl.InstallationRegister(tuple(rows)))
    # A foreign audience an account may be granted is no refusal: it is shown with the names
    # and recorded once they are confirmed (ADR 0060). Every other one stays refused.
    asked = {(r.account, r.audience) for r in grant_requests(config_dir, repo_root, o, records)}
    for account in o.accounts:
        _, _, notes = rs.account_limits(
            candidate, account["id"], o.module, account["roles"], account["audiences"],
            frozenset(a for acc, a in asked if acc == account["id"]),
        )
        yield from notes
        if account["realm_management_roles"] and (account["id"], "service-account") in o.own:
            yield (
                f"service account {account['id']}: an account of an installed add-on holds "
                "no realm-management role"
            )


# ─── confirmation ────────────────────────────────────────────────────────


def summary(review: Review) -> dict:
    """The review for a program (`--json`)."""
    o = review.offer
    return {
        "module": o.module,
        "version": o.version,
        "confirmation_required": review.required,
        "hash": o.confirmation,
        "identity": o.identity,
        "previous_identity": review.previous_identity,
        "source": o.source,
        "content": o.content,
        "catalog_content": o.catalog_content,
        "own_names": [{"name": name, "kind": kind} for name, kind in o.own],
        "roles": list(o.roles),
        "service_accounts": list(o.accounts),
        "audiences": list(o.audiences),
        "service_grants": [
            {"account": r.account, "audience": r.audience, "effects": "".join(r.effects),
             "served_by": r.module, "declared": "".join(r.declared)}
            for r in review.requests
        ],
        "images": list(o.images),
        "refusals": [*review.refusals, *review.export_refusals],
    }


def describe(review: Review) -> str:
    """What the operator reads before confirming."""
    o = review.offer
    lines = [
        f"Add-on {o.module} {o.version or '(no version)'} asks for a confirmation of its source "
        "and names:",
        f"  source:   {o.source}",
        f"  identity: {o.identity}",
        f"  content:  {o.content}",
    ]
    if o.catalog_content and o.catalog_content != o.content:
        lines.append(f"  catalog:  {o.catalog_content}")
    if review.previous_identity not in (None, o.identity):
        lines.append(f"  installed now from: {review.previous_identity}")
    own = set(o.own)

    def mark(name: str, kind: str) -> str:
        return "own name" if (name, kind) in own else "platform name"

    if o.roles:
        lines.append("  realm roles:")
        for role in o.roles:
            admin = "; also added to papaia-admin" if role["admin"] else ""
            lines.append(f"    {role['name']} ({mark(role['name'], 'role')}{admin})")
    if o.accounts:
        lines.append("  service accounts:")
        for account in o.accounts:
            lines.append(f"    {account['id']} ({mark(account['id'], 'service-account')})")
            for key in ("roles", "audiences", "effects", "realm_management_roles"):
                if account[key]:
                    lines.append(f"      {key.replace('_', ' ')}: {', '.join(account[key])}")
    if o.audiences:
        lines.append("  audiences:")
        for audience in o.audiences:
            effects = ", ".join(audience["effects"]) or "none declared"
            name = audience["audience"]
            lines.append(f"    {name} ({mark(name, 'audience')}); effects: {effects}")
            lines += [f"      {tool}" for tool in audience["tools"]]
    if review.requests:
        lines.append("  service grants asked for (recorded with this confirmation):")
        for r in review.requests:
            lines.append(
                f"    {r.account} -> {r.audience} ({''.join(r.effects)}); {r.audience} is "
                f"served by {r.module}, which declares {''.join(r.declared) or 'no effect'}"
            )
        lines.append(
            "    The confirmation covers the account's declaration above; what the serving "
            "module declares is read when the grant is recorded and again by every realm sync, "
            "and a grant it no longer allows stays inactive."
        )
        if any(r.audience == service_grants.REGISTRY_AUDIENCE for r in review.requests):
            lines.append(f"    Note: {service_grants.REGISTRY_NOTE}.")
    if o.images:
        lines.append("  images:")
        lines += [f"    {image}" for image in o.images]
    lines.append(f"  confirmation: {o.confirmation}")
    # Control and direction characters of a foreign manifest are not printed.
    return "\n".join("".join(c if c.isprintable() else "?" for c in line) for line in lines)


def confirm(
    review: Review,
    accept: str | None,
    *,
    command: str,
    interactive: bool,
    option: str = "--accept-names=",
) -> str | None:
    """The confirmation to record: the hash once the operator accepted it, now or for the
    very same content before; None for an add-on that needs none. `command` and `option` are
    what the operator repeats with the hash."""
    o = review.offer
    if not review.required:
        return o.confirmation if review.confirmed else None
    if accept == o.confirmation:
        return accept
    print(describe(review), file=sys.stderr)
    if accept is not None:
        print(
            f"ERROR: {option}{accept} does not confirm what is shown above; nothing was "
            "changed.",
            file=sys.stderr,
        )
    elif interactive:
        print("Confirm this source and these names? [y/N] ", end="", file=sys.stderr, flush=True)
        if sys.stdin.readline().strip().lower() in ("y", "yes"):
            return o.confirmation
        print("Not confirmed; nothing was changed.", file=sys.stderr)
    else:
        print(
            f"ERROR: add-on '{o.module}' needs a confirmation; nothing was changed. -y does "
            f"not confirm names. To confirm what is shown above:\n"
            f"  {command} {option}{o.confirmation}",
            file=sys.stderr,
        )
    raise Unconfirmed


# ─── after installation ──────────────────────────────────────────────────


def restricted(config_dir: Path, module: str, addon_path: Path, manifest: Mapping) -> bool:
    """Whether the installed add-on has names of its own or comes from a foreign catalog."""
    register = rs.load_register()
    if any(not register.platform_lists(*n) for n in declared(module, manifest)):
        return True
    try:
        origin = origin_of(config_dir, addon_path)
    except NamesError:
        return True
    return origin is not None and not origin.platform


_CHANGED = "it was changed after it was confirmed"


def unverified(
    config_dir: Path, module: str, addon_path: Path, manifest: Mapping | None = None
) -> tuple[str, nl.Provenance | None] | None:
    """(why, record) where what lies at `addon_path` is not what was confirmed for `module`,
    or that cannot be told; None otherwise, also for an add-on that needed no confirmation."""
    try:
        recorded = read_records(config_dir).provenance.get(module)
    except NamesError as exc:
        if manifest is None:
            manifest = deployment.load_addon_manifest(addon_path)[0] or {}
        if restricted(config_dir, module, addon_path, manifest):
            return f"what was confirmed cannot be read: {exc}", None
        _warn(f"the record of add-on names cannot be used: {exc}")
        return None
    if recorded is None or recorded.confirmation is None:
        return None
    try:
        origin = origin_of(config_dir, addon_path)
        if origin is None:
            content = content_digest(addon_path, config_dir, module)
        else:
            content = _catalog_content(config_dir, addon_path, module, origin)
        if content != recorded.content:
            return _CHANGED, recorded
        # The data directories follow the installed `.env`: they may cover more by now.
        if manifest is None:
            manifest = deployment.load_addon_manifest(addon_path)[0] or {}
        gap = None
        if restricted(config_dir, module, addon_path, manifest):
            gap = uncovered(addon_path, config_dir, module, manifest)
    except NamesError as exc:
        return str(exc), recorded
    return None if gap is None else (gap, recorded)


def start_refusal(
    config_dir: Path, module: str, addon_path: Path, manifest: Mapping | None = None
) -> str | None:
    """Why a confirmed add-on is not started: what lies there is not what was confirmed."""
    found = unverified(config_dir, module, addon_path, manifest)
    if found is None:
        return None
    if found[0] != _CHANGED:
        return f"addon '{module}': {found[0]}"
    return (
        f"addon '{module}' was changed after it was confirmed, so it is not started. "
        f"'papaia-ctl addon install {module} --path={addon_path}' shows it again to confirm."
    )


def record_installed(config_dir: Path, repo_root: Path) -> tuple[list[str], list[tuple[str, str]]]:
    """A provenance record for every installed add-on that has none. Returns the recorded
    ones and (name, why) of those left out."""
    deployed = deployment.load(config_dir) or {}
    entries = [
        a
        for a in deployed.get("addons") or []
        if isinstance(a, Mapping) and isinstance(a.get("name"), str)
    ]
    if not entries:
        return [], []
    recorded: list[str] = []
    skipped: list[tuple[str, str]] = []
    with writing(config_dir, required=False) as writer:
        if not writer.ready:
            return [], [(e["name"], "the state cannot be written") for e in entries]
        try:
            modules = dict(read_records(config_dir).provenance)
        except NamesError as exc:
            return [], [(e["name"], str(exc)) for e in entries]
        for entry in entries:
            name = entry["name"]
            if name in modules:
                continue
            try:
                path = deployment.resolve_addon_path(entry, repo_root)
                manifest, reason = deployment.load_addon_manifest(path)
                if manifest is None:
                    raise NamesError(reason)
                o = offer(config_dir, repo_root, name, path, manifest)
                if not o.content:
                    raise NamesError("its content cannot be read")
                ref = str(entry.get("version") or f"path:{path.name}")
                record = replace(o, ref=ref).provenance(None)
                nl.provenance_document({**modules, name: record})
            except (NamesError, nl.InvalidRegister, OSError, ValueError, KeyError, TypeError,
                    AttributeError) as exc:  # fmt: skip
                skipped.append((name, str(exc)))
                continue
            modules[name] = record
            recorded.append(name)
        if recorded:
            writer.write(
                nl.provenance_path(config_dir), nl.provenance_document(modules), "record"
            )
    return recorded, skipped


def preflight_findings(config_dir: Path, repo_root: Path) -> tuple[list[str], list[str]]:
    """(findings, warnings) of an upgrade to the release at `repo_root`: names installed
    add-ons hold that this release registers or reserves. Reads only."""
    try:
        path = nl.installation_register_path(config_dir)
        raw = nl.read_state(config_dir, path)
        if raw is None:
            return [], []
        data = nl.parse_json(raw, str(path))
    except (nl.StateError, nl.InvalidRegister, OSError) as exc:
        return [], [f"the names of installed add-ons are not checked against the release: {exc}"]
    repo_root = Path(repo_root)
    try:
        known = nl.platform(register_path(repo_root))
        nl.load_installation_register(data, known, nl.core_reserved(repo_root))
    except (nl.InvalidName, nl.InvalidRegister) as exc:
        return [
            f"the release takes a name an installed add-on holds, or refuses its record: {exc}. "
            "Uninstall that add-on before the upgrade."
        ], []
    return [], []


def catalog_addon_path(config_dir: Path, handle: str, module: str) -> Path:
    """The directory of add-on `module` in the accepted copy of catalog `handle`."""
    try:
        state = catalog_state.load(config_dir, catalog_state.check_handle(handle))
        if state is None:
            raise NamesError(f"no catalog '{handle}' is attached")
        root = catalog_state.content_root(config_dir, handle, state.content)
    except (catalog_state.CatalogError, nl.StateError) as exc:
        raise NamesError(str(exc)) from None
    found = []
    for folder in [root, *sorted(root.glob("*")), *sorted(root.glob("*/*"))]:
        parts = folder.relative_to(root).parts
        if folder.is_symlink() or not folder.is_dir() or any(p.startswith(".") for p in parts):
            continue
        manifest, _ = deployment.load_addon_manifest(folder)
        if manifest is not None and manifest.get("name") == module:
            found.append(folder)
    if len(found) != 1:
        what = "no" if not found else "more than one"
        raise NamesError(f"catalog '{handle}' ships {what} add-on '{module}'")
    return found[0]

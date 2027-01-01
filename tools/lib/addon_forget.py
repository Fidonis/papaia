"""What `addon uninstall` and `addon forget` do about the names of an add-on (ADR 0049).

Uninstall keeps the module name held for the identity it was installed from (a tombstone,
lib/name_layers.py). No client or service account of the module stays in the realm, with or
without a terminal: the realm sync removes what it manages (lib/uninstall_journal.py), and
the clients the core imported from the add-on's export files are removed here. The realm roles
of the module are listed with their assignments and deleted only after confirmation. `forget`
releases the name once the realm holds nothing of the module any more.

Deleting a role removes every assignment of it and cannot be undone. A role is therefore
deleted only when all of this holds: the core marked it (`papaia.managed`), it was created
for this module (`papaia.owner`), it is no platform role, the platform register does not
give it to another module, no other installed add-on or core profile declares or refers to
it (the `visible_for_roles` of their `ui` surfaces and the `required_roles` of their
knowledge sources included), and no pairing of others names it. What others need is read
from every entry of deployment.yaml, switched off ones included; if one of them or the
pairings cannot be read, nothing is deleted here. An audit row that cannot be written ends
the deletions.

An imported client carries no mark of the core. It is removed only when the module's export
lists it under `client_secrets`, its name is the module's own (or the register gives it to
the module), it is no client of the platform and no other installed add-on brings or serves
it. Until the realm no longer holds it, it is listed in security/addon-clients.json.
`forget` also refuses while the realm holds a client without a mark of the core that carries
the name, or a role of the module that no other add-on declares, whatever keeps it from
being deleted.

For a module with service accounts `forget` also has papaia-connect remove what it holds
for the module's service (lib/connect_profile.py): it shows the registry's dry run, removes
after the confirmation and releases the name only when a second dry run finds nothing.
While that cannot be done the name stays held.

Files are read where papaia-ctl runs. Keycloak is asked by the admin step
`addon-roles-step`, which runs in the one-shot container where the host cannot reach the
admin API (lib/keycloak_admin_path.py). That container mounts the active add-ons only, so the
step gets what it needs to know on standard input and answers with one JSON line.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import (
    addon_azp,
    addon_names,
    catalog,
    catalog_state,
    client_bounds,
    common,
    connect_profile,
    deployment,
    envtree,
    images,
    keycloak_admin_path,
    name_layers,
    realm_sync,
    restore_compare,
    uninstall_journal,
)
from . import keycloak_role_sync as kcs

STEP = "addon-roles-step"
FORMAT = "papaia.addon-roles/1"
# Exit statuses of `addon-uninstall-review` and `addon-forget`, read by lib/sh/addon.sh.
DONE = 0
REFUSED = 2
CONFIRM = 10
UNLISTED = 11

WRITER = "papaia-ctl/addon"
# How many users of a role are named; up to USER_LIMIT are counted.
USER_SAMPLE = 10
USER_LIMIT = 1000

# How `forget` asks Docker about papaia-connect.
_docker: connect_profile.Runner = subprocess.run

# The imported clients an uninstall still has to remove, by module.
_CLIENTS_FORMAT = "papaia.addon-clients/1"

# Where a restore on one host keeps the held names while it replaces the configuration
# directory: below state/, which it leaves alone (lib/sh/backup.sh).
_RESTORE_COPY = Path("state") / "names-restore" / "names-tombstones.json"
# The accepted catalog serials, kept beside it.
_RESTORE_SERIALS = Path("state") / "names-restore" / "catalog-serials.json"

# What a state file that cannot be used raises.
STATE_ERRORS = (
    name_layers.StateError,
    name_layers.InvalidRegister,
    addon_names.NamesError,
    OSError,
)
RESTORE_ERRORS = (*STATE_ERRORS, catalog_state.CatalogError)


class Unavailable(Exception):
    """Keycloak cannot be asked; the message says why."""


# ─── names ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Names:
    roles: frozenset[str] = frozenset()
    service_accounts: frozenset[str] = frozenset()
    audiences: frozenset[str] = frozenset()

    def __or__(self, other: Names) -> Names:
        return Names(
            self.roles | other.roles,
            self.service_accounts | other.service_accounts,
            self.audiences | other.audiences,
        )

    def __bool__(self) -> bool:
        return bool(self.roles or self.service_accounts or self.audiences)


def _recordable(values: object) -> frozenset[str]:
    """The entries of `values` that can stand in a state file."""
    if not isinstance(values, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(
        v
        for v in values
        if isinstance(v, str)
        and len(v) <= name_layers.MAX_NAME_LENGTH
        and name_layers.MODULE_NAME.fullmatch(v)
    )


def _field(entries: object, key: str) -> list:
    if not isinstance(entries, list):
        return []
    return [e.get(key) for e in entries if isinstance(e, dict)]


def declared(exposes: object) -> Names:
    """The roles, service accounts and audiences an `exposes` list declares."""
    entries = [e for e in exposes if isinstance(e, dict)] if isinstance(exposes, list) else []
    return Names(
        _recordable([n for e in entries for n in _field(e.get("roles"), "name")]),
        _recordable([n for e in entries for n in _field(e.get("service_accounts"), "id")]),
        _recordable([e.get("audience") for e in entries]),
    )


def referred(exposes: object) -> frozenset[str]:
    """The roles an `exposes` list refers to without declaring them: `visible_for_roles`
    of its `ui` surfaces and the roles of its service accounts."""
    found: set[str] = set()
    for entry in exposes if isinstance(exposes, list) else []:
        if not isinstance(entry, dict):
            continue
        for surface in entry.get("ui") or []:
            if isinstance(surface, dict):
                found |= _recordable(surface.get("visible_for_roles"))
        for account in entry.get("service_accounts") or []:
            if isinstance(account, dict):
                found |= _recordable(account.get("roles"))
    return frozenset(found)


def knowledge_roles(manifest: dict) -> frozenset[str]:
    """The roles the knowledge sources of a manifest name in `required_roles`, of a source
    or of one of its access paths, in the forms the knowledge map takes (lib/knowledge_map.py):
    a list of names or one name, a list of paths or the single path with `mcp_server`.
    ValueError when that cannot be read."""
    section = manifest.get("knowledge") or {}
    sources = (section.get("sources") or []) if isinstance(section, dict) else None
    if not isinstance(sources, list) or not all(isinstance(s, dict) for s in sources):
        raise ValueError("`knowledge` is no mapping with a list of sources")
    found: set[str] = set()
    for source in sources:
        access = source.get("access") or []
        if isinstance(access, dict) and access.get("mcp_server"):
            access = [access]
        if not isinstance(access, list) or not all(isinstance(a, dict) for a in access):
            raise ValueError("`access` of a knowledge source is not a list of paths")
        for item in [source, *access]:
            named = item.get("required_roles")
            # One name written as text. Any other text stays unreadable: split or filtered,
            # it would leave the roles it means unnamed.
            if isinstance(named, str) and _recordable([named]):
                named = [named]
            if named is not None and not (
                isinstance(named, list) and all(isinstance(n, str) for n in named)
            ):
                raise ValueError("`required_roles` of a knowledge source is not a list of names")
            found |= _recordable(named)
    return frozenset(found)


# ─── state files ─────────────────────────────────────────────────────────


def _document(config_dir: Path, path: Path) -> object | None:
    raw = name_layers.read_state(config_dir, path)
    return None if raw is None else name_layers.parse_json(raw, path.name)


def tombstones(config_dir: Path) -> dict[str, name_layers.Tombstone]:
    doc = _document(config_dir, name_layers.tombstones_path(config_dir))
    return {} if doc is None else name_layers.load_tombstones(doc)


def provenance(config_dir: Path) -> dict[str, name_layers.Provenance]:
    doc = _document(config_dir, name_layers.provenance_path(config_dir))
    return {} if doc is None else name_layers.load_provenance(doc)


def clients_path(config_dir: Path) -> Path:
    return config_dir / "security" / "addon-clients.json"


def pending_clients(config_dir: Path) -> dict[str, list[str]]:
    """module -> the imported clients that still have to leave the realm."""
    doc = _document(config_dir, clients_path(config_dir))
    if doc is None:
        return {}
    modules = doc.get("modules") if isinstance(doc, dict) else None
    if (
        not isinstance(modules, dict)
        or doc.get("format") != _CLIENTS_FORMAT
        or not all(
            isinstance(ids, list) and all(isinstance(i, str) for i in ids)
            for ids in modules.values()
        )
    ):
        raise name_layers.InvalidRegister(
            f"{clients_path(config_dir)}: not a {_CLIENTS_FORMAT} document"
        )
    return {module: list(ids) for module, ids in modules.items()}


def _write_state(
    config_dir: Path,
    path: Path,
    document: dict,
    operation: str,
    audit: realm_sync.AuditLog | None,
) -> None:
    """Replace a state file and record its hash; the caller holds `name_layers.lock`.
    `audit`: the log the caller has open already, as there is one open at a time."""
    if audit is None:
        addon_names.Writer(config_dir, True).write(path, document, operation)
        return
    digest = name_layers.write_state(config_dir, path, document)
    name = path.relative_to(config_dir).as_posix()
    audit.write(
        realm_sync.Change("file", name, "written", f"addon_names.{operation}"),
        "allowed",
        host=True,
        detail={"statement_hash": digest},
    )


def _set_pending(
    config_dir: Path, module: str, client_ids: object, audit: realm_sync.AuditLog | None = None
) -> None:
    """Replace what is pending for `module`. Takes `name_layers.lock` itself."""
    with name_layers.lock(config_dir):
        pending = pending_clients(config_dir)
        wanted = sorted(set(client_ids))
        if pending.get(module, []) == wanted:
            return
        if wanted:
            pending[module] = wanted
        else:
            del pending[module]
        document = {"format": _CLIENTS_FORMAT, "modules": pending}
        _write_state(config_dir, clients_path(config_dir), document, "pending_clients", audit)


def installation(config_dir: Path, repo_root: Path) -> name_layers.InstallationRegister:
    doc = _document(config_dir, name_layers.installation_register_path(config_dir))
    if doc is None:
        return name_layers.InstallationRegister()
    return name_layers.load_installation_register(
        doc, name_layers.platform(), name_layers.core_reserved(repo_root)
    )


def _write_tombstones(
    config_dir: Path,
    records: dict[str, name_layers.Tombstone],
    operation: str,
    audit: realm_sync.AuditLog | None = None,
) -> None:
    """The caller holds `name_layers.lock`."""
    document = name_layers.tombstones_document(records)
    _write_state(config_dir, name_layers.tombstones_path(config_dir), document, operation, audit)


def _later(previous: name_layers.Tombstone | None) -> int:
    """`changed_at` of a record that replaces `previous`: the newer record wins a merge."""
    return max(int(time.time()), previous.changed_at + 1 if previous else 1)


# ─── what belongs to whom ────────────────────────────────────────────────


@dataclass(frozen=True)
class Others:
    """What other installed modules declare or refer to: name -> the module that does."""

    roles: dict[str, str]  # declared, referred to or named by a pairing: not deleted
    declared: dict[str, str]  # the roles among them another module declares as its own
    service_accounts: dict[str, str]
    audiences: dict[str, str]
    # Why the picture is incomplete; with any of these nothing is deleted.
    unreadable: tuple[str, ...] = ()
    # Client ids another module brings or serves, and export files that could not be read:
    # with any of those no imported client is removed.
    clients: dict[str, str] = field(default_factory=dict)
    unreadable_clients: tuple[str, ...] = ()


def _installed_entries(config_dir: Path) -> dict[str, dict]:
    deployed = deployment.load(config_dir) or {}
    return {
        str(entry.get("name")): entry
        for entry in deployed.get("addons") or []
        if isinstance(entry, dict) and entry.get("name")
    }


def manifest_of(entry: dict, repo_root: Path) -> tuple[dict | None, str | None]:
    if not isinstance(entry.get("path"), str):
        return None, "no checkout path in deployment.yaml"
    manifest, reason = deployment.load_addon_manifest(
        deployment.resolve_addon_path(entry, repo_root)
    )
    return (manifest if isinstance(manifest, dict) else None), reason


def others(config_dir: Path, repo_root: Path, module: str, *, stays: bool = False) -> Others:
    """Every other entry of deployment.yaml, switched off ones included, the active core
    profiles and what the core recorded for installed add-ons. `stays`: the module itself
    remains installed, so its own pairings count as well."""
    roles: dict[str, str] = {}
    declared_roles: dict[str, str] = {}
    accounts: dict[str, str] = {}
    audiences: dict[str, str] = {}
    unreadable: list[str] = []
    clients: dict[str, str] = {}
    unreadable_clients: list[str] = []

    def add(owner: str, names: Names, references: frozenset[str] = frozenset()) -> None:
        for name in names.roles:
            declared_roles.setdefault(name, owner)
        for name in names.roles | references:
            roles.setdefault(name, owner)
        for name in names.service_accounts:
            accounts.setdefault(name, owner)
        for name in names.audiences:
            audiences.setdefault(name, owner)

    entries = _installed_entries(config_dir)
    entries.pop(module, None)
    for name, entry in sorted(entries.items()):
        manifest, reason = manifest_of(entry, repo_root)
        exposes = (manifest or {}).get("exposes")
        if manifest is not None and (
            not manifest or (exposes is not None and not isinstance(exposes, list))
        ):
            manifest, reason = None, "its manifest declares nothing that can be read"
        if manifest is None:
            unreadable.append(f"add-on {name}: {reason}")
            continue
        references = referred(manifest.get("exposes"))
        try:
            references |= knowledge_roles(manifest)
        except ValueError as exc:
            unreadable.append(f"add-on {name}: {exc}")
        add(name, declared(manifest.get("exposes")), references)
        imported, by_hand, missing = client_exports(entry, manifest, repo_root)
        for client_id in imported + by_hand:
            clients.setdefault(client_id, name)
        unreadable_clients += [f"add-on {name}: {path} cannot be read" for path in missing]

    directories = dict(catalog.CORE_PROFILES)
    directories |= {p: d for p, (_, d) in realm_sync.CORE_PROFILE_MODULES.items()}
    active = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    for profile, directory in sorted(directories.items()):
        path = repo_root / directory / "exposes.yaml"
        if profile not in active or not path.is_file():
            continue
        try:
            exposes = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("exposes")
        except (OSError, yaml.YAMLError, AttributeError) as exc:
            unreadable.append(f"core profile {profile}: {exc}")
            continue
        add(f"the core profile {profile}", declared(exposes), referred(exposes))

    # A manifest may have changed since the add-on was installed.
    for owner, record in provenance(config_dir).items():
        if owner in entries:
            add(owner, Names(*(frozenset(v) for v in (
                record.roles, record.service_accounts, record.audiences))))
    for row in installation(config_dir, repo_root).entries:
        if row.owner in entries:
            kinds = {"role": roles, "service-account": accounts, "audience": audiences}
            kinds[row.kind].setdefault(row.name, row.owner)
            if row.kind == "role":
                declared_roles.setdefault(row.name, row.owner)
    for name, owner in (audiences | accounts).items():
        clients.setdefault(name, owner)
    try:
        paired = _paired_roles(config_dir, repo_root, module, stays=stays)
    except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as exc:
        unreadable.append(f"the pairings in security/pairings.yaml: {exc}")
    else:
        for name, pairing in paired.items():
            roles.setdefault(name, pairing)
    if stays:
        # A role an uninstalled add-on kept is held for its reinstall, with its assignments.
        for owner, held in sorted(tombstones(config_dir).items()):
            if owner != module and owner not in entries and not held.lifted:
                for name in held.roles:
                    roles.setdefault(name, f"the uninstalled add-on {owner}, whose name is held")
    return Others(
        roles, declared_roles, accounts, audiences, tuple(unreadable), clients,
        tuple(unreadable_clients),
    )  # fmt: skip


def _paired_roles(
    config_dir: Path, repo_root: Path, module: str, *, stays: bool = False
) -> dict[str, str]:
    """role -> the pairing that names it (ADR 0040), for the pairings of others: one whose
    client or audience is the module's own goes with it, unless the module `stays`.
    ValueError for a file that is no pairing list."""
    path = realm_sync.pairings_path(config_dir)
    if not path.is_file():
        return {}
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    rows = document.get("pairings") if isinstance(document, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("no list of pairings")
    named = [row for row in rows if row.get("roles")]
    if not named:
        return {}
    if not all(isinstance(row["roles"], list) for row in named):
        raise ValueError("`roles` of a pairing is not a list")
    if stays:
        return {
            role: f"the pairing {row.get('client')} -> {row.get('audience')}"
            for row in named
            for role in _recordable(row["roles"])
        }
    entry = _installed_entries(config_dir).get(module)
    manifest = manifest_of(entry, repo_root)[0] if entry else None
    register = realm_sync.load_register()
    suite = _module_names(config_dir, repo_root)
    audiences = {
        a
        for a in own_names(config_dir, repo_root, module, manifest).audiences
        if not _of_another(register, "audience", a, module, suite)
    }
    modules = client_bounds.bounds(repo_root, [*_installed_entries(config_dir), module]).modules
    found: dict[str, str] = {}
    for row in named:
        client, audience = str(row.get("client")), str(row.get("audience"))
        listed = register.clients.get(client)
        theirs = (
            listed.declared_by(module)
            if listed is not None
            else client_bounds.owning_module(client, modules) == module
        )
        if audience in audiences or theirs:
            continue
        for role in _recordable(row["roles"]):
            found.setdefault(role, f"the pairing {client} -> {audience}")
    return found


def _module_names(config_dir: Path, repo_root: Path) -> frozenset[str]:
    """The active add-ons and the components of the suite."""
    return frozenset(catalog.module_names(repo_root, deployment.load(config_dir) or {}))


def _of_another(
    register: realm_sync.Register, kind: str, name: str, module: str, suite: frozenset[str]
) -> bool:
    """The platform register gives the audience or service account `name` to another module,
    so a manifest of `module` that names it gets nothing of it. An audience is judged as the
    allow-lists are built (lib/addon_azp.py)."""
    if kind == "audience":
        refusal = realm_sync.audience_claim_refusal(register, module, name, suite - {module})
        return refusal is not None
    entry = register.service_accounts.get(name)
    return entry is not None and not entry.declared_by(module)


def own_names(config_dir: Path, repo_root: Path, module: str, manifest: dict | None) -> Names:
    """What the core records for `module` and what its manifest (None once it is gone)
    declares."""
    names = declared((manifest or {}).get("exposes"))
    record = provenance(config_dir).get(module)
    if record:
        names |= Names(
            frozenset(record.roles),
            frozenset(record.service_accounts),
            frozenset(record.audiences),
        )
    rows = installation(config_dir, repo_root).of(module)
    if rows:
        names |= Names(*(
            frozenset(r.name for r in rows if r.kind == kind) for kind in name_layers.KINDS
        ))
    held = tombstones(config_dir).get(module)
    if held and not held.lifted:
        names |= Names(
            frozenset(held.roles),
            frozenset(held.service_accounts),
            frozenset(held.audiences),
        )
    return names


def identity_of(
    config_dir: Path, repo_root: Path, module: str, names: Names, *, unknown: bool = False
) -> str:
    """The identity `module` was installed from: as recorded, and without a record judged by
    its names (all platform names: the platform, anything else: an unknown directory).
    `unknown`: there is no manifest to judge by, so it counts as an unknown directory."""
    record = provenance(config_dir).get(module)
    if record:
        return record.identity
    rows = installation(config_dir, repo_root).of(module)
    if rows:
        return rows[0].catalog
    known = name_layers.platform().kinds
    own = any(n not in known for n in names.roles | names.service_accounts | names.audiences)
    return name_layers.install_identity(own_names=own or unknown)


def keep_reason(
    name: str, role: dict, module: str, register: realm_sync.Register, needed: dict[str, str]
) -> str | None:
    """Why `module` may not delete the realm role `name`, or None."""
    if name in realm_sync.PLATFORM_ROLES:
        return "a platform role"
    if name in needed:
        return f"needed by {needed[name]}"
    if not realm_sync._is_managed(role):
        return "not marked as managed by the core"
    entry = register.roles.get(name)
    if entry is not None and not entry.declared_by(module):
        return f"the naming register gives it to {entry.owner}"
    owner = _attribute(role, realm_sync.OWNER)
    if owner not in _owner_marks(name, module, register):
        return f"created for {owner or 'no module'}"
    return None


def _owner_marks(name: str, module: str, register: realm_sync.Register) -> set[str]:
    """The `papaia.owner` values under which `module` may have had the role `name`."""
    marks = {realm_sync._owner_value(module)}
    if entry := register.roles.get(name):
        marks |= {realm_sync._owner_value(d) for d in entry.declarers}
    return marks


def _stands_for(name: str, role: dict, module: str, register: realm_sync.Register) -> bool:
    """The role is the module's own, whatever keeps it from being deleted. One without the
    mark of the core counts too: the realm sync uses a role that exists as it is."""
    entry = register.roles.get(name)
    if name in realm_sync.PLATFORM_ROLES or (entry and not entry.declared_by(module)):
        return False
    if not realm_sync._is_managed(role):
        return True
    return _attribute(role, realm_sync.OWNER) in _owner_marks(name, module, register)


def _attribute(obj: dict, key: str) -> str:
    value = (obj.get("attributes") or {}).get(key)
    if isinstance(value, list):
        value = value[0] if value else ""
    return value if isinstance(value, str) else ""


# ─── clients imported from export files ──────────────────────────────────


def client_exports(
    entry: dict, manifest: dict | None, repo_root: Path
) -> tuple[list[str], list[str], list[str]]:
    """The client ids of an add-on's export files: those the core imports
    (`client_secrets`), those the operator imports by hand, and the files that cannot be
    read."""
    integration = (manifest or {}).get("integration")
    keycloak = integration.get("keycloak") if isinstance(integration, dict) else None
    listed = keycloak.get("clients") if isinstance(keycloak, dict) else None
    if not isinstance(listed, list):
        return [], [], []
    managed = {spec["path"] for spec in kcs.managed_clients(manifest)}
    imported: set[str] = set()
    by_hand: set[str] = set()
    unreadable: list[str] = []
    for path in (p for p in listed if isinstance(p, str)):
        try:
            export = deployment.resolve_addon_path(entry, repo_root) / path
            client_id = json.loads(export.read_text(encoding="utf-8")).get("clientId")
        except (OSError, ValueError, AttributeError, KeyError):
            unreadable.append(path)
            continue
        if isinstance(client_id, str) and client_id:
            (imported if path in managed else by_hand).add(client_id)
    return sorted(imported), sorted(by_hand), unreadable


def split_clients(
    config_dir: Path, repo_root: Path, module: str, client_ids: list[str], needed: Others
) -> tuple[list[str], dict[str, str]]:
    """The imported clients that go with `module`, and why each other one stays. The names
    are those an export may carry (lib/client_bounds.py); a client of the platform stays
    even where the module serves its audience."""
    if not client_ids:
        return [], {}
    held = [m for m, r in tombstones(config_dir).items() if not r.lifted]
    known = client_bounds.bounds(repo_root, [*_installed_entries(config_dir), *held])
    gone: list[str] = []
    kept: dict[str, str] = {}
    for client_id in sorted(set(client_ids)):
        if client_id in known.core:
            reason = "a client of the platform"
        elif client_id in needed.clients:
            reason = f"needed by {needed.clients[client_id]}"
        else:
            reason = client_bounds.client_refusal(client_id, module, known)
        if reason:
            kept[client_id] = reason
        else:
            gone.append(client_id)
    return gone, kept


# ─── the admin step ──────────────────────────────────────────────────────


def admin_call(tree: dict, config_dir: Path):
    """The master admin's call on the realm's Admin API, or Unavailable."""
    keycloak = tree.get(kcs._KEYCLOAK_NODE, {})
    password = kcs._compose_value(keycloak.get("KC_ADMIN_PASSWORD", ""))
    if not password or password.startswith("GENERATE_") or kcs._unset(password):
        raise Unavailable("KC_ADMIN_PASSWORD is not set")
    base_url, ctx = kcs._admin_connection(tree.get("", {}), config_dir)
    kcs._wait_for_keycloak(base_url, ctx, timeout=kcs.ADDON_CLIENTS_WAIT_SECONDS)
    return realm_sync.MasterAdmin(base_url, ctx, password).call


def _role_path(name: str) -> str:
    return f"/roles/{urllib.parse.quote(name, safe='')}"


def _use(call, name: str) -> dict:
    """Who holds the role: its direct members and groups."""
    users = call("GET", f"{_role_path(name)}/users?first=0&max={USER_LIMIT}") or []
    groups = call("GET", f"{_role_path(name)}/groups") or []
    return {
        "name": name,
        "user_count": len(users),
        "users": [str(u.get("username")) for u in users[:USER_SAMPLE]],
        "groups": [str(g.get("path") or g.get("name")) for g in groups],
    }


def _parents(call, roles: dict[str, dict]) -> dict[str, list[str]]:
    """role -> the composite realm roles that include it: who holds it through one of those
    is not among the users and groups of the role itself."""
    found: dict[str, list[str]] = {}
    for name, role in sorted(roles.items()):
        if role.get("composite"):
            for child in call("GET", f"{_role_path(name)}/composites/realm") or []:
                found.setdefault(str(child.get("name")), []).append(name)
    return found


def _listing(
    call,
    module: str,
    candidates: list[str],
    needed: dict[str, str],
    declared_elsewhere: set[str],
    exports: list[str],
    *,
    only_candidates: bool = False,
) -> dict:
    register = realm_sync.load_register()
    owner = realm_sync._owner_value(module)
    roles = {r["name"]: r for r in call("GET", "/roles?briefRepresentation=false") or []}
    mine = {
        name
        for name, role in roles.items()
        if realm_sync._is_managed(role) and _attribute(role, realm_sync.OWNER) == owner
    }
    delete, keep = [], {}
    # For a module that stays, its other roles are in use and are not looked at.
    present = sorted((set(candidates) if only_candidates else set(candidates) | mine) & set(roles))
    left = [
        name
        for name in present
        if name not in declared_elsewhere and _stands_for(name, roles[name], module, register)
    ]
    for name in present:
        reason = keep_reason(name, roles[name], module, register, needed)
        if reason:
            keep[name] = reason
        else:
            delete.append(_use(call, name))
    if delete:
        parents = _parents(call, roles)
        for use in delete:
            use["included_in"] = parents.get(use["name"], [])
    live = call("GET", "/clients") or []
    clients = sorted(
        str(c.get("clientId"))
        for c in live
        if realm_sync._is_managed(c) and _attribute(c, realm_sync.OWNER) == owner
    )
    found: dict[str, str] = {}
    foreign: dict[str, str] = {}
    by_id = {str(c.get("clientId")): c for c in live}
    for client_id in exports:
        client = by_id.get(client_id)
        if client is None:
            continue
        if not realm_sync._is_managed(client):
            found[client_id] = str(client["id"])
        elif _attribute(client, realm_sync.OWNER) != owner:
            foreign[client_id] = "the core manages it for another module"
        # A managed client of this module is the realm sync's to remove.
    stems = (module, f"mcp-{module}")
    unmarked = sorted(
        client_id
        for client_id, client in by_id.items()
        if not realm_sync._is_managed(client)
        and any(client_id == s or client_id.startswith(f"{s}-") for s in stems)
    )
    return {
        "delete": delete,
        "keep": keep,
        "left": left,
        "clients": clients,
        "unmarked": unmarked,
        "exports": found,
        "exports_kept": foreign,
    }


class _Unaudited(Exception):
    """A row of the audit journal cannot be written: nothing else may be deleted. `applied`:
    Keycloak had carried out the deletion already."""

    def __init__(self, reason: str, *, applied: bool) -> None:
        super().__init__(reason)
        self.applied = applied


class _Removals(realm_sync._Actions):
    """Deletions that stop at the first row that cannot be written. The error of that write
    must not pass for one of the call to Keycloak."""

    def _audit(
        self, change: realm_sync.Change, result: str, error_code: str | None = None
    ) -> None:
        try:
            super()._audit(change, result, error_code)
        except (OSError, realm_sync.RealmSyncError) as exc:
            raise _Unaudited(str(exc), applied=result == "allowed") from exc


def _deletion(actions: realm_sync._Actions, change: realm_sync.Change, path: str) -> str | None:
    """Delete the object at `path`; why it is still there, None when it is gone."""
    try:
        actions.do(change, "DELETE", path)
    except urllib.error.HTTPError as exc:
        return None if exc.code == 404 else f"HTTP {exc.code}"
    except OSError as exc:
        return type(exc).__name__
    return None


def _delete(
    call, config_dir: Path, listing: dict, shown: set[str], note: str | None = None
) -> dict:
    """Delete the imported clients and the listed roles that were shown; a role that became
    deletable since stays. `unaudited`: an audit row could not be written, also where the
    object it belongs to is deleted already."""
    targets = [u["name"] for u in listing["delete"] if u["name"] in shown]
    result = {
        "deleted": [],
        "failed": {},
        "remaining": [u["name"] for u in listing["delete"] if u["name"] not in shown],
        "clients_deleted": [],
        "clients_failed": {},
        "exports_kept": listing["exports_kept"],
        "keep": listing["keep"],
        "left": listing["left"],
        "unaudited": False,
    }
    if not targets and not listing["exports"]:
        return result
    # (result key when gone, result key when not, the change, its path)
    work: list[tuple[str, str, realm_sync.Change, str]] = []
    for client_id, uid in sorted(listing["exports"].items()):
        change = realm_sync.Change(
            "client", client_id, "removed, its module was uninstalled", "delete_client",
            effect="delete",
        )  # fmt: skip
        path = f"/clients/{urllib.parse.quote(uid, safe='')}"
        work.append(("clients_deleted", "clients_failed", change, path))
    for name in targets:
        change = realm_sync.Change(
            "role", name, note or "deleted with its assignments", "delete_role",
            effect="delete",
        )  # fmt: skip
        work.append(("deleted", "failed", change, _role_path(name)))
    with realm_sync.AuditLog(
        realm_sync.audit_path(config_dir), realm_sync.new_correlation_id(), writer=WRITER
    ) as audit:
        actions = _Removals(call, True, audit, master=True)
        unaudited = False
        for gone, stayed, change, path in work:
            if unaudited:
                result[stayed][change.name] = "not tried, the audit journal cannot be written"
                continue
            try:
                why = _deletion(actions, change, path)
            except _Unaudited as exc:
                unaudited = result["unaudited"] = True
                why = None if exc.applied else "the audit journal cannot be written"
                # On standard output: the one-shot container relays nothing else.
                print(
                    f"WARNING: the audit row of {change.kind} {change.name} cannot be written "
                    f"({exc}); {'it is deleted, and ' if exc.applied else ''}nothing else is "
                    "deleted",
                    flush=True,
                )
            if why:
                result[stayed][change.name] = why
            else:
                result[gone].append(change.name)
    return result


def step(tree: dict, config_dir: Path, request: dict) -> dict:
    """`addon-roles-step`: `list` or `delete` the roles of one module."""
    module = str(request["module"])
    try:
        call = admin_call(tree, config_dir)
        listing = _listing(
            call,
            module,
            list(request["candidates"]),
            dict(request["needed"]),
            set(request["declared"]),
            list(request["exports"]),
            only_candidates=bool(request.get("only_candidates")),
        )
        if request["action"] == "delete":
            answer = _delete(
                call, config_dir, listing, set(request["roles"]), request.get("note")
            )
        else:
            answer = listing
    except (Unavailable, TimeoutError, OSError, realm_sync.RealmSyncError) as exc:
        # urllib's errors are OSErrors.
        return {"format": FORMAT, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"format": FORMAT, "ok": True, **answer}


def ask(config_dir: Path, repo_root: Path, request: dict) -> dict:
    """Run one step, here or in the one-shot container; Unavailable when it cannot."""
    root = common.parse_env_file(config_dir / ".env")
    if keycloak_admin_path.needs_oneshot(root):
        code, out, err = keycloak_admin_path.run_output(
            root, config_dir, repo_root, [STEP], stdin=json.dumps(request)
        )
        lines = [line for line in out.splitlines() if line.strip()]
        if code != 0 or not lines:
            last = (err.strip().splitlines() or [f"exit status {code}"])[-1]
            raise Unavailable(last)
        for line in lines[:-1]:
            print(line)
        try:
            answer = json.loads(lines[-1])
        except ValueError:
            raise Unavailable("the step gave no readable answer") from None
    else:
        answer = step(envtree.load_config_dir_tree(config_dir, repo_root), config_dir, request)
    if answer.get("format") != FORMAT or not answer.get("ok"):
        raise Unavailable(str(answer.get("error") or "the step gave no answer"))
    return answer


def _request(action: str, module: str, names: Names, needed: Others, **more: object) -> dict:
    return {
        "action": action,
        "module": module,
        "candidates": sorted(names.roles),
        "needed": needed.roles,
        "declared": sorted(needed.declared),
        "exports": [],
        **more,
    }


def _external(config_dir: Path) -> bool:
    root = common.parse_env_file(config_dir / ".env")
    return (root.get("AUTH_PROVIDER") or "internal_keycloak") != "internal_keycloak"


def _warn(text: str) -> None:
    print(f"WARNING: {text}", file=sys.stderr, flush=True)


def _show(module: str, listing: dict, people: bool, title: str | None = None) -> None:
    """The roles that would be deleted with their assignments, and the ones that stay.
    `people` names the users, groups and containing roles; without a terminal (a job log)
    only their numbers are printed."""
    if listing["delete"]:
        print(title or f"Realm roles of '{module}'; deleting one removes every assignment of it:")
    for use in listing["delete"]:
        count = use["user_count"]
        text = f"{'at least ' if count >= USER_LIMIT else ''}{count} user(s)"
        if people and use["users"]:
            more = ", ..." if count > len(use["users"]) else ""
            text += f" ({', '.join(use['users'])}{more})"
        groups = use["groups"]
        text += f", {len(groups)} group(s)"
        if people and groups:
            text += f" ({', '.join(groups)})"
        if parents := use.get("included_in"):
            named = ", ".join(parents) if people else f"{len(parents)} role(s)"
            text += f", included in {named}"
        print(f"  {use['name']}: {text}")
    for name, reason in sorted(listing["keep"].items()):
        print(f"  {name} stays: {reason}")


# ─── uninstall ───────────────────────────────────────────────────────────


def is_leftover(config_dir: Path, module: str) -> bool:
    """`module` is not installed any more but its name is still held."""
    if module in _installed_entries(config_dir):
        return False
    held = tombstones(config_dir).get(module)
    return held is not None and not held.lifted


def review(
    config_dir: Path, repo_root: Path, module: str, plan_file: Path, *, people: bool
) -> int:
    """List what `addon uninstall` would delete, before it removes anything. DONE: nothing to
    decide; CONFIRM: roles were listed and written to `plan_file`; UNLISTED: they cannot be
    listed now, so nobody can confirm them; REFUSED: a state file cannot be used."""
    try:
        entry = _installed_entries(config_dir).get(module)
        manifest, reason = manifest_of(entry, repo_root) if entry else (None, None)
        names = own_names(config_dir, repo_root, module, manifest)
        needed = others(config_dir, repo_root, module)
        if entry:
            imported, by_hand, missing = client_exports(entry, manifest, repo_root)
        else:
            imported, by_hand, missing = pending_clients(config_dir).get(module, []), [], []
        gone, kept = split_clients(config_dir, repo_root, module, imported, needed)
        by_hand = split_clients(config_dir, repo_root, module, by_hand, needed)[0]
    except STATE_ERRORS as exc:
        print(f"ERROR: addon '{module}': {exc}. Nothing was uninstalled.", file=sys.stderr)
        return REFUSED
    if entry and manifest is None:
        _warn(
            f"the manifest of '{module}' cannot be read ({reason}), so which clients were "
            "imported from it is not known; delete them in Keycloak if nothing else uses them"
        )
    external = _external(config_dir)
    if not external:
        if gone:
            print(f"Clients of '{module}' that leave the realm with it: {', '.join(gone)}")
        for client_id, reason in sorted(kept.items()):
            # An audience is the realm sync's: it may still remove the client.
            state = "is not removed here" if client_id in names.audiences else "stays"
            _warn(f"the client '{client_id}' {state}: {reason}")
        for client_id in by_hand:
            _warn(
                f"the client '{client_id}' was imported by hand; delete it in Keycloak if "
                "nothing else uses it"
            )
        for path in missing:
            _warn(f"the export {path} cannot be read; its client is not removed")
    # An installed add-on that never declared anything has no roles to look for. Once it is
    # gone the realm is always asked: a role it dropped earlier is only known there.
    if manifest is not None and not names.roles and not gone and not manifest.get("exposes"):
        # An empty list, so that `settle` does not ask Keycloak either.
        plan_file.write_text(json.dumps({"roles": []}), encoding="utf-8")
        return DONE
    if external:
        used = names.roles | names.audiences | names.service_accounts
        if used := used | set(imported) | set(by_hand):
            print(
                "An external identity provider manages the roles and clients of this "
                f"installation; remove what '{module}' used there yourself: "
                f"{', '.join(sorted(used))}"
            )
        return DONE
    if needed.unreadable:
        _warn(
            f"the realm roles of '{module}' stay: what other modules need cannot be read "
            f"({'; '.join(needed.unreadable)})"
        )
        return UNLISTED
    try:
        listing = ask(config_dir, repo_root, _request("list", module, names, needed))
    except Unavailable as exc:
        _warn(f"the realm roles of '{module}' cannot be listed: {exc}")
        return UNLISTED
    _show(module, listing, people)
    shown = [u["name"] for u in listing["delete"]]
    plan_file.write_text(json.dumps({"roles": shown}), encoding="utf-8")
    return CONFIRM if shown else DONE


def hold(
    config_dir: Path,
    repo_root: Path,
    module: str,
    manifest: dict | None,
    audit: realm_sync.AuditLog,
) -> None:
    """Record that `module` stays held for the identity it came from, before its deployment
    entry goes; its roles count as waiting until `settle` saw them deleted or kept."""
    names = own_names(config_dir, repo_root, module, manifest)
    needed = others(config_dir, repo_root, module)
    identity = identity_of(config_dir, repo_root, module, names, unknown=manifest is None)
    # Recorded before the add-on's files may go; `settle` removes them.
    entry = _installed_entries(config_dir).get(module)
    if entry and not _external(config_dir):
        imported = client_exports(entry, manifest, repo_root)[0]
        if gone := split_clients(config_dir, repo_root, module, imported, needed)[0]:
            pending = pending_clients(config_dir).get(module, [])
            _set_pending(config_dir, module, [*pending, *gone], audit)
    with name_layers.lock(config_dir):
        records = tombstones(config_dir)
        record = name_layers.Tombstone(
            identity,
            _later(records.get(module)),
            False,
            tuple(
                sorted(names.roles - set(needed.declared) - set(realm_sync.PLATFORM_ROLES))
            ),
            tuple(sorted(names.service_accounts - set(needed.service_accounts))),
            tuple(sorted(names.audiences - set(needed.audiences))),
        )
        try:
            document = name_layers.tombstones_document({**records, module: record})
        except name_layers.InvalidRegister as exc:
            # A name no state file can carry, such as one with a path separator.
            _warn(f"the name '{module}' cannot be held: {exc}")
            return
        digest = name_layers.write_state(
            config_dir, name_layers.tombstones_path(config_dir), document
        )
    audit.write(
        realm_sync.Change("module-name", module, "held after its uninstall", "hold_name"),
        "allowed",
        host=True,
        detail={"statement_hash": digest},
    )


def _read_plan(plan_file: Path) -> list[str] | None:
    """The roles `review` showed, None when it could not list them."""
    try:
        return sorted(_recordable(json.loads(plan_file.read_text(encoding="utf-8"))["roles"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _drop_records(config_dir: Path, module: str) -> None:
    """Remove the confirmed names and the provenance of `module`, so that installing it
    again asks again; the tombstone keeps what still matters. Never deletes a file."""
    with addon_names.writing(config_dir, required=True) as writer:
        writer.restore(module, {"rows": [], "provenance": None}, "uninstall")


def settle(
    config_dir: Path,
    repo_root: Path,
    module: str,
    plan_file: Path,
    *,
    delete: bool,
    people: bool,
) -> int:
    """After the realm sync of an uninstall: remove the imported clients, delete the roles
    `review` listed, record what still waits and drop the confirmation of the add-on.
    1 when a client stays that should be gone, a requested deletion is not complete, or the
    audit row of a deletion could not be written."""
    try:
        held = tombstones(config_dir).get(module)
        if held is None or held.lifted:
            return DONE
        names = own_names(config_dir, repo_root, module, None)
        needed = others(config_dir, repo_root, module)
        owed = module in uninstall_journal.pending(config_dir, uninstall_journal.REALM)
        pending = pending_clients(config_dir).get(module, [])
        gone, kept = split_clients(config_dir, repo_root, module, pending, needed)
    except (*STATE_ERRORS, uninstall_journal.JournalError) as exc:
        _warn(f"addon '{module}': {exc}")
        return 1
    shown = _read_plan(plan_file)
    waiting, complete, unaudited = set(held.roles), True, False
    stays: set[str] = set()  # roles of the module that are not to be deleted now
    left = set(gone)  # imported clients that still have to leave the realm
    external = _external(config_dir)
    # `shown` is None when the roles could not be listed: then the realm is asked here.
    if not external and (names.roles or gone or shown is None or shown):
        if needed.unreadable:
            _warn(
                f"nothing of '{module}' is deleted in the realm: what other modules need cannot "
                f"be read ({'; '.join(needed.unreadable)})"
            )
            waiting |= set(shown or ())
            complete = False
        else:
            blocked = needed.unreadable_clients if gone else ()
            if blocked:
                _warn(f"no client of '{module}' is removed: {'; '.join(blocked)}")
            try:
                result = ask(
                    config_dir,
                    repo_root,
                    _request(
                        "delete",
                        module,
                        names,
                        needed,
                        roles=(shown or []) if delete else [],
                        exports=[] if blocked else gone,
                    ),
                )
                unaudited = bool(result.get("unaudited"))
                if shown is None:
                    # Nobody saw them before the uninstall.
                    _show(module, {"delete": [], "keep": result["keep"]}, people)
                    if delete and result["remaining"]:
                        _warn(
                            f"no realm role of '{module}' is deleted: they were not listed "
                            "beforehand"
                        )
                for name in result["deleted"]:
                    print(f"Realm role deleted: {name}")
                for name, why in sorted(result["failed"].items()):
                    _warn(f"realm role {name} was not deleted: {why}")
                waiting = set(result["remaining"]) | set(result["failed"])
                stays = set(result["left"]) - set(result["deleted"]) - waiting
                for client_id in result["clients_deleted"]:
                    print(f"Client deleted: {client_id}")
                kept |= result["exports_kept"]
                for client_id, why in sorted(result["clients_failed"].items()):
                    _warn(f"the client '{client_id}' was not deleted: {why}")
                if not blocked:
                    left = set(result["clients_failed"])
            except Unavailable as exc:
                _warn(f"Keycloak cannot be asked about '{module}': {exc}")
                waiting |= set(shown or ())
                complete = False
    elif external:
        owed = False  # the realm sync removes nothing at an external identity provider
        left = set()
    for client_id, reason in sorted(kept.items()):
        _warn(f"the client '{client_id}' stays: {reason}")

    try:
        _set_pending(config_dir, module, left)
        with name_layers.lock(config_dir):
            records = tombstones(config_dir)
            current = records[module]
            roles = tuple(sorted(_recordable(waiting | stays)))
            if roles != current.roles:
                records[module] = name_layers.Tombstone(
                    current.identity,
                    _later(current),
                    current.lifted,
                    roles,
                    current.service_accounts,
                    current.audiences,
                )
                _write_tombstones(config_dir, records, "uninstall")
        # The tombstone holds the names, the realm has been dealt with as far as it can be.
        _drop_records(config_dir, module)
    except (*STATE_ERRORS, KeyError) as exc:
        _warn(f"addon '{module}': {exc}")
        return 1
    if waiting and not external:
        _warn(
            f"realm role(s) of '{module}' stay: {', '.join(sorted(waiting))}. To delete them "
            f"with their assignments, run 'papaia-ctl addon uninstall {module} --delete-roles'"
        )
    elif delete and not complete:
        _warn(f"run 'papaia-ctl addon uninstall {module} --delete-roles' again later")
    if stays and not external:
        _warn(
            f"realm role(s) of '{module}' stay: {', '.join(sorted(stays))}. 'papaia-ctl addon "
            f"forget {module}' does not release the name while the realm holds them"
        )
    if left:
        _warn(
            f"client(s) of '{module}' stay in the realm: {', '.join(sorted(left))}; run "
            f"'papaia-ctl addon uninstall {module}' to remove them"
        )
    if owed:
        _warn(
            f"the realm sync has not removed everything of '{module}' yet; it does so on the "
            "next 'papaia-ctl start'"
        )
    # At an external identity provider the core has nothing to delete.
    failed = left or (delete and (waiting or not complete))
    return 1 if unaudited or (failed and not external) else DONE


# ─── forget ──────────────────────────────────────────────────────────────


def connect_service(module: str) -> str | None:
    """The name under which papaia-connect files what belongs to `module`: a module of the
    platform without its prefix, an add-on under its own name. None for an add-on that
    bears the name of a service of the platform: the registry gives it no service, and
    what it holds under that name belongs to the platform's module."""
    platform = name_layers.platform().modules
    if module.startswith("papaia-"):
        return module.removeprefix("papaia-") if module in platform else None
    return None if f"papaia-{module}" in platform else module


def _in_connect(
    config_dir: Path, module: str, accounts: frozenset[str]
) -> tuple[str | None, connect_profile.Held | None]:
    """(service, what papaia-connect holds of it) for a module with these service accounts;
    (None, None) where it can hold nothing. Raises ConnectError when the name has to stay
    held: what it holds cannot be told or cannot be removed."""
    if not accounts:
        return None, None
    service = connect_service(module)
    if service is None:
        if module.startswith("papaia-"):
            raise connect_profile.ConnectError(
                f"papaia-connect cannot remove the service of '{module}'"
            )
        return None, None
    root = common.parse_env_file(config_dir / ".env")
    project = root.get("COMPOSE_PROJECT_NAME") or "papaia"
    if "connect" not in common.cluster_profiles(root):
        if connect_profile.has_database(project, _docker):
            raise connect_profile.ConnectError(
                "the profile connect is off, but its database is still there; switch it on "
                "with 'papaia-ctl setup --connect' and 'papaia-ctl start', then run this again"
            )
        return None, None
    return service, connect_profile.held_for(config_dir, project, service, run=_docker)


def _remove_from_connect(config_dir: Path, module: str, service: str) -> None:
    """Have papaia-connect remove what it holds for `service` and see that nothing is left."""
    root = common.parse_env_file(config_dir / ".env")
    project = root.get("COMPOSE_PROJECT_NAME") or "papaia"
    connect_profile.remove_service(
        config_dir,
        project,
        service,
        operator=images.confirming_user(),
        reason=f"papaia-ctl addon forget {module}",
        run=_docker,
    )
    if connect_profile.held_for(config_dir, project, service, run=_docker) is not None:
        raise connect_profile.ConnectError(
            f"papaia-connect still holds something of the service '{service}'"
        )


def _leftovers(
    config_dir: Path,
    repo_root: Path,
    module: str,
    held: name_layers.Tombstone,
    needed: Others,
) -> tuple[list, list]:
    """(label, path) of what `forget` removes from the configuration directory: the settings
    of the add-on, the allow-lists of its audiences and the keys of its service accounts.
    The second list are folders of those names that stay: another module uses or owns them."""
    found, stay = [], []
    bundle = config_dir / "addons" / module
    if bundle.is_dir() and not bundle.is_symlink():
        found.append(("settings and generated secrets", bundle))
    register = realm_sync.load_register()
    suite = _module_names(config_dir, repo_root)
    for audience in held.audiences:
        if audience in addon_azp.OWN_FOLDERS:
            continue
        folder = addon_azp.allowlist_path(config_dir, audience).parent
        if folder.is_dir() and not folder.is_symlink():
            other = audience in needed.audiences or _of_another(
                register, "audience", audience, module, suite
            )
            (stay if other else found).append(("allow-list", folder))
    keys = realm_sync.keystore(config_dir)
    for account in held.service_accounts:
        try:
            folder = keys.folder(account)
        except ValueError:  # no key folder is ever built from such a name
            continue
        if folder.is_dir() and not folder.is_symlink():
            other = account in needed.service_accounts or _of_another(
                register, "service-account", account, module, suite
            )
            (stay if other else found).append(("keys", folder))
    return found, stay


def forget(config_dir: Path, repo_root: Path, module: str, *, apply: bool) -> int:
    """Release the name of an uninstalled module. Without `apply` only check and list:
    CONFIRM when it may be released, DONE when nothing is held, REFUSED otherwise. With
    `apply` the same checks run again before anything is removed."""

    def refuse(text: str) -> int:
        print(f"ERROR: addon '{module}': {text}. Nothing was changed.", file=sys.stderr)
        return REFUSED

    if module in _installed_entries(config_dir):
        return refuse(f"it is installed; run 'papaia-ctl addon uninstall {module}' first")
    try:
        # A record's key is checked when it is read: it is never a path (name_layers).
        held = tombstones(config_dir).get(module)
        if held is None or held.lifted:
            print(f"Nothing is held for '{module}'.")
            return DONE
        names = own_names(config_dir, repo_root, module, None)
        needed = others(config_dir, repo_root, module)
        external = _external(config_dir)
        removals, staying = _leftovers(config_dir, repo_root, module, held, needed)
        pending = pending_clients(config_dir).get(module, [])
        gone = split_clients(config_dir, repo_root, module, pending, needed)[0]
    except STATE_ERRORS as exc:
        return refuse(str(exc))
    unreadable = needed.unreadable + (needed.unreadable_clients if gone else ())
    if unreadable:
        return refuse(f"what other modules need cannot be read ({'; '.join(unreadable)})")

    everything = sorted(names.roles | names.audiences | names.service_accounts)
    if external:
        if not apply:
            print(
                "An external identity provider manages this installation, so the core cannot "
                f"check it. Make sure nothing of '{module}' is left there: "
                f"{', '.join(everything) or 'its roles and clients'}"
            )
    else:
        try:
            listing = ask(
                config_dir, repo_root, _request("list", module, names, needed, exports=gone)
            )
        except Unavailable as exc:
            return refuse(f"the realm cannot be checked: {exc}")
        if listing["exports"]:
            return refuse(
                f"the realm still holds its client(s) {', '.join(sorted(listing['exports']))}; "
                f"run 'papaia-ctl addon uninstall {module}' first"
            )
        try:
            left = split_clients(config_dir, repo_root, module, listing["unmarked"], needed)[0]
        except STATE_ERRORS as exc:
            return refuse(str(exc))
        if left:
            return refuse(
                f"the realm still holds the client(s) {', '.join(left)}, which carry its name; "
                "delete them in Keycloak, then run this again"
            )
        roles = [u["name"] for u in listing["delete"]]
        if roles:
            return refuse(
                f"the realm still holds its role(s) {', '.join(roles)}; run "
                f"'papaia-ctl addon uninstall {module} --delete-roles' first"
            )
        if listing["left"]:
            held_back = ", ".join(
                f"{name} ({listing['keep'].get(name, 'not deletable')})"
                for name in listing["left"]
            )
            return refuse(
                f"the realm still holds its role(s) {held_back}; remove what names them or "
                "delete them in Keycloak, then run this again"
            )
        clients = [c for c in listing["clients"] if c not in needed.audiences]
        if clients:
            return refuse(
                f"the realm still holds its client(s) {', '.join(clients)}; run "
                "'papaia-ctl realm sync' first"
            )
        if not apply:
            for name, reason in sorted(listing["keep"].items()):
                print(f"Realm role {name} stays: {reason}")

    register = realm_sync.load_register()
    accounts = frozenset(
        a
        for a in set(held.service_accounts) - set(needed.service_accounts)
        if not _of_another(register, "service-account", a, module, frozenset())
    )
    stays_held = (
        "The name stays held. "
        + ("It came from a local directory, so it cannot be installed again under this name "
           "either; every add-on needs another name for now"
           if name_layers.is_weak(held.identity) else
           "The same add-on can be installed again under this name; another add-on needs "
           "another name for now")
    )
    try:
        service, in_connect = _in_connect(config_dir, module, accounts)
    except connect_profile.ConnectError as exc:
        return refuse(f"{exc}. {stays_held}")

    if not apply:
        if in_connect:
            print(
                f"papaia-connect holds the following for the service '{service}' "
                f"({', '.join(sorted(accounts))}); releasing the name removes it:"
            )
            print(f"  {in_connect.counts}")
            for line in in_connect.accounts:
                print(f"  {line}")
        elif service:
            print(f"papaia-connect holds nothing for the service '{service}'.")
        print(f"Releasing the name '{module}' lets an add-on of any source take it.")
        for label, path in removals:
            print(f"  removed, {label}: {path}")
        for label, path in staying:
            print(f"  stays: {path} ({label} of another module)")
        if (config_dir / "addons" / module).is_dir():
            print("  Data volumes that were kept cannot be used with newly generated secrets.")
        return CONFIRM

    correlation_id = realm_sync.new_correlation_id()
    try:
        if in_connect:
            change = realm_sync.Change(
                "module-name", module, "removed its service from papaia-connect",
                "forget_connect", effect="delete",
            )
            # Open before the removal: nothing goes that could not be recorded. Closed
            # again before _drop_records, which takes the lock of the same outbox.
            with realm_sync.AuditLog(
                realm_sync.audit_path(config_dir), correlation_id, writer=WRITER
            ) as audit:
                try:
                    _remove_from_connect(config_dir, module, service)
                except connect_profile.ConnectError as exc:
                    audit.write(change, "error", "connect_removal_failed", host=True)
                    # Part of it may be gone: a repeated run removes the rest.
                    print(f"ERROR: addon '{module}': {exc}. {stays_held}; run this again.",
                          file=sys.stderr)
                    return REFUSED
                audit.write(change, "allowed", host=True)
            print(f"papaia-connect removed the service '{service}': {in_connect.counts}")
        # Before the records go: when a folder cannot be deleted, the next run still knows
        # what belongs to the module.
        with realm_sync.AuditLog(
            realm_sync.audit_path(config_dir), correlation_id, writer=WRITER
        ) as audit:
            for label, path in removals:
                shutil.rmtree(path)
                audit.write(
                    realm_sync.Change(
                        "module-name", module, f"removed its {label}", "forget_files",
                        effect="delete",
                    ),
                    "allowed",
                    host=True,
                )
        _drop_records(config_dir, module)
        with realm_sync.AuditLog(
            realm_sync.audit_path(config_dir), correlation_id, writer=WRITER
        ) as audit:
            _set_pending(config_dir, module, [], audit)
            with name_layers.lock(config_dir):
                records = tombstones(config_dir)
                records[module] = name_layers.Tombstone(
                    records[module].identity, _later(records[module]), True
                )
                _write_tombstones(config_dir, records, "forget", audit)
            uninstall_journal.done(config_dir, uninstall_journal.REALM, {module})
            audit.write(
                realm_sync.Change(
                    "module-name", module, "released", "forget_name", effect="delete"
                ),
                "allowed",
                host=True,
            )
    except (*STATE_ERRORS, realm_sync.RealmSyncError, uninstall_journal.JournalError,
            KeyError) as exc:  # fmt: skip
        print(f"ERROR: addon '{module}': {exc}", file=sys.stderr)
        return REFUSED
    print(f"The name '{module}' is released.")
    return DONE


# ─── restore ─────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Kept:
    """What a restore of the configuration directory must not lose."""

    tombstones: dict[str, name_layers.Tombstone]
    serials: dict[str, int]  # the highest accepted serial per catalog identity


def _copied_tombstones(config_dir: Path) -> dict[str, name_layers.Tombstone]:
    doc = _document(config_dir, config_dir / _RESTORE_COPY)
    return {} if doc is None else name_layers.load_tombstones(doc)


def _copied_serials(config_dir: Path) -> dict[str, int]:
    doc = _document(config_dir, config_dir / _RESTORE_SERIALS)
    if doc is None:
        return {}
    if not isinstance(doc, dict) or not all(type(v) is int for v in doc.values()):
        raise name_layers.InvalidRegister(f"{_RESTORE_SERIALS} is not a list of serials")
    return dict(doc)


def held_before_restore(config_dir: Path) -> Kept:
    """The held names and serials of now and of a copy left by a run that was cut off. A
    file that cannot be read is named and counts as empty; it never stops a restore."""
    if not config_dir.is_dir():
        return Kept({}, {})

    def attempt(load):
        try:
            return load(config_dir)
        except RESTORE_ERRORS as exc:
            _warn(f"held add-on names cannot be read and may be lost by the restore: {exc}")
            return {}

    # The copy is the state before the cut-off run; the file may be its restore point already.
    held = name_layers.merge_tombstones(attempt(_copied_tombstones), attempt(tombstones))
    serials = attempt(_copied_serials)
    for identity, serial in attempt(catalog_state.accepted_serials).items():
        serials[identity] = max(serial, serials.get(identity, 0))
    return Kept(held, serials)


def keep_for_restore(config_dir: Path) -> None:
    """`names-restore-stash`: write the copies before the configuration directory is
    replaced."""
    kept = held_before_restore(config_dir)
    if not kept.tombstones and not kept.serials:
        return
    with name_layers.lock(config_dir):
        name_layers.write_state(config_dir, config_dir / _RESTORE_SERIALS, kept.serials)
        # Written last: `start` looks for it to complete a run that was cut off.
        name_layers.write_state(
            config_dir,
            config_dir / _RESTORE_COPY,
            name_layers.tombstones_document(kept.tombstones),
        )


def merge_after_restore(config_dir: Path, kept: Kept | None = None) -> None:
    """Merge what was held before a restore (`kept`, or the copies on disk) into the restored
    state: tombstones by name_layers.merge_tombstones, serials by the higher one. Drops the
    copies."""
    copy = config_dir / _RESTORE_COPY
    if kept is None:
        if not copy.is_file():
            return
        kept = Kept(_copied_tombstones(config_dir), _copied_serials(config_dir))
        restore_compare.mark(config_dir)
    if kept.tombstones or kept.serials:
        with name_layers.lock(config_dir):
            restored = tombstones(config_dir)
            merged = name_layers.merge_tombstones(kept.tombstones, restored)
            if merged != restored:
                _write_tombstones(config_dir, merged, "restore")
            catalog_state.raise_serials(config_dir, kept.serials)
    (config_dir / _RESTORE_SERIALS).unlink(missing_ok=True)
    copy.unlink(missing_ok=True)


# ─── commands (lib/cli.py) ───────────────────────────────────────────────


def _paths(args: argparse.Namespace) -> tuple[Path, Path]:
    return Path(args.config_dir), Path(args.repo_root)


def cmd_leftover(args: argparse.Namespace) -> int:
    """`addon-leftover`: CONFIRM for a module that is uninstalled with its name still held,
    whose roles `addon uninstall` can still delete."""
    config_dir, _ = _paths(args)
    try:
        return CONFIRM if is_leftover(config_dir, args.name) else DONE
    except STATE_ERRORS as exc:
        print(f"ERROR: addon '{args.name}': {exc}", file=sys.stderr)
        return REFUSED


def cmd_review(args: argparse.Namespace) -> int:
    config_dir, repo_root = _paths(args)
    return review(
        config_dir, repo_root, args.name, Path(args.plan_file), people=sys.stdout.isatty()
    )


def cmd_settle(args: argparse.Namespace) -> int:
    config_dir, repo_root = _paths(args)
    return settle(
        config_dir,
        repo_root,
        args.name,
        Path(args.plan_file),
        delete=args.delete_roles,
        people=sys.stdout.isatty(),
    )


def cmd_forget(args: argparse.Namespace) -> int:
    config_dir, repo_root = _paths(args)
    return forget(config_dir, repo_root, args.name, apply=args.apply)


def cmd_step(args: argparse.Namespace) -> int:
    """`addon-roles-step`: the request on standard input, the answer as the last line."""
    config_dir, repo_root = _paths(args)
    try:
        request = json.loads(sys.stdin.read())
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        answer = step(tree, config_dir, request)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        answer = {"format": FORMAT, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(answer))
    return 0


def cmd_restore_stash(args: argparse.Namespace) -> int:
    config_dir, _ = _paths(args)
    try:
        keep_for_restore(config_dir)
    except RESTORE_ERRORS as exc:
        print(f"ERROR: the held add-on names cannot be kept: {exc}", file=sys.stderr)
        return 1
    return DONE


def cmd_restore_merge(args: argparse.Namespace) -> int:
    config_dir, _ = _paths(args)
    try:
        merge_after_restore(config_dir)
    except RESTORE_ERRORS as exc:
        print(f"ERROR: the held add-on names are not merged yet: {exc}", file=sys.stderr)
        return 1
    return DONE

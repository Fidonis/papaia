"""After a restore: where the add-on names of the realm and of the core differ (ADR 0049).

A restore brings the Keycloak database and the configuration directory back together or, as
a scoped restore, one of the two, and the names held by uninstalled add-ons are merged with
the newer state. The first realm sync afterwards compares the installation register, the
held names and what the installed add-ons declare with the realm, before it changes anything
there, and reports the differences. It only reports: nothing is deleted or created because
of it.

The restore leaves a marker below state/, which it does not replace; the report removes it.
It stays while the realm cannot be asked and after `realm sync --check`.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

from . import addon_names, deployment, name_layers, realm_sync

# Beside the copies a restore keeps of the held names (lib/addon_forget.py).
MARKER = Path("state") / "names-restore" / "compare-pending"


def mark(config_dir: Path) -> None:
    """A restore replaced the realm or the register: the next realm sync compares them."""
    path = config_dir / MARKER
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()


def _pending(config_dir: Path) -> bool:
    return (config_dir / MARKER).is_file()


def _done(config_dir: Path) -> None:
    try:
        (config_dir / MARKER).unlink(missing_ok=True)
    except OSError as exc:
        _warn(f"the next realm sync repeats the comparison: {exc}")


def _warn(text: str) -> None:
    print(f"WARNING: {text}", file=sys.stderr, flush=True)


@dataclass(frozen=True)
class Report:
    unknown: tuple[str, ...]  # in the realm, and no record of the core knows them
    missing: tuple[str, ...]  # recorded or declared, and not in the realm
    held: tuple[str, ...]  # of an uninstalled add-on whose name is held, and in the realm

    def __bool__(self) -> bool:
        return bool(self.unknown or self.missing or self.held)


def _owner(obj: dict) -> str:
    """The `papaia.owner` of a realm object the core manages, "" for any other."""
    attributes = obj.get("attributes") or {}
    if attributes.get(realm_sync.MANAGED) not in ("true", ["true"]):
        return ""
    value = attributes.get(realm_sync.OWNER)
    if isinstance(value, list):
        value = value[0] if value else ""
    return value if isinstance(value, str) else ""


def compare(call, plan: realm_sync.Plan, config_dir: Path) -> Report:
    """Compare the realm behind `call` (read only) with the records of the core and with what
    the installed add-ons declare (`plan`). The core's own roles and clients are left out."""
    records = addon_names.read_records(config_dir)
    deployed = deployment.load(config_dir) or {}
    installed = {
        str(e.get("name"))
        for e in deployed.get("addons") or []
        if isinstance(e, dict) and e.get("name")
    }
    switched_off = installed - {str(a.get("name")) for a in deployment.active_addons(deployed)}
    held = {m: t for m, t in records.tombstones.items() if not t.lifted and m not in installed}
    core = {realm_sync._owner_value(o) for o in realm_sync.CORE_OWNERS}
    roles = {r["name"]: r for r in call("GET", "/roles?briefRepresentation=false") or []}
    clients = {str(c.get("clientId")): c for c in call("GET", "/clients") or []}

    known = {
        "role": set(plan.roles),
        "client": set(plan.clients),
    }
    for row in records.register.entries:
        known["role" if row.kind == "role" else "client"].add(row.name)
    for record in records.provenance.values():
        known["role"] |= set(record.roles)
        known["client"] |= set(record.service_accounts) | set(record.audiences)

    # The plan covers active add-ons only; the clients and roles the platform register
    # gives a switched-off one stay in the realm.
    register = realm_sync.load_register()
    known["client"] |= {
        name
        for name, listed in register.clients.items()
        if any(listed.declared_by(module) for module in installed)
    }
    known["role"] |= {
        name
        for name, listed in register.roles.items()
        if any(listed.declared_by(module) for module in switched_off)
    }

    held_owners = {realm_sync._owner_value(m): m for m in held}
    # A role the uninstall kept is expected to be there.
    kept = {name for t in held.values() for name in t.roles}
    unknown, back = [], []
    for kind, objects in (("role", roles), ("client", clients)):
        for name, obj in sorted(objects.items()):
            owner = _owner(obj)
            if not owner or owner in core:
                continue
            if owner in held_owners and name not in plan.roles and name not in plan.clients:
                if not (kind == "role" and name in kept):
                    back.append(f"{kind} {name} (add-on {held_owners[owner]})")
            elif name not in known[kind]:
                unknown.append(f"{kind} {name} (add-on {owner})")

    missing: dict[str, str] = {}

    def lacks(kind: str, name: str, owner: str) -> None:
        if name not in (roles if kind == "role" else clients):
            missing.setdefault(f"{kind} {name}", owner)

    for row in records.register.entries:
        if row.owner not in installed:
            continue
        if row.kind == "role":
            lacks("role", row.name, row.owner)
        elif row.kind == "service-account" or row.name in plan.clients:
            lacks("client", row.name, row.owner)  # an audience need not have a client
    for name, owner in plan.roles.items():
        if owner not in realm_sync.CORE_OWNERS:
            lacks("role", name, owner)
    for client_id, spec in plan.clients.items():
        if spec.owner not in realm_sync.CORE_OWNERS:
            lacks("client", client_id, spec.owner)
    for module, tombstone in held.items():
        for name in tombstone.roles:
            lacks("role", name, module)
    return Report(
        tuple(unknown),
        tuple(
            f"{what} (add-on {owner}{', switched off' if owner in switched_off else ''})"
            for what, owner in sorted(missing.items())
        ),
        tuple(back),
    )


def _print(report: Report) -> None:
    if not report:
        print("Restore check: the add-on names in the realm match the records of the core.")
        return
    _warn("after the restore, the add-on names in the realm and in the records of the core differ")
    for title, rows in (
        ("in the realm, unknown to the core", report.unknown),
        ("known to the core, missing in the realm", report.missing),
        ("in the realm although the add-on is uninstalled and its name held", report.held),
    ):
        if rows:
            _warn(f"  {title}: {'; '.join(rows)}")
    _warn(
        "  nothing was deleted because of this report. A role the realm sync creates again has "
        "no assignments; check the others in the Keycloak admin console"
    )


def after_restore(call, plan: realm_sync.Plan, config_dir: Path, *, clear: bool) -> None:
    """The report of the realm sync, once after a restore. `call` is the master admin's;
    `clear` is False for `--check`. A comparison that fails is a warning, never a failed
    sync, and is tried again."""
    if not _pending(config_dir):
        return
    try:
        report = compare(call, plan, config_dir)
    except (
        addon_names.NamesError,
        name_layers.StateError,
        realm_sync.RealmSyncError,
        OSError,  # urllib's errors are OSErrors
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        _warn(f"the add-on names cannot be compared after the restore: {exc}")
        return
    _print(report)
    if clear:
        _done(config_dir)


def external_provider(config_dir: Path, *, clear: bool) -> None:
    """The same moment where an external identity provider holds roles and clients."""
    if not _pending(config_dir):
        return
    print(
        "Restore check: an external identity provider manages the roles and clients of this "
        "installation; compare them with the installed add-ons there yourself.",
        flush=True,
    )
    if clear:
        _done(config_dir)


# ─── command (lib/cli.py) ────────────────────────────────────────────────


def cmd_mark(args: argparse.Namespace) -> int:
    try:
        mark(Path(args.config_dir))
    except OSError as exc:
        print(f"ERROR: the comparison after the restore cannot be noted: {exc}", file=sys.stderr)
        return 1
    return 0

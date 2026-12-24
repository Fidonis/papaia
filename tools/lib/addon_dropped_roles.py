"""The realm roles an `addon upgrade` or `addon rollback` drops (ADR 0049).

The version that takes the place of the installed one may not declare a role any more. The
realm sync leaves such a role and its assignments as they are. It is listed before anything
changes and deleted only after confirmation, once the new version is in place.

Deleting a role removes every assignment of it and cannot be undone. A role is therefore
deleted only when all of this holds: a version of this add-on had it, the new one neither
declares nor refers to it, the platform register names this module as a declarer of it or
the installation register holds it for this module, no other installed module, core profile
or pairing needs it, no uninstalled add-on holds it, and the realm marks it as created by
the core for this module (`addon_forget.keep_reason`).

Which roles the add-on had is read before the switch, which replaces the rows of the
installation register, and is carried to the deletion in a plan file. The deletion reads the
registered version again, so a role that version declares stays in every case.

Files are read where papaia-ctl runs; Keycloak is asked by the admin step of
lib/addon_forget.py.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from . import addon_forget as af
from . import addon_upgrade, deployment, envtree, realm_sync, stack_network

# What the audit row of a deletion says.
NOTE = "deleted with its assignments, its add-on no longer declares it"


@dataclass(frozen=True)
class Dropped:
    roles: tuple[str, ...] = ()  # given to this add-on by a register: may be deleted
    unattributed: tuple[str, ...] = ()  # not declared any more, and they stay


def _mappings(entry: dict, key: str) -> list[dict]:
    """The list of mappings at `key` of an `exposes` entry, [] when it has none."""
    rows = entry.get(key)
    if rows is None:
        return []
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"`{key}` of an `exposes` entry is not a list of mappings")
    return rows


def _used(manifest: dict) -> frozenset[str]:
    """The roles a manifest declares or refers to, in `exposes` and in its knowledge sources.
    ValueError when that cannot be read completely: a role that is overlooked here would be
    taken for dropped."""
    known = af.knowledge_roles(manifest)
    section = manifest.get("exposes")
    if section is None:
        return known
    if not isinstance(section, list) or not all(isinstance(e, dict) for e in section):
        raise ValueError("`exposes` is not a list of entries")
    for entry in section:
        if not all(isinstance(r.get("name"), str) for r in _mappings(entry, "roles")):
            raise ValueError("`roles` of an `exposes` entry is not a list of named roles")
        for key, field in (("ui", "visible_for_roles"), ("service_accounts", "roles")):
            for row in _mappings(entry, key):
                named = row.get(field)
                if named is not None and not (
                    isinstance(named, list) and all(isinstance(n, str) for n in named)
                ):
                    raise ValueError(f"`{key}`: `{field}` is not a list of role names")
    return known | af.declared(section).roles | af.referred(section)


def _needed(config_dir: Path, repo_root: Path, module: str) -> af.Others:
    """`addon_forget.others` for a module that stays. ValueError when what the others declare
    or refer to cannot be read completely."""
    for name, entry in sorted(af._installed_entries(config_dir).items()):
        manifest = af.manifest_of(entry, repo_root)[0] if name != module else None
        if manifest is not None:
            try:
                _used(manifest)
            except ValueError as exc:
                raise ValueError(f"what needs them cannot be read (add-on {name}: {exc})") from None
    needed = af.others(config_dir, repo_root, module, stays=True)
    if needed.unreadable:
        raise ValueError(f"what needs them cannot be read ({'; '.join(needed.unreadable)})")
    return needed


def _before_the_retry(entry: dict, repo_root: Path, module: str) -> tuple[set[str], set[str]]:
    """What the version before had, while the switch to the registered one never completed:
    (its roles, those the installation register held). A retry finds the same directory
    registered already."""
    previous = entry.get("previous")
    if not entry.get(addon_upgrade.PENDING_KEY) or not isinstance(previous, dict):
        return set(), set()
    had: set[str] = set()
    held: set[str] = set()
    if previous.get("path"):
        manifest, _ = af.manifest_of(previous, repo_root)
        had |= af.declared((manifest or {}).get("exposes")).roles
    kept = previous.get("names")
    if isinstance(kept, dict):
        record = kept.get("provenance")
        if isinstance(record, dict):
            had |= af._recordable(record.get("roles"))
        held |= af._recordable(
            [
                row.get("name")
                for row in kept.get("rows") or []
                if isinstance(row, dict)
                and row.get("kind") == "role"
                and row.get("owner") == module
            ]
        )
    return had, held


def dropped(config_dir: Path, repo_root: Path, module: str, manifest: dict) -> Dropped:
    """The roles the installed `module` had that `manifest` neither declares nor refers to.
    ValueError or one of `addon_forget.STATE_ERRORS` when that cannot be told."""
    entry = af._installed_entries(config_dir).get(module)
    if entry is None:
        return Dropped()
    used = _used(manifest)
    current, _ = af.manifest_of(entry, repo_root)
    had = set(af.declared((current or {}).get("exposes")).roles)
    record = af.provenance(config_dir).get(module)
    if record:
        had |= set(record.roles)
    held = {r.name for r in af.installation(config_dir, repo_root).of(module) if r.kind == "role"}
    older, older_held = _before_the_retry(entry, repo_root, module)
    held |= older_held
    gone = sorted((had | older | held) - used - set(realm_sync.PLATFORM_ROLES))
    if not gone:
        return Dropped()
    register = realm_sync.load_register()
    given = [
        name
        for name in gone
        if name in held
        or ((listed := register.roles.get(name)) is not None and listed.declared_by(module))
    ]
    return Dropped(tuple(given), tuple(n for n in gone if n not in given))


def _write_plan(plan_file: Path, candidates: tuple[str, ...], shown: list[str] | None) -> None:
    plan_file.write_text(
        json.dumps({"candidates": list(candidates), "roles": shown}), encoding="utf-8"
    )


def _read_plan(plan_file: Path) -> tuple[list[str], list[str] | None]:
    """(the dropped roles, those `review` showed; None when it could not list them)."""
    try:
        plan = json.loads(plan_file.read_text(encoding="utf-8"))
        shown = plan["roles"]
        return (
            sorted(af._recordable(plan["candidates"])),
            None if shown is None else sorted(af._recordable(shown)),
        )
    except (OSError, ValueError, KeyError, TypeError):
        return [], None  # nothing dropped: `review` wrote no plan


def _listing_request(module: str, candidates: set[str], needed: af.Others, **more: object) -> dict:
    return af._request(
        "list", module, af.Names(roles=frozenset(candidates)), needed, only_candidates=True, **more
    )


def _ask(config_dir: Path, repo_root: Path, request: dict) -> dict:
    """`addon_forget.ask`. Where papaia-ctl runs in a container, it joins the stack's
    network first; only an upgrade that drops roles gets here."""
    root = envtree.load_config_dir_tree(config_dir, repo_root).get("", {})
    network = root.get("DOCKER_NETWORK") or stack_network.DEFAULT_NETWORK
    joined, message = stack_network.join(network)
    if not joined:
        af._warn(f"cannot join {network}: {message}")
    return af.ask(config_dir, repo_root, request)


def _title(module: str) -> str:
    return (
        f"Realm roles the new version of '{module}' no longer declares; deleting one removes "
        "every assignment of it:"
    )


def review(
    config_dir: Path,
    repo_root: Path,
    module: str,
    new_path: Path,
    plan_file: Path,
    *,
    delete: bool,
    people: bool,
) -> int:
    """Before the switch: list the roles the version at `new_path` drops, with their
    assignments, and write them to `plan_file`. DONE: nothing to decide; CONFIRM: roles
    were listed; UNLISTED: they cannot be listed now, so nobody can confirm them; REFUSED:
    `delete` was asked for and which roles are dropped cannot be told."""
    try:
        manifest, reason = deployment.load_addon_manifest(new_path)
        if not isinstance(manifest, dict):
            raise ValueError(reason or "the manifest is not a mapping")
        found = dropped(config_dir, repo_root, module, manifest)
    except (*af.STATE_ERRORS, ValueError) as exc:
        text = f"which realm roles the new version of '{module}' drops cannot be told: {exc}"
        if delete:
            print(f"ERROR: {text}. Nothing was changed.", file=sys.stderr)
            return af.REFUSED
        af._warn(f"{text}; none is deleted")
        return af.DONE
    if not found.roles and not found.unattributed:
        return af.DONE
    if af._external(config_dir):
        print(
            "An external identity provider manages the roles of this installation; remove "
            f"what '{module}' no longer declares there yourself: "
            f"{', '.join(sorted(found.roles + found.unattributed))}"
        )
        return af.DONE
    for name in found.unattributed:
        af._warn(
            f"realm role '{name}' is not declared by the new version of '{module}'; no "
            "register gives it to this add-on, so it stays"
        )
    if not found.roles:
        return af.DONE
    _write_plan(plan_file, found.roles, None)
    try:
        needed = _needed(config_dir, repo_root, module)
        listing = _ask(config_dir, repo_root, _listing_request(module, set(found.roles), needed))
    except (*af.STATE_ERRORS, ValueError, af.Unavailable) as exc:
        af._warn(
            f"the realm roles '{module}' drops ({', '.join(found.roles)}) cannot be listed: {exc}"
        )
        return af.UNLISTED
    af._show(module, listing, people, _title(module))
    shown = [u["name"] for u in listing["delete"]]
    _write_plan(plan_file, found.roles, shown)
    return af.CONFIRM if shown else af.DONE


def _stay(module: str, names: list[str]) -> None:
    af._warn(
        f"realm role(s) of '{module}' that it no longer declares stay, with their "
        f"assignments: {', '.join(names)}. Delete them in the Keycloak admin console; "
        f"'papaia-ctl addon uninstall {module} --delete-roles' removes them together with "
        "the add-on"
    )


def settle(
    config_dir: Path,
    repo_root: Path,
    module: str,
    plan_file: Path,
    *,
    delete: bool,
    people: bool,
) -> int:
    """After the switch: delete the confirmed roles, or say that they stay. Returns 1 when a
    requested deletion is not complete or the audit row of one could not be written."""
    candidates, shown = _read_plan(plan_file)
    if not candidates:
        return af.DONE
    if not delete:
        if names := candidates if shown is None else shown:
            _stay(module, names)
        return af.DONE
    try:
        entry = af._installed_entries(config_dir).get(module)
        manifest, reason = af.manifest_of(entry, repo_root) if entry else (None, "not installed")
        if manifest is None:
            raise ValueError(reason)
        remaining = set(candidates) - _used(manifest)
        needed = _needed(config_dir, repo_root, module)
    except (*af.STATE_ERRORS, ValueError) as exc:
        af._warn(f"no realm role of '{module}' is deleted: {exc}")
        _stay(module, candidates)
        return 1
    if not remaining:
        return af.DONE  # the registered version declares them
    try:
        if shown is None:
            listing = _ask(config_dir, repo_root, _listing_request(module, remaining, needed))
            af._show(module, listing, people, _title(module))
            shown = [u["name"] for u in listing["delete"]]
        targets = sorted(set(shown) & remaining)
        if not targets:
            return af.DONE
        request = _listing_request(module, remaining, needed, roles=targets, note=NOTE)
        result = _ask(config_dir, repo_root, {**request, "action": "delete"})
    except af.Unavailable as exc:
        af._warn(f"Keycloak cannot be asked about '{module}': {exc}")
        _stay(module, sorted(remaining))
        return 1
    for name in result["deleted"]:
        print(f"Realm role deleted: {name}")
    for name, why in sorted(result["keep"].items()):
        af._warn(f"realm role {name} stays: {why}")
    for name, why in sorted(result["failed"].items()):
        af._warn(f"realm role {name} was not deleted: {why}")
    if left := sorted(set(result["failed"]) | set(result["remaining"])):
        _stay(module, left)
    return 1 if result["failed"] or result.get("unaudited") else af.DONE


def plan_roles(config_dir: Path, repo_root: Path, module: str, manifest: dict) -> list[str]:
    """The roles the upgrade plan names as dropped; none when that cannot be told."""
    try:
        return list(dropped(config_dir, repo_root, module, manifest).roles)
    except (*af.STATE_ERRORS, ValueError):
        return []


# ─── commands (lib/cli.py) ───────────────────────────────────────────────


def cmd_review(args: argparse.Namespace) -> int:
    return review(
        Path(args.config_dir),
        Path(args.repo_root),
        args.name,
        Path(args.path),
        Path(args.plan_file),
        delete=args.delete_roles,
        people=sys.stdout.isatty(),
    )


def cmd_settle(args: argparse.Namespace) -> int:
    return settle(
        Path(args.config_dir),
        Path(args.repo_root),
        args.name,
        Path(args.plan_file),
        delete=args.delete_roles,
        people=sys.stdout.isatty(),
    )

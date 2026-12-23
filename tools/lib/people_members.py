"""Which module may list its persons at papaia-people (Fidonis/papaia#792).

A module declares the need with a service account of its own whose `audiences` name
`papaia-people` (profile `people`, docs/people.md), and the fields it needs of a person
with `module_members.fields`. The list is about persons, so the account reaches it only
after the operator confirmed the module and those fields with
`papaia-ctl addon members allow <name>`.

This module is the only writer of two files below `$PAPAIA_CONFIG_DIR/security/`:

- `people-members.yaml`, the confirmations (module, account and fields). The realm sync
  assigns a declared account its scope `aud-papaia-people` only while a confirmation covers
  every field it declares.
- `people-members/members.json`, what papaia-people reads: per account the realm sync
  serves, its module, the roles of that module and the fields. An account that is not in it
  is refused.
  `revoke` takes the account out at once; `allow` takes effect with the next realm sync.

Every decision is one `papaia.audit/1` row, event `exchange_right_changed`.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import config_owner, me_area
from . import pairing_approval as pa
from . import realm_sync as rs

AUDIENCE = rs.MEMBERS_AUDIENCE
FORMAT = "papaia.people-members/1"
LIST_FORMAT = "papaia.people-members-allowlist/1"
FILE = "people-members.yaml"  # in security/
LIST_DIR = "security/people-members"
LIST_FILE = "members.json"
PROFILE = "people"
MAX_ENTRIES = 100
_NAMES = ("module", "account", "confirmed_by")


class MembersError(Exception):
    """A decision or a file that is refused; nothing was changed."""


@dataclass(frozen=True)
class Confirmation:
    module: str
    account: str
    confirmed_by: str
    fields: tuple[str, ...] = ()


# ─────────────────────────────────────────────────────────────────────────
# people-members.yaml
# ─────────────────────────────────────────────────────────────────────────


def _parse(doc: object) -> list[Confirmation]:
    if not isinstance(doc, dict) or set(doc) != {"format", "modules"} or doc["format"] != FORMAT:
        raise MembersError(f"{FILE}: not a file of the format {FORMAT}")
    rows = doc["modules"]
    if not isinstance(rows, list) or len(rows) > MAX_ENTRIES:
        raise MembersError(f"{FILE}: modules must be a list of at most {MAX_ENTRIES}")
    found: list[Confirmation] = []
    for row in rows:
        if (
            not isinstance(row, dict)
            or set(row) != {*_NAMES, "fields"}
            or not all(isinstance(row[k], str) and 0 < len(row[k]) <= 128 for k in _NAMES)
            or not isinstance(row["fields"], list)
            or not all(isinstance(f, str) and f in rs.MEMBER_FIELDS for f in row["fields"])
        ):
            raise MembersError(f"{FILE}: an entry has module, account, fields and confirmed_by")
        found.append(Confirmation(row["module"], row["account"], row["confirmed_by"],
                                  tuple(row["fields"])))
    return found


def _load(config_dir: Path, place: pa._Place) -> list[Confirmation]:
    """The confirmations; no file confirms nothing. The file and `security/` must belong to
    the user running papaia-ctl (or the trusted owners of `place`) and not be writable by
    anyone else; a symbolic link is refused."""
    if place.security is None:
        return []
    path = rs.pairings_path(config_dir).with_name(FILE)
    try:
        fd = os.open(FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=place.security)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise MembersError(f"{path} cannot be opened safely: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise MembersError(f"{path} is not a regular file")
        try:
            rs._trusted(st, path, owners=place.owners)
            rs._trusted(os.fstat(place.security), path.parent, owners=place.owners)
        except rs.RealmSyncError as exc:
            raise MembersError(str(exc)) from None
        raw = fh.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise MembersError(f"{path} is too large")
    try:
        return _parse(yaml.safe_load(raw.decode("utf-8")))
    except (UnicodeDecodeError, yaml.YAMLError):
        raise MembersError(f"{path} cannot be read") from None


def load(config_dir: Path) -> list[Confirmation]:
    try:
        with pa._place(config_dir, create=False) as place:
            return _load(config_dir, place)
    except pa.PairingError as exc:
        raise MembersError(str(exc)) from None


def confirmed(config_dir: Path) -> dict[tuple[str, str], frozenset[str]]:
    """(module, account) -> the confirmed fields, for the realm sync. RealmSyncError for a
    file that is refused, before anything is changed."""
    try:
        return {(c.module, c.account): frozenset(c.fields) for c in load(config_dir)}
    except MembersError as exc:
        raise rs.RealmSyncError(str(exc)) from None


def covers(granted: dict[tuple[str, str], frozenset[str]], account: rs.Account) -> bool:
    """Whether a confirmation covers `account` with every field it declares."""
    fields = granted.get((account.module, account.id))
    return fields is not None and fields.issuperset(account.person_fields)


def _store(config_dir: Path, entries: list[Confirmation], place: pa._Place) -> None:
    """Replace the file atomically, 0600 and owned like pairings.yaml."""
    doc = {"format": FORMAT, "modules": [
        {"module": c.module, "account": c.account, "fields": list(c.fields),
         "confirmed_by": c.confirmed_by}
        for c in sorted(entries, key=lambda c: (c.module, c.account))
    ]}
    _parse(doc)
    path = rs.pairings_path(config_dir).with_name(FILE)
    tmp = f".{FILE}.{os.getpid()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT
    if place.owner is None:
        fd = os.open(tmp, flags | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=place.security)
    else:
        fd = config_owner.open_file(place.security, tmp, flags, place.owner,
                                       path.with_name(tmp), exclusive=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            yaml.safe_dump(doc, fh, sort_keys=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp, FILE, src_dir_fd=place.security, dst_dir_fd=place.security)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=place.security)
        raise


# ─────────────────────────────────────────────────────────────────────────
# the list of papaia-people
# ─────────────────────────────────────────────────────────────────────────


def document(accounts: dict[str, dict]) -> dict:
    return {"format": LIST_FORMAT, "accounts": {k: accounts[k] for k in sorted(accounts)}}


def _change(name: str, action: str, operation: str = "people_members_list.write") -> rs.Change:
    return rs.Change("people-members", name, action, operation, event=pa.EVENT)


def render(config_dir: Path, profiles: set[str]) -> None:
    """Before `up`: with the profile `people`, the folder papaia-people mounts and, while
    there is none, an empty list."""
    if PROFILE not in profiles:
        return
    dfd = me_area._folder(Path(config_dir) / LIST_DIR, create=True)
    assert dfd is not None  # created above
    try:
        if me_area._read(dfd, LIST_FILE) is not None:
            return  # the realm sync keeps it
        with rs.AuditLog(rs.audit_path(config_dir), rs.new_correlation_id(),
                         writer=me_area.WRITER) as audit:
            me_area._apply(dfd, LIST_FILE, me_area._json(document({})),
                           _change(LIST_FILE, "prepared"), audit)
    finally:
        os.close(dfd)


def sync_allowlist(plan: rs.Plan, config_dir: Path, *, apply: bool, audit=None
                   ) -> list[rs.Change]:
    """Compare the list with the plan; with `apply`, rewrite it. Returns the deviations."""
    target = me_area._json(document(plan.people_members))
    dfd = me_area._folder(Path(config_dir) / LIST_DIR,
                          create=apply and bool(plan.people_members))
    try:
        current = me_area._read(dfd, LIST_FILE)
        if current == target or (current is None and not plan.people_members):
            return []
        change = _change(LIST_FILE, "realm sync")
        print(f"{'change' if apply else 'deviation'}: list of the module members of "
              f"papaia-people ({len(plan.people_members)} account(s))", flush=True)
        if apply:
            assert dfd is not None  # created above
            me_area._apply(dfd, LIST_FILE, target, change, audit)
        return [change]
    finally:
        if dfd is not None:
            os.close(dfd)


def _drop_from_list(config_dir: Path, module: str, audit) -> None:
    """Take every account of `module` out of the list papaia-people reads, so that a
    revoke holds before the next realm sync. A list that cannot be read is emptied."""
    dfd = me_area._folder(Path(config_dir) / LIST_DIR, create=False)
    if dfd is None:
        return
    try:
        current = me_area._read(dfd, LIST_FILE)
        if current is None:
            return
        try:
            accounts = dict(json.loads(current)["accounts"])
            kept = {a: e for a, e in accounts.items() if e["module"] != module}
        except (ValueError, KeyError, TypeError):
            accounts, kept = {"?": None}, {}
        if kept != accounts:
            me_area._apply(dfd, LIST_FILE, me_area._json(document(kept)),
                           _change(module, "removed from the list"), audit)
    finally:
        os.close(dfd)


# ─────────────────────────────────────────────────────────────────────────
# the declarations and the decisions
# ─────────────────────────────────────────────────────────────────────────


def declared(config_dir: Path, repo_root: Path) -> dict[str, list[rs.Account]]:
    """module -> its declared service accounts with the audience papaia-people."""
    register = rs.layered_register(Path(config_dir))
    modules = rs.load_modules(
        Path(config_dir), Path(repo_root), None, register.installed_modules()
    )
    found: dict[str, list[rs.Account]] = {}
    for module in rs.confirmed_modules(register, modules)[0]:
        for entry in module.exposes if isinstance(module.exposes, list) else []:
            if not isinstance(entry, dict) or "service_accounts" not in entry:
                continue
            for account in rs._parse_accounts(entry["service_accounts"], module, register,
                                              f"{module.name}: exposes"):
                if AUDIENCE in account.audiences:
                    found.setdefault(module.name, []).append(account)
    return found


def candidate(config_dir: Path, repo_root: Path, name: str) -> rs.Account:
    """The account of the add-on `name` that `allow` confirms."""
    accounts = declared(config_dir, repo_root).get(name)
    if not accounts:
        raise MembersError(
            f"add-on '{name}' is not installed or declares no service account with the "
            f"audience {AUDIENCE}"
        )
    if len(accounts) > 1:
        raise MembersError(
            f"add-on '{name}' declares more than one service account with the audience "
            f"{AUDIENCE}; a module lists its persons with one"
        )
    return accounts[0]


def allow(config_dir: Path, repo_root: Path, name: str, *, person: str, approve: str) -> bool:
    """Confirm the account of `name`; False when it was confirmed already."""
    account = candidate(config_dir, repo_root, name)
    if approve != account.id:
        raise MembersError(
            f"--approve must name the account that was shown: {account.id} (given: {approve})"
        )
    pa._named(person)
    with pa._locked(config_dir) as place:
        entries = _load(config_dir, place)
        wanted = (name, account.id, account.person_fields)
        if any((c.module, c.account, c.fields) == wanted for c in entries):
            return False
        entries = [c for c in entries if c.module != name]
        with pa._audit(config_dir, person, place) as audit:
            entry = Confirmation(name, account.id, person, account.person_fields)
            _store(config_dir, [*entries, entry], place)
            audit.write(_change(f"{name}/{account.id}", "confirmed", "members_allow"),
                        "allowed", host=True)
    return True


def revoke(config_dir: Path, name: str, *, person: str) -> None:
    with pa._locked(config_dir) as place:
        entries = _load(config_dir, place)
        remaining = [c for c in entries if c.module != name]
        if len(remaining) == len(entries):
            raise MembersError(f"add-on '{name}' is not confirmed")
        with pa._audit(config_dir, person, place) as audit:
            _store(config_dir, remaining, place)
            audit.write(_change(name, "revoked", "members_revoke"), "allowed", host=True)
            _drop_from_list(config_dir, name, audit)


def forget(config_dir: Path, module: str) -> bool:
    """Remove the confirmation of an add-on that is being uninstalled, so it never applies
    to another add-on of that name later; its account leaves the list at once. False, and
    nothing written, when there is none."""
    if all(c.module != module for c in load(config_dir)):
        return False
    with pa._locked(config_dir) as place:
        entries = _load(config_dir, place)
        with pa._audit(config_dir, None, place) as audit:
            _store(config_dir, [c for c in entries if c.module != module], place)
            audit.write(_change(module, "revoked at uninstall", "members_revoke"),
                        "allowed", host=True)
            _drop_from_list(config_dir, module, audit)
    return True


def listing(config_dir: Path, repo_root: Path) -> list[dict]:
    """One row per module that declares the need or is confirmed."""
    wanted = declared(config_dir, repo_root)
    entries = {(c.module, c.account): c for c in load(config_dir)}
    rows = []
    for module in sorted(wanted):
        for account in wanted[module]:
            entry = entries.pop((module, account.id), None)
            covered = entry is not None and set(entry.fields) >= set(account.person_fields)
            rows.append({
                "module": module, "account": account.id,
                "fields": list(account.person_fields),
                "state": "confirmed" if covered else "waiting",
                "confirmed_by": entry.confirmed_by if covered else None,
            })
    rows += [
        {"module": c.module, "account": c.account, "fields": list(c.fields),
         "state": "not declared", "confirmed_by": c.confirmed_by}
        for _, c in sorted(entries.items())
    ]
    return rows


# ─────────────────────────────────────────────────────────────────────────
# commands
# ─────────────────────────────────────────────────────────────────────────

_FIELD_NAMES = {"user_name": "user name", "display_name": "display name",
                "mail": "mail address",
                "groups": "the groups offered for sharing (platform/groups.json)"}

_ERRORS = (MembersError, pa.PairingError, rs.RealmSyncError, OSError)


def cmd_show(args: argparse.Namespace) -> int:
    try:
        account = candidate(Path(args.config_dir), Path(args.repo_root), args.name)
    except _ERRORS as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.account_only:
        print(account.id)
        return 0
    purpose = account.purpose.get("en") or account.purpose.get("de") or ""
    print(f"add-on:    {args.name}")
    print(f"account:   {account.id} ({purpose})")
    print("receives:  of every person of the realm who holds a role of this add-on:")
    for field in ["sub", "active or disabled", "those roles",
                  *(_FIELD_NAMES[f] for f in account.person_fields)]:
        print(f"           - {field}")
    return 0


def cmd_allow(args: argparse.Namespace) -> int:
    try:
        changed = allow(Path(args.config_dir), Path(args.repo_root), args.name,
                        person=pa.acting_person(), approve=args.approve)
    except _ERRORS as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not changed:
        print(f"{args.name} is confirmed already; nothing changed.")
        return 0
    print(f"confirmed: {args.name} may list its persons. 'papaia-ctl start' gives the "
          "account the audience papaia-people.")
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    try:
        revoke(Path(args.config_dir), args.name, person=pa.acting_person())
    except _ERRORS as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"revoked: {args.name}. papaia-people refuses the account from now on; "
          "'papaia-ctl start' removes its audience.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    try:
        rows = listing(Path(args.config_dir), Path(args.repo_root))
    except _ERRORS as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rows, indent=2))
    elif not rows:
        print("No add-on lists persons of the realm.")
    for row in [] if args.json else rows:
        by = f" by {row['confirmed_by']}" if row["confirmed_by"] else ""
        print(f"{row['module']}  {row['account']}  {row['state']}{by}")
    return 0


def add_parsers(sub) -> None:
    p = sub.add_parser("addon-members-show")
    p.add_argument("--name", required=True)
    p.add_argument("--account-only", action="store_true")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("addon-members-allow")
    p.add_argument("--name", required=True)
    p.add_argument("--approve", required=True)
    p.set_defaults(func=cmd_allow)

    p = sub.add_parser("addon-members-revoke")
    p.add_argument("--name", required=True)
    p.set_defaults(func=cmd_revoke)

    p = sub.add_parser("addon-members-list")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

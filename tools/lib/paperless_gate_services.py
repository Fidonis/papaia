"""Service accounts at the Paperless gate (Fidonis/papaia#619).

The gate in front of Paperless passes the identity header only for names on its lists. The
persons come from the realm (realm_sync.sync_paperless_users). A module's service account
with audience `mcp-paperless` is declared as any other (`service_accounts`,
`svc-<module>-<purpose>`), but the declaration alone never admits it: the archive holds
professional secrets, and an unattended identity reaches it only after an explicit decision
(of two people while `approvals.four_eyes` is on). The normal case for runs without a
signed-in person stays a person's delegation.

- `papaia-ctl paperless-gate approve --account=svc-<module>-<purpose>` run by a first host
  account records the admission as requested; the same command run by a second host account
  approves it. While `approvals.four_eyes` is on (always in profile kritis) the host account
  that requested it is refused; while it is off (the default) the first run approves it at
  once, audited as `selbstfreigabe`, and the realm sync lists such a self-approved admission
  only while the setting stays off (ADR 0047). The effect is `read` only: write and delete
  stay refused until the approval of destructive operations exists (Fidonis/papaia-kit#77).
- `papaia-ctl paperless-gate revoke --account=...` removes an admission, whatever its state.
- `papaia-ctl paperless-gate list [--json]` shows the admissions.

The decisions live in `$PAPAIA_CONFIG_DIR/security/paperless-gate-services.yaml` (format
`papaia.paperless-gate-services/1`), trusted like `pairings.yaml`; this module is its only
writer. The second person runs `sudo papaia-ctl paperless-gate approve` in the
configuration directory of the account that set the installation up: as root the commands
write through descriptors and hand what they create to the owner of the configuration
directory, and they share the lock of the pairing commands (lib/pairing_approval.py).

The realm sync (bundled Keycloak) writes the approved admissions of service accounts that
an active module declares with `mcp-paperless` as an installed audience into
`security/paperless-gate/services.json` (format `papaia.paperless-services/1`, beside
users.json in the directory the gate mounts): the user name of each account's service
account user in Keycloak (`service-account-<client id>`, the name its tokens carry) with the
approved effects it also declares. Without such an admission the file does not exist; a
revocation removes the account on the next run, and `realm sync --check` reports a stale
list. users.json keeps its format, so a gate that does not read services.json admits every
person as before and no service account. With an external identity provider the core
creates no service accounts and writes no services.json.

Every decision, and every refused approval by the person who requested it, is one
`papaia.audit/1` row (event `approval_changed`, never with a name of the realm); every write
or removal of services.json is one row of the realm sync.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import stat
import sys
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from . import config_owner
from . import pairing_approval as pa
from . import realm_sync as rs

OPERATOR_REF = "security/paperless-gate-services.yaml"
FORMAT = "papaia.paperless-gate-services/1"
LIST_REF = "security/paperless-gate/services.json"
LIST_FORMAT = "papaia.paperless-services/1"
WRITER = "papaia-ctl/paperless-gate"
EVENT = "approval_changed"
# The effects an admission may carry today; write and delete need Fidonis/papaia-kit#77.
ADMITTED_EFFECTS = ("read",)
# Keycloak names the user of a client's service account `service-account-<client id>`.
USER_PREFIX = "service-account-"
MAX_ADMISSIONS = 200
_MAX_BYTES = 256 * 1024
_KEYS = frozenset({"account", "effects", "state", "requested_by", "approved_by"})
_GRANTS = "service accounts access to the Paperless archive"
_HEADER = (
    "# Admissions of service accounts to the Paperless gate. Written by\n"
    "# 'papaia-ctl paperless-gate approve|revoke' only; an approval needs two host accounts.\n"
)


class GateServiceError(rs.RealmSyncError):
    """A decision or a file that is refused; nothing was changed."""


@dataclass(frozen=True)
class Admission:
    account: str
    effects: tuple[str, ...]
    requested_by: str
    approved_by: str | None = None

    @property
    def approved(self) -> bool:
        return self.approved_by is not None

    @property
    def self_approved(self) -> bool:
        """Approved by the host account that requested it (approvals.four_eyes off)."""
        return self.approved_by is not None and self.approved_by == self.requested_by


def operator_path(config_dir: Path) -> Path:
    return Path(config_dir) / OPERATOR_REF


def list_path(config_dir: Path) -> Path:
    return Path(config_dir) / LIST_REF


# ─────────────────────────────────────────────────────────────────────────
# the operator's file
# ─────────────────────────────────────────────────────────────────────────


def _effects(value: object, label: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not value
        or len(set(map(str, value))) != len(value)
        or not all(e in rs.ACCOUNT_EFFECTS for e in value)
    ):
        raise GateServiceError(
            f"{label}: effects must be distinct values out of {', '.join(rs.ACCOUNT_EFFECTS)}"
        )
    beyond = [e for e in value if e not in ADMITTED_EFFECTS]
    if beyond:
        raise GateServiceError(
            f"{label}: {', '.join(beyond)} is refused: a service account reaches the archive "
            "read only until the approval of destructive operations exists "
            "(Fidonis/papaia-kit#77)"
        )
    return tuple(e for e in rs.ACCOUNT_EFFECTS if e in value)


def _account(value: object, label: str) -> str:
    if not isinstance(value, str) or not rs._ACCOUNT_ID_RE.match(value):
        raise GateServiceError(f"{label}: a service account is named svc-<module>-<purpose>")
    return value


def _person(value: object, label: str) -> str:
    if not isinstance(value, str) or not rs._PAIRING_PERSON_RE.match(value):
        raise GateServiceError(f"{label} must name a host account (host:<login>)")
    return value


def parse(doc: object, label: str) -> list[Admission]:
    """The admissions of the operator's file; GateServiceError for anything else, among
    it an approval by the host account that requested it and an effect beyond read."""
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise GateServiceError(f"{label}: format must be {FORMAT}")
    unknown = sorted(str(k) for k in set(doc) - {"format", "admissions"})
    if unknown:
        raise GateServiceError(f"{label}: unknown key {', '.join(unknown)}")
    rows = doc.get("admissions")
    if rows is None:
        rows = []
    if not isinstance(rows, list) or len(rows) > MAX_ADMISSIONS:
        raise GateServiceError(f"{label}: admissions must be a list of at most {MAX_ADMISSIONS}")
    parsed: list[Admission] = []
    seen: set[str] = set()
    for number, row in enumerate(rows, start=1):
        row_label = f"{label}: admissions[{number}]"
        if not isinstance(row, dict):
            raise GateServiceError(f"{row_label}: an admission must be a mapping")
        unknown = sorted(str(k) for k in set(row) - _KEYS)
        if unknown:
            raise GateServiceError(f"{row_label}: unknown key {', '.join(unknown)}")
        account = _account(row.get("account"), row_label)
        if account in seen:
            raise GateServiceError(f"{row_label}: {account} is listed twice")
        seen.add(account)
        effects = _effects(row.get("effects"), row_label)
        requested_by = _person(row.get("requested_by"), f"{row_label}: requested_by")
        state, approved_by = row.get("state"), row.get("approved_by")
        if state == "requested":
            if approved_by is not None:
                raise GateServiceError(f"{row_label}: a requested admission names no approved_by")
        elif state == "approved":
            approved_by = _person(approved_by, f"{row_label}: approved_by")
        else:
            raise GateServiceError(f"{row_label}: state must be requested or approved")
        parsed.append(Admission(account, effects, requested_by, approved_by))
    return parsed


def _row(admission: Admission) -> dict:
    row: dict = {
        "account": admission.account,
        "effects": list(admission.effects),
        "state": "approved" if admission.approved else "requested",
        "requested_by": admission.requested_by,
    }
    if admission.approved_by:
        row["approved_by"] = admission.approved_by
    return row


def _read(
    config_dir: Path, folder: int | None = None, owners: tuple[int, ...] | None = None
) -> list[Admission]:
    """The recorded admissions; none without the file. The file and its directory must be
    trusted like pairings.yaml (realm_sync._trusted); `folder` and `owners` as there."""
    path = operator_path(config_dir)
    try:
        if folder is None:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        else:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise GateServiceError(f"{path} cannot be opened safely: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise GateServiceError(f"{path} is not a regular file")
        rs._trusted(st, path, _GRANTS, owners=owners)
        rs._trusted(os.stat(path.parent) if folder is None else os.fstat(folder), path.parent,
                    _GRANTS, owners=owners)  # fmt: skip
        if st.st_size > _MAX_BYTES:
            raise GateServiceError(f"{path} is larger than {_MAX_BYTES} bytes")
        raw = fh.read(_MAX_BYTES + 1)
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise GateServiceError(f"{path} is not valid YAML: {exc}") from None
    return parse(doc, str(path))


def counted(admissions: list[Admission], self_approval: bool) -> list[Admission]:
    """The admissions as they count: a self-approved one waits for a second person again
    unless self-approval is allowed (approvals.four_eyes off)."""
    return [
        a if self_approval or not a.self_approved else replace(a, approved_by=None)
        for a in admissions
    ]


def load(config_dir: Path) -> list[Admission]:
    """The admissions as they count (`counted`), read by the realm sync before its first
    write."""
    return counted(_read(config_dir), rs.self_approval_allowed(Path(config_dir)))


def _store(config_dir: Path, admissions: list[Admission], place: pa._Place) -> None:
    """Check the new file as the realm sync will read it, then replace it atomically (0600,
    written beside it; as root handed to the owner of the configuration directory first)."""
    doc = {"format": FORMAT, "admissions": [_row(a) for a in admissions]}
    parse(doc, OPERATOR_REF)
    path = operator_path(config_dir)
    tmp = f".{path.name}.{os.getpid()}.tmp"
    folder = place.security
    if place.owner is None:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=folder)  # fmt: skip
    else:
        try:
            fd = config_owner.open_file(folder, tmp, os.O_WRONLY | os.O_CREAT, place.owner,
                                        path.with_name(tmp), exclusive=True)  # fmt: skip
        except config_owner.OwnerError as exc:
            raise GateServiceError(str(exc)) from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(_HEADER)
            yaml.safe_dump(doc, fh, sort_keys=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp, path.name, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=folder)
        raise


@contextlib.contextmanager
def _audit(config_dir: Path, person: str, place: pa._Place):
    """The audit log of one decision; as root written through descriptors and handed to
    the owner of the configuration directory (as lib/pairing_approval.py does)."""
    path = rs.audit_path(Path(config_dir))
    folder = owner = None
    if place.owner is not None:
        try:
            folder = place.folder(path.parent.relative_to(config_dir))
        except config_owner.OwnerError as exc:
            raise GateServiceError(str(exc)) from None
        owner = place.owner
    log = rs.AuditLog(path, rs.new_correlation_id(), host_account=person, writer=WRITER,
                      folder=folder, owner=owner)  # fmt: skip
    with log:
        yield log


def _change(account: str, operation: str) -> rs.Change:
    return rs.Change("service-account", account, operation, operation, event=EVENT)


@contextlib.contextmanager
def _refusals():
    """The pairing module's own refusals (lock, folders, an unnamed person) as ours."""
    try:
        yield
    except pa.PairingError as exc:
        raise GateServiceError(str(exc)) from None


# ─────────────────────────────────────────────────────────────────────────
# decisions
# ─────────────────────────────────────────────────────────────────────────


def approve(
    config_dir: Path,
    account: str,
    effects: list[str] | None = None,
    *,
    person: str,
    register: rs.Register | None = None,
) -> str:
    """Record the admission of one service account (the first person) or approve it (a
    second person); returns "requested" or "approved". `effects` (default: read) must
    match a recorded admission."""
    account = _account(account, "--account")
    register = register or rs.load_register()
    if account not in register.service_accounts:
        raise GateServiceError(f"{account} is not a service account of the naming register")
    wanted = None if effects is None else _effects(list(effects), "--effects")
    alone_allowed = rs.self_approval_allowed(Path(config_dir))
    detail = None
    with _refusals(), pa._locked(config_dir) as place:
        current = _read(config_dir, place.security, place.owners)
        index = next((i for i, a in enumerate(current) if a.account == account), None)
        if index is None and alone_allowed and rs._PAIRING_PERSON_RE.match(person):
            updated = Admission(account, wanted or ADMITTED_EFFECTS, person, person)
            operation, outcome = "approve", "approved"
            detail = {"selbstfreigabe": True}
        elif index is None:
            updated = Admission(account, wanted or ADMITTED_EFFECTS, pa._named(person))
            operation, outcome = "request", "requested"
        else:
            existing = current[index]
            if wanted is not None and wanted != existing.effects:
                raise GateServiceError(
                    f"{account} is recorded with the effects {', '.join(existing.effects)}; "
                    "revoke it first"
                )
            if counted([existing], alone_allowed)[0].approved:
                return "approved"
            alone = person == existing.requested_by and alone_allowed
            if (not alone and person == existing.requested_by) or not (
                rs._PAIRING_PERSON_RE.match(person)
            ):
                with _audit(config_dir, person, place) as audit:
                    audit.write(_change(account, "approve"), "denied", "same_person", host=True)
                raise GateServiceError(
                    f"the admission of {account} was requested by {existing.requested_by}: "
                    "a second person must approve it (approvals.four_eyes is on)"
                )
            updated = Admission(account, existing.effects, existing.requested_by, person)
            operation, outcome = "approve", "approved"
            detail = {"selbstfreigabe": True} if alone else None
        admissions = list(current)
        if index is None:
            admissions.append(updated)
        else:
            admissions[index] = updated
        with _audit(config_dir, person, place) as audit:
            _store(config_dir, admissions, place)
            audit.write(_change(account, operation), "allowed", host=True, detail=detail)
    return outcome


def revoke(config_dir: Path, account: str, *, person: str) -> None:
    """Remove one admission, whatever its state; the next realm sync takes the account off
    the gate's list."""
    account = _account(account, "--account")
    with _refusals(), pa._locked(config_dir) as place:
        current = _read(config_dir, place.security, place.owners)
        remaining = [a for a in current if a.account != account]
        if len(remaining) == len(current):
            raise GateServiceError(f"{account} has no admission at the Paperless gate")
        with _audit(config_dir, person, place) as audit:
            _store(config_dir, remaining, place)
            audit.write(_change(account, "revoke"), "allowed", host=True)


# ─────────────────────────────────────────────────────────────────────────
# the gate's list (realm sync)
# ─────────────────────────────────────────────────────────────────────────


def admitted(plan: rs.Plan, admissions: list[Admission]) -> list[dict]:
    """The entries of services.json: the approved admissions of service accounts an
    active module declares with mcp-paperless as an installed audience, each with the
    approved effects the account also declares. Sorted by account."""
    scope = rs.exchange_scope(rs.PAPERLESS_AUDIENCE)
    entries = []
    for admission in sorted(admissions, key=lambda a: a.account):
        spec = plan.clients.get(admission.account)
        if (
            not admission.approved
            or spec is None
            or not spec.service_account
            or scope not in spec.optional_scopes
        ):
            continue
        declared = set(spec.record.get("papaia.effects", "").split(","))
        effects = [e for e in admission.effects if e in declared]
        if not effects:
            print(
                f"  note: service account {admission.account}: approved for "
                f"{', '.join(admission.effects)}, which it does not declare; it is not on the "
                "service list of the Paperless gate",
                flush=True,
            )
            continue
        entries.append({
            "name": USER_PREFIX + admission.account,
            "account": admission.account,
            "effects": effects,
        })
    return entries


def sync(
    plan: rs.Plan,
    admissions: list[Admission],
    config_dir: Path,
    *,
    apply: bool,
    audit: rs.AuditLog | None = None,
) -> list[rs.Change]:
    """Compare services.json with the approved admissions (none while no module serves
    mcp-paperless; the file goes when nothing is admitted); with `apply`, rewrite or
    remove it. One audit row per write or removal, never with a name. Returns the
    deviation, if any."""
    entries = admitted(plan, admissions) if plan.paperless_roles is not None else []
    target = None
    if entries:
        doc = {"format": LIST_FORMAT, "services": entries}
        target = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    name = list_path(config_dir).name
    dfd = rs._gate_directory(config_dir, create=apply and target is not None)
    try:
        current = rs._read_list(dfd, name)
        if current == target:
            return []
        if target is None:
            change = rs.Change(
                "file",
                LIST_REF,
                "service list of the Paperless gate removed (no approved service account)",
                "paperless_services.delete",
                effect="delete",
            )
        else:
            change = rs.Change(
                "file",
                LIST_REF,
                f"service list of the Paperless gate written ({len(entries)} account(s))",
                "paperless_services.write",
            )
        print(
            f"{'  ' if apply else 'fail: '}{change.kind} {change.name}: {change.action}", flush=True
        )
        if not apply:
            return [change]
        assert dfd is not None  # created above, or the list to remove exists
        try:
            if target is None:
                os.unlink(name, dir_fd=dfd)
            else:
                rs._replace_list(dfd, name, target)
        except OSError:
            if audit:
                audit.write(change, "error", "io", host=True)
            raise
        if audit:
            audit.write(change, "allowed", host=True)
        return [change]
    finally:
        if dfd is not None:
            os.close(dfd)


# ─────────────────────────────────────────────────────────────────────────
# commands
# ─────────────────────────────────────────────────────────────────────────


def _recorded(config_dir: Path) -> list[Admission]:
    with _refusals(), pa._place(config_dir, create=False) as place:
        if place.security is None:
            return []
        return _read(config_dir, place.security, place.owners)


def cmd_list(args: argparse.Namespace) -> int:
    try:
        admissions = counted(_recorded(Path(args.config_dir)),
                             rs.self_approval_allowed(Path(args.config_dir)))
    except rs.RealmSyncError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"admissions": [_row(a) for a in admissions]}))
        return 0
    if not admissions:
        print("No service account is admitted to the Paperless gate.")
        return 0
    print("Service accounts at the Paperless gate:")
    for a in admissions:
        state = (
            f"approved by {a.approved_by}" if a.approved
            else "waiting for a second person ('papaia-ctl paperless-gate approve')"
        )  # fmt: skip
        print(f"  {a.account} ({', '.join(a.effects)}), requested by {a.requested_by}: {state}")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    effects = None if args.effects is None else args.effects.split(",")
    try:
        outcome = approve(Path(args.config_dir), args.account, effects,
                          person=pa.acting_person())  # fmt: skip
    except rs.RealmSyncError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if outcome == "requested":
        print(f"requested: {args.account} at the Paperless gate; a second person approves it "
              "with 'papaia-ctl paperless-gate approve' and the same account.")  # fmt: skip
    else:
        print(f"approved: {args.account} at the Paperless gate; the next realm sync lists it "
              "('papaia-ctl realm sync').")  # fmt: skip
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    try:
        revoke(Path(args.config_dir), args.account, person=pa.acting_person())
    except rs.RealmSyncError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"revoked: {args.account} at the Paperless gate; the next realm sync takes it off the "
          "list.")  # fmt: skip
    return 0


def add_parsers(sub) -> None:
    p = sub.add_parser("paperless-gate-list")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("paperless-gate-approve")
    p.add_argument("--account", required=True)
    p.add_argument("--effects", default=None)
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("paperless-gate-revoke")
    p.add_argument("--account", required=True)
    p.set_defaults(func=cmd_revoke)

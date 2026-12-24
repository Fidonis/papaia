"""Operator ceilings for the data class of a catalog entry.

A provider declares the highest data class of each operation without knowing what an
installation holds: the Paperless add-on declares `professional_secret` for every content
operation, because any archive may hold health or client data. An installation whose
archive holds ordinary business documents can lower that class here, for one catalog
entry or for one operation of it ("this archive holds at most `confidential`"):

- `$PAPAIA_CONFIG_DIR/security/class-ceilings.yaml` (`papaia.class-ceilings/1`) holds the
  ceilings, confirmed or waiting. Only the commands below write it, with the folder rules
  of pairings.yaml (lib/pairing_approval.py, ADR 0034).
- A ceiling never raises a class. The catalog render (lib/catalog.py) gives each operation
  the lower of its declared class and the confirmed ceilings that name it (the entry's
  ceiling also lowers its events) and adds one platform notice per entry it lowered; the
  consumers (Flow, the assistant, the chat relay) read the effective class from the
  catalog unchanged. What is lowered also carries `data_class_declared`, the class the
  provider declared, unless a reader of an older kit is installed (lib/catalog.py).
  Without a confirmed ceiling the catalog shows the declared classes.
- `papaia-ctl catalog ceiling request` records a ceiling as waiting, with a justification;
  `approve` confirms it: while `approvals.four_eyes` is on (always in profile kritis)
  only another host account than the one that requested it; while it is off (the
  default) also the requester, audited as `selbstfreigabe` (ADR 0047). The catalog
  applies such a self-approved ceiling only while the setting is off; once it is on, the
  ceiling waits for a second person again. `revoke` removes it (back to the declared
  class, no second person needed); `list` shows them.

The acting person is the host account that runs papaia-ctl (`host:<login>`, as for
pairings). Every change and every refused attempt is one `papaia.audit/1` row: writer
`papaia-ctl/class-ceiling`, event `config_changed`, object `class_ceiling` `<entry>`,
`data_class` the ceiling, and `detail.statement_hash` the sha256 over the recorded
ceiling (entry, operation, class, justification, requested_by), which ties the row to the
justification in the file without putting text into the audit trail. A change takes
effect with the next catalog render (`start`, `catalog render`).
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from . import config_owner, model_routes
from . import pairing_approval as pa
from . import realm_sync as rs

FORMAT = "papaia.class-ceilings/1"
FILE = "class-ceilings.yaml"
LOCK_FILE = ".class-ceilings.lock"
WRITER = "papaia-ctl/class-ceiling"
EVENT = "config_changed"
OBJECT = "class_ceiling"
MAX_CEILINGS = 64
# One platform notice per lowered entry; the catalog holds at most 20 notices.
MAX_ENTRIES = 16
MAX_JUSTIFICATION = 500
MIN_JUSTIFICATION = 10
MAX_FILE_BYTES = 256 * 1024
NOTICE_PREFIX = "class-ceiling."

# A catalog id short enough to carry the notice prefix (kit Identifier: 128 characters).
_ENTRY_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,110}\Z")
_OPERATION_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,64}\Z")
_KEYS = frozenset({"entry", "class", "justification", "state", "requested_by"})
_OPTIONAL = frozenset({"operation", "confirmed_by"})


class CeilingError(Exception):
    """A ceiling or a decision that is refused; nothing was changed."""


@dataclass(frozen=True)
class Ceiling:
    entry: str
    operation: str | None
    data_class: str
    justification: str
    confirmed: bool
    requested_by: str
    confirmed_by: str | None = None

    @property
    def key(self) -> tuple[str, str | None]:
        return (self.entry, self.operation)

    def describe(self) -> str:
        target = self.entry if self.operation is None else f"{self.entry} {self.operation}"
        return f"{target} at most {self.data_class}"

    @property
    def self_approved(self) -> bool:
        """Confirmed by the host account that requested it (approvals.four_eyes off)."""
        return self.confirmed and self.confirmed_by == self.requested_by

    def counts(self, self_approval: bool) -> bool:
        """Whether the catalog applies it: confirmed, and a self-approval only while
        `self_approval` (approvals.four_eyes off) holds."""
        return self.confirmed and (self_approval or not self.self_approved)

    def statement_hash(self) -> str:
        body = {
            "entry": self.entry,
            "operation": self.operation,
            "class": self.data_class,
            "justification": self.justification,
            "requested_by": self.requested_by,
        }
        text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def path(config_dir: Path) -> Path:
    return rs.pairings_path(Path(config_dir)).parent / FILE


# ─────────────────────────────────────────────────────────────────────────
# the file
# ─────────────────────────────────────────────────────────────────────────


def _justification(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CeilingError(f"{label}: justification must be text")
    text = value.strip()
    if not MIN_JUSTIFICATION <= len(text) <= MAX_JUSTIFICATION:
        raise CeilingError(
            f"{label}: justification must hold {MIN_JUSTIFICATION} to {MAX_JUSTIFICATION} "
            "characters"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise CeilingError(f"{label}: justification must be one line without control characters")
    return text


def _person(value: object, label: str) -> str:
    if not isinstance(value, str) or not rs._PAIRING_PERSON_RE.match(value):
        raise CeilingError(f"{label}: must be host:<login>")
    return value


def check_row(row: object, label: str) -> Ceiling:
    if not isinstance(row, dict):
        raise CeilingError(f"{label}: must be a mapping")
    unknown = sorted(str(k) for k in set(row) - _KEYS - _OPTIONAL)
    if unknown:
        raise CeilingError(f"{label}: unknown field {', '.join(unknown)}")
    missing = sorted(_KEYS - set(row))
    if missing:
        raise CeilingError(f"{label}: missing field {', '.join(missing)}")
    entry = row["entry"]
    if not isinstance(entry, str) or not _ENTRY_RE.match(entry):
        raise CeilingError(f"{label}: entry must be a catalog id")
    operation = row.get("operation")
    if operation is not None and (
        not isinstance(operation, str) or not _OPERATION_RE.match(operation)
    ):
        raise CeilingError(f"{label}: operation must be an operation name of the entry")
    data_class = row["class"]
    if data_class not in model_routes.scale():
        raise CeilingError(f"{label}: class must be one of {', '.join(model_routes.scale())}")
    if row["state"] not in ("confirmed", "pending"):
        raise CeilingError(f"{label}: state must be confirmed or pending")
    requested_by = _person(row["requested_by"], f"{label}: requested_by")
    confirmed = row["state"] == "confirmed"
    confirmed_by = row.get("confirmed_by")
    if confirmed:
        confirmed_by = _person(confirmed_by, f"{label}: confirmed_by")
    elif confirmed_by is not None:
        raise CeilingError(f"{label}: a waiting ceiling names no confirmed_by")
    return Ceiling(
        entry, operation, data_class, _justification(row["justification"], label), confirmed,
        requested_by, confirmed_by,
    )


def parse(doc: object) -> list[Ceiling]:
    if not isinstance(doc, dict) or set(doc) != {"format", "ceilings"}:
        raise CeilingError(f"{FILE}: must hold exactly format and ceilings")
    if doc["format"] != FORMAT:
        raise CeilingError(f"{FILE}: format must be {FORMAT}")
    rows = doc["ceilings"]
    if not isinstance(rows, list) or len(rows) > MAX_CEILINGS:
        raise CeilingError(f"{FILE}: ceilings must be a list of at most {MAX_CEILINGS}")
    ceilings: list[Ceiling] = []
    seen: set[tuple[str, str | None]] = set()
    for index, row in enumerate(rows):
        label = f"{FILE}: ceiling {index + 1}"
        ceiling = check_row(row, label)
        if ceiling.key in seen:
            raise CeilingError(f"{label}: {ceiling.describe()} is listed twice")
        seen.add(ceiling.key)
        ceilings.append(ceiling)
    if len({c.entry for c in ceilings}) > MAX_ENTRIES:
        raise CeilingError(f"{FILE}: ceilings for at most {MAX_ENTRIES} catalog entries")
    return ceilings


def load(config_dir: Path, *, folder: int | None = None,
         owners: tuple[int, ...] | None = None) -> list[Ceiling]:
    """The ceilings of the installation; no file holds none. The file and its folder must
    belong to the user running papaia-ctl (or `owners`) and not be writable by anyone
    else; a symbolic link is refused (as pairings.yaml)."""
    file = path(config_dir)
    try:
        if folder is None:
            fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        else:
            fd = os.open(file.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise CeilingError(f"{file} cannot be opened safely: {exc.strerror}") from None
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise CeilingError(f"{file} is not a regular file")
            rs._trusted(st, file, owners=owners)
            rs._trusted(os.stat(file.parent) if folder is None else os.fstat(folder),
                        file.parent, owners=owners)
            if st.st_size > MAX_FILE_BYTES:
                raise CeilingError(f"{file} is larger than {MAX_FILE_BYTES} bytes")
            raw = fh.read(MAX_FILE_BYTES + 1)
    except rs.RealmSyncError as exc:
        raise CeilingError(str(exc)) from None
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise CeilingError(f"{file} is not valid YAML: {exc}") from None
    return parse(doc)


def _row(ceiling: Ceiling) -> dict:
    row: dict = {"entry": ceiling.entry}
    if ceiling.operation is not None:
        row["operation"] = ceiling.operation
    row.update({
        "class": ceiling.data_class,
        "justification": ceiling.justification,
        "state": "confirmed" if ceiling.confirmed else "pending",
        "requested_by": ceiling.requested_by,
    })
    if ceiling.confirmed_by is not None:
        row["confirmed_by"] = ceiling.confirmed_by
    return row


# ─────────────────────────────────────────────────────────────────────────
# the catalog: effective classes
# ─────────────────────────────────────────────────────────────────────────


def apply(
    entries: dict[str, dict],
    ceilings: list[Ceiling],
    *,
    self_approval: bool = False,
    mark: bool = True,
) -> list[str]:
    """Lower the `data_class_max` of the catalog entries in `entries` (by id) to the
    confirmed ceilings that name them, never raise one; returns the ids of the entries it
    changed (their content hash is stale then). A self-approved ceiling counts only with
    `self_approval` (approvals.four_eyes off). A ceiling of an entry or operation the
    catalog does not hold has no effect. With `mark`, what is lowered keeps its declared
    class as `data_class_declared`."""
    ceilings = [c for c in ceilings if c.counts(self_approval)]
    changed: list[str] = []
    for entry_id in sorted({c.entry for c in ceilings}):
        entry = entries.get(entry_id)
        if entry is None:
            continue
        mine = [c for c in ceilings if c.entry == entry_id]
        whole = next((c.data_class for c in mine if c.operation is None), None)
        named = {c.operation: c.data_class for c in mine if c.operation is not None}
        lowered = False
        for operation in entry.get("operations") or []:
            limits = [x for x in (whole, named.get(operation["name"])) if x is not None]
            lowered |= _lower(operation, limits, mark)
        if whole is not None:
            for event in entry.get("events") or []:
                lowered |= _lower(event, [whole], mark)
        if lowered:
            changed.append(entry_id)
    return changed


def _lower(item: dict, limits: list[str], mark: bool) -> bool:
    if not limits:
        return False
    declared = item["data_class_max"]
    effective = model_routes.lowest((declared, *limits))
    if effective == declared:
        return False
    item["data_class_max"] = effective
    if mark:
        item["data_class_declared"] = declared
    return True


def notice(entry_id: str) -> dict:
    """The platform notice of an entry whose class the operator lowered."""
    return {
        "id": f"{NOTICE_PREFIX}{entry_id}",
        "level": "info",
        "text": {
            "de": f"Datenklasse von {entry_id} vom Betreiber gesenkt.",
            "en": f"Data class of {entry_id} lowered by the operator.",
        },
    }


# ─────────────────────────────────────────────────────────────────────────
# decisions
# ─────────────────────────────────────────────────────────────────────────


def _named(person: str) -> str:
    if not isinstance(person, str) or not rs._PAIRING_PERSON_RE.match(person):
        raise CeilingError(
            "the acting host account cannot be named, so no second person can be told apart; "
            "run papaia-ctl from a named login"
        )
    return person


@contextlib.contextmanager
def _locked(config_dir: Path):
    """The lock of class-ceilings.yaml held; yields the place of the configuration
    directory (lib/pairing_approval.py `_place`)."""
    try:
        with pa._place(config_dir, create=True) as place:
            label = path(config_dir).parent / LOCK_FILE
            if place.owner is None:
                fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=place.security)
            else:
                fd = config_owner.open_file(place.security, LOCK_FILE, os.O_RDWR | os.O_CREAT,
                                            place.owner, label)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield place
            finally:
                os.close(fd)
    except (pa.PairingError, config_owner.OwnerError) as exc:
        raise CeilingError(str(exc)) from None


def _load_at(config_dir: Path, place) -> list[Ceiling]:
    if place.security is None:
        return []
    return load(config_dir, folder=place.security, owners=place.owners)


def _store(config_dir: Path, ceilings: list[Ceiling], place) -> None:
    """Check the new list as the catalog render will read it, then replace the file
    atomically (0600, written next to it; as root handed to the owner of the configuration
    directory before it replaces the old one)."""
    doc = {"format": FORMAT, "ceilings": [_row(c) for c in ceilings]}
    parse(doc)
    file = path(config_dir)
    tmp = f".{file.name}.{os.getpid()}.tmp"
    folder = place.security
    if place.owner is None:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=folder)
    else:
        try:
            fd = config_owner.open_file(folder, tmp, os.O_WRONLY | os.O_CREAT, place.owner,
                                        file.with_name(tmp), exclusive=True)
        except config_owner.OwnerError as exc:
            raise CeilingError(str(exc)) from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            yaml.safe_dump(doc, fh, sort_keys=False, allow_unicode=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp, file.name, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=folder)
        raise


@contextlib.contextmanager
def _audit(config_dir: Path, person: str, place):
    """The audit log of one decision; as root written through descriptors and handed to
    the owner of the configuration directory (as pairing decisions)."""
    file = rs.audit_path(Path(config_dir))
    folder = owner = None
    if place.owner is not None:
        try:
            folder = place.folder(file.parent.relative_to(config_dir))
        except (pa.PairingError, config_owner.OwnerError) as exc:
            raise CeilingError(str(exc)) from None
        owner = place.owner
    try:
        log = rs.AuditLog(file, rs.new_correlation_id(), host_account=person, writer=WRITER,
                          folder=folder, owner=owner)
    except rs.RealmSyncError as exc:
        raise CeilingError(str(exc)) from None
    with log:
        yield log


def _write_row(log, operation: str, ceiling: Ceiling, result: str,
               error_code: str | None = None, *, alone: bool = False) -> None:
    """One row of the host account, with the ceiling as `data_class`."""
    log.append({
        "role": "caller",
        "sub": log.host_account,
        "identity_kind": None,
        "service_account": None,
        "azp": None,
        "aud": None,
        "origin_azp": None,
        "origin_source": None,
        "origin_asserted_by": None,
        "context": None,
        "catalog_id": None,
        "operation": f"{log.operation_prefix}.{operation}",
        "effect": "delete" if operation == "revoke" else "write",
        "object_ref": {"type": OBJECT, "id": ceiling.entry},
        "data_class": ceiling.data_class,
        "result": result,
        "error_code": error_code,
        "client_ip": None,
        "detail": {"statement_hash": ceiling.statement_hash()}
        | ({"selbstfreigabe": True} if alone else {}),
        "event": EVENT,
    })


def _catalog_offers(config_dir: Path, entry: str, operation: str | None) -> None:
    """Refuse a ceiling for an entry or operation the rendered catalog does not hold."""
    from . import catalog  # it imports this module for the render

    services = catalog.platform_dir(config_dir, create=False) / catalog.SERVICES_FILE
    try:
        doc = json.loads(services.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise CeilingError(
            "no platform catalog yet ('papaia-ctl catalog render' writes it)"
        ) from None
    except (OSError, ValueError) as exc:
        raise CeilingError(f"{services} cannot be read: {exc}") from None
    found = next((e for e in doc.get("services") or [] if e.get("id") == entry), None)
    if found is None:
        raise CeilingError(f"the catalog has no entry {entry}")
    if operation is not None and operation not in {
        op.get("name") for op in found.get("operations") or []
    }:
        raise CeilingError(f"catalog entry {entry} has no operation {operation}")
    if not found.get("operations") and not found.get("events"):
        raise CeilingError(f"catalog entry {entry} declares no data class")


def request(config_dir: Path, entry: str, operation: str | None, data_class: str,
            justification: str, *, person: str) -> Ceiling:
    """Record a ceiling as waiting for a second person."""
    person = _named(person)
    ceiling = check_row(
        {"entry": entry, "class": data_class, "justification": justification,
         "state": "pending", "requested_by": person}
        | ({"operation": operation} if operation is not None else {}),
        "ceiling",
    )
    _catalog_offers(Path(config_dir), entry, operation)
    with _locked(config_dir) as place:
        current = _load_at(config_dir, place)
        recorded = next((c for c in current if c.key == ceiling.key), None)
        if recorded is not None:
            raise CeilingError(f"{recorded.describe()} is recorded; revoke it first")
        updated = [*current, ceiling]
        with _audit(config_dir, person, place) as log:
            _store(config_dir, updated, place)
            _write_row(log, "request", ceiling, "allowed")
    return ceiling


def approve(config_dir: Path, entry: str, operation: str | None, *, person: str) -> Ceiling:
    """Confirm a waiting ceiling: by another host account than the one that requested it,
    or by that one while approvals.four_eyes is off (`selbstfreigabe`). A self-approval
    made while it was allowed is confirmed again by a second person once it is not."""
    alone_allowed = rs.self_approval_allowed(Path(config_dir))
    with _locked(config_dir) as place:
        current = _load_at(config_dir, place)
        index = next((i for i, c in enumerate(current) if c.key == (entry, operation)), None)
        if index is None:
            raise CeilingError(f"no ceiling recorded for {entry}"
                               + (f" {operation}" if operation else ""))
        recorded = current[index]
        if recorded.counts(alone_allowed):
            return recorded
        alone = person == recorded.requested_by and alone_allowed
        if (not alone and person == recorded.requested_by) or not rs._PAIRING_PERSON_RE.match(
            person
        ):
            with _audit(config_dir, person, place) as log:
                _write_row(log, "approve", recorded, "denied", "same_person")
            raise CeilingError(
                f"{recorded.describe()} was requested by {recorded.requested_by}: a second "
                "person must approve it (approvals.four_eyes is on)"
            )
        confirmed = replace(recorded, confirmed=True, confirmed_by=person)
        updated = list(current)
        updated[index] = confirmed
        with _audit(config_dir, person, place) as log:
            _store(config_dir, updated, place)
            _write_row(log, "approve", confirmed, "allowed", alone=alone)
    return confirmed


def revoke(config_dir: Path, entry: str, operation: str | None, *, person: str) -> Ceiling:
    """Remove a ceiling in any state: the entry goes back to its declared class."""
    person = _named(person)
    with _locked(config_dir) as place:
        current = _load_at(config_dir, place)
        recorded = next((c for c in current if c.key == (entry, operation)), None)
        if recorded is None:
            raise CeilingError(f"no ceiling recorded for {entry}"
                               + (f" {operation}" if operation else ""))
        with _audit(config_dir, person, place) as log:
            _store(config_dir, [c for c in current if c is not recorded], place)
            _write_row(log, "revoke", recorded, "allowed")
    return recorded


# ─────────────────────────────────────────────────────────────────────────
# commands
# ─────────────────────────────────────────────────────────────────────────


def _list_rows(config_dir: Path) -> list[dict]:
    with pa._place(config_dir, create=False) as place:
        ceilings = _load_at(config_dir, place)
    alone_allowed = rs.self_approval_allowed(Path(config_dir))
    return [
        {"entry": c.entry, "operation": c.operation, "class": c.data_class,
         "state": "confirmed" if c.counts(alone_allowed) else "waiting for approval",
         "requested_by": c.requested_by, "confirmed_by": c.confirmed_by,
         "justification": c.justification}
        for c in sorted(ceilings, key=lambda c: (c.entry, c.operation or ""))
    ]


def cmd_list(args: argparse.Namespace) -> int:
    try:
        rows = _list_rows(Path(args.config_dir))
    except (CeilingError, pa.PairingError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"ceilings": rows}, ensure_ascii=False))
        return 0
    if not rows:
        print("No ceiling recorded: the catalog shows the declared data classes.")
        return 0
    print("Data class ceilings of catalog entries (the catalog takes the lower class):")
    for row in rows:
        target = row["entry"] + (f" {row['operation']}" if row["operation"] else "")
        persons = row["requested_by"] + (f", {row['confirmed_by']}" if row["confirmed_by"] else "")
        print(f"  {target}: at most {row['class']}  [{row['state']}]  ({persons})")
        print(f"      {row['justification']}")
    return 0


def _report(exc: Exception) -> int:
    print(f"ERROR: {exc}", file=sys.stderr)
    return 2


def cmd_request(args: argparse.Namespace) -> int:
    try:
        ceiling = request(Path(args.config_dir), args.entry, args.operation, args.data_class,
                          args.justification, person=pa.acting_person())
    except CeilingError as exc:
        return _report(exc)
    if rs.self_approval_allowed(Path(args.config_dir)):
        print(f"waiting for approval: {ceiling.describe()}; approvals.four_eyes is off, so "
              "'papaia-ctl catalog ceiling approve' with the same names confirms it, also "
              "by you (audited as selbstfreigabe).")
    else:
        print(f"waiting for approval: {ceiling.describe()}; a second host account confirms "
              "it with 'papaia-ctl catalog ceiling approve' and the same names.")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    try:
        ceiling = approve(Path(args.config_dir), args.entry, args.operation,
                          person=pa.acting_person())
    except CeilingError as exc:
        return _report(exc)
    print(f"confirmed: {ceiling.describe()}; the next catalog render applies it.")
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    try:
        ceiling = revoke(Path(args.config_dir), args.entry, args.operation,
                         person=pa.acting_person())
    except CeilingError as exc:
        return _report(exc)
    print(f"revoked: {ceiling.describe()}; the next catalog render shows the declared class.")
    return 0


def add_parsers(sub) -> None:
    p = sub.add_parser("catalog-ceiling-list")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)
    for name, func in (("catalog-ceiling-request", cmd_request),
                       ("catalog-ceiling-approve", cmd_approve),
                       ("catalog-ceiling-revoke", cmd_revoke)):
        p = sub.add_parser(name)
        p.add_argument("--entry", required=True)
        p.add_argument("--operation", default=None)
        if name == "catalog-ceiling-request":
            p.add_argument("--class", dest="data_class", required=True)
            p.add_argument("--justification", required=True)
        p.set_defaults(func=func)

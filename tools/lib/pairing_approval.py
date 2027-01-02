"""Exchange-right pairings at installation and their approval (security 1.4).

A pairing is (module client, audience, effects); `$PAPAIA_CONFIG_DIR/security/pairings.yaml`
holds the confirmed ones and those waiting for approval, and the realm sync assigns only
the confirmed ones. This module is the only writer of that file:

- `setup` shows every pairing of the signed bill of materials of the checkout (section
  `pairings`) with the sha256 of the list. Confirming exactly that list (interactively, or
  with `--approve-pairings=<sha256>`; `-y` never confirms) confirms the read pairings, and
  records every write pairing (effect `w` or `d`) as waiting for approval, requested by
  the host account that confirmed. Pairings already in the file are left as they are, also
  where the list gives the pair other effects (a later suite that adds a write to a pair
  confirmed for reading): `pairing list` and `pairing confirm` name each such pair with the
  `revoke` and `approve` that give it the listed effects.
- `papaia-ctl pairing approve` confirms a read pairing, or records a new write pairing as
  waiting; a waiting write pairing is confirmed only by another host account than the one
  that requested it, and the same person is refused while `approvals.four_eyes` is on
  (always in profile kritis). While it is off (the default) the person who asked confirms
  it, flagged `selbstfreigabe` in the audit row, whatever data class the audience serves;
  the realm sync honours such a self-approval only while the setting is off (ADR 0042,
  ADR 0047).
- `papaia-ctl pairing revoke` removes a pairing.
- `papaia-ctl pairing approve --roles=<role>,...` records the realm roles of the person
  that may reach the audience in a token the client exchanges (ADR 0040). They are part
  of the pairing and approved with it: a write pairing with roles waits for a second
  person like any other. Roles of a recorded pairing change only by revoking it first.
- The chat relay's pairings (`papaia-chat-relay` with an add-on's audience) are the
  operator's opt-in of an add-on for the chat; they have exactly one path,
  `papaia-ctl addon chat allow|revoke` (lib/chat_optin.py), and are refused here and in
  the bill of materials.

The acting person is the host account that runs papaia-ctl (`host:<login>`; under `sudo`,
the login that called it): on the host, running papaia-ctl is the `papaia-admin` role of
the installation. Every change and every refused attempt is one `papaia.audit/1` row,
event `exchange_right_changed`, in the core's audit outbox; a change takes effect with the
next realm sync (`start` runs it).

The second person runs `sudo tools/papaia-ctl pairing approve` in the configuration
directory of the account that set the installation up. As root these commands therefore
also trust `security/` and pairings.yaml of the owner of the configuration directory and
write only through directory descriptors, handing what they create to that owner (`_Place`,
lib/config_owner.py, ADR 0034).
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import pwd
import re
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml

from . import chat_relay, config_owner, images, prerelease_anchor
from . import realm_sync as rs

WRITER = "papaia-ctl/pairing"
EVENT = "exchange_right_changed"
LIST_FORMAT = "papaia.pairing-list/1"
LOCK_FILE = ".pairings.lock"

_DIGEST_RE = re.compile(r"\A(?:sha256:)?([0-9a-f]{64})\Z")
_REGISTER_NAME_RE = re.compile(r"\A[a-z][a-z0-9]*(-[a-z0-9]+)*\Z")
_LOGIN_RE = re.compile(r"\A[A-Za-z0-9._][A-Za-z0-9._@-]{0,63}\Z")
UNKNOWN = "unknown"


class PairingError(Exception):
    """A pairing decision that is refused; nothing was changed."""


@dataclass
class ConfirmResult:
    digest: str
    confirmed: list[rs.Pairing] = field(default_factory=list)
    waiting: list[rs.Pairing] = field(default_factory=list)
    # (pairing of the list, recorded pairing) where the file holds the pair with other
    # effects; the recorded one is kept as it is.
    kept: list[tuple[rs.Pairing, rs.Pairing]] = field(default_factory=list)
    # The write pairings of `confirmed` the confirming host account approved alone
    # (approvals.four_eyes off; ADR 0042, ADR 0047).
    alone: list[rs.Pairing] = field(default_factory=list)
    # Every write pairing of the list that waits for a second person after this
    # confirmation, new or recorded before, by (client, audience): (pairing, why).
    why: dict[tuple[str, str], tuple[rs.Pairing, str]] = field(default_factory=dict)
    # approvals.four_eyes was off in effect when the list was confirmed.
    four_eyes_off: bool = False


# ─────────────────────────────────────────────────────────────────────────
# the list of the bill of materials
# ─────────────────────────────────────────────────────────────────────────


def _effects_text(effects: tuple[str, ...]) -> str:
    return "".join(e for e in rs.EFFECTS if e in effects)


def _sorted_effects(effects) -> tuple[str, ...]:
    return tuple(e for e in rs.EFFECTS if e in effects)


def describe(pairing: rs.Pairing) -> str:
    text = f"{pairing.client} -> {pairing.audience} ({_effects_text(pairing.effects)})"
    return f"{text} roles {', '.join(pairing.roles)}" if pairing.roles else text


def bom_pairings(doc: dict, register: rs.Register) -> list[rs.Pairing]:
    """The pairings of a verified bill of materials, checked against the naming register
    like a line of pairings.yaml, sorted by client and audience."""
    rows = [
        {"client": p["client"], "audience": p["audience"], "effects": list(p["effects"]),
         "state": "pending"}
        for p in doc.get("pairings", [])
    ]
    try:
        parsed = rs.parse_pairings({"format": rs.PAIRINGS_FORMAT, "pairings": rows}, register)
    except rs.RealmSyncError as exc:
        raise PairingError(
            str(exc).replace("pairings.yaml: pairing", "bill of materials: pairing")
        ) from None
    for p in parsed:
        _refuse_dormant(register, p.audience, "bill of materials: ")
    if any(p.client == chat_relay.RELAY for p in parsed):
        raise PairingError(
            f"bill of materials: {chat_relay.RELAY} is paired only by the operator "
            "('papaia-ctl addon chat allow')"
        )
    return sorted(
        (rs.Pairing(p.client, p.audience, _sorted_effects(p.effects), False) for p in parsed),
        key=lambda p: (p.client, p.audience),
    )


def list_digest(pairings: list[rs.Pairing]) -> str:
    """`sha256:<hex>` over the canonical list: one line `<client> <audience> <effects>`
    per pairing, sorted, after a format line. The order of the file does not count; every
    effect does."""
    lines = sorted(f"{p.client} {p.audience} {_effects_text(p.effects)}\n" for p in pairings)
    text = LIST_FORMAT + "\n" + "".join(lines)
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _approved_digest(value: object) -> str:
    match = _DIGEST_RE.match(value) if isinstance(value, str) else None
    if not match:
        raise PairingError(
            "--approve-pairings: expected the sha256 of the list as setup shows it "
            "(sha256:<64 hex digits>)"
        )
    return "sha256:" + match.group(1)


# ─────────────────────────────────────────────────────────────────────────
# the acting person
# ─────────────────────────────────────────────────────────────────────────


def acting_person() -> str:
    """`host:<login>` of the person running papaia-ctl. `SUDO_USER` is believed only when
    papaia-ctl runs as root (sudo sets it; any other caller could set it to anything)."""
    uid = os.geteuid()
    if uid == 0:
        name = os.environ.get("SUDO_USER", "").strip() or "root"
    else:
        try:
            name = pwd.getpwuid(uid).pw_name
        except KeyError:
            name = ""
    return f"host:{name}" if _LOGIN_RE.match(name) else UNKNOWN


def _named(person: str) -> str:
    if not isinstance(person, str) or not rs._PAIRING_PERSON_RE.match(person):
        raise PairingError(
            "the acting host account cannot be named, so no second person can be told apart; "
            "run papaia-ctl from a named login"
        )
    return person


# ─────────────────────────────────────────────────────────────────────────
# pairings.yaml
# ─────────────────────────────────────────────────────────────────────────


@dataclass
class _Place:
    """The configuration directory and its `security/` folder as descriptors.

    Without root, as before: the folders are those of the user running papaia-ctl, found
    through their paths, and pairings.yaml and `security/` must belong to that user (or
    root). As root (`sudo papaia-ctl pairing approve` of a second host account), the
    configuration directory is opened without following a symbolic link and must not be
    writable by group or others; `security/` and pairings.yaml are also trusted when they
    belong to its owner, and everything written is created relative to these descriptors
    and handed to that owner (lib/config_owner.py), so the owner's realm sync still reads
    it and nothing below the directory belongs to root."""

    config_dir: Path
    config: int | None = None
    security: int | None = None
    owner: tuple[int, int] | None = None
    _fds: list[int] = field(default_factory=list)

    @property
    def owners(self) -> tuple[int, ...] | None:
        """The owners pairings.yaml and `security/` may have; None: the realm sync's rule."""
        return None if self.owner is None else (0, self.owner[0])

    def folder(self, relative: Path) -> int:
        """A folder of the audit records below the configuration directory as root, made
        when missing. Its owner is checked; its mode is not (the owner's own runs make
        `audit/` with the umask of the login), since every file in it is opened without a
        link and checked on its own."""
        if self.config is None or self.owner is None:
            raise PairingError("only a run as root opens folders through descriptors")
        folder, label = self.config, self.config_dir
        for part in relative.parts:
            label = label / part
            folder = config_owner.open_folder(folder, part, self.owner, label, create=True)
            self._fds.append(folder)
            config_owner.check_folder(folder, self.owners, label, private=False)
        return folder

    def close(self) -> None:
        while self._fds:
            os.close(self._fds.pop())


def _security_label(config_dir: Path) -> Path:
    return rs.pairings_path(config_dir).parent


@contextlib.contextmanager
def _place(config_dir: Path, *, create: bool):
    """The descriptors of `config_dir` and `security/`; `create` makes `security/` when it
    is missing (otherwise `security` stays None)."""
    config_dir = Path(config_dir)
    label = _security_label(config_dir)
    place = _Place(config_dir)
    try:
        if os.geteuid() == 0:
            place.config, place.owner = config_owner.open_config_dir(config_dir)
            place._fds.append(place.config)
            place.security = config_owner.open_folder(
                place.config, label.name, place.owner, label, create=create)
            if place.security is not None:
                place._fds.append(place.security)
                config_owner.check_folder(place.security, place.owners, label)
        else:
            if create:
                label.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                place.security = os.open(label, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            except FileNotFoundError:
                place.security = None
            except OSError as exc:
                raise PairingError(f"{label} cannot be opened: {exc.strerror}") from None
            if place.security is not None:
                place._fds.append(place.security)
        yield place
    except config_owner.OwnerError as exc:
        raise PairingError(str(exc)) from None
    finally:
        place.close()


@contextlib.contextmanager
def _locked(config_dir: Path):
    """The lock of pairings.yaml held; yields the place of the configuration directory."""
    with _place(config_dir, create=True) as place:
        label = _security_label(config_dir) / LOCK_FILE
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


def _load(config_dir: Path, register: rs.Register, place: _Place | None = None
          ) -> list[rs.Pairing]:
    if place is None:
        with _place(config_dir, create=False) as opened:
            return _load(config_dir, register, opened)
    if place.security is None:
        return []
    try:
        return rs.load_pairings(rs.pairings_path(config_dir), register,
                                folder=place.security, owners=place.owners)
    except rs.RealmSyncError as exc:
        raise PairingError(str(exc)) from None


def _row(pairing: rs.Pairing) -> dict:
    row: dict = {
        "client": pairing.client,
        "audience": pairing.audience,
        "effects": list(_sorted_effects(pairing.effects)),
        "state": "confirmed" if pairing.confirmed else "pending",
    }
    if pairing.requested_by:
        row["requested_by"] = pairing.requested_by
    if pairing.confirmed_by:
        row["confirmed_by"] = pairing.confirmed_by
    if pairing.roles:
        row["roles"] = list(pairing.roles)
    return row


def _store(config_dir: Path, register: rs.Register, pairings: list[rs.Pairing],
           place: _Place | None = None) -> None:
    """Check the new list as the realm sync will read it, then replace the file
    atomically (0600, written next to it; as root handed to the owner of the configuration
    directory before it replaces the old one)."""
    doc = {"format": rs.PAIRINGS_FORMAT, "pairings": [_row(p) for p in pairings]}
    try:
        rs.parse_pairings(doc, register)
    except rs.RealmSyncError as exc:
        raise PairingError(str(exc)) from None
    if place is None:
        with _place(config_dir, create=True) as opened:
            return _store(config_dir, register, pairings, opened)
    return _replace_file(rs.pairings_path(config_dir), doc, place)


def _replace_file(path: Path, doc: dict, place: _Place) -> None:
    """Write `doc` as `path` in `security/` atomically (0600, written next to it; as root
    handed to the owner of the configuration directory before it replaces the old one).
    The caller holds the lock."""
    tmp = f".{path.name}.{os.getpid()}.tmp"
    folder = place.security
    if place.owner is None:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=folder)
    else:
        try:
            fd = config_owner.open_file(folder, tmp, os.O_WRONLY | os.O_CREAT, place.owner,
                                        path.with_name(tmp), exclusive=True)
        except config_owner.OwnerError as exc:
            raise PairingError(str(exc)) from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            yaml.safe_dump(doc, fh, sort_keys=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp, path.name, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=folder)
        raise
    return None


@contextlib.contextmanager
def _audit(config_dir: Path, person: str, place: _Place | None = None):
    """The audit log of one decision. As root its outbox and counter are written through
    descriptors and handed to the owner of the configuration directory."""
    if place is None:
        with _place(config_dir, create=False) as opened, _audit(config_dir, person,
                                                                opened) as audit:
            yield audit
        return
    path = rs.audit_path(Path(config_dir))
    folder = owner = None
    if place.owner is not None:
        try:
            folder = place.folder(path.parent.relative_to(config_dir))
        except config_owner.OwnerError as exc:
            raise PairingError(str(exc)) from None
        owner = place.owner
    try:
        log = rs.AuditLog(path, rs.new_correlation_id(), host_account=person, writer=WRITER,
                          folder=folder, owner=owner)
    except rs.RealmSyncError as exc:
        raise PairingError(str(exc)) from None
    with log:
        yield log


def _change(pairing_id: str, operation: str, kind: str = "pairing") -> rs.Change:
    return rs.Change(kind, pairing_id, operation, operation, event=EVENT)


def _pid(client: str, audience: str) -> str:
    return f"{client}/{audience}"


# ─────────────────────────────────────────────────────────────────────────
# decisions
# ─────────────────────────────────────────────────────────────────────────


def _waits_for(recorded: rs.Pairing, person: str) -> bool:
    """Whether confirming the list approves the recorded write pairing for `person` while
    approvals.four_eyes is off: it waits, and nobody else requested it."""
    return (recorded.writes and not recorded.confirmed
            and recorded.requested_by in (None, person))


def undecided(config_dir: Path, register: rs.Register, entries: list[rs.Pairing],
              *, person: str) -> list[tuple[rs.Pairing, str]]:
    """The pairings of the list that confirming it would record or approve, with their
    state: those not recorded yet, and while approvals.four_eyes is off the write pairings
    of `person` that still wait."""
    known = {(p.client, p.audience): p for p in _load(config_dir, register)}
    alone = rs.self_approval_allowed(config_dir)
    found: list[tuple[rs.Pairing, str]] = []
    for entry in entries:
        recorded = known.get((entry.client, entry.audience))
        if recorded is None:
            found.append((entry, "not recorded"))
        elif (alone and _waits_for(recorded, person)
              and _sorted_effects(recorded.effects) == _sorted_effects(entry.effects)):
            found.append((entry, "waiting for approval"))
    return found


def confirm_installation(
    config_dir: Path,
    register: rs.Register,
    entries: list[rs.Pairing],
    approved: str,
    *,
    person: str,
) -> ConfirmResult:
    """Confirm the list of the bill of materials the operator approved by its digest:
    read pairings are confirmed, write pairings wait for a second person. While
    approvals.four_eyes is off (ADR 0042) the confirming host account approves the write
    pairings of the list itself, flagged `selbstfreigabe`; a write pairing of the list it
    requested before and that still waits is approved the same way. Any other pairing
    the file already holds is not touched, also where the list gives the pair other
    effects (a bill that adds `w` to a pair confirmed for `r`): replacing it would take
    away what is confirmed until a second person approves. Such pairs are returned in
    `kept`, so the operator can revoke and approve them with the listed effects."""
    approved = _approved_digest(approved)
    digest = list_digest(entries)
    result = ConfirmResult(digest)
    if approved != digest:
        with _audit(config_dir, person) as audit:
            audit.write(_change("bill-of-materials", "confirm", "pairing-list"), "denied",
                        "list_digest_mismatch", host=True, detail={"statement_hash": digest})
        raise PairingError(
            f"the list of pairings ({digest}) differs from the approved one ({approved}); "
            "nothing was confirmed"
        )
    person = _named(person)
    result.four_eyes_off = rs.self_approval_allowed(config_dir)

    def second_person(entry: rs.Pairing) -> str | None:
        """Why the write pairing `entry` needs a second person; None: approved alone."""
        return None if result.four_eyes_off else "approvals.four_eyes is on"

    with _locked(config_dir) as place:
        current = _load(config_dir, register, place)
        known = {(p.client, p.audience): p for p in current}
        added: list[rs.Pairing] = []
        changed: dict[tuple[str, str], rs.Pairing] = {}
        for entry in entries:
            pair = (entry.client, entry.audience)
            recorded = known.get(pair)
            if recorded is not None:
                if _sorted_effects(recorded.effects) != _sorted_effects(entry.effects):
                    result.kept.append((entry, recorded))
                elif _waits_for(recorded, person):
                    why = second_person(entry)
                    if why is None:
                        changed[pair] = replace(recorded, confirmed=True,
                                                requested_by=person, confirmed_by=person)
                        result.confirmed.append(changed[pair])
                        result.alone.append(changed[pair])
                    else:
                        result.why[pair] = (recorded, why)
                continue
            if entry.writes:
                why = second_person(entry)
                if why is None:
                    pairing = rs.Pairing(entry.client, entry.audience, entry.effects, True,
                                         requested_by=person, confirmed_by=person)
                    result.confirmed.append(pairing)
                    result.alone.append(pairing)
                else:
                    pairing = rs.Pairing(entry.client, entry.audience, entry.effects, False,
                                         requested_by=person)
                    result.waiting.append(pairing)
                    result.why[pair] = (pairing, why)
            else:
                pairing = rs.Pairing(entry.client, entry.audience, entry.effects, True,
                                     confirmed_by=person)
                result.confirmed.append(pairing)
            added.append(pairing)
        if not added and not changed:
            return result
        pairings = [changed.get((p.client, p.audience), p) for p in current] + added
        with _audit(config_dir, person, place) as audit:
            _store(config_dir, register, pairings, place)
            for pairing in [*changed.values(), *added]:
                alone = pairing in result.alone
                operation = ("approve" if alone
                             else "confirm" if pairing.confirmed else "request")
                detail: dict = {"statement_hash": digest}
                if alone:
                    detail["selbstfreigabe"] = True
                audit.write(_change(_pid(pairing.client, pairing.audience), operation),
                            "allowed", host=True, detail=detail)
    return result


def _check_effects(effects: list[str] | None) -> tuple[str, ...] | None:
    if effects is None:
        return None
    if (
        not isinstance(effects, list)
        or not effects
        or len(set(effects)) != len(effects)
        or not all(e in rs.EFFECTS for e in effects)
    ):
        raise PairingError(f"effects must be distinct letters out of {''.join(rs.EFFECTS)}")
    return _sorted_effects(effects)


def _check_roles(roles: list[str] | None) -> tuple[str, ...] | None:
    if roles is None:
        return None
    try:
        return rs.pairing_roles(roles, "roles")
    except rs.RealmSyncError as exc:
        raise PairingError(str(exc)) from None


def _names(client: object, audience: object, command: str) -> None:
    for label, value in (("client", client), ("audience", audience)):
        if not isinstance(value, str) or not _REGISTER_NAME_RE.match(value):
            raise PairingError(f"{label}: not a name of the naming register")
    if client == chat_relay.RELAY:
        raise PairingError(
            f"{client} is the chat relay: its pairings are the opt-in of an add-on for the "
            f"chat ('papaia-ctl addon chat {command} <addon>')"
        )


def _refuse_dormant(register: rs.Register, audience: str, label: str = "") -> None:
    """A recorded pairing may keep the audience of an add-on that is gone
    (`Register.dormant_audience`); nothing is granted for one."""
    if register.dormant_audience(audience):
        raise PairingError(f"{label}{audience!r} is not a registered audience")


def approve(
    config_dir: Path,
    register: rs.Register,
    client: str,
    audience: str,
    effects: list[str] | None,
    *,
    person: str,
    roles: list[str] | None = None,
) -> str:
    """Approve one pairing; returns "confirmed" or "waiting" (a write pairing that now
    needs a second person; with approvals.four_eyes off the person who asked confirms it,
    ADR 0042 and 0047). `effects` is needed for a pairing the file does not hold yet. For a
    recorded one it may name a strict subset, which narrows the pairing, waiting or
    confirmed; other effects are refused. `roles` where given must match a recorded pairing
    (ADR 0040: the roles are approved with the pairing, a recorded pairing keeps its own).
    """
    _names(client, audience, "allow")
    _refuse_dormant(register, audience)
    wanted = _check_effects(effects)
    wanted_roles = _check_roles(roles)
    pid = _pid(client, audience)
    with _locked(config_dir) as place:
        current = _load(config_dir, register, place)
        index = next((i for i, p in enumerate(current)
                      if (p.client, p.audience) == (client, audience)), None)
        narrowed = False
        if index is None:
            if wanted is None:
                raise PairingError(f"{client} -> {audience} is not recorded; name its --effects")
            existing = rs.Pairing(client, audience, wanted, False, roles=wanted_roles or ())
        else:
            existing = current[index]
            if wanted is not None and wanted != _sorted_effects(existing.effects):
                # Fewer rights than recorded need no revocation; more or others do.
                if not set(wanted) < set(existing.effects):
                    raise PairingError(
                        f"{describe(existing)} is recorded with other effects; revoke it first"
                    )
                existing, narrowed = replace(existing, effects=wanted), True
            if wanted_roles is not None and wanted_roles != existing.roles:
                raise PairingError(
                    f"{describe(existing)} is recorded with other roles; revoke it first"
                )
        allowed_alone = rs.self_approval_allowed(config_dir)
        # A self-approval made while it was allowed waits for a second person again once
        # it is not (the realm sync no longer assigns it).
        counts = existing.confirmed and not (existing.self_approved and not allowed_alone)
        if counts and not narrowed:
            return "confirmed"
        # approvals.four_eyes off (default; never in profile kritis, ADR 0042): the
        # person who asked may approve a write pairing, flagged `selbstfreigabe`.
        alone = existing.writes and allowed_alone
        detail = None
        if counts:
            # Only the effects shrink: who asked and who confirmed stays as recorded.
            _named(person)
            updated, operation, outcome = existing, "approve", "confirmed"
        elif alone and rs._PAIRING_PERSON_RE.match(person) and existing.requested_by in (
            None,
            person,
        ):
            updated = replace(existing, confirmed=True, requested_by=person, confirmed_by=person)
            operation, outcome = "approve", "confirmed"
            detail = {"selbstfreigabe": True}
        elif not existing.writes:
            updated = replace(existing, confirmed=True, confirmed_by=_named(person))
            operation, outcome = "approve", "confirmed"
        # The requester who narrows the own request files it again: it still writes.
        elif existing.requested_by is None or (narrowed and person == existing.requested_by):
            updated = replace(existing, confirmed=False, requested_by=_named(person),
                              confirmed_by=None)
            operation, outcome = "request", "waiting"
        elif person == existing.requested_by or not rs._PAIRING_PERSON_RE.match(person):
            with _audit(config_dir, person, place) as audit:
                audit.write(_change(pid, "approve"), "denied", "same_person", host=True)
            raise PairingError(
                f"{describe(existing)} writes or deletes and was requested by "
                f"{existing.requested_by}: a second person must approve it "
                "(approvals.four_eyes is on)"
            )
        else:
            updated = replace(existing, confirmed=True, confirmed_by=person)
            operation, outcome = "approve", "confirmed"
        pairings = list(current)
        if index is None:
            pairings.append(updated)
        else:
            pairings[index] = updated
        with _audit(config_dir, person, place) as audit:
            _store(config_dir, register, pairings, place)
            audit.write(_change(pid, operation), "allowed", host=True, detail=detail)
            # One row per role it carries: the roles are part of what was decided.
            for role in updated.roles:
                audit.write(_change(f"{pid}/{role}", operation, "pairing-role"), "allowed",
                            host=True)
    return outcome


def revoke(
    config_dir: Path, register: rs.Register, client: str, audience: str, *, person: str
) -> None:
    """Remove one pairing, whatever its state; the realm sync removes its scope."""
    _names(client, audience, "revoke")
    with _locked(config_dir) as place:
        current = _load(config_dir, register, place)
        remaining = [p for p in current if (p.client, p.audience) != (client, audience)]
        if len(remaining) == len(current):
            raise PairingError(f"{client} -> {audience} is not recorded")
        with _audit(config_dir, person, place) as audit:
            _store(config_dir, register, remaining, place)
            audit.write(_change(_pid(client, audience), "revoke"), "allowed", host=True)


# ─────────────────────────────────────────────────────────────────────────
# commands
# ─────────────────────────────────────────────────────────────────────────


def _register_of(repo_root: Path, config_dir: Path) -> rs.Register:
    """The naming register of the core tree at `repo_root` with the names of the installed
    add-ons. An upgrade reads the pairings of its target with the installed code, and the
    target may pair names the installed register does not know."""
    path = Path(repo_root) / "tools" / "lib" / rs.REGISTER_PATH.name
    other = path.is_file() and path.resolve() != rs.REGISTER_PATH.resolve()
    return rs.reading_register(config_dir, path if other else None)


def _trusted_bom(repo_root: Path, anchor: str | None = None) -> dict | None:
    """The verified bill of materials of this checkout; None when the checkout has none.
    A file that is there but does not verify is an error, never "no pairings". `anchor`
    is the release key of the installed core when the checkout is the target of an
    upgrade (images.load_trusted_bom)."""
    try:
        path = images.bom_path(repo_root, images.core_version(repo_root))
    except images.ImageError:
        return None
    if not path.is_file():
        return None
    try:
        return images.load_trusted_bom(repo_root, anchor)
    except images.ImageError as exc:
        raise PairingError(str(exc)) from None


def _anchored_bom(args: argparse.Namespace, command: str) -> dict | None:
    """With --test-trust-anchor (pre-release cores only, lib/prerelease_anchor.py): the
    bill of materials of scope `test` signed with that key, audited; refused on a release
    core before anything else is read, and a missing file is an error. Without it: the
    delivery bill of materials as before."""
    if args.test_trust_anchor is None:
        return _trusted_bom(Path(args.repo_root))
    config_dir = Path(args.config_dir)
    try:
        anchor = prerelease_anchor.open_anchor(Path(args.repo_root), args.test_trust_anchor)
        if os.geteuid() != 0:
            return prerelease_anchor.verified_bom(
                Path(args.repo_root), config_dir, anchor, command, args.correlation_id)
        with _place(config_dir, create=False) as place:
            return prerelease_anchor.verified_bom(
                Path(args.repo_root), config_dir, anchor, command, args.correlation_id,
                append_audit=lambda row: _append_journal(place, row))
    except prerelease_anchor.AnchorError as exc:
        raise PairingError(str(exc)) from None


def _append_journal(place: _Place, row: dict) -> None:
    """One row of the host's audit journal (images.AUDIT_LOG) written as root: through
    descriptors, a new file or folder handed to the owner of the configuration directory."""
    path = place.config_dir / images.AUDIT_LOG
    try:
        folder = place.folder(images.AUDIT_LOG.parent)
        fd = config_owner.open_file(folder, path.name, os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                                    place.owner, path)
    except config_owner.OwnerError as exc:
        raise PairingError(str(exc)) from None
    try:
        os.write(fd, images.audit_line(row))
    finally:
        os.close(fd)


def _state(pairing: rs.Pairing, recorded: dict[tuple[str, str], rs.Pairing]) -> str:
    found = recorded.get((pairing.client, pairing.audience))
    if found is None:
        return "not recorded"
    return "confirmed" if found.confirmed else "waiting for approval"


def _recorded_effects(pairing: rs.Pairing, recorded: dict[tuple[str, str], rs.Pairing]
                      ) -> str | None:
    found = recorded.get((pairing.client, pairing.audience))
    return _effects_text(found.effects) if found is not None else None


def _change_hint(entry: rs.Pairing, recorded: rs.Pairing) -> str:
    """How the operator gives a recorded pair the effects of the list: `confirm` never
    replaces a recorded pairing. Fewer effects are approved as they are; others need the
    pairing revoked and approved again. A write that does not count yet needs a second
    person; the roles the pairing holds are kept."""
    names = f"--client={entry.client} --audience={entry.audience}"
    roles = f" --roles={','.join(recorded.roles)}" if recorded.roles else ""
    approve_it = (f"'papaia-ctl pairing approve {names} "
                  f"--effects={_effects_text(entry.effects)}{roles}'")
    narrows = set(entry.effects) < set(recorded.effects)
    command = approve_it if narrows else f"'papaia-ctl pairing revoke {names}', then {approve_it}"
    second = ("; a second host account approves the write"
              if entry.writes and not (narrows and recorded.confirmed) else "")
    return (f"{describe(recorded)} is recorded, the bill of materials lists "
            f"{_effects_text(entry.effects)}: {command}{second}")


def cmd_list(args: argparse.Namespace) -> int:
    try:
        doc = _anchored_bom(args, "pairing-list")
    except PairingError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    register = _register_of(Path(args.repo_root), Path(args.config_dir))
    try:
        entries = bom_pairings(doc, register) if doc else []
        config_dir = Path(args.config_dir)
        # As the realm sync counts them: a self-approval waits again while not allowed.
        counted, _ = rs.counted_pairings(
            config_dir, register, recorded=_load(config_dir, register)
        )
        recorded = {(p.client, p.audience): p for p in counted}
    except PairingError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    digest = list_digest(entries) if entries else None
    rows = [
        {"client": p.client, "audience": p.audience, "effects": _effects_text(p.effects),
         "kind": "write" if p.writes else "read", "state": _state(p, recorded),
         "recorded_effects": _recorded_effects(p, recorded),
         "roles": list(_recorded_roles(p, recorded))}
        for p in entries
    ]
    # Pairs the file holds with other effects than the list: `confirm` keeps them.
    differing = [
        (p, recorded[(p.client, p.audience)]) for p, row in zip(entries, rows, strict=True)
        if row["recorded_effects"] not in (None, row["effects"])
    ]
    listed = {(p.client, p.audience) for p in entries}
    others = [
        {"client": p.client, "audience": p.audience, "effects": _effects_text(p.effects),
         "kind": "write" if p.writes else "read", "state": _state(p, recorded),
         "roles": list(p.roles)}
        for key, p in sorted(recorded.items()) if key not in listed
    ]
    pending = any(row["state"] == "not recorded" for row in rows)
    if args.digest:
        if pending:
            print(digest)
        return 0
    if args.json:
        print(json.dumps({"bom": doc is not None, "suite": doc["suite"] if doc else None,
                          "pairings": rows, "digest": digest, "pending_decision": pending,
                          "recorded": others}))
        return 0
    if others:
        print("Recorded pairings outside the bill of materials:")
        for row in others:
            print(_list_line(row))
    if doc is None:
        print("No signed bill of materials in this checkout; no pairings to confirm.")
        return 0
    if not rows:
        print(f"The bill of materials of suite {doc['suite']} names no pairings.")
        return 0
    print(f"Pairings of the signed bill of materials (suite {doc['suite']}):")
    for row in rows:
        print(_list_line(row))
    print(f"sha256 of the list: {digest}")
    print(_confirm_note(Path(args.config_dir)))
    if differing:
        print("Recorded with other effects; confirming the list keeps them:")
        for entry, found in differing:
            print(f"  {_change_hint(entry, found)}")
    return 0


def _confirm_note(config_dir: Path) -> str:
    """What confirming the list decides, following the four-eyes setting."""
    if rs.self_approval_allowed(config_dir):
        return ("Confirming this list confirms the read pairings; approvals.four_eyes is off, so "
                "it also approves each write pairing as yours (audited as selbstfreigabe).")
    return ("Confirming this list confirms the read pairings; each write pairing then waits "
            "for a second person ('papaia-ctl pairing approve').")


def _open_of(doc: dict, repo_root: Path, config_dir: Path, *, person: str
             ) -> tuple[list[tuple[rs.Pairing, str]], str | None]:
    """The undecided pairings of the bill of materials `doc` of the tree at `repo_root`
    and the sha256 of its whole list (None: it names none)."""
    register = _register_of(repo_root, config_dir)
    entries = bom_pairings(doc, register)
    if not entries:
        return [], None
    return undecided(config_dir, register, entries, person=person), list_digest(entries)


def unrecorded(config_dir: Path, repo_root: Path) -> tuple[str, list[str]] | None:
    """(suite, one description per pairing of the installed suite that is not recorded);
    None where the checkout has no bill of materials. PairingError when it cannot be read."""
    doc = _trusted_bom(repo_root)
    if doc is None:
        return None
    found, _ = _open_of(doc, repo_root, config_dir, person=UNKNOWN)
    return str(doc["suite"]), [describe(p) for p, state in found if state == "not recorded"]


def cmd_open(args: argparse.Namespace) -> int:
    """For `upgrade`: tab-separated lines naming the suite, the sha256 of its list, what
    confirming it decides and each pairing still undecided. Prints nothing for a checkout
    without a bill of materials."""
    try:
        if args.test_trust_anchor is None:
            doc = _trusted_bom(Path(args.repo_root), args.anchor)
        else:
            doc = _anchored_bom(args, "pairing-list")
        if doc is None:
            return 0
        found, digest = _open_of(doc, Path(args.repo_root), Path(args.config_dir),
                                 person=acting_person())
    except (PairingError, rs.RealmSyncError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"SUITE\t{doc['suite']}")
    if digest is None:
        return 0
    print(f"DIGEST\t{digest}")
    print(f"NOTE\t{_confirm_note(Path(args.config_dir))}")
    for pairing, state in found:
        row = {"kind": "write" if pairing.writes else "read", "client": pairing.client,
               "audience": pairing.audience, "effects": _effects_text(pairing.effects),
               "state": state, "roles": []}
        print(f"OPEN\t{_list_line(row)}")
    return 0


def _recorded_roles(pairing: rs.Pairing, recorded: dict[tuple[str, str], rs.Pairing]
                    ) -> tuple[str, ...]:
    found = recorded.get((pairing.client, pairing.audience))
    return found.roles if found is not None else ()


def _list_line(row: dict) -> str:
    state = row["state"]
    if row.get("recorded_effects") not in (None, row["effects"]):
        state = f"{state} with {row['recorded_effects']}"
    line = (f"  {row['kind']:<5}  {row['client']} -> {row['audience']} ({row['effects']})"
            f"  [{state}]")
    return f"{line}  roles: {', '.join(row['roles'])}" if row["roles"] else line


def cmd_confirm(args: argparse.Namespace) -> int:
    try:
        doc = _anchored_bom(args, "pairing-confirm")
    except PairingError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    config_dir = Path(args.config_dir)
    register = _register_of(Path(args.repo_root), config_dir)
    try:
        if doc is None:
            raise PairingError("no signed bill of materials in this checkout")
        entries = bom_pairings(doc, register)
        result = confirm_installation(config_dir, register, entries, args.approve_pairings,
                                      person=acting_person())
    except PairingError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print_confirmation(result)
    return 0


def _approve_command(pairing: rs.Pairing) -> str:
    effects = "".join(e for e in rs.EFFECTS if e in pairing.effects)
    return (f"papaia-ctl pairing approve --client={pairing.client} "
            f"--audience={pairing.audience} --effects={effects}")


def print_confirmation(result: ConfirmResult) -> None:
    """What `pairing confirm` (and the confirmation of `setup`) decided, following the
    four-eyes setting: the pairings approved alone, and for each write pairing that
    waits why and the exact command the second host account runs."""
    if not result.confirmed and not result.waiting:
        print("Every pairing of the bill of materials is recorded already; nothing changed.")
    for pairing in result.confirmed:
        if pairing in result.alone:
            print(f"confirmed: {describe(pairing)} (approved alone: approvals.four_eyes is "
                  "off; audited as selbstfreigabe)")
        else:
            print(f"confirmed: {describe(pairing)}")
    for pairing, why in result.why.values():
        print(f"waiting for approval: {describe(pairing)} ({why})")
    if result.why:
        print("A second host account (another login than the one that confirmed) approves "
              "each of them:")
        for pairing, _ in result.why.values():
            print(f"  {_approve_command(pairing)}")
    for entry, recorded in result.kept:
        print(f"kept: {_change_hint(entry, recorded)}")
    if result.confirmed or result.waiting:
        print("The realm sync assigns the confirmed pairings ('papaia-ctl start' runs it).")


def _effects_arg(value: str | None) -> list[str] | None:
    if value is None:
        return None
    if len(value) > len(rs.EFFECTS):
        raise PairingError(f"effects must be distinct letters out of {''.join(rs.EFFECTS)}")
    return list(value)


def _roles_arg(value: str | None) -> list[str] | None:
    """`--roles=a,b`; an empty value names no roles (it must match a pairing without)."""
    if value is None:
        return None
    return [r.strip() for r in value.split(",")] if value.strip() else []


def refresh_catalog(config_dir: Path, repo_root: Path) -> None:
    """Render the platform catalog again after a pairing changed, so `azp` of its entries
    follows the pairings (Fidonis/papaia#880). Not as root: the catalog's writer and its
    audit rows do not hand what they create to the owner of the configuration directory,
    so the second person's `sudo` leaves it to the next `start` or `realm sync`."""
    if os.geteuid() == 0:
        print("The catalog's approved callers (azp) follow with the next 'papaia-ctl start' "
              "or 'papaia-ctl realm sync'.")
        return
    if rs.refresh_catalog(config_dir, repo_root):
        print("The platform catalog names the approved callers (azp) anew.")


def warn_lost_audience(
    config_dir: Path, repo_root: Path, register: rs.Register, client: str, audience: str
) -> None:
    """Name the declared service accounts that lose `audience` through the roles of this
    pairing (Fidonis/papaia#1131). The approval stands whatever is found here. Not as root in
    another account's configuration directory, where no add-on file is read: the realm sync
    gives the same warning."""
    try:
        recorded = {(p.client, p.audience): p for p in _load(config_dir, register)}
    except PairingError as exc:
        print(f"WARNING: not checked whether a service account loses the audience: {exc}",
              file=sys.stderr)
        return
    pairing = recorded.get((client, audience))
    if pairing is None or not pairing.roles:
        return
    if os.geteuid() == 0 and config_dir.stat().st_uid != 0:
        print("The next realm sync warns if these roles take the audience from a service account.")
        return
    from . import envtree

    try:
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        if tree.get("", {}).get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
            return  # the core maps no role there
        plan, _ = rs.installation_plan(tree, config_dir, repo_root, person_policies=False)
    except (rs.RealmSyncError, OSError, ValueError, yaml.YAMLError) as exc:
        print(f"WARNING: not checked whether a service account loses the audience: {exc}",
              file=sys.stderr)
        return
    roles = frozenset(pairing.roles)
    if accounts := rs.accounts_without_audience(plan, audience, roles):
        print(f"WARNING: {rs.lost_audience_warning(audience, roles, accounts, client)}",
              file=sys.stderr)


def cmd_approve(args: argparse.Namespace) -> int:
    register = rs.reading_register(Path(args.config_dir))
    try:
        outcome = approve(Path(args.config_dir), register, args.client, args.audience,
                          _effects_arg(args.effects), person=acting_person(),
                          roles=_roles_arg(args.roles))
    except PairingError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if outcome == "waiting":
        print(f"{args.client} -> {args.audience} writes or deletes: it waits for a second "
              "person, who runs 'papaia-ctl pairing approve' with the same names.")
    else:
        print(f"confirmed: {args.client} -> {args.audience}; the next realm sync applies it "
              "(until then the servers release what the last one did).")
    warn_lost_audience(Path(args.config_dir), Path(args.repo_root), register, args.client,
                       args.audience)
    refresh_catalog(Path(args.config_dir), Path(args.repo_root))
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    register = rs.reading_register(Path(args.config_dir))
    try:
        revoke(Path(args.config_dir), register, args.client, args.audience,
               person=acting_person())
    except PairingError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"revoked: {args.client} -> {args.audience}; the next realm sync removes it.")
    refresh_catalog(Path(args.config_dir), Path(args.repo_root))
    return 0


def add_parsers(sub) -> None:
    p = sub.add_parser("pairing-list")
    p.add_argument("--json", action="store_true")
    p.add_argument("--digest", action="store_true")
    p.add_argument("--test-trust-anchor", default=None)
    p.add_argument("--correlation-id", default=None)
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("pairing-open")
    p.add_argument("--anchor", default=None)
    p.add_argument("--test-trust-anchor", default=None)
    p.add_argument("--correlation-id", default=None)
    p.set_defaults(func=cmd_open)

    p = sub.add_parser("pairing-confirm")
    p.add_argument("--approve-pairings", required=True)
    p.add_argument("--test-trust-anchor", default=None)
    p.add_argument("--correlation-id", default=None)
    p.set_defaults(func=cmd_confirm)

    for name, func in (("pairing-approve", cmd_approve), ("pairing-revoke", cmd_revoke)):
        p = sub.add_parser(name)
        p.add_argument("--client", required=True)
        p.add_argument("--audience", required=True)
        if name == "pairing-approve":
            p.add_argument("--effects", default=None)
            p.add_argument("--roles", default=None)
        p.set_defaults(func=func)

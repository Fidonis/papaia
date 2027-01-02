"""Service grants: a service account reaches an audience another module serves (ADR 0060).

A module or an add-on may serve an audience for services (`identity` lists `service` in its
`exposes` entry). A service account reaches it with `client_credentials` and the scope
`aud-<audience>`, and the server admits it only when its allow list names the account's
client. Which accounts are assigned which audiences comes from the declarations: an account
names its audiences itself, and a foreign one stays out unless the operator confirmed it.
A service grant is that confirmation: (account, audience, effects).

`$PAPAIA_CONFIG_DIR/security/service-grants.yaml` holds the confirmed grants and those
waiting for approval, and this module is the only writer of that file. It is kept beside
`pairings.yaml` and follows its rules (lib/pairing_approval.py): the same lock, the same
folder and owner checks, also as root for a second host account (ADR 0034), atomic
replacement, and one `papaia.audit/1` row, event `exchange_right_changed`, for every change
and every refused attempt.

- `papaia-ctl service-grant approve --account=A --audience=X --effects=r` shows the account,
  the audience, who serves it and the effects the server declares, with a hash; the grant is
  recorded only once the operator confirms that hash (interactively, or with
  `--accept-grant=<hash>`; without either the command stops with exit 4). A grant with the
  effect `w` or `d` is confirmed like a write pairing: by a second host account, or by the one
  that asked while `approvals.four_eyes` is off (ADR 0042, ADR 0047).
- An add-on asks for a grant in its manifest: a service account of its own that names an
  audience outside its namespace. The operator sees the request with the names of the add-on
  and confirms both with `--accept-names=<hash>` (ADR 0049); the request is then recorded
  like `approve` does.
- `papaia-ctl service-grant revoke` removes a grant; the next realm sync takes the scope
  from the account's client and the account from the server's allow list.
- A grant is only ever about a service account and an audience that exchanges no tokens and
  offers `service`, with effects the exposing entry declares. The realm sync checks all of
  it again: a grant the declarations no longer allow assigns nothing and is named in its
  output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, replace
from pathlib import Path

from . import pairing_approval as pa
from . import realm_sync as rs

EVENT = pa.EVENT
KIND = "service-grant"
# Exit code of a command that waits for the operator's confirmation (as `addon install`).
EXIT_CONFIRMATION_REQUIRED = 4
STATEMENT_FORMAT = "papaia.service-grant/1"
# Effect names of an add-on account (`effects` of `service_accounts`) -> effect letters.
_ACCOUNT_LETTERS = rs.OPERATION_LETTERS


class GrantError(pa.PairingError):
    """A grant decision that is refused; nothing was changed."""


@dataclass(frozen=True)
class Request:
    """What the service account of an add-on asks to be granted."""

    account: str
    audience: str
    effects: tuple[str, ...]
    addon: str  # the add-on whose account asks
    module: str  # what serves the audience
    declared: tuple[str, ...]  # the effects its operations declare


@dataclass(frozen=True)
class Offer:
    """What serves an audience for services, as its `exposes` entries declare it."""

    audience: str
    module: str
    identity: frozenset[str]
    effects: frozenset[str]
    # More than one module serves the audience: nothing says which declaration counts.
    ambiguous: bool = False


# ─────────────────────────────────────────────────────────────────────────
# what may be granted
# ─────────────────────────────────────────────────────────────────────────


def _letters(effects) -> tuple[str, ...]:
    return tuple(e for e in rs.EFFECTS if e in effects)


def _text(effects) -> str:
    return "".join(_letters(effects))


def describe(grant: rs.ServiceGrant) -> str:
    return f"{grant.account} -> {grant.audience} ({_text(grant.effects)})"


def offers(config_dir: Path, repo_root: Path, register: rs.Register) -> dict[str, Offer]:
    """The audiences the core profiles and the installed add-ons serve, with who serves them,
    the identity kinds they admit and the effects of their declared operations. An audience
    of a personal area (`kind: me`) admits persons only. A declaration that cannot be read
    offers nothing."""
    try:
        modules = rs.load_modules(config_dir, repo_root, None, register.installed_modules())
    except rs.RealmSyncError:
        return {}
    found: dict[str, Offer] = {}
    for module in modules:
        for entry in module.exposes if isinstance(module.exposes, list) else []:
            audience = entry.get("audience") if isinstance(entry, dict) else None
            if not isinstance(audience, str) or audience not in register.audiences:
                continue
            try:
                identity = rs._check_identity(entry, f"module {module.name}")
            except rs.RealmSyncError:
                continue
            kinds = set(identity or ())
            if entry.get("kind") == "me":
                kinds.discard("service")
            previous = found.get(audience)
            found[audience] = Offer(
                audience,
                previous.module if previous else module.name,
                frozenset(kinds | (previous.identity if previous else set())),
                frozenset(rs.offered_effects(entry) | (previous.effects if previous else set())),
                bool(previous and (previous.ambiguous or previous.module != module.name)),
            )
    return found


def refusal(
    register: rs.Register,
    offered: dict[str, Offer],
    account: str,
    audience: str,
    effects: tuple[str, ...],
) -> str | None:
    """Why `account` cannot be granted `audience` with `effects`; None when it can."""
    entry = register.service_accounts.get(account)
    if entry is None or entry.test_profile_only:
        return f"{account!r} is not a registered service account"
    if audience not in register.audiences or register.dormant_audience(audience):
        return f"{audience!r} is not a registered audience"
    reason = rs.grantable_audience_refusal(register, audience)
    if reason:
        return reason
    found = offered.get(audience)
    if found is None:
        return f"no installed module serves {audience}, so nothing says what it offers"
    if found.ambiguous:
        return f"{audience} is served by more than one module"
    reason = rs.core_audience_refusal(found.module, audience)
    if reason:
        return reason
    if "service" not in found.identity:
        return f"{audience} admits persons only; its entry does not list service"
    if not effects or any(e not in rs.EFFECTS for e in effects):
        return f"effects must be distinct letters out of {''.join(rs.EFFECTS)}"
    undeclared = [e for e in effects if e not in found.effects]
    if undeclared:
        return (
            f"{audience} does not declare the effect {''.join(undeclared)} "
            f"(declared: {_text(found.effects) or 'none that can be released'})"
        )
    return None


def _check(register, offered, account, audience, effects) -> None:
    why = refusal(register, offered, account, audience, effects)
    if why:
        raise GrantError(f"service grant {account} -> {audience}: {why}")


def statement(grant: rs.ServiceGrant, offer: Offer) -> str:
    """The text the operator confirms and its hash: the grant and what serves the audience."""
    lines = [
        STATEMENT_FORMAT,
        f"account {grant.account}",
        f"audience {grant.audience}",
        f"effects {_text(grant.effects)}",
        f"served-by {offer.module}",
        f"declared {_text(offer.effects)}",
    ]
    return "\n".join(lines) + "\n"


def statement_hash(grant: rs.ServiceGrant, offer: Offer) -> str:
    return "sha256:" + hashlib.sha256(statement(grant, offer).encode("utf-8")).hexdigest()


# ─────────────────────────────────────────────────────────────────────────
# the file
# ─────────────────────────────────────────────────────────────────────────


def _load(config_dir: Path, register: rs.Register, place: pa._Place | None = None
          ) -> list[rs.ServiceGrant]:
    if place is None:
        with pa._place(config_dir, create=False) as opened:
            return _load(config_dir, register, opened)
    if place.security is None:
        return []
    try:
        return rs.load_service_grants(rs.service_grants_path(config_dir), register,
                                      folder=place.security, owners=place.owners)
    except rs.RealmSyncError as exc:
        raise GrantError(str(exc)) from None


def _row(grant: rs.ServiceGrant) -> dict:
    row: dict = {
        "account": grant.account,
        "audience": grant.audience,
        "effects": list(_letters(grant.effects)),
        "state": "revoked" if grant.revoked else "confirmed" if grant.confirmed else "pending",
    }
    if grant.requested_by:
        row["requested_by"] = grant.requested_by
    if grant.confirmed_by:
        row["confirmed_by"] = grant.confirmed_by
    if grant.module:
        row["module"] = grant.module
    return row


def _store(config_dir: Path, register: rs.Register, grants: list[rs.ServiceGrant],
           place: pa._Place) -> None:
    """Check the new list as the realm sync will read it, then replace the file."""
    doc = {"format": rs.SERVICE_GRANTS_FORMAT, "grants": [_row(g) for g in grants]}
    try:
        rs.parse_service_grants(doc, register)
    except rs.RealmSyncError as exc:
        raise GrantError(str(exc)) from None
    pa._replace_file(rs.service_grants_path(config_dir), doc, place)


def _gid(account: str, audience: str) -> str:
    return f"{account}/{audience}"


# ─────────────────────────────────────────────────────────────────────────
# decisions
# ─────────────────────────────────────────────────────────────────────────


def decide(
    config_dir: Path,
    register: rs.Register,
    offered: dict[str, Offer],
    account: str,
    audience: str,
    effects: tuple[str, ...] | None,
    *,
    person: str,
    module: str | None = None,
) -> str:
    """Record or approve one grant; returns "confirmed" or "waiting" (a write grant that now
    needs a second person; with approvals.four_eyes off the person who asked confirms it).
    `effects` is needed for a grant the file does not hold yet; for a recorded one it may name
    a strict subset, which narrows it. The caller has shown the operator what it decides."""
    person = pa._named(person)
    gid = _gid(account, audience)
    if module is None and (owner := register.installed.get((account, "service-account"))):
        module = owner.owner  # the add-on the account belongs to, for a revocation later
    with pa._locked(config_dir) as place:
        current = _load(config_dir, register, place)
        index = next((i for i, g in enumerate(current)
                      if (g.account, g.audience) == (account, audience)), None)
        narrowed = False
        if index is None:
            if effects is None:
                raise GrantError(f"{account} -> {audience} is not recorded; name its --effects")
            existing = rs.ServiceGrant(account, audience, _letters(effects), False,
                                       module=module)
        else:
            existing = current[index]
            if existing.revoked:
                # Granted again only by this decision: a fresh request.
                existing = rs.ServiceGrant(
                    account, audience, _letters(effects) if effects else existing.effects, False,
                    module=existing.module or module,
                )
            elif effects is not None and _letters(effects) != existing.effects:
                if not set(effects) < set(existing.effects):
                    raise GrantError(
                        f"{describe(existing)} is recorded with other effects; revoke it first"
                    )
                existing, narrowed = replace(existing, effects=_letters(effects)), True
        try:
            _check(register, offered, account, audience, existing.effects)
        except GrantError:
            with pa._audit(config_dir, person, place) as audit:
                audit.write(pa._change(gid, "approve", KIND), "denied", "not_grantable",
                            host=True)
            raise
        alone_ok = rs.self_approval_allowed(config_dir)
        counts = existing.confirmed and not (existing.self_approved and not alone_ok)
        if counts and not narrowed:
            return "confirmed"
        detail = None
        if counts:
            updated, operation, outcome = existing, "approve", "confirmed"
        elif existing.writes and alone_ok and existing.requested_by in (None, person):
            updated = replace(existing, confirmed=True, requested_by=person,
                              confirmed_by=person)
            operation, outcome, detail = "approve", "confirmed", {"selbstfreigabe": True}
        elif not existing.writes:
            updated = replace(existing, confirmed=True, confirmed_by=person)
            operation, outcome = "approve", "confirmed"
        elif existing.requested_by is None or (narrowed and person == existing.requested_by):
            updated = replace(existing, confirmed=False, requested_by=person,
                              confirmed_by=None)
            operation, outcome = "request", "waiting"
        elif person == existing.requested_by:
            with pa._audit(config_dir, person, place) as audit:
                audit.write(pa._change(gid, "approve", KIND), "denied", "same_person",
                            host=True)
            raise GrantError(
                f"{describe(existing)} writes or deletes and was requested by "
                f"{existing.requested_by}: a second person must approve it "
                "(approvals.four_eyes is on)"
            )
        else:
            updated = replace(existing, confirmed=True, confirmed_by=person)
            operation, outcome = "approve", "confirmed"
        grants = list(current)
        if index is None:
            grants.append(updated)
        else:
            grants[index] = updated
        with pa._audit(config_dir, person, place) as audit:
            _store(config_dir, register, grants, place)
            audit.write(pa._change(gid, operation, KIND), "allowed", host=True, detail=detail)
    return outcome


def revoke(config_dir: Path, register: rs.Register, account: str, audience: str,
           *, person: str) -> None:
    """Revoke one grant, whatever its state; the realm sync removes its scope. The row stays
    as `revoked`, so that an add-on asking for it again at an upgrade does not bring it back:
    only `approve` does. It works for a row whose account or audience is gone."""
    with pa._locked(config_dir) as place:
        current = _load(config_dir, register, place)
        index = next((i for i, g in enumerate(current)
                      if (g.account, g.audience) == (account, audience)), None)
        if index is None or current[index].revoked:
            raise GrantError(f"{account} -> {audience} is not recorded"
                             if index is None else f"{account} -> {audience} is revoked")
        updated = list(current)
        row = register.installed.get((account, "service-account"))
        updated[index] = replace(current[index], confirmed=False, revoked=True,
                                 module=current[index].module or (row.owner if row else None))
        with pa._audit(config_dir, person, place) as audit:
            _store(config_dir, register, updated, place)
            audit.write(pa._change(_gid(account, audience), "revoke", KIND), "allowed",
                        host=True)


def forget(config_dir: Path, accounts: set[str], audiences: set[str],
           modules: set[str] = frozenset(), *, keep_revoked: bool = False) -> list[str]:
    """Remove the grants of an add-on that is being uninstalled: those of its own accounts and
    of its module and those to the audiences it serves, so none of them applies to another
    add-on later. With `keep_revoked` (an upgrade or rollback dropping an account) revoked
    rows stay: the operator's revocation is remembered for the add-on and the audience, whatever
    its accounts are called. Returns what was removed."""
    if not rs.service_grants_path(config_dir).exists():
        return []
    register = rs.reading_register(config_dir)
    with pa._locked(config_dir) as place:
        current = _load(config_dir, register, place)
        gone = [
            g for g in current
            if (g.account in accounts or g.audience in audiences or g.module in modules)
            and not (keep_revoked and g.revoked)
        ]
        if not gone:
            return []
        with pa._audit(config_dir, None, place) as audit:
            _store(config_dir, register, [g for g in current if g not in gone], place)
            for grant in gone:
                audit.write(pa._change(_gid(grant.account, grant.audience), "revoke", KIND),
                            "allowed", host=True)
    return [describe(g) for g in gone]


# ─────────────────────────────────────────────────────────────────────────
# what an add-on asks for
# ─────────────────────────────────────────────────────────────────────────


def requests(register: rs.Register, offered: dict[str, Offer], accounts) -> list[Request]:
    """What the service accounts of an add-on ask for outside their namespace, from its
    offer's `accounts` and the register that holds its names: one request for each foreign
    audience that can be granted. Any other foreign audience is not a request;
    `account_limits` leaves it out and the install refuses it."""
    asked: list[Request] = []
    for account in accounts:
        row = register.installed.get((account["id"], "service-account"))
        if row is None or any(e not in _ACCOUNT_LETTERS for e in account["effects"]):
            continue
        letters = _letters({_ACCOUNT_LETTERS[e] for e in account["effects"]})
        for audience in account["audiences"]:
            found = register.installed.get((audience, "audience"))
            if found is not None and found.namespace == row.namespace:
                continue
            if refusal(register, offered, account["id"], audience, letters) is None:
                asked.append(Request(account["id"], audience, letters, row.owner,
                                     offered[audience].module,
                                     _letters(offered[audience].effects)))
    return asked


def precheck_requests(config_dir: Path, asked: list[Request]) -> None:
    """Refuse, before anything is recorded, a request that cannot be recorded: the grant is
    recorded with other effects and the add-on now asks for more. Nothing is changed, so the
    names of the add-on stay as they were and the command asks again once the grant is
    revoked."""
    if not asked:
        return
    register = rs.reading_register(config_dir)
    recorded = {(g.account, g.audience): g for g in _load(config_dir, register)}
    for request in asked:
        found = recorded.get((request.account, request.audience))
        if found is not None and not found.revoked and not set(request.effects) <= set(
            found.effects
        ):
            raise GrantError(
                f"service grant {request.account} -> {request.audience} is recorded with the "
                f"effects {_text(found.effects)}, the add-on now asks for "
                f"{_text(request.effects)}; revoke the grant first ('papaia-ctl service-grant "
                "revoke'), run this again, then grant the wider effects with 'papaia-ctl "
                "service-grant approve'"
            )


def record_requests(
    config_dir: Path, repo_root: Path, asked: list[Request], *, person: str
) -> list[str]:
    """Record what an add-on asked for after the operator confirmed its names (ADR 0049):
    each request as `approve` records it. Everything is checked first and written after.
    A grant the operator revoked is not recorded again; it needs `approve`. Returns one line
    for each request that waits for a second person or was left as it is."""
    if not asked:
        return []
    precheck_requests(config_dir, asked)
    register = rs.reading_register(config_dir)
    offered = offers(config_dir, repo_root, register)
    rows = _load(config_dir, register)
    recorded = {(g.account, g.audience): g for g in rows}
    # A revocation binds to the add-on and the audience, not to the account's name.
    revoked = {(g.module, g.audience) for g in rows if g.revoked and g.module}
    lines, todo = [], []
    for request in asked:
        found = recorded.get((request.account, request.audience))
        if (found is not None and found.revoked) or (request.addon, request.audience) in revoked:
            lines.append(
                f"service grant {request.account} -> {request.audience} was revoked and is not "
                "granted again by this confirmation; 'papaia-ctl service-grant approve "
                f"--account={request.account} --audience={request.audience} "
                f"--effects={_text(request.effects)}' grants it"
            )
        elif found is None:
            _check(register, offered, request.account, request.audience, request.effects)
            todo.append(request)
    for request in todo:
        outcome = decide(config_dir, register, offered, request.account, request.audience,
                         request.effects, person=person, module=request.addon)
        if outcome == "waiting":
            lines.append(
                f"service grant {request.account} -> {request.audience} "
                f"({_text(request.effects)}) waits for a second host account: papaia-ctl "
                f"service-grant approve --account={request.account} "
                f"--audience={request.audience} --effects={_text(request.effects)}"
            )
    return lines


# ─────────────────────────────────────────────────────────────────────────
# commands
# ─────────────────────────────────────────────────────────────────────────


def _effects_arg(value: str | None) -> tuple[str, ...] | None:
    if value is None:
        return None
    if not value or len(set(value)) != len(value) or any(e not in rs.EFFECTS for e in value):
        raise GrantError(f"effects must be distinct letters out of {''.join(rs.EFFECTS)}")
    return _letters(value)


def _fail(exc: Exception) -> int:
    print(f"ERROR: {exc}", file=sys.stderr)
    return 2


def _line(grant: rs.ServiceGrant) -> str:
    state = ("revoked" if grant.revoked else "confirmed" if grant.confirmed
             else "waiting for approval")
    return f"  {describe(grant)}  [{state}]"


def cmd_list(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        register = rs.reading_register(config_dir)
        recorded = _load(config_dir, register)
        counted, _ = rs.counted_service_grants(config_dir, register, recorded=recorded)
        counted = counted + [g for g in recorded if g.revoked]
    except (pa.PairingError, rs.RealmSyncError) as exc:
        return _fail(exc)
    if args.json:
        print(json.dumps({"grants": [
            {"account": g.account, "audience": g.audience, "effects": _text(g.effects),
             "kind": "write" if g.writes else "read",
             "state": "revoked" if g.revoked else "confirmed" if g.confirmed else "pending",
             "requested_by": g.requested_by, "confirmed_by": g.confirmed_by}
            for g in counted
        ]}))
        return 0
    if not counted:
        print("No service grants are recorded.")
        return 0
    print("Service grants:")
    for grant in counted:
        print(_line(grant))
    return 0


def _confirmed(args: argparse.Namespace, grant: rs.ServiceGrant, offer: Offer) -> bool:
    """Show what is decided and take the operator's confirmation: the hash named with
    --accept-grant, or a yes on a terminal. Exit 4 without either."""
    digest = statement_hash(grant, offer)
    accept = getattr(args, "accept_grant", None)
    if accept == digest:
        return True
    print(
        f"Service grant {describe(grant)}:\n"
        f"  {grant.account} is a service account; it may reach {grant.audience}, which "
        f"{offer.module} serves for services,\n"
        f"  with the effects {_text(grant.effects)} (the server declares {_text(offer.effects)}).\n"
        f"  grant hash: {digest}",
        file=sys.stderr,
    )
    if accept is not None:
        print(f"ERROR: --accept-grant={accept} does not confirm what is shown above; nothing "
              "was changed.", file=sys.stderr)
    elif sys.stdin.isatty():
        print("Confirm this grant? [y/N] ", end="", file=sys.stderr, flush=True)
        if sys.stdin.readline().strip().lower() in ("y", "yes"):
            return True
        print("Not confirmed; nothing was changed.", file=sys.stderr)
    else:
        print(
            "ERROR: the grant needs a confirmation; nothing was changed. To confirm what is "
            f"shown above:\n  papaia-ctl service-grant approve --account={grant.account} "
            f"--audience={grant.audience} --effects={_text(grant.effects)} "
            f"--accept-grant={digest}",
            file=sys.stderr,
        )
    return False


def cmd_approve(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        effects = _effects_arg(args.effects)
        register = rs.reading_register(config_dir)
        offered = offers(config_dir, Path(args.repo_root), register)
        recorded = next((g for g in _load(config_dir, register)
                         if (g.account, g.audience) == (args.account, args.audience)), None)
        wanted = effects if effects is not None else (recorded.effects if recorded else None)
        if wanted is None:
            raise GrantError(f"{args.account} -> {args.audience} is not recorded; name its "
                             "--effects")
        _check(register, offered, args.account, args.audience, wanted)
        grant = rs.ServiceGrant(args.account, args.audience, wanted, False)
        if not _confirmed(args, grant, offered[args.audience]):
            return EXIT_CONFIRMATION_REQUIRED
        outcome = decide(config_dir, register, offered, args.account, args.audience, effects,
                         person=pa.acting_person())
    except (pa.PairingError, rs.RealmSyncError) as exc:
        return _fail(exc)
    if outcome == "waiting":
        print(f"{args.account} -> {args.audience} writes or deletes: it waits for a second "
              "person, who runs 'papaia-ctl service-grant approve' with the same names.")
    else:
        print(f"confirmed: {args.account} -> {args.audience}; the next realm sync applies it "
              "('papaia-ctl start' runs it).")
    pa.refresh_catalog(config_dir, Path(args.repo_root))
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        revoke(config_dir, rs.reading_register(config_dir), args.account, args.audience,
               person=pa.acting_person())
    except (pa.PairingError, rs.RealmSyncError) as exc:
        return _fail(exc)
    print(f"revoked: {args.account} -> {args.audience}; the next realm sync removes it. A service"
          " that joined a network of its own for this grant leaves it at the next"
          " 'papaia-ctl start', which also ends what a token issued before still allows (240 s).")
    pa.refresh_catalog(config_dir, Path(args.repo_root))
    return 0


def add_parsers(sub) -> None:
    p = sub.add_parser("service-grant-list")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("service-grant-approve")
    p.add_argument("--account", required=True)
    p.add_argument("--audience", required=True)
    p.add_argument("--effects", default=None)
    p.add_argument("--accept-grant", default=None)
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("service-grant-revoke")
    p.add_argument("--account", required=True)
    p.add_argument("--audience", required=True)
    p.set_defaults(func=cmd_revoke)

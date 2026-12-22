"""`papaia-ctl catalog add | confirm | refresh | detach | list`: attached catalogs
(lib/catalog_state.py, ADR 0049).

Exit codes: 0 done or nothing to do, 1 refused or failed (nothing was changed), 2 bad
options, 4 a confirmation is missing: the output names the hash and the command. `-y`
never confirms names.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import shlex
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

from . import catalog_fetch as cf
from . import catalog_state as cs
from . import name_layers as nl

_FAILURES = (cs.CatalogError, nl.StateError, nl.InvalidRegister, OSError)


def add_parsers(sub) -> None:
    p = sub.add_parser("catalog-add")
    p.add_argument("source")
    p.add_argument("--name", default=None)
    _source_options(p)
    p.add_argument("--accept", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("catalog-confirm")
    p.add_argument("handle")
    _source_options(p)
    p.add_argument("--accept", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_confirm)

    p = sub.add_parser("catalog-refresh")
    p.add_argument("handle", nargs="?", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_refresh)

    p = sub.add_parser("catalog-detach")
    p.add_argument("handle")
    p.set_defaults(func=cmd_detach)

    p = sub.add_parser("catalog-list")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)


def _source_options(p) -> None:
    p.add_argument("--ref", default=None)
    p.add_argument("--key", default=None, type=Path)
    p.add_argument("--token-env", default=None)


@contextlib.contextmanager
def _work() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="papaia-catalog-") as folder:
        yield Path(folder)


def _refused(args: argparse.Namespace, handle: str | None, action: str, exc: Exception) -> int:
    if handle:
        cs.record_refusal(Path(args.config_dir), handle, action)
    if getattr(args, "json", False):
        print(json.dumps({"catalog": handle, "status": "refused", "error": str(exc)}))
    else:
        print(f"ERROR: catalog {action}: {exc}. Nothing was changed.", file=sys.stderr)
    return 1


def _describe(proposal: cs.Proposal, status: str) -> dict:
    state, register = proposal.state, proposal.register
    entries = [] if register is None else [
        {"name": e.name, "kind": e.kind, "owner": e.owner, "modules": sorted(e.modules),
         "purpose": e.purpose}
        for e in register.entries
    ]  # fmt: skip
    return {
        "catalog": state.handle,
        "status": status,
        "identity": state.identity,
        "source": state.source,
        "local": state.local,
        "platform": state.platform,
        "ref": state.ref,
        "key": state.fingerprint,
        "content": state.content,
        "publisher": None if register is None else register.publisher,
        "contact": None if register is None else register.contact,
        "serial": None if register is None else register.serial,
        "namespaces": sorted(state.namespaces),
        "entries": entries,
        "reasons": list(proposal.reasons),
        "changes": list(proposal.changes),
        "warnings": list(proposal.warnings),
        "confirmation": proposal.confirmation,
    }


def _show(proposal: cs.Proposal) -> None:
    state, register = proposal.state, proposal.register
    print(f"Catalog    {state.handle}{' (platform catalog)' if state.platform else ''}")
    print(f"Source     {state.source}{f' (ref {state.ref})' if state.ref else ''}")
    print(f"Content    {state.content}")
    print(f"Key        {state.fingerprint or 'none: the names are not signed'}")
    if state.local:
        print("           A directory does not say who wrote its content.")
    if register is None:
        print("Names      none: the catalog ships no names.yaml")
    else:
        print(f"Publisher  {register.publisher} <{register.contact}>, serial {register.serial}")
        print(f"Namespaces {', '.join(sorted(register.namespaces))}")
        for entry in register.entries:
            print(f"  {entry.kind:16} {entry.name:32} module {entry.owner}: {entry.purpose}")
    for line in proposal.changes:
        print(f"  changed: {line}")
    for warning in proposal.warnings:
        print(f"WARNING: {warning}")


def _command(args: argparse.Namespace, verb: str, target: str, accept: str) -> str:
    words = ["papaia-ctl", "catalog", verb, target]
    if verb == "add" and args.name:
        words.append(f"--name={args.name}")
    for option, value in (
        ("--ref", args.ref), ("--key", args.key), ("--token-env", args.token_env)
    ):  # fmt: skip
        if value is not None:
            words.append(f"{option}={value}")
    words.append(f"--accept={accept}")
    return " ".join(shlex.quote(w) for w in words)


def _confirmed(args: argparse.Namespace, proposal: cs.Proposal, command: str) -> int | None:
    """None when the operator confirmed, otherwise the exit code."""
    if args.accept is not None:
        if args.accept == proposal.confirmation:
            return None
        problem = "the hash given with --accept is not the one of what would be accepted now"
    elif not args.json and sys.stdin.isatty():
        try:
            answer = input("Accept these names and this content? Type 'yes': ")
        except EOFError:
            answer = ""
        if answer.strip() == "yes":
            return None
        print("Not confirmed; nothing was changed.", file=sys.stderr)
        return 1
    else:
        problem = "a confirmation is needed"
    if args.json:
        document = _describe(proposal, "confirmation_required")
        print(json.dumps({**document, "error": problem, "command": command}))
    else:
        print(f"Nothing was changed: {problem}.\n  {command}", file=sys.stderr)
    return cs.EXIT_CONFIRMATION_REQUIRED


def _accept(
    args: argparse.Namespace, proposal: cs.Proposal, status: str
) -> int:
    config_dir = Path(args.config_dir)
    with nl.lock(config_dir):
        warnings = cs.apply(config_dir, Path(args.repo_root), proposal)
    if args.json:
        document = _describe(proposal, status)
        document["warnings"] += warnings
        print(json.dumps(document))
        return 0
    for warning in warnings:
        print(f"WARNING: {warning}")
    print(f"Catalog {proposal.state.handle} {status}.")
    return 0


def _handle_of(args: argparse.Namespace) -> str | None:
    """The name the catalog would get, for the audit row of a refusal."""
    if args.name is None:
        with contextlib.suppress(cs.CatalogError, cf.CatalogSourceError):
            return cs.default_handle(cf.parse_source(args.source))
    return args.name


def cmd_add(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    handle = _handle_of(args)
    try:
        with _work() as work:
            proposal = cs.propose_add(
                config_dir, Path(args.repo_root), args.source, work, handle=args.name,
                ref=args.ref, key_file=args.key, token_env=args.token_env,
            )  # fmt: skip
            if not args.json:
                _show(proposal)
            command = _command(args, "add", args.source, proposal.confirmation)
            code = _confirmed(args, proposal, command)
            return code if code is not None else _accept(args, proposal, "added")
    except _FAILURES as exc:
        return _refused(args, handle, "add", exc)


def cmd_confirm(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        with _work() as work:
            proposal = cs.propose_change(
                config_dir, Path(args.repo_root), args.handle, work, action="confirm",
                ref=args.ref, key_file=args.key, token_env=args.token_env,
            )  # fmt: skip
            if proposal.unchanged:
                if args.json:
                    print(json.dumps(_describe(proposal, "unchanged")))
                else:
                    print(f"Catalog {args.handle} unchanged; nothing to confirm.")
                return 0
            if not args.json:
                _show(proposal)
            if proposal.reasons:
                command = _command(args, "confirm", args.handle, proposal.confirmation)
                code = _confirmed(args, proposal, command)
                if code is not None:
                    return code
            return _accept(args, proposal, "updated")
    except _FAILURES as exc:
        return _refused(args, args.handle, "confirm", exc)


def _refresh_one(args: argparse.Namespace, handle: str) -> tuple[int, dict]:
    config_dir = Path(args.config_dir)
    try:
        with _work() as work:
            proposal = cs.propose_change(
                config_dir, Path(args.repo_root), handle, work, action="refresh"
            )
            if proposal.unchanged:
                if not args.json:
                    print(f"{handle}: unchanged.")
                return 0, _describe(proposal, "unchanged")
            if proposal.reasons:
                command = f"papaia-ctl catalog confirm {handle}"
                if not args.json:
                    _show(proposal)
                    print(
                        f"{handle}: nothing was changed; {', '.join(proposal.reasons)} need(s) "
                        f"a confirmation:\n  {command}",
                        file=sys.stderr,
                    )
                document = _describe(proposal, "confirmation_required")
                return cs.EXIT_CONFIRMATION_REQUIRED, {**document, "command": command}
            with nl.lock(config_dir):
                warnings = cs.apply(config_dir, Path(args.repo_root), proposal)
            if not args.json:
                for line in [*proposal.changes, *(f"WARNING: {w}" for w in warnings)]:
                    print(f"{handle}: {line}")
                print(f"{handle}: updated.")
            document = _describe(proposal, "updated")
            document["warnings"] += warnings
            return 0, document
    except _FAILURES as exc:
        cs.record_refusal(config_dir, handle, "refresh")
        if not args.json:
            print(f"ERROR: {handle}: {exc}. Nothing was changed.", file=sys.stderr)
        return 1, {"catalog": handle, "status": "refused", "error": str(exc)}


def cmd_refresh(args: argparse.Namespace) -> int:
    try:
        wanted = [args.handle] if args.handle else cs.handles(Path(args.config_dir))
    except _FAILURES as exc:
        return _refused(args, None, "refresh", exc)
    results = [_refresh_one(args, handle) for handle in wanted]
    if args.json:
        print(json.dumps({"catalogs": [document for _, document in results]}))
    elif not wanted:
        print("No catalog is attached.")
    codes = {code for code, _ in results}
    return 1 if 1 in codes else max(codes, default=0)


def cmd_detach(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        with nl.lock(config_dir):
            detached = cs.detach(config_dir, args.handle)
    except _FAILURES as exc:
        return _refused(args, args.handle, "detach", exc)
    print(f"Catalog {args.handle} detached.")
    if detached.held:
        print(f"Held for its publisher: {', '.join(detached.held)}.")
    if detached.copies.is_dir():
        print(f"Its copies stay in {detached.copies}; remove them by hand once no data is left.")
    return 0


def _row(config_dir: Path, handle: str) -> dict:
    try:
        state = cs.load(config_dir, handle)
        if state is None:
            return {"catalog": handle, "error": "no state"}
        # What was accepted, not checked again: a newer platform register may hold one of
        # its names by now, and the catalog is still listed and can be detached.
        names = state.names or {}
        return {
            "catalog": handle,
            "identity": state.identity,
            "source": state.source,
            "local": state.local,
            "platform": state.platform,
            "ref": state.ref,
            "key": state.fingerprint,
            "content": state.content,
            "path": str(cs.content_root(config_dir, handle, state.content)),
            "publisher": names.get("publisher"),
            "serial": state.serial,
            "namespaces": sorted(state.namespaces),
            "installed": sorted(cs.installed_from(config_dir, handle, state.identity)),
        }
    except _FAILURES as exc:
        return {"catalog": handle, "error": str(exc)}


def cmd_list(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    try:
        rows = [_row(config_dir, handle) for handle in cs.handles(config_dir)]
    except _FAILURES as exc:
        return _refused(args, None, "list", exc)
    if args.json:
        print(json.dumps({"catalogs": rows}))
    elif not rows:
        print("No catalog is attached.")
    else:
        for row in rows:
            if "error" in row:
                print(f"{row['catalog']}: ERROR: {row['error']}")
                continue
            print(
                f"{row['catalog']}: {row['source']}\n"
                f"  content {row['content']}, key {row['key'] or 'none'}\n"
                f"  namespaces {', '.join(row['namespaces']) or 'none'}; installed "
                f"{', '.join(row['installed']) or 'none'}"
            )
    return 1 if any("error" in row for row in rows) else 0

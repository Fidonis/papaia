"""Subcommands of the key service of the connection registry (lib/connect_keys.py,
docs/connect-keys.md): init, unseal, status, bootstrap, renew, notice, trust."""

from __future__ import annotations

import argparse
import io
import sys
from pathlib import Path

from . import connect_keys, images


def _context(args: argparse.Namespace) -> connect_keys.Context:
    return connect_keys.context(Path(args.config_dir), Path(args.repo_root))


def cmd_connect_keys_init(args: argparse.Namespace) -> int:
    try:
        connect_keys.init(
            _context(args), shares=args.shares, threshold=args.threshold,
            interactive=sys.stdout.isatty() and sys.stdin.isatty(),
        )
    except (connect_keys.KeyServiceError, images.ImageError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0


def cmd_connect_keys_unseal(args: argparse.Namespace) -> int:
    if not sys.stdin.isatty():
        print("ERROR: unseal reads the key shares from the terminal, without echo; "
              "run it in a terminal.", file=sys.stderr)  # fmt: skip
        return 3
    try:
        found = connect_keys.unseal(_context(args))
    except (connect_keys.KeyServiceError, images.ImageError, OSError, EOFError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0 if found.state == connect_keys.STATE_UNSEALED else 1


def cmd_connect_keys_status(args: argparse.Namespace) -> int:
    found = connect_keys.probe(Path(args.config_dir), Path(args.repo_root))
    print(found.line)
    # Exit 0 when it serves the registry, 1 when it is sealed or not ready, 2 when it is
    # not there or does not answer.
    if found.state == connect_keys.STATE_UNSEALED:
        return 0
    if found.state in (connect_keys.STATE_SEALED, connect_keys.STATE_UNINITIALISED):
        return 1
    return 0 if found.state == connect_keys.STATE_OFF else 2


def cmd_connect_keys_prepare(args: argparse.Namespace) -> int:
    """Before `up`: a placeholder for the registry's token file where there is none."""
    try:
        if connect_keys.prepare(Path(args.config_dir), Path(args.repo_root)):
            print("  connect-keys: the registry's token file holds a placeholder until "
                  "'papaia-ctl connect-keys bootstrap'.", flush=True)  # fmt: skip
    except (connect_keys.KeyServiceError, OSError) as exc:
        print(f"WARNING: the registry's token file was not prepared: {exc}", file=sys.stderr)
    return 0


def cmd_connect_keys_notice(args: argparse.Namespace) -> int:
    """After `start`: one line when the key service is on and not serving, and the renewal of
    the tokens that are due while it is (the pinned registry does not renew its own)."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    found = connect_keys.probe(config_dir, repo_root)
    if found.state not in (connect_keys.STATE_OFF, connect_keys.STATE_UNSEALED):
        print(f"WARNING: {found.line}", file=sys.stderr)
    elif found.state == connect_keys.STATE_UNSEALED and connect_keys.read_state(
        config_dir
    ).get("bootstrapped"):
        try:
            connect_keys.renew(connect_keys.context(config_dir, repo_root), out=io.StringIO())
        except (connect_keys.KeyServiceError, images.ImageError, OSError) as exc:
            print(f"WARNING: the key service's tokens were not renewed: {exc}", file=sys.stderr)
    return 0


def cmd_connect_keys_bootstrap(args: argparse.Namespace) -> int:
    if not sys.stdin.isatty():
        print("ERROR: bootstrap asks for a token, and for key shares when it has none, "
              "without echo; run it in a terminal.", file=sys.stderr)  # fmt: skip
        return 3
    try:
        connect_keys.bootstrap(
            _context(args), token_only=args.token_only, keep_root=args.keep_root,
            rotate_recovery=args.rotate_recovery,
        )
    except (connect_keys.KeyServiceError, images.ImageError, OSError, EOFError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0


def cmd_connect_keys_renew(args: argparse.Namespace) -> int:
    try:
        connect_keys.renew(_context(args), force=args.force)
    except (connect_keys.KeyServiceError, images.ImageError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    return 0


def add_parsers(sub) -> None:
    p = sub.add_parser("connect-keys-init")
    p.add_argument("--shares", type=int, default=connect_keys.DEFAULT_SHARES)
    p.add_argument("--threshold", type=int, default=connect_keys.DEFAULT_THRESHOLD)
    p.set_defaults(func=cmd_connect_keys_init)

    p = sub.add_parser("connect-keys-unseal")
    p.set_defaults(func=cmd_connect_keys_unseal)

    p = sub.add_parser("connect-keys-status")
    p.set_defaults(func=cmd_connect_keys_status)

    p = sub.add_parser("connect-keys-prepare")
    p.set_defaults(func=cmd_connect_keys_prepare)

    p = sub.add_parser("connect-keys-notice")
    p.set_defaults(func=cmd_connect_keys_notice)

    p = sub.add_parser("connect-keys-bootstrap")
    p.add_argument("--token-only", action="store_true")
    p.add_argument("--keep-root", action="store_true")
    p.add_argument("--rotate-recovery", action="store_true")
    p.set_defaults(func=cmd_connect_keys_bootstrap)

    p = sub.add_parser("connect-keys-renew")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_connect_keys_renew)

"""`papaia-ctl overlay`: how far the overlay and the operator's Compose overrides are from
the standard (`drift`, read-only), and putting such a file aside (`archive`, ADR 0039,
lib/overlay_drift.py, lib/overlay_archive.py). `overlay-baseline` is the internal verb
`setup` and a completed upgrade call to move the baseline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import images, overlay_archive, overlay_drift


def cmd_overlay_drift(args: argparse.Namespace) -> int:
    """Print the report, as text or (`--json`) as `papaia.overlay-drift/1`. Exit 0 whenever a
    report was printed: the check reports and changes nothing; exit 2 when it cannot be
    computed (a baseline that does not read)."""
    try:
        report = overlay_drift.build(Path(args.config_dir), Path(args.repo_root))
    except overlay_drift.DriftError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_json(), indent=2, sort_keys=True))
    else:
        print("\n".join(report.lines()))
    return 0


def cmd_overlay_baseline(args: argparse.Namespace) -> int:
    """Write `changes/drift-baseline.json` against the release at --repo-root: the standard
    the files are compared with from now on. Exit 3 when it cannot be written."""
    try:
        path = overlay_drift.write_baseline(Path(args.config_dir), Path(args.repo_root))
    except (overlay_drift.DriftError, OSError, ValueError) as exc:
        print(f"ERROR: the drift baseline was not written: {exc}", file=sys.stderr)
        return 3
    print(f"Drift baseline written: {path}")
    return 0


def _confirmed(args: argparse.Namespace, question: str) -> bool:
    """A yes on a terminal, or -y: without either nothing is archived."""
    if args.yes:
        return True
    if not sys.stdin.isatty():
        print("ERROR: nothing is archived without a yes: run it on a terminal or add -y",
              file=sys.stderr)
        return False
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def cmd_overlay_archive(args: argparse.Namespace) -> int:
    """Move the named overlay or override file to `overlay-archive/<timestamp>/`, or with
    --redundant-only write it without the keys that do nothing. Never deletes. Exit 0 done
    or nothing to do, 2 refused or not confirmed."""
    config_dir = Path(args.config_dir)
    try:
        rel = overlay_archive.relative(config_dir, args.file)
        report = overlay_drift.build(config_dir, Path(args.repo_root))
        drift = next((f for f in report.files if f.file == rel), None)
        if drift is None:
            if rel in report.generated_unmarked or (config_dir / rel).is_file():
                raise overlay_archive.ArchiveError(
                    f"{rel}: not a file of the operator that 'papaia-ctl overlay drift' "
                    "lists (generated files are written again by every render)")
            raise overlay_archive.ArchiveError(f"{rel}: no such file")
        paths = None
        if args.redundant_only:
            if drift.error:
                raise overlay_archive.ArchiveError(
                    f"{rel}: its units cannot be told apart ({drift.error})")
            paths = [u.path for u in drift.units if u.cls == overlay_drift.REDUNDANT]
            if not paths:
                print(f"{rel}: no redundant key; nothing to archive.")
                return 0
        digest = overlay_archive.digest_of(config_dir, rel)
        if paths is None:
            question = (f"Move {rel} to {overlay_archive.ARCHIVE_DIR}/? The installation "
                        "stops using it at the next render and start.")
        else:
            question = (f"Take {len(paths)} redundant key(s) out of {rel}? The original is "
                        f"kept in {overlay_archive.ARCHIVE_DIR}/ and its comments stay there.")
        if not _confirmed(args, question):
            print("Nothing has been archived.", file=sys.stderr)
            return 2
        result = overlay_archive.archive_file(
            config_dir, rel, paths=paths, expect_digest=digest,
            correlation=images.correlation_id(args.correlation_id))
    except (overlay_archive.ArchiveError, overlay_drift.DriftError, images.ImageError,
            OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if result.moved:
        print(f"{rel} moved to {result.archive}.")
    else:
        print(f"{rel} written without {result.units} redundant key(s); the original is in "
              f"{result.archive}.")
    if result.audit_error:
        print(f"WARNING: the audit row could not be written ({result.audit_error}); the file "
              "is archived all the same.", file=sys.stderr)
    print("Apply it with 'papaia-ctl setup' or 'papaia-ctl start'; the services that read it "
          "are recreated then.")
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    p_drift = sub.add_parser("overlay-drift")
    p_drift.add_argument("--json", action="store_true")
    p_drift.set_defaults(func=cmd_overlay_drift)

    p_base = sub.add_parser("overlay-baseline")
    p_base.set_defaults(func=cmd_overlay_baseline)

    p_arch = sub.add_parser("overlay-archive")
    p_arch.add_argument("file")
    p_arch.add_argument("--redundant-only", action="store_true")
    p_arch.add_argument("-y", "--yes", action="store_true")
    p_arch.add_argument("--correlation-id", default=None)
    p_arch.set_defaults(func=cmd_overlay_archive)

"""`papaia-ctl overlay drift`: how far the overlay and the operator's Compose overrides
are from the standard (lib/overlay_drift.py, ADR 0039). Read-only."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import overlay_drift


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


def add_parsers(sub: argparse._SubParsersAction) -> None:
    p_drift = sub.add_parser("overlay-drift")
    p_drift.add_argument("--json", action="store_true")
    p_drift.set_defaults(func=cmd_overlay_drift)

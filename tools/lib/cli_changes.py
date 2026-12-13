"""The change manifests at an upgrade (ADR 0039, lib/change_manifest.py): the internal verbs
`change-walk` (stage 0: collect, list or ask, hand the decisions to a pending file),
`change-record` (after R0: record and apply them) and `change-verify` (`upgrade
--verify-changes`: the verify of every open required action)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import change_manifest as cm
from . import deployment, images, upgrade_stages


def _active(config_dir: Path) -> set[str]:
    deployed = deployment.load(config_dir) or {}
    return {str(a["name"]) for a in deployment.active_addons(deployed) if a.get("name")}


def _ask(entry: cm.Entry) -> str | None:
    for line in cm.describe(entry):
        print(line)
    hint = "yes/no, default no" if entry.kind == cm.OPTIONAL else "ack"
    try:
        return input(f"    Answer ({hint}): ")
    except EOFError:
        return None


def _say(text: str) -> None:
    print(text, file=sys.stderr)


def cmd_change_walk(args: argparse.Namespace) -> int:
    """Stage 0 of `upgrade`: the entries of the change manifests between the installed and
    the target version of the core and of every add-on moved with --addon-path. A dry run
    lists them (and checks an answer file against them); otherwise every answer is given
    here, before R0, and handed to --out for `change-record`. Exit 2 when an answer is
    missing or invalid, or a manifest does not hold: nothing has been changed then."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    installed_root = Path(args.installed_root) if args.installed_root else repo_root
    try:
        paths = upgrade_stages.parse_addon_paths(args.addon_path or [], _active(config_dir))
        sources, known = cm.build_sources(config_dir, repo_root, installed_root,
                                          args.from_version, args.to_version, paths)
        ctx = cm.installation_context(config_dir, args.topology)
        entries = cm.collect(sources, ctx, cm.load_record(config_dir))
        provided = cm.load_answers(Path(args.answers), known) if args.answers else None
    except (cm.ManifestError, upgrade_stages.StageError, ValueError) as exc:
        print(f"ERROR: change manifests: {exc}", file=sys.stderr)
        return 2
    targets = {s.component: s.target for s in sources}
    if not entries:
        print("Change manifests: nothing between the installed and the target version.")
        if args.out and not args.dry_run:
            cm.write_pending(Path(args.out), [], targets)
        return 0
    print(f"Change manifests: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'} "
          "between the installed and the target version:")
    if args.dry_run:
        for entry in entries:
            for line in cm.describe(entry):
                print(line)
        try:
            # The answer file as the run would read it: -y and defaults, no terminal.
            cm.walk(entries, ctx, provided, interactive=False, assume_yes=args.yes,
                    ask=lambda _e: None, say=_say)
        except cm.ManifestError as exc:
            print(f"The run would stop here: {exc}", file=sys.stderr)
            return 2
        print("A dry run asks nothing and records nothing.")
        return 0
    interactive = bool(args.interactive) and not args.yes and sys.stdin.isatty()
    if not interactive:
        for entry in entries:
            for line in cm.describe(entry):
                print(line)
    try:
        decisions = cm.walk(entries, ctx, provided, interactive=interactive,
                            assume_yes=args.yes, ask=_ask, say=_say)
    except cm.ManifestError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("Nothing has been changed. Answer with --answers=FILE (format "
              f"{cm.ANSWERS_FORMAT}, keys <component>/<entry id>) or on a terminal; -y "
              "acknowledges info and known gaps.", file=sys.stderr)
        return 2
    print("Answers (recorded once restore point R0 is taken):")
    for decision in decisions:
        print(f"    {decision.entry.key}: {decision.answer}")
    open_actions = [d.entry for d in decisions if d.answer == cm.OPEN]
    if open_actions:
        print("Required actions to do after the upgrade (then 'papaia-ctl upgrade "
              "--verify-changes'):")
        for entry in open_actions:
            for line in cm.describe(entry):
                print(line)
    if args.out:
        cm.write_pending(Path(args.out), decisions, targets)
    return 0


def cmd_change_record(args: argparse.Namespace) -> int:
    """After R0: apply every yes and record the decisions of stage 0 in
    `changes/answers.json`, one audit row each."""
    config_dir = Path(args.config_dir)
    try:
        correlation = images.correlation_id(args.correlation_id)
        pending = cm.read_pending(Path(args.pending_file))
        open_keys = cm.record(config_dir, pending, upgrade_id=args.upgrade_id,
                              correlation=correlation)
    except (cm.ManifestError, images.ImageError, OSError) as exc:
        print(f"ERROR: change manifests: {exc}", file=sys.stderr)
        return 2
    count = len(pending["decisions"])
    if count:
        print(f"Change manifests: {count} answer(s) recorded in {cm.RECORD_PATH}.")
    if open_keys:
        print(f"Open required action(s): {', '.join(open_keys)}; 'papaia-ctl doctor "
              "upgrade_changes' fails until 'papaia-ctl upgrade --verify-changes' passes.")
    return 0


def cmd_change_verify(args: argparse.Namespace) -> int:
    """`upgrade --verify-changes`: run the verify of every open required action (no shell,
    with its timeout; only the result is kept) and record the ones that pass as done.
    Exit 0 when none is open afterwards, 1 otherwise."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    try:
        correlation = images.correlation_id(args.correlation_id)
        entries = cm.installed_entries(config_dir, repo_root)
        results = cm.verify_open(config_dir, entries, repo_root / "tools" / "papaia-ctl",
                                 correlation=correlation)
    except (cm.ManifestError, images.ImageError, OSError) as exc:
        print(f"ERROR: change manifests: {exc}", file=sys.stderr)
        return 2
    if not results:
        print("No required action of an upgrade is open.")
        return 0
    for key, result in results:
        text = {"passed": "done", "failed": "verify failed", "error": "verify failed",
                "unknown": "its manifest is not found"}[result]
        print(f"    {key}: {text}")
    left = [key for key, result in results if result != "passed"]
    if left:
        print(f"{len(left)} required action(s) still open.", file=sys.stderr)
        return 1
    print("Every required action is done.")
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    p_walk = sub.add_parser("change-walk")
    p_walk.add_argument("--from", dest="from_version", required=True)
    p_walk.add_argument("--to", dest="to_version", required=True)
    p_walk.add_argument("--out", default=None)
    p_walk.add_argument("--answers", default=None)
    p_walk.add_argument("--dry-run", action="store_true")
    p_walk.add_argument("--yes", action="store_true")
    p_walk.add_argument("--interactive", action="store_true")
    p_walk.add_argument("--topology", choices=("single", "distributed"), default=None)
    # The installed checkout, which relative add-on paths of deployment.yaml refer to.
    p_walk.add_argument("--installed-root", default=None)
    p_walk.add_argument("--addon-path", action="append", default=None)
    p_walk.set_defaults(func=cmd_change_walk)

    p_record = sub.add_parser("change-record")
    p_record.add_argument("--pending-file", required=True)
    p_record.add_argument("--upgrade-id", default=None)
    p_record.add_argument("--correlation-id", default=None)
    p_record.set_defaults(func=cmd_change_record)

    p_verify = sub.add_parser("change-verify")
    p_verify.add_argument("--correlation-id", default=None)
    p_verify.set_defaults(func=cmd_change_verify)

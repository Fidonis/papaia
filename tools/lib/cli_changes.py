"""The change manifests at an upgrade (ADR 0039, lib/change_manifest.py): the internal verbs
`change-walk` (stage 0: collect, list or ask, hand the decisions to a pending file),
`change-record` (after R0: record and apply them) and `change-verify` (`upgrade
--verify-changes`: the verify of every open required action)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import change_manifest as cm
from . import deployment, images, overlay_drift, overlay_upgrade, upgrade_stages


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


def _ask_archive(count: int, files: int) -> bool:
    print(f"    {count} redundant key(s) in {files} file(s) do nothing: the standard has the "
          "same values.")
    try:
        reply = input("    Archive them (the original is kept in overlay-archive/)? [y/N] ")
    except EOFError:
        return False
    return reply.strip().lower() in ("y", "yes")


def _ask_acks(entries: list[cm.Entry]) -> bool:
    for entry in entries:
        for line in cm.describe(entry):
            print(line)
    try:
        reply = input(f"    Acknowledge these {len(entries)} unit(s), 'ack' for all: ")
    except EOFError:
        return False
    return reply.strip().lower() == cm.ACK


def cmd_change_walk(args: argparse.Namespace) -> int:
    """Stage 0 of `upgrade`: the entries of the change manifests between the installed and
    the target version of the core and of every add-on moved with --addon-path, and the
    drift of the operator's overlay and override files from the target's standard (ADR 0039,
    lib/overlay_upgrade.py). A dry run lists them (and checks an answer file against them);
    otherwise every answer is given here, before R0, and handed to --out for
    `change-record`. Exit 2 when an answer is missing or invalid, or a manifest does not
    hold: nothing has been changed then."""
    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    installed_root = Path(args.installed_root) if args.installed_root else repo_root
    try:
        if args.json and not args.dry_run:
            raise ValueError("--json lists the entries of a dry run only")
        paths = upgrade_stages.parse_addon_paths(args.addon_path or [], _active(config_dir))
        sources, known = cm.build_sources(config_dir, repo_root, installed_root,
                                          args.from_version, args.to_version, paths)
        ctx = cm.installation_context(config_dir, args.topology)
        entries = cm.collect(sources, ctx, cm.load_record(config_dir))
        drift = overlay_upgrade.plan(config_dir, repo_root, args.to_version,
                                     installed_root=installed_root, addon_paths=paths)
        provided = cm.load_answers(Path(args.answers), known | drift.keys) \
            if args.answers else None
        archive = overlay_upgrade.archive_answer(provided)
    except (cm.ManifestError, upgrade_stages.StageError, overlay_drift.DriftError,
            ValueError) as exc:
        print(f"ERROR: change manifests: {exc}", file=sys.stderr)
        return 2
    targets = {s.component: s.target for s in sources}
    walked = entries + drift.entries
    if args.json:
        stop = None
        try:
            cm.walk(walked, ctx, provided, interactive=False, assume_yes=args.yes,
                    ask=lambda _e: None, say=lambda _t: None)
        except cm.ManifestError as exc:
            stop = str(exc)
        # The listing keeps its format: the drift is in the text of a dry run, not here.
        print(json.dumps(cm.listing(entries, targets, stop), indent=2, sort_keys=True))
        if stop:
            print(f"The run would stop here: {stop}", file=sys.stderr)
            return 2
        return 0
    if not walked and not drift.lines():
        print("Change manifests: nothing between the installed and the target version.")
        if args.out and not args.dry_run:
            cm.write_pending(Path(args.out), [], targets)
        return 0
    if entries:
        print(f"Change manifests: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'} "
              "between the installed and the target version:")
    else:
        print("Change manifests: nothing between the installed and the target version.")
    for line in drift.lines():
        print(line)
    if drift.entries:
        print(f"Drift: {len(drift.entries)} unit(s) need an acknowledgment "
              "(key drift/<file>#<path>):")
    if args.dry_run:
        for entry in walked:
            for line in cm.describe(entry):
                print(line)
        try:
            # The answer file as the run would read it: -y and defaults, no terminal.
            cm.walk(walked, ctx, provided, interactive=False, assume_yes=args.yes,
                    ask=lambda _e: None, say=_say)
        except cm.ManifestError as exc:
            print(f"The run would stop here: {exc}", file=sys.stderr)
            return 2
        print("A dry run asks nothing and records nothing.")
        return 0
    interactive = bool(args.interactive) and not args.yes and sys.stdin.isatty()
    if not interactive:
        for entry in walked:
            for line in cm.describe(entry):
                print(line)
    answers = dict(provided or {})
    if interactive and drift.entries:
        # Asked once for the whole group: an installation with many overrides would
        # otherwise answer a question per key. A key the answer file gave is left as it is.
        open_units = [e for e in drift.entries if e.key not in answers]
        if open_units and _ask_acks(open_units):
            answers.update({e.key: cm.ACK for e in open_units})
    try:
        decisions = cm.walk(walked, ctx, answers, interactive=interactive,
                            assume_yes=args.yes, ask=_ask, say=_say)
    except cm.ManifestError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("Nothing has been changed. Answer with --answers=FILE (format "
              f"{cm.ANSWERS_FORMAT}, keys <component>/<entry id>) or on a terminal; -y "
              "acknowledges info, known gaps and drift.", file=sys.stderr)
        return 2
    if archive is None:
        archive = overlay_upgrade.ARCHIVE_NO
        if interactive and drift.redundant_count and _ask_archive(
                drift.redundant_count, len(drift.redundant)):
            archive = overlay_upgrade.ARCHIVE_REDUNDANT
    manifest_decisions = [d for d in decisions if d.entry.component != overlay_upgrade.DRIFT]
    print("Answers (recorded once restore point R0 is taken):")
    for decision in decisions:
        print(f"    {decision.entry.key}: {decision.answer}")
    if archive == overlay_upgrade.ARCHIVE_REDUNDANT and drift.redundant_count:
        print(f"    {overlay_upgrade.ARCHIVE_KEY}: {archive} "
              f"({drift.redundant_count} key(s) in {len(drift.redundant)} file(s))")
    open_actions = [d.entry for d in manifest_decisions if d.answer == cm.OPEN]
    if open_actions:
        print("Required actions: the upgrade waits for them once the stage with their new "
              "code is over (then 'papaia-ctl upgrade --resume'):")
        for entry in open_actions:
            for line in cm.describe(entry):
                print(line)
    if args.out:
        cm.write_pending(Path(args.out), manifest_decisions, targets,
                         drift=overlay_upgrade.pending(drift, decisions, archive))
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
        notes = overlay_upgrade.apply(config_dir, pending.get("drift"),
                                      upgrade_id=args.upgrade_id, correlation=correlation)
    except (cm.ManifestError, images.ImageError, OSError) as exc:
        print(f"ERROR: change manifests: {exc}", file=sys.stderr)
        return 2
    for note in notes:
        print(f"Overlay drift: {note}")
    count = len(pending["decisions"])
    if count:
        print(f"Change manifests: {count} answer(s) recorded in {cm.RECORD_PATH}.")
    if open_keys:
        print(f"Open required action(s): {', '.join(open_keys)}; 'papaia-ctl doctor "
              "upgrade_changes' fails until 'papaia-ctl upgrade --verify-changes' passes.")
    return 0


NOT_APPLICABLE = 10


def _show(entries: dict[str, cm.Entry], keys: list[str]) -> None:
    for key in keys:
        entry = entries.get(key)
        if entry is None:
            print(f"[{key}] required action: its manifest is not found")
            continue
        for line in cm.describe(entry):
            print(line)


def cmd_change_verify(args: argparse.Namespace) -> int:
    """The required actions of the change manifests (no shell, each verify with its
    timeout; only the result is kept), recorded `done` once they pass.

    - default (`upgrade --verify-changes`): every automatic and open action; exit 0 when
      none is open afterwards, 1 otherwise.
    - `--before-stage=STAGE` (before every module stage and `finish`): the actions of the
      components whose stage is over, automatic ones against the migrations ledger and
      the open ones the write lock waits for; exit 1 shows their steps and keeps the run
      awaiting_action under the lock, so `upgrade --resume` continues with STAGE.
    - `--after-finish`: shows the steps of the open `after_lock` actions; exit 0.
    - `--if-finished` (`upgrade --resume`): exit 10 while a run is unfinished or nothing
      is open, so the resume goes on as before; otherwise as the default."""
    from . import migrations

    config_dir, repo_root = Path(args.config_dir), Path(args.repo_root)
    before = args.before_stage
    try:
        if before is not None and before not in upgrade_stages.STAGES[3:]:
            raise ValueError(f"--before-stage: no module stage or finish: {before}")
        correlation = images.correlation_id(args.correlation_id)
        entries = cm.installed_entries(config_dir, repo_root)
        if args.if_finished:
            state = upgrade_stages.load_state(config_dir)
            unfinished = state is not None and state["finished"] is None \
                and state["abandoned"] is None
            if unfinished or not cm.open_actions(config_dir):
                return NOT_APPLICABLE
        if args.after_finish:
            keys = [k for k in cm.open_actions(config_dir) if k not in cm.blocking(
                config_dir, entries)]
            if keys:
                print("The write lock is off. These required actions write through a module "
                      "and are done now; then run 'papaia-ctl upgrade --resume':")
                _show(entries, keys)
            return 0
        applied = migrations.applied_ids(migrations.load_state(config_dir))
        results = cm.settle(config_dir, entries, repo_root / "tools" / "papaia-ctl",
                            correlation=correlation, applied=applied,
                            after_lock=before is None, before_stage=before)
        left = cm.blocking(config_dir, entries, before) if before is not None \
            else cm.open_actions(config_dir)
    except (cm.ManifestError, images.ImageError, upgrade_stages.StageError, ValueError,
            OSError) as exc:
        print(f"ERROR: change manifests: {exc}", file=sys.stderr)
        return 2
    for key, result in results:
        text = {"passed": "done", "failed": "verify failed", "error": "verify failed",
                "unknown": "its manifest is not found"}[result]
        print(f"    {key}: {text}")
    if left:
        print(f"{len(left)} required action(s) open (awaiting_action):", file=sys.stderr)
        _show(entries, left)
        return 1
    if results:
        print("Every required action is done.")
    elif before is None:
        print("No required action of an upgrade is open.")
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    p_walk = sub.add_parser("change-walk")
    p_walk.add_argument("--from", dest="from_version", required=True)
    p_walk.add_argument("--to", dest="to_version", required=True)
    p_walk.add_argument("--out", default=None)
    p_walk.add_argument("--answers", default=None)
    p_walk.add_argument("--dry-run", action="store_true")
    p_walk.add_argument("--json", action="store_true")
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
    mode = p_verify.add_mutually_exclusive_group()
    mode.add_argument("--before-stage", default=None, metavar="STAGE")
    mode.add_argument("--after-finish", action="store_true")
    mode.add_argument("--if-finished", action="store_true")
    p_verify.set_defaults(func=cmd_change_verify)

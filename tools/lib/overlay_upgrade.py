"""The drift check at an upgrade (ADR 0039, section 3; lib/overlay_drift.py).

Stage 0 compares the operator's overlay and override files with the standard of the target
release and adds to the walk through the change manifests:

- one entry per `conflicting` or `orphaned` unit, kind `info`, key `drift/<file>#<path>`: the
  standard changed what the file overrides, or lost what it names. It needs an `ack`, as
  every info does (`-y` gives it). Nothing is changed by it.
- the offer to archive the `redundant` units, key `drift/archive`: `redundant` or `no`
  (default). Only a yes on a terminal or this answer archives; `-y` alone never does.

The decisions go to the pending file; once restore point R0 is taken `change-record` writes
one audit row per acknowledgment and archives what was said yes to (lib/overlay_archive.py).
The baseline moves to the target's standard when the upgrade completes, not here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import change_manifest as cm
from . import overlay_archive, overlay_drift

DRIFT = "drift"
ARCHIVE_KEY = "drift/archive"
ARCHIVE_REDUNDANT = "redundant"
ARCHIVE_NO = "no"
_BASELINE_HINT = (f"remove {overlay_drift.BASELINE_PATH.as_posix()} to go on without a "
                  "baseline: no unit is told conflicting or orphaned then")


@dataclass
class Plan:
    """The drift of the installation against the target's standard."""

    report: overlay_drift.Report
    target: str
    entries: list[cm.Entry] = field(default_factory=list)
    # file -> paths of its redundant units, and the sha256 of the file they were read from.
    redundant: dict[str, list[str]] = field(default_factory=dict)
    digests: dict[str, str] = field(default_factory=dict)

    @property
    def keys(self) -> set[str]:
        return {e.key for e in self.entries} | {ARCHIVE_KEY}

    @property
    def redundant_count(self) -> int:
        return sum(len(p) for p in self.redundant.values())

    def lines(self) -> list[str]:
        """What the dry run and the run print about the files, empty when there are none."""
        report = self.report
        if not (report.files or report.notes):
            return []
        out = [f"Overlay and override files compared with the standard of {self.target}:"]
        out.append("    " + report.summary()[0].upper() + report.summary()[1:] + ".")
        for drift in report.files:
            if drift.error:
                out.append(f"    {drift.file}: not compared: {drift.error}")
        if report.baseline is None and report.files:
            out.append("    There is no baseline yet, so no unit can be told conflicting or "
                       "orphaned; the baseline is written when this upgrade completes.")
        out.extend(f"    note: {note}" for note in report.notes)
        if self.redundant_count:
            out.append(f"    {self.redundant_count} redundant key(s) in "
                       f"{len(self.redundant)} file(s) do nothing. They are archived (the "
                       f"original is kept in {overlay_archive.ARCHIVE_DIR}/) only on a yes "
                       f"on a terminal or with '{ARCHIVE_KEY}: {ARCHIVE_REDUNDANT}' in the "
                       "answer file; -y never archives.")
        return out


def _entry(drift: overlay_drift.FileDrift, unit: overlay_drift.Unit, target: str) -> cm.Entry:
    shown = "the whole file" if unit.path == overlay_drift.WHOLE else unit.path
    if unit.cls == overlay_drift.CONFLICTING:
        title = f"{drift.file}: {shown} overrides a value that changed in {target}"
        explanation = (
            f"The file sets {shown}. The standard of {target} has another value there than "
            "at the last setup or upgrade, and the file still overrides it, so the "
            "installation keeps running the value of the file, not the one that was tested "
            "with the release. Acknowledging changes nothing: compare with 'papaia-ctl "
            "overlay drift' after the upgrade and keep or drop the override."
        )
    else:
        title = f"{drift.file}: {shown} is not in the standard of {target} any more"
        explanation = (
            f"The file names {shown}, which the standard had at the last setup or upgrade "
            f"and the standard of {target} has not any more (a key, a service or a render "
            "target was removed or renamed). The file keeps naming it: it does nothing, or "
            "Compose refuses the project. Acknowledging changes nothing: fix or remove it "
            "after the upgrade."
        )
    return cm.Entry(component=DRIFT, version=target, id=f"{drift.file}#{unit.path}",
                    kind=cm.INFO, title=title, explanation=explanation)


def plan(
    config_dir: Path, repo_root: Path, target: str, *, installed_root: Path | None = None,
    addon_paths: dict[str, Path] | None = None,
) -> Plan:
    """The drift against the standard of the release at `repo_root` (the target's tree in
    stage 0). Raises `overlay_drift.DriftError` for a baseline that does not read."""
    try:
        report = overlay_drift.build(config_dir, repo_root, addon_root=installed_root,
                                     addon_paths=addon_paths)
    except overlay_drift.DriftError as exc:
        raise overlay_drift.DriftError(f"{exc}; {_BASELINE_HINT}") from None
    result = Plan(report, target)
    for drift in report.files:
        if drift.error:
            continue
        redundant = []
        for unit in drift.units:
            if unit.cls in (overlay_drift.CONFLICTING, overlay_drift.ORPHANED):
                result.entries.append(_entry(drift, unit, target))
            elif unit.cls == overlay_drift.REDUNDANT:
                redundant.append(unit.path)
        if redundant:
            result.redundant[drift.file] = redundant
            result.digests[drift.file] = overlay_archive.digest_of(config_dir, drift.file)
    return result


def archive_answer(provided: dict[str, str] | None) -> str | None:
    """The answer file's `drift/archive`, validated; None when it does not give one."""
    value = (provided or {}).get(ARCHIVE_KEY)
    if value is None:
        return None
    if value not in (ARCHIVE_REDUNDANT, ARCHIVE_NO):
        raise cm.ManifestError(f"{ARCHIVE_KEY}: {value!r} is not one of "
                               f"{ARCHIVE_REDUNDANT}, {ARCHIVE_NO}")
    return value


def pending(plan_: Plan, decisions: list[cm.Decision], archive: str) -> dict[str, Any]:
    """The part of the pending file that is the drift's: the acknowledgments and, when
    archiving was said yes to, the units to archive with the file they were read from."""
    doc: dict[str, Any] = {
        "target": plan_.target,
        "acks": [d.entry.id for d in decisions if d.entry.component == DRIFT],
        "archive": ARCHIVE_NO,
        "files": {},
    }
    if archive == ARCHIVE_REDUNDANT and plan_.redundant:
        doc["archive"] = ARCHIVE_REDUNDANT
        doc["files"] = {
            rel: {"paths": paths, "sha256": plan_.digests[rel]}
            for rel, paths in sorted(plan_.redundant.items())
        }
    return doc


def apply(
    config_dir: Path, doc: dict[str, Any] | None, *, upgrade_id: str | None,
    correlation: str | None,
) -> list[str]:
    """Once R0 is taken: one audit row per acknowledgment, then the archive. A file that
    cannot be archived is skipped with a line of its own, never a reason to stop the upgrade."""
    from . import images

    if not doc:
        return []
    messages: list[str] = []
    target = str(doc.get("target") or "")
    for entry_id in doc.get("acks") or []:
        images.append_audit(config_dir, cm.audit_row(
            DRIFT, str(entry_id), cm.INFO, cm.ACK, upgrade_id=upgrade_id, version=target,
            verify=None, correlation=correlation))
    if doc.get("archive") != ARCHIVE_REDUNDANT:
        return messages
    for rel, item in sorted((doc.get("files") or {}).items()):
        try:
            result = overlay_archive.archive_file(
                config_dir, rel, paths=list(item["paths"]), expect_digest=item["sha256"],
                correlation=correlation, upgrade_id=upgrade_id)
        except (overlay_archive.ArchiveError, OSError, KeyError, TypeError) as exc:
            messages.append(f"{rel}: not archived: {exc}")
            continue
        what = "moved" if result.moved else f"{result.units} redundant key(s) taken out"
        note = ""
        if result.audit_error:
            note = f" (the audit row was not written: {result.audit_error})"
        messages.append(f"{rel}: {what}; the original is in {result.archive}{note}")
    return messages

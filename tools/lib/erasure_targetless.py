"""A restore on an installation that keeps no erasure journal at the backup target.

The journals lie at the target only while the `lifecycle` profile is on
(lib/erasure_journal.py). Without it a module keeps its deletions in a local copy, a volume
no backup holds. A plain `restore` leaves that volume alone; `restore --restart-clean`, and so
`rollback`, deletes it with the others, unless the add-on names it with the label
`de.fidonis.erasure.volume` (journal_volumes). All of them and `recover-snapshot` leave each
add-on's `erasure-replay` due, and a module that takes the journal at the target for the only
complete one refuses then: the add-on would never start again.

What can be missing then is only what was deleted in the module itself:
`papaia-ctl person erase` refuses without the journal folder.

What is decided here, when the add-on is about to start, so that a step an earlier core left
due is settled too:

* `find_target`: the profile is on (KEPT: everything as ever), or no journal of the module
  was ever at the target (NONE). `TargetRefused` when the target holds entries of the module,
  or nobody can tell: a target that is not reachable, a journal folder that was there once, a
  file that cannot be read. Going on would bring erased persons back.
* With NONE the action runs with `PAPAIA_ERASURE_TARGET=none` in its environment. A module
  that knows it applies its local copy and says so in its `erasure_replayed` row
  (`detail.source: local_copy`, `detail.local_copy: complete|behind|missing`). It announces
  this in its compose file: the label `de.fidonis.erasure.local-copy: "1"` on the service of
  the action. From such a module only exit 0 with the row counts (`judge`).
* A module without the label that fails is started without the step: that version cannot do
  better. One that succeeds has settled it itself.
* Whatever is not proven to be applied is kept in `state/erasure-not-applied.json`, which no
  restore replaces. `doctor state_epoch` warns until the operator confirms it with
  `papaia-ctl erasure-journal accept-loss`. After `recover-snapshot` that is always so: the
  local copy came back with the snapshot, as old as the data.

With a journal at the target (KEPT) the module applies that journal. When its row
`erasure_replayed` says `detail.journal_behind: true`, the journal ends before the state of
the module's data: entries are missing from it, so deletions may not be applied. The add-on
still starts; the case is kept like the others, with the reason TARGET_BEHIND, until it is
confirmed.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import common, erasure_journal

ENV = "PAPAIA_ERASURE_TARGET"
KEPT, NONE = "kept", "none"
LABEL = "de.fidonis.erasure.local-copy"
# On the service of the add-on's `erasure-replay` action: the key under `volumes:` of the
# volume that holds its own copy of its erasure journal. `restore --restart-clean` keeps it.
VOLUME_LABEL = "de.fidonis.erasure.volume"
# Written by lib/render_core.py (JOURNAL_TARGET_FILE) once the folder exists at a target.
TARGET_FILE = Path("security") / "erasure-journal-target"
MIRROR_VAR = "PAPAIA_ERASURE_MIRROR_DIR"
STATE_FILE = Path("state") / "erasure-not-applied.json"
FORMAT = "papaia.erasure-not-applied/1"
MAX_RECORDS = 20
# From here on the exit code of `docker compose run` is Docker's or a signal's: the action
# did not come to an end of its own, so it says nothing about what the module can do.
FIRST_FOREIGN_EXIT = 125

# Why deletions since the restore point are not proven to be applied again.
OMITTED, BEHIND, MISSING, SNAPSHOT = "omitted", "behind", "missing", "snapshot"
# The journal at the backup target was read and is incomplete (not the add-on's own copy).
TARGET_BEHIND = "target_behind"
REASONS = {
    OMITTED: "the add-on could not apply its deletions again without an erasure journal at the "
             "backup target",
    BEHIND: "the add-on's own copy of its erasure journal ends before the restore point",
    MISSING: "the add-on has no copy of its own of its erasure journal",
    SNAPSHOT: "the add-on's own copy of its erasure journal came back with the snapshot",
    TARGET_BEHIND: "the erasure journal at the backup target ends before the state of the "
                   "add-on's data, so entries are missing from it",
}

_MODULE_RE = re.compile(r"\A[a-z][a-z0-9-]{0,39}\Z")


class TargetRefused(Exception):
    """The journal of a module is, or may be, at a target that is not read now. `entries`:
    it is there, so the profile has to be on; otherwise nobody can tell."""

    def __init__(self, why: str, *, entries: bool = False) -> None:
        super().__init__(why)
        self.entries = entries


# ── the target ───────────────────────────────────────────────────────────────


def _profiles(env: dict[str, str]) -> set[str]:
    return {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",")}


def _bases(config_dir: Path, env: dict[str, str]) -> dict[Path, bool]:
    """The backup targets a journal can lie at: the one in use and the one recorded when the
    profile was on. True: the journal folder was there once."""
    path = config_dir / TARGET_FILE
    try:
        recorded = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        recorded = ""
    except (OSError, UnicodeDecodeError) as exc:
        raise TargetRefused(f"{path} cannot be read ({exc})") from None
    used = env.get("PAPAIA_BACKUP_DIR", "")
    found: dict[Path, bool] = {}
    if used and not common.is_placeholder(used):
        found[Path(used).expanduser()] = False
    if recorded:
        found[Path(recorded)] = True
    return found


def _folder(base: Path, was_there: bool) -> Path | None:
    """The journal folder at `base`, or None when there never was one."""
    folder = base / erasure_journal.JOURNAL_FOLDER
    try:
        os.scandir(base).close()
    except OSError:
        raise TargetRefused(f"the backup target {base} is not reachable") from None
    if not os.path.lexists(folder):
        if was_there:
            raise TargetRefused(f"the erasure journal {folder} was there and is gone")
        return None
    if folder.is_symlink() or not folder.is_dir():
        raise TargetRefused(f"{folder} is not a directory")
    try:
        os.scandir(folder).close()
    except OSError as exc:
        raise TargetRefused(f"{folder} cannot be read ({exc.strerror})") from None
    return folder


def _check_file(path: Path) -> None:
    """TargetRefused unless `path` is missing or an empty regular file."""
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise TargetRefused(f"{path} cannot be read ({exc.strerror})") from None
    if not stat.S_ISREG(found.st_mode) or found.st_size:
        raise TargetRefused(f"the erasure journal {path} holds entries", entries=True)


def find_target(config_dir: Path, module: str) -> str:
    """KEPT or NONE for the journal of `module`, see above."""
    config_dir = Path(config_dir)
    env = common.parse_env_file(config_dir / ".env")
    if "lifecycle" in _profiles(env):
        return KEPT
    if not _MODULE_RE.match(module):  # no other name can have a journal
        return NONE
    for base, was_there in _bases(config_dir, env).items():
        folder = _folder(base, was_there)
        if folder is None:
            continue
        _check_file(folder / f"{module}.jsonl")
        try:
            recorded = erasure_journal.recorded_entries(folder, module)
        except erasure_journal.ErasureJournalError as exc:
            raise TargetRefused(str(exc)) from None
        if recorded:
            raise TargetRefused(
                f"the epoch in {folder} counts {recorded} entries of '{module}'", entries=True)
    mirror = env.get(MIRROR_VAR, "")
    if mirror:
        if not Path(mirror).is_dir():
            raise TargetRefused(f"the erasure journal mirror {mirror} is not reachable")
        _check_file(Path(mirror) / f"{module}.jsonl")
    return NONE


def ever_kept(config_dir: Path) -> bool:
    """Whether this installation keeps, or may have kept, an erasure journal folder."""
    config_dir = Path(config_dir)
    env = common.parse_env_file(config_dir / ".env")
    if "lifecycle" in _profiles(env):
        return True
    try:
        bases = _bases(config_dir, env)
        return any(_folder(base, was_there) is not None for base, was_there in bases.items())
    except TargetRefused:
        return True


def refusal(config_dir: Path, module: str, why: TargetRefused) -> str:
    """Why the add-on stays down and what the operator does."""
    env_file = Path(config_dir) / ".env"
    if why.entries:
        return (
            f"add-on {module}: {why}, but the lifecycle profile is off, so nothing applies them. "
            "Starting without them would bring back what was deleted since the restore point: "
            f"add 'lifecycle' to COMPOSE_PROFILES in {env_file}, run 'papaia-ctl start', then "
            f"'papaia-ctl addon start {module}' (docs/lifecycle.md)"
        )
    return (
        f"add-on {module}: {why}, so nobody can tell whether an erasure journal there names "
        "deletions since the restore point. Make it readable, or set PAPAIA_BACKUP_DIR in "
        f"{env_file} to the target in use, then run 'papaia-ctl addon start {module}' "
        "(docs/lifecycle.md)"
    )


# ── the add-on's own copy ────────────────────────────────────────────────────


@dataclass(frozen=True)
class Volumes:
    """What `restore --restart-clean` does with the volumes of an add-on that names the copy
    of its erasure journal: `keep` and `drop` are (key under `volumes:`, volume name), the
    name empty where the compose file does not spell it out. `problem`: why the named volume
    cannot be told apart from the others; nothing of the add-on is deleted then."""

    keep: tuple[str, str] | None = None
    drop: tuple[tuple[str, str], ...] = ()
    problem: str | None = None


def service_labels(definition: object) -> dict:
    """The labels of a service, from either Compose spelling."""
    found = (definition or {}).get("labels") or {}
    if isinstance(found, list):
        found = dict(str(item).partition("=")[::2] for item in found)
    return found


def journal_volumes(addon_path: Path, service: str | None, project: str) -> Volumes | None:
    """None when `service`, that of the add-on's `erasure-replay` action, names no volume:
    every volume is deleted as ever. `service` None: the manifest does not say which service
    that is; the label then names the volume by itself, whichever service carries it."""
    try:
        doc = yaml.safe_load((addon_path / "docker-compose.yml").read_text(encoding="utf-8"))
        declared = doc.get("volumes") or {}
        carriers = (doc["services"].values() if service is None
                    else [doc["services"].get(service)])
        found = {str(labels[VOLUME_LABEL]) for labels in map(service_labels, carriers)
                 if VOLUME_LABEL in labels}
        if not found:
            return None
        if len(found) > 1:
            return Volumes(problem=f"its services name different volumes with {VOLUME_LABEL} "
                                   "and its papaia-app.yaml cannot be read")
        (named,) = found
        if named not in declared:
            where = f" of service {service}" if service else ""
            return Volumes(problem=f"the label {VOLUME_LABEL}{where} names "
                                   f"{named!r}, which is no key under volumes:")
        keep, drop = None, []
        for key, spec in declared.items():
            spec = spec or {}
            name = str(spec.get("name") or (key if spec.get("external") else f"{project}_{key}"))
            name = "" if "$" in name else name
            if key == named:
                keep = (str(key), name)
            elif not spec.get("external"):
                drop.append((str(key), name))
    except (OSError, ValueError, yaml.YAMLError, KeyError, TypeError, AttributeError):
        return Volumes(problem="its docker-compose.yml cannot be read")
    return Volumes(keep=keep, drop=tuple(drop))


# ── the answer of the module ─────────────────────────────────────────────────


def applies_local_copy(addon_path: Path, service: str) -> bool:
    """Whether the add-on's compose file says that `service` knows PAPAIA_ERASURE_TARGET."""
    try:
        doc = yaml.safe_load((addon_path / "docker-compose.yml").read_text(encoding="utf-8"))
        labels = doc["services"][service]["labels"]
    except (OSError, ValueError, yaml.YAMLError, KeyError, TypeError):
        return False
    if isinstance(labels, dict):
        return str(labels.get(LABEL)) == "1"
    return isinstance(labels, list) and f"{LABEL}=1" in labels


@dataclass(frozen=True)
class Verdict:
    """What a run without a target came to. `error`: the step stays due and the add-on down.
    `loss`: the step is settled, but deletions may be missing (REASONS)."""

    error: str | None = None
    loss: str | None = None


def judge(knows: bool, exit_code: int, detail: dict | None, trigger: str) -> Verdict:
    """`detail`: of the `erasure_replayed` row the module printed for this run, or None."""
    if exit_code != 0:
        if knows or exit_code >= FIRST_FOREIGN_EXIT:
            return Verdict(error="module_action_failed")
        return Verdict(loss=OMITTED)
    loss = None
    if knows:
        copy = detail.get("local_copy") if detail is not None \
            and detail.get("source") == "local_copy" else None
        if copy not in ("complete", BEHIND, MISSING):
            return Verdict(error="erasure_replay_unproven")
        loss = None if copy == "complete" else copy
    elif detail is not None and detail.get("journal_behind") is True:
        loss = BEHIND
    if loss is None and trigger == "recover-snapshot":
        loss = SNAPSHOT
    return Verdict(loss=loss)


# ── what is not proven ───────────────────────────────────────────────────────


def _valid(record: object) -> bool:
    return (
        isinstance(record, dict) and record.get("reason") in REASONS
        and all(isinstance(record.get(k), str) and record[k]
                for k in ("restore_point", "trigger", "correlation_id", "at"))
    )


def load(config_dir: Path) -> dict[str, list[dict]]:
    """{add-on: records}, oldest first. ValueError for a file that is not one of these."""
    path = Path(config_dir) / STATE_FILE
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path} cannot be read: {exc}") from None
    modules = doc.get("modules") if isinstance(doc, dict) and doc.get("format") == FORMAT else None
    if not isinstance(modules, dict) or not all(
        isinstance(records, list) and records and all(map(_valid, records))
        for records in modules.values()
    ):
        raise ValueError(f"{path} is not a file of the format {FORMAT}")
    return modules


def _save(config_dir: Path, modules: dict[str, list[dict]]) -> None:
    path = Path(config_dir) / STATE_FILE
    if not modules:
        path.unlink(missing_ok=True)
        return
    if not path.parent.is_dir():
        path.parent.mkdir(mode=0o755, parents=True)
    common.atomic_write_private(
        path, json.dumps({"format": FORMAT, "modules": modules}, sort_keys=True, indent=1) + "\n"
    )


def remember(config_dir: Path, module: str, *, reason: str, restore_point: str,
             trigger: str, correlation_id: str) -> None:
    """Keep one loss until it is confirmed. A damaged file is set aside, not lost."""
    try:
        modules = load(config_dir)
    except ValueError:
        path = Path(config_dir) / STATE_FILE
        os.replace(path, path.with_name(f"{path.name}.damaged"))
        modules = {}
    record = {"restore_point": restore_point, "trigger": trigger, "reason": reason,
              "correlation_id": correlation_id,
              "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    others = [r for r in modules.get(module, []) if r["restore_point"] != restore_point]
    modules[module] = [*others, record][-MAX_RECORDS:]
    _save(config_dir, modules)


def confirm(config_dir: Path, module: str) -> None:
    modules = load(config_dir)
    modules.pop(module, None)
    _save(config_dir, modules)


def of_run(config_dir: Path, correlation_id: str) -> dict[str, dict]:
    """{add-on: record} of what one restore left unproven."""
    return {name: r for name, records in load(config_dir).items()
            for r in records if r["correlation_id"] == correlation_id}


def describe(module: str, record: dict) -> str:
    if record["reason"] == TARGET_BEHIND:
        # Another case than a lost journal entry (accept-loss says which one it confirms)
        # and than an add-on's own copy that is behind: the journal at the target was read.
        return (f"{module}: deletions may not be applied: {REASONS[TARGET_BEHIND]}, and what "
                "they deleted may be back")
    since = "the returned snapshot" if record["trigger"] == "recover-snapshot" \
        else f"restore point {record['restore_point']}"
    return (f"{module}: what was deleted in it since {since} may be back, because "
            f"{REASONS[record['reason']]}")


def advice(module: str, reasons: Iterable[str] = ()) -> str:
    """What the operator does; `reasons` of the open records of the add-on."""
    what = "the deletions whose entries are missing from the journal" \
        if set(reasons) == {TARGET_BEHIND} else "these deletions"
    return (
        f"Repeat {what} in {module} (docs/lifecycle.md), then run "
        f"'papaia-ctl erasure-journal accept-loss --module={module} --confirm'. "
        "'papaia-ctl doctor' warns until then"
    )

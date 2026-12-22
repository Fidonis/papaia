"""`papaia-ctl overlay archive`: put an overlay or override file of the operator aside, or
write it without the units that do nothing (ADR 0039, section 3).

Nothing is deleted. The original goes to `$PAPAIA_CONFIG_DIR/overlay-archive/<timestamp>/<path>`
with the mode it had, in directories only the owner reads (a run as root hands them to the owner
of the configuration directory, as every other folder it makes there). A whole file is moved
there; with
only its redundant units the file is written again without them (its comments are not kept,
the archived original has them) and the original is copied. One row of the host's audit
journal says what was archived and where.

Two callers: the command, which names a file and asks for a yes, and the upgrade, which
archives the redundant units of the files it showed in stage 0 once the restore point is
taken (lib/overlay_upgrade.py). A file the operator changed in between is left alone.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import images, overlay_drift, render_core

ARCHIVE_DIR = "overlay-archive"
_AUDIT_OPERATION = "overlay.archive"
_AUDIT_EVENT = "overlay_archive"
_ROOTS = ("overlay", "overrides")


class ArchiveError(Exception):
    """The file cannot be archived (it is not an operator file, or it changed)."""


@dataclass
class Result:
    file: str
    archive: str  # where the original is, relative to the configuration directory
    moved: bool  # the whole file went; otherwise the file stays without `units` units
    units: int = 0
    # Why the audit row is missing, when the file is archived and the journal did not take it.
    audit_error: str | None = None


# ─── the file ────────────────────────────────────────────────────────────


def relative(config_dir: Path, name: str) -> str:
    """`name` as the report names a file: relative to the configuration directory, with
    forward slashes. An absolute path inside the directory is accepted."""
    path = Path(name)
    if path.is_absolute():
        try:
            path = path.resolve().relative_to(Path(config_dir).resolve())
        except ValueError:
            raise ArchiveError(f"{name}: not inside {config_dir}") from None
    rel = path.as_posix()
    parts = rel.split("/")
    if parts[0] not in _ROOTS or len(parts) < 2 or any(p in ("", ".", "..") for p in parts):
        raise ArchiveError(
            f"{name}: expected a path below overlay/ or overrides/ of the configuration "
            "directory, as 'papaia-ctl overlay drift' shows it"
        )
    return rel


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_of(config_dir: Path, rel: str) -> str:
    return _digest((Path(config_dir) / rel).read_bytes())


# ─── the units ───────────────────────────────────────────────────────────


class _Dumper(yaml.SafeDumper):
    """SafeDumper that writes `!reset` and `!override` back."""


def _tagged(dumper: yaml.SafeDumper, value: overlay_drift._Tagged) -> yaml.Node:
    tag = f"!{value.kind}"
    inner = value.value
    if inner is None:
        return dumper.represent_scalar(tag, "null")  # written plain by `_plain_null`
    if isinstance(inner, dict):
        return dumper.represent_mapping(tag, inner)
    if isinstance(inner, list):
        return dumper.represent_sequence(tag, inner)
    return dumper.represent_scalar(tag, str(inner))


_Dumper.add_representer(overlay_drift._Tagged, _tagged)


def _load(rel: str, text: str) -> Any:
    if rel.startswith("overrides/"):
        return overlay_drift._load_compose(text, rel)
    suffix = Path(rel).suffix
    try:
        return render_core._parse_structured(suffix, text, rel)
    except render_core.RenderError as exc:
        raise ArchiveError(str(exc)) from None


def _locations(rel: str, doc: Any, paths: list[str]) -> list[tuple]:
    if rel.startswith("overrides/"):
        flat = overlay_drift.flatten_compose(doc)
    else:
        flat = overlay_drift.flatten_overlay(doc, target=rel.removeprefix("overlay/"))
    found = []
    for path in paths:
        leaf = flat.leaves.get(path)
        if leaf is None or not leaf.loc:
            raise ArchiveError(f"{rel}: the unit {path} is not in the file any more")
        found.append(leaf.loc)
    return found


def _order(loc: tuple) -> tuple:
    return tuple((0, str(key)) if kind == "k" else (1, key) for kind, key in loc)


def _remove(doc: Any, locs: list[tuple]) -> None:
    """Delete the units at `locs`, then the containers that were left empty by that."""
    dirty: set[int] = set()
    for loc in sorted(locs, key=_order, reverse=True):
        node = doc
        try:
            for _kind, key in loc[:-1]:
                dirty.add(id(node))
                node = node[key]
            dirty.add(id(node))
            del node[loc[-1][1]]
        except (KeyError, IndexError, TypeError):
            raise ArchiveError("the file does not have the shape the check read") from None
    _prune(doc, dirty)


def _prune(node: Any, dirty: set[int]) -> None:
    if isinstance(node, dict):
        for key in list(node):
            child = node[key]
            if id(child) in dirty and isinstance(child, (dict, list)):
                _prune(child, dirty)
                if not child:
                    del node[key]
    elif isinstance(node, list):
        keep = []
        for child in node:
            if id(child) in dirty and isinstance(child, (dict, list)):
                _prune(child, dirty)
                if not child:
                    continue
            keep.append(child)
        node[:] = keep


def trimmed_text(rel: str, text: str, paths: list[str]) -> str | None:
    """`text` without the units `paths`, or None when nothing is left of the file."""
    doc = _load(rel, text)
    if not isinstance(doc, dict):
        raise ArchiveError(f"{rel}: the top level must be a mapping")
    _remove(doc, _locations(rel, doc, paths))
    if not doc:
        return None
    if rel.endswith(".json"):
        return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    out = yaml.dump(doc, Dumper=_Dumper, sort_keys=False, default_flow_style=False,
                    allow_unicode=True)
    return _plain_null(out)


def _plain_null(text: str) -> str:
    """The dumper quotes the value of a tag (`!reset 'null'`); Compose's own form is plain."""
    return text.replace("!reset 'null'", "!reset null").replace(
        "!override 'null'", "!override null")


# ─── archiving ───────────────────────────────────────────────────────────


def _hand_over(path: Path, like: os.stat_result) -> None:
    """A run as root (`sudo papaia-ctl overlay archive`) gives what it made to the owner of the
    configuration directory (`common.ensure_owned_dir` does the same for folders): the account
    that runs the stack must read the archived originals, and archive again."""
    if os.name != "nt" and os.geteuid() == 0:
        os.chown(path, like.st_uid, like.st_gid, follow_symlinks=False)


def _private_dirs(root: Path, target: Path) -> None:
    """Create `target` below `root`, every directory made for it readable by its owner only,
    and owned by the owner of `root`."""
    missing = []
    here = target
    while here != root and not here.exists():
        missing.append(here)
        here = here.parent
    owner = root.stat()
    for folder in reversed(missing):
        folder.mkdir(mode=0o700)
        os.chmod(folder, 0o700)
        _hand_over(folder, owner)


def _place(config_dir: Path, rel: str, stamp: str) -> tuple[Path, str]:
    """The path the original goes to: a stamp directory of its own, so that two archives of
    the same file in one second do not overwrite each other."""
    root = config_dir / ARCHIVE_DIR
    number = 1
    while True:
        name = stamp if number == 1 else f"{stamp}-{number}"
        dest = root / name / rel
        if not dest.exists():
            _private_dirs(config_dir, dest.parent)
            return dest, f"{ARCHIVE_DIR}/{name}/{rel}"
        number += 1


def _write_like(path: Path, text: str, like: os.stat_result) -> None:
    """Write `text` over `path` atomically, with the mode and owner of the file it replaces.
    Not `common.atomic_write`: an operator override has no marker line, which that writer
    refuses to write into `overrides/`."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(text.encode("utf-8"))
    try:
        os.chown(tmp, like.st_uid, like.st_gid)
    except (AttributeError, PermissionError, OSError):
        pass  # not root, or not a system with owners: the file keeps its writer
    os.chmod(tmp, stat.S_IMODE(like.st_mode))
    os.replace(tmp, path)


def archive_file(
    config_dir: Path, rel: str, *, paths: list[str] | None = None,
    expect_digest: str | None = None, correlation: str | None = None,
    upgrade_id: str | None = None,
) -> Result:
    """Archive `rel` (a path of the report): the whole file with `paths` None, otherwise the
    file without those units. `expect_digest` is the sha256 of the file the units were read
    from; a file that differs is not touched."""
    config_dir = Path(config_dir)
    rel = relative(config_dir, rel)
    src = config_dir / rel
    if src.is_symlink() or not src.is_file():
        raise ArchiveError(f"{rel}: not a file of its own")
    data = src.read_bytes()
    if expect_digest is not None and _digest(data) != expect_digest:
        raise ArchiveError(f"{rel}: changed since it was checked")
    new_text = None
    if paths is not None:
        try:
            new_text = trimmed_text(rel, data.decode("utf-8"), paths)
        except UnicodeDecodeError:
            raise ArchiveError(f"{rel}: not a UTF-8 text file") from None
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    dest, shown = _place(config_dir, rel, stamp)
    before = src.stat()
    moved = new_text is None
    result = Result(rel, shown, moved, 0 if paths is None else len(paths))
    row = images._row(
        _AUDIT_OPERATION, _AUDIT_EVENT,
        {"file": rel, "archive": shown, "moved": moved, "units": result.units,
         "upgrade_id": upgrade_id},
        correlation,
    )
    if moved:
        shutil.move(str(src), str(dest))
    else:
        shutil.copy2(src, dest)
    _hand_over(dest, config_dir.stat())
    if not moved:
        _write_like(src, new_text, before)
    # The file is archived by now: a journal that cannot take the row must not make the
    # command say it failed (the original is in the archive either way).
    try:
        images.append_audit(config_dir, row)
    except (OSError, images.ImageError) as exc:
        result.audit_error = getattr(exc, "strerror", None) or str(exc)
    return result

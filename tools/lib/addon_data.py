"""Data an add-on keeps in the directory of its version.

A compose file can mount a folder by a relative path (`${MEDIA_DIRECTORY:-./data/media}`),
and Compose resolves it against the directory the add-on is registered at. `addon upgrade`
registers another directory and never touches the old one (ADR 0008), so the new version
starts with an empty folder and the files stay behind, where whoever deletes the old version
deletes them too.

So the registration does not move while the installed version still has such a folder
(`blocking`), and files an earlier upgrade left behind are named (`left_behind`). Nothing is
moved or copied here: the folders can be large, belong to the user of the container, or be
shared on the network, and only the operator knows where they should go.
"""

from __future__ import annotations

import os
import shlex
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import addon_core_env, backup, common, envtree

# The folder under PAPAIA_WORKSPACE_DIR the steps suggest. papaia-manager sees it, so its
# backups hold the data; neither an upgrade, an uninstall nor the manager's clean-up of old
# versions (`addons/_managed`) touches it. $PAPAIA_CONFIG_DIR is no place for it: a backup of
# the add-on leaves out what is there.
DATA_FOLDER = "addon-data"

# `-T`: a folder of that name that Docker has created already is replaced while it is empty
# and refused otherwise; without it the data would land inside it. `mv` on macOS has no such
# option.
_MOVE = "mv" if sys.platform == "darwin" else "mv -T"

# Files a repository keeps an empty folder with; they are nobody's data.
_PLACEHOLDER_FILES = frozenset({".gitkeep", ".gitignore", ".keep"})


@dataclass(frozen=True)
class Folder:
    """A folder in the directory of an add-on's version that the add-on writes to."""

    path: Path
    variable: str | None  # the variable of the compose file that moves it
    files: bool  # whether it holds any file, or cannot be read

    def to_json(self) -> dict:
        return {"path": str(self.path), "variable": self.variable, "files": self.files}


def _files(folder: Path):
    """The files below `folder`, relative to it, and None once for a part that cannot be
    read."""
    unreadable: list[OSError] = []
    for root, _dirs, names in os.walk(folder, onerror=unreadable.append):
        for name in names:
            if name not in _PLACEHOLDER_FILES:
                yield (Path(root) / name).relative_to(folder)
        if unreadable:
            yield None
            return
    if unreadable:
        yield None


def holds_files(folder: Path) -> bool:
    return next(_files(folder), False) is not False


def _all_in(folder: Path, other: Path | None) -> bool:
    """Whether every file of `folder` is in `other` as well, under the same name. False for
    an empty folder and for one that cannot be read."""
    if other is None or not backup.is_directory(other):
        return False
    found = False
    for rel in _files(folder):
        if rel is None:
            return False
        try:
            if not (other / rel).exists():
                return False
        except OSError:
            return False
        found = True
    return found


def _environments(name: str, addon_path: Path, config_dir: Path) -> list[dict[str, str]]:
    """What the compose file of the version at `addon_path` is read with: first as a backup
    reads it (the copy of the `.env` in the version's directory over the bundle's), then, when
    there is such a copy, with the copy alone, as the running containers were created. The two
    differ while a value added to the bundle waits for `addon start`."""
    root = common.parse_env_file(config_dir / ".env")
    bundle = common.parse_env_file(config_dir / "addons" / name / ".env")
    own = common.parse_env_file(addon_path / ".env")
    environments = [addon_core_env.interpolation_env(root, bundle, own)]
    if (addon_path / ".env").is_file():
        environments.append(addon_core_env.interpolation_env(root, own))
    return environments


def _shipped_environment(addon_path: Path, config_dir: Path) -> dict[str, str]:
    """The values the version ships: where it kept its data before anything was set."""
    return addon_core_env.interpolation_env(
        common.parse_env_file(config_dir / ".env"),
        common.parse_env_file(addon_path / ".env.example"),
    )


def _sources(
    addon_path: Path, environments: list[dict[str, str]], config_dir: Path
) -> list[backup.BindSource]:
    """The existing folders the environments name, each once."""
    found: dict[Path, backup.BindSource] = {}
    for env in environments:
        for bind in backup.addon_bind_sources(addon_path, env, config_dir):
            if backup.is_directory(bind.path):
                found.setdefault(bind.path, bind)
    return list(found.values())


def _inside(bind: backup.BindSource, addon_path: Path) -> bool:
    # The directory as a whole (`./:/app`) is the version itself, not a data folder.
    return addon_path.resolve() in bind.path.parents


def _in_use(name: str, addon_path: Path, config_dir: Path) -> dict[str, Path]:
    """Container path -> folder of the version at `addon_path`, at its next start."""
    env = addon_core_env.interpolation_env(
        common.parse_env_file(config_dir / ".env"),
        common.parse_env_file(addon_path / ".env"),
        common.parse_env_file(config_dir / "addons" / name / ".env"),
    )
    return {
        bind.target: bind.path
        for bind in backup.addon_bind_sources(addon_path, env, config_dir)
    }


def kept_in_version(name: str, addon_path: Path, config_dir: Path) -> list[Folder]:
    """The folders inside the version's directory that the add-on uses and a variable of
    its compose file can move. One without a variable is left out: whether it is data or
    part of the version shows only in comparison with another version (`blocking`)."""
    return [
        Folder(bind.path, bind.variable, holds_files(bind.path))
        for bind in _sources(addon_path, _environments(name, addon_path, config_dir), config_dir)
        if bind.variable and _inside(bind, addon_path)
    ]


def blocking(name: str, addon_path: Path, new_path: Path, config_dir: Path) -> list[Folder]:
    """The folders of the version at `addon_path` that registering `new_path` would leave
    behind. An empty one counts: a network share or a scanner may write to it.

    A folder no variable names is not one when the new version has every file of it too
    (configuration the version ships and mounts writable, or data already copied there)."""
    addon_path, new_path = addon_path.resolve(), new_path.resolve()
    if new_path == addon_path:
        return []
    carried = _in_use(name, new_path, config_dir)
    found = []
    for bind in _sources(addon_path, _environments(name, addon_path, config_dir), config_dir):
        if bind.path == addon_path:
            continue
        # Outside the directory but relative to it (`../data`, a symlink): the new version
        # resolves the same entry to another folder.
        moves = (
            not Path(bind.source).is_absolute()
            and not bind.source.startswith("~")
            and (new_path / bind.source).resolve() != bind.path
        )
        if not (_inside(bind, addon_path) or moves):
            continue
        if bind.variable is None and _all_in(bind.path, carried.get(bind.target)):
            continue
        found.append(Folder(bind.path, bind.variable, holds_files(bind.path)))
    return found


def left_behind(name: str, old_path: Path, current_path: Path, config_dir: Path) -> list[Folder]:
    """The folders in the version at `old_path` with files the add-on does not have in the
    folder it uses at `current_path`. Both may be the same version: then these are the
    folders it used before a variable moved them."""
    if not backup.is_directory(old_path):
        return []
    in_use = _in_use(name, current_path, config_dir)
    environments = [
        _shipped_environment(old_path, config_dir), *_environments(name, old_path, config_dir)
    ]
    return [
        Folder(bind.path, bind.variable, True)
        for bind in _sources(old_path, environments, config_dir)
        if _inside(bind, old_path)
        and in_use.get(bind.target) != bind.path
        and holds_files(bind.path)
        and not _all_in(bind.path, in_use.get(bind.target))
    ]


# ── what the operator reads ──────────────────────────────────────────────────


def suggested_root(name: str, config_dir: Path, repo_root: Path) -> Path:
    """`<PAPAIA_WORKSPACE_DIR>/addon-data/<name>`; the directory that holds the checkout
    while the variable is not set (`setup` derives it the same way)."""
    workspace = common.parse_env_file(config_dir / ".env").get("PAPAIA_WORKSPACE_DIR", "").strip()
    if common.is_placeholder(workspace) or workspace == envtree._WORKSPACE_DIR_PLACEHOLDER:
        workspace = str(repo_root.resolve().parent)
    return Path(workspace) / DATA_FOLDER / name


def _line(folder: Folder) -> str:
    what = folder.variable or "no variable"
    return f"  {folder.path} ({what}{'' if folder.files else ', empty'})"


def _new_places(folders: list[Folder], root: Path) -> dict[Path, Path]:
    """Folder -> its new place: the folder's own name, numbered when two share one."""
    places: dict[Path, Path] = {}
    for folder in folders:
        place, number = root / folder.path.name, 2
        while place in places.values():
            place, number = root / f"{folder.path.name}-{number}", number + 1
        places[folder.path] = place
    return places


def refusal(
    name: str, folders: list[Folder], new_path: Path, config_dir: Path, repo_root: Path,
    *, again: str,
) -> str:
    """Why another version is not registered, and the way to it. `again` is the command to
    repeat."""
    lines = [
        f"addon '{name}' keeps data in the directory of its installed version. Another version"
        " is another directory and would start without it:",
        *[_line(folder) for folder in folders],
        "Nothing was changed, and nothing is moved automatically. Move the data first:",
    ]
    steps = [f"papaia-ctl addon stop {name}"]
    movable = [folder for folder in folders if folder.variable]
    fixed = [folder for folder in folders if not folder.variable]
    if movable:
        root = suggested_root(name, config_dir, repo_root)
        places = _new_places(movable, root)
        steps.append("\n     ".join([
            "Move each folder to a fixed place below PAPAIA_WORKSPACE_DIR (papaia-manager sees"
            " no other, so its backups would lack the data), with its owner and mode:",
            f"sudo install -d -m 755 {shlex.quote(str(root))}",
            *[f"sudo {_MOVE} {shlex.quote(str(old))} {shlex.quote(str(new))}"
              for old, new in places.items()],
        ]))
        steps.append("\n     ".join([
            f"Set the absolute paths in {config_dir / 'addons' / name / '.env'}:",
            *[f"{folder.variable}={places[folder.path]}" for folder in movable],
        ]))
        steps.append(
            f"papaia-ctl addon start {name}, check that the existing data opens, and take a new"
            " backup: an older one puts the folders back in their old place."
        )
        steps.append(
            "Point network shares and scanners that use one of the folders at its new place."
        )
    for folder in fixed:
        steps.append(
            f"No variable moves {folder.path}: move it to the same place below {new_path}."
        )
    steps.append(f"Repeat '{again}'.")
    lines += [f"  {number}. {step}" for number, step in enumerate(steps, 1)]
    return "\n".join(lines)


def _paths(folders: list[Folder]) -> str:
    return ", ".join(
        f"{folder.path}" + (f" ({folder.variable})" if folder.variable else "")
        for folder in folders
    )


def previous_warning(name: str, version: object, folders: list[Folder]) -> str:
    """Files an upgrade left in the version before this one."""
    return (
        f"addon '{name}' does not have all files of its previous version"
        f"{f' {version}' if version else ''}: they are still in {_paths(folders)}. Do not delete"
        " that directory. Stop the add-on, bring the files to the folder it uses now, with"
        " their owner and mode, and start it again. Do it before the next upgrade: after it"
        " nothing names that directory any more."
    )


def unused_warning(name: str, folders: list[Folder]) -> str:
    """Files the installed version no longer reads since a variable names another folder."""
    return (
        f"addon '{name}' uses another folder now, but files that are not there are still in the"
        f" directory of its version: {_paths(folders)}. Move them before that directory is"
        " deleted."
    )


def kept_warning(name: str, folders: list[Folder]) -> str:
    return (
        f"addon '{name}' keeps data in the directory of its version, which the next version"
        f" does not use: {_paths(folders)}. 'addon upgrade' refuses until it is moved and prints"
        " the steps."
    )


def rollback_warning(name: str, folders: list[Folder]) -> str:
    return (
        f"addon '{name}' will not have the files it wrote since the upgrade: they stay in the"
        f" directory of the version it leaves: {_paths(folders)}. Do not delete that directory"
        " before the files are in the folder the older version uses."
    )


def uninstall_warning(name: str, folders: list[Folder]) -> str:
    return (
        f"the data folders of addon '{name}' were not deleted and stay in the directory of its"
        f" version: {_paths(folders)}. Another version installed later does not use them, and"
        " whoever deletes that directory deletes them."
    )


def missing_warning(name: str, paths: list[str], workspace: str) -> str:
    """A data folder a backup started here cannot hold."""
    return (
        f"addon '{name}': data folder not reachable from here, so it is NOT in a backup started"
        f" here: {', '.join(paths)}. papaia-manager sees only PAPAIA_WORKSPACE_DIR"
        f"{f' ({workspace})' if workspace else ''}, PAPAIA_CONFIG_DIR and PAPAIA_BACKUP_DIR: move"
        " the folder below PAPAIA_WORKSPACE_DIR, or start the backup on the host."
    )


def missing_in_backup_warning(name: str, restore_point: str, paths: list[str]) -> str:
    return (
        f"addon '{name}': the newest restore point {restore_point} does not hold"
        f" {', '.join(paths)}, which its backup could not reach. Move the folder below"
        " PAPAIA_WORKSPACE_DIR or start the backup on the host, then take a new one."
    )


def warnings(
    name: str, entry: Mapping[str, object], current_path: Path, previous_path: Path | None,
    config_dir: Path, *, blocked: list[Folder] | None = None,
) -> list[str]:
    """What an upgrade plan says about files left behind earlier. `blocked` are the folders
    its refusal names already."""
    found = []
    named = {folder.path for folder in blocked or []}
    unused = [
        folder for folder in left_behind(name, current_path, current_path, config_dir)
        if folder.path not in named
    ]
    if unused:
        found.append(unused_warning(name, unused))
    if previous_path is not None and previous_path.resolve() != current_path.resolve():
        old = left_behind(name, previous_path, current_path, config_dir)
        if old:
            previous = entry.get("previous")
            version = previous.get("version") if isinstance(previous, Mapping) else None
            found.append(previous_warning(name, version, old))
    return found

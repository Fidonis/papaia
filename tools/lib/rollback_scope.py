"""What `papaia-ctl rollback` takes down before the checkout moves back (lib/sh/upgrade.sh).

The release a rollback goes back to knows neither the services this release added nor, once
restore point R0 is back, the add-ons installed since. Its own teardown removes the containers
of those add-ons, but not a network the core of this release is still attached to. Mostly that
leaves an empty network and nothing else. With PAPAIA_SUBNET_POOL it ends the rollback half-way:
the network lies in the pool and belongs to no add-on of R0, so the next `start` refuses before
anything runs. So the running release takes everything down first, and afterwards looks for
what is left by Compose's project label. That needs the exact projects of this installation: a
guessed name could be the project of another installation on the same Docker engine.

Volumes are no part of that. `restore --restart-clean` of the release gone back to deletes the
ones its Compose files declare, so a volume only this release declares would stay: with data of
persons, and with a database whose passwords fit nothing any more. `new_volumes` tells which
those are while this release is still checked out; they are deleted once the checkout has moved.

The volumes of an add-on R0 does not hold go with the add-on. The release gone back to leaves
that to `docker compose down -v`, and from 5.7 on Compose spares every volume without its labels:
a restore of a release before 1.16.0 made its volumes that way. So `addon_volumes` works them out
like `addon uninstall --purge-data` does (lib/purge_volumes.py), and they are deleted by name with
the others.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import common, compat, core_journal, deployment, erasure_targetless, purge_volumes

PROJECT_KEY = "COMPOSE_PROJECT_NAME"


class ScopeError(Exception):
    """The projects of this installation cannot be told; nothing may be taken down."""


@dataclass(frozen=True)
class Addon:
    name: str
    project: str
    # Whether restore point R0 holds the add-on. The data of one it does not hold goes for
    # good: `restore --restart-clean` deletes the volumes of every active add-on.
    held: bool


@dataclass(frozen=True)
class Scope:
    core: str
    addons: tuple[Addon, ...]
    # (name, project) of the add-ons `addon remove` marked inactive. A network of one may still
    # be there: the core was attached to it when the add-on was taken down. Only networks
    # go for them, and only while the project has no container: an operator, or another
    # installation on this host, may run a project of that name by now.
    removed: tuple[tuple[str, str], ...] = ()


def core_project(config_dir: Path, manifest: dict) -> str:
    """The Compose project of the core: the one of the root `.env` of the configuration,
    which must be the one R0 was taken of. A `.env` cut off before that line leaves R0's.
    Never a default: "papaia" may be another installation on this host."""
    configured = common.parse_env_file(config_dir / ".env").get(PROJECT_KEY, "")
    recorded = str(manifest.get("core_project") or "")
    if configured and recorded and configured != recorded:
        raise ScopeError(
            f"{config_dir / '.env'} names the Compose project '{configured}', the restore "
            f"point was taken of '{recorded}'. Set {PROJECT_KEY} back to the project whose "
            "containers belong to this installation."
        )
    project = configured or recorded
    if not deployment.is_project_name(project):
        raise ScopeError(
            f"Cannot tell the Compose project of this installation (got '{project}'): "
            f"{PROJECT_KEY} is missing in {config_dir / '.env'} and in the restore point."
        )
    return project


def scope(config_dir: Path, repo_root: Path, manifest: dict) -> Scope:
    """The core's project, the active add-ons, each with whether R0 holds it, and the removed
    ones."""
    core = core_project(config_dir, manifest)
    held = manifest.get("addons")
    if not isinstance(held, list):
        raise ScopeError("The restore point does not say which add-ons it holds.")
    found = []
    try:
        deployed = deployment.load(config_dir)
        for entry in deployment.active_addons(deployed):
            name, project = str(entry["name"]), deployment.addon_project(entry, repo_root)
            if not deployment.is_project_name(project):
                raise ScopeError(f"Add-on {name} has no usable Compose project ('{project}').")
            found.append(Addon(name, project, name in held))
        taken = {core, *(addon.project for addon in found)}
        removed = tuple(
            (str(entry["name"]), project) for entry in deployed.get("addons") or []
            if not entry.get("active") and entry.get("name") and entry.get("path")
            and deployment.is_project_name(project := deployment.addon_project(entry, repo_root))
            and project not in taken)
    except (yaml.YAMLError, AttributeError, KeyError, TypeError) as exc:
        raise ScopeError(
            f"{config_dir / 'deployment.yaml'} cannot be read, so the add-ons of this "
            f"installation are not known: {exc!r}"
        ) from exc
    return Scope(core, tuple(found), removed)


def unheld(config_dir: Path, repo_root: Path, manifest: dict) -> list[tuple[str, str]]:
    """(name, project) of every add-on registered here that the restore point does not hold,
    also one `addon remove` marked inactive: once the point is back it may not be registered
    any more, and a network it left would count as one of another stack. Never the project of
    the core or of an add-on the point holds."""
    found = scope(config_dir, repo_root, manifest)
    held = {str(name) for name in manifest["addons"]}
    kept = {found.core, *(addon.project for addon in found.addons if addon.held)}
    rows = [*((addon.name, addon.project) for addon in found.addons), *found.removed]
    return [(name, project) for name, project in rows
            if name not in held and project not in kept]


@dataclass(frozen=True)
class NewVolumes:
    """The volumes of the core that neither R0 nor the release gone back to knows: `drop` is
    deleted, `keep` holds a module's own copy of its erasure journal."""

    drop: tuple[str, ...]
    keep: tuple[str, ...]


def _document(text: str | bytes | None, name: str) -> dict:
    """A Compose file as a mapping. One that cannot be read never counts as declaring none."""
    if text is None:
        raise ScopeError(f"{name} of the release to go back to cannot be read.")
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ScopeError(f"{name} is not valid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise ScopeError(f"{name} is not a Compose file.")
    return document


def declared_volumes(show: Callable[[str], bytes | None]) -> set[str]:
    """The keys under `volumes:` of the core of another release. `show` gives a file of that
    release by its path in the repository, None when there is none."""
    root = "src/docker-compose.yml"
    first = _document(show(root), root)
    names = [posixpath.normpath(f"src/{rel}") for rel in compat.include_paths(first)]
    documents = [first, *(_document(show(name), name) for name in names)]
    return {str(key) for document in documents for key in document.get("volumes") or {}}


def _journal_copies(repo_root: Path) -> set[str]:
    """The Compose keys of the volumes that hold a module's own copy of its erasure journal.
    No restore point holds them, and `restore --restart-clean` keeps them: the one of the
    workplace, which only a generated override declares, and one a service of the core names
    with the label an add-on uses (lib/erasure_targetless.py)."""
    copies = {"papaia-erasure", *(module.volume for module in core_journal.MODULES)}
    for path in compat.compose_files(repo_root / "src" / "docker-compose.yml"):
        services = _document(path.read_bytes(), str(path)).get("services") or {}
        named = (erasure_targetless.service_labels(body).get(erasure_targetless.VOLUME_LABEL)
                 for body in services.values())
        copies |= {str(key) for key in named if key}
    return copies


def _named_by(manifest: dict) -> set[str]:
    """The volumes a restore point names, also the ones it left out."""
    known = {str(entry.get("target")) for entry in manifest.get("artifacts") or []}
    return known | {str(entry.get("volume")) for entry in manifest.get("excluded") or []}


# What becomes of a volume of an add-on the restore point does not hold.
DROP, KEEP, JOURNAL, UNKNOWN = "DROP", "KEEP", "JOURNAL", "UNKNOWN"


@dataclass(frozen=True)
class AddonVolume:
    """DROP: deleted; `detail` is the project its label names, empty without a label, and it
    has to be the same when it is deleted. KEEP: stays, `detail` says why. JOURNAL: the
    add-on's own copy of its erasure journal, `detail` as for DROP; not deleted here, and
    whether the release gone back to deletes it is for `rollback` to say. UNKNOWN: nobody can
    tell the volumes of `addon` (`name` is "-"), `detail` says why; nothing of it is deleted."""

    kind: str
    addon: str
    name: str
    detail: str = ""


def addon_volumes(config_dir: Path, repo_root: Path, manifest: dict, listing: str,
                  journal: Callable[[str], erasure_targetless.Volumes | None],
                  ) -> list[AddonVolume]:  # fmt: skip
    """What becomes of the volumes of the active add-ons the restore point does not hold, out
    of `listing` (one `project label<TAB>name` per line, every volume of the host). Only those
    add-ons: never a volume of one the point holds, of one removed before, whose data was
    kept on purpose, of the core or of another project. `journal` tells the volume an add-on
    names as the copy of its erasure journal."""
    known = _named_by(manifest)
    labels = {name.strip(): label.strip() for label, _, name in
              (line.partition("\t") for line in listing.splitlines())}
    found = []
    for addon in scope(config_dir, repo_root, manifest).addons:
        if addon.held:
            continue
        try:
            rows = purge_volumes.plan(config_dir, repo_root, listing, addon=addon.name)
            keys = purge_volumes.declared(config_dir, repo_root, addon.name)
        except purge_volumes.PurgeError as exc:
            found.append(AddonVolume(UNKNOWN, addon.name, "-", str(exc)))
            continue
        copy = journal(addon.name)
        for kind, name, reason in rows:
            if kind == purge_volumes.SKIP:
                continue  # another add-on's in the same project
            if kind != purge_volumes.DROP:
                found.append(AddonVolume(KEEP, addon.name, name, reason))
            elif name in known:
                found.append(AddonVolume(KEEP, addon.name, name, "the restore point names it"))
            elif copy is not None and copy.keep is None:
                found.append(AddonVolume(
                    KEEP, addon.name, name, f"it may be the add-on's copy of its erasure "
                    f"journal: {copy.problem}"))
            elif copy is not None and (keys.get(name) == copy.keep[0] or name == copy.keep[1]):
                found.append(AddonVolume(JOURNAL, addon.name, name, labels[name]))
            else:
                found.append(AddonVolume(DROP, addon.name, name, labels[name]))
    return found


def new_volumes(listing: str, core: str, manifest: dict, repo_root: Path,
                declared: set[str]) -> NewVolumes:  # fmt: skip
    """What becomes of the volumes `listing` names, one `name<TAB>project<TAB>Compose key<TAB>
    erasure label` per line.

    Only a volume Compose made for exactly the project `core` counts: one without the labels
    (created by hand, external, written by a restore before 1.16.0) belongs to somebody else
    or cannot be told.
    Volumes R0 names stay with the restore, also the ones it left out: they are older than
    the upgrade. The rest is compared by its Compose key, since a name may be spelled out in
    the Compose file, with the keys `declared` by the release gone back to."""
    known = _named_by(manifest)
    copies = _journal_copies(repo_root)
    drop, keep = [], []
    for line in listing.splitlines():
        name, project, key, label = (*line.split("\t"), "", "", "")[:4]
        if project != core or not name or not key or name in known or key in declared:
            continue
        (keep if label or key in copies else drop).append(name)
    return NewVolumes(tuple(sorted(drop)), tuple(sorted(keep)))


def repair_checkout_env(config_dir: Path, repo_root: Path, core: str) -> bool:
    """Write `src/.env` again when it is missing, cut off or another project's; True when it
    was. Every `docker compose` call for the core takes it, also the one of the release the
    rollback goes back to, which stops half-way without it. It is a copy of the root `.env`
    of the configuration, which each `start` refreshes the same way."""
    source, target = config_dir / ".env", repo_root / "src" / ".env"
    wanted, present = common.parse_env_file(source), common.parse_env_file(target)
    if present.get(PROJECT_KEY) == core and wanted.keys() <= present.keys():
        return False
    text = source.read_text(encoding="utf-8")
    if wanted.get(PROJECT_KEY) != core:
        text = text.rstrip("\n") + f"\n{PROJECT_KEY}={core}\n"
    common.write_env_text(target, text)
    return True

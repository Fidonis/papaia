"""Which Docker volumes a command that deletes data has to remove: `addon uninstall
--purge-data`, `stop --clean-up --volumes --profiles=` and `uninstall --clean-up`.

`docker compose down -v` does not settle that. From 5.7 on Compose leaves out a volume that
does not carry its labels, and a restore made its volumes without them. Up to 5.6 it removes
every volume its files declare, also one whose label names another project. And it ends with
success when a volume is still in use. So the shell (`_purge_plan`, `_purge_volumes` in
lib/sh/lifecycle.sh) asks here what is there, removes it by its exact name and names the rest.

Everything is read from the Compose files, never from `docker compose config`: that leaves
out what only a switched-off profile uses.

The names the files declare decide, not the label: after a restore of an earlier release most
volumes have none.

* DROP: declared, with the label of the project, or without any and with a name that says
  whose it is. Undeclared (of an earlier version) only with the label, and only where the
  project was never anybody else's: add-ons an earlier core installed share `papaia-addon`,
  also with one that was uninstalled and whose data was kept.
* KEEP: declared as well, but another project's by its label, declared by another module too,
  or without anything that says whose it is. Never removed, and the command does not end with
  success: the data may be in it.
* LEFT: undeclared, with the label of a project that is or was shared. Named, no more.
* NOTE: undeclared and without a label, only its name begins like the project. Named, no more.
* SKIP: another module's in the same project. Not a word about it.

With a row KEEP, LEFT or SKIP `down` runs without -v: Compose could take that volume too, by its
name or, for files that do not load, by the label alone.

A volume declared `external: true` is none of these: it is never the module's own.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import addon_core_env, backup, common, compat, deployment, direct_ports

PROJECT_LABEL = "com.docker.compose.project"
VOLUME_LABEL = "com.docker.compose.volume"
DROP, KEEP, LEFT, NOTE, SKIP = "DROP", "KEEP", "LEFT", "NOTE", "SKIP"


class PurgeError(Exception):
    """Nobody can tell which volumes belong to whom; nothing may be removed."""


@dataclass(frozen=True)
class Volumes:
    """What the Compose files of one project say. `own`: real name -> key under `volumes:`.
    `readable`: False when a file is missing or broken, so `own` is not all of it."""

    who: str
    project: str
    own: dict[str, str]
    external: frozenset[str]
    readable: bool = True

    def begins(self, name: str) -> bool:
        return name.startswith(f"{self.project}_")


def _declared(who: str, project: str, files: Iterable[Path], env: dict[str, str]) -> Volumes:
    merged: dict[str, dict] = {}
    readable = True
    for path in files:
        try:
            doc = direct_ports.compose_document(path)
            for key, body in (doc.get("volumes") or {}).items():
                merged.setdefault(str(key), {}).update(body if isinstance(body, dict) else {})
        except (OSError, ValueError, yaml.YAMLError, AttributeError):
            readable = False
    own, external = {}, set()
    for key, body in merged.items():
        name = backup.expand(str(body.get("name") or ""), env)
        if body.get("external"):
            external.add(name or key)
        else:
            own[name or f"{project}_{key}"] = key
    return Volumes(who, project, own, frozenset(external), readable)


def _root_env(config_dir: Path, repo_root: Path) -> dict[str, str]:
    """The root `.env`. The copy `docker compose` reads must name the same project."""
    files = (config_dir / ".env", repo_root / "src" / ".env")
    found = [common.parse_env_file(path) for path in files if path.is_file()]
    if not found:
        raise PurgeError(f"{files[0]} is missing")
    projects = {env.get("COMPOSE_PROJECT_NAME") or "papaia" for env in found}
    if len(projects) > 1:
        raise PurgeError(f"{files[0]} and {files[1]} name different Compose projects "
                         f"({', '.join(sorted(projects))})")
    if not all(map(deployment.is_project_name, projects)):
        raise PurgeError(f"{files[0]} names no usable Compose project ({', '.join(projects)})")
    return found[0]


def _core(config_dir: Path, repo_root: Path, root: dict[str, str]) -> Volumes:
    files = [*compat.compose_files(repo_root / "src" / "docker-compose.yml"),
             *sorted((config_dir / "overrides").glob("*.yml"))]
    return _declared("the core", root.get("COMPOSE_PROJECT_NAME") or "papaia", files, root)


def _addons(config_dir: Path, repo_root: Path, root: dict[str, str]) -> dict[str, Volumes]:
    """Every registered add-on, the ones `addon remove` switched off included."""
    found = {}
    deployed = deployment.load(config_dir)
    for entry in deployed.get("addons") or []:
        if not entry.get("name") or not entry.get("path"):
            continue
        name = str(entry["name"])
        path = deployment.resolve_addon_path(entry, repo_root)
        env = addon_core_env.interpolation_env(
            root, common.parse_env_file(config_dir / "addons" / name / ".env"),
            common.parse_env_file(path / ".env"))
        files = [path / "docker-compose.yml",
                 *deployment.addon_override_files(config_dir, name, deployed)]
        found[name] = _declared(
            f"add-on {name}", deployment.addon_project(entry, repo_root), files, env)
    return found


def _all(config_dir: Path, repo_root: Path) -> tuple[dict[str, str], Volumes, dict[str, Volumes]]:
    try:
        root = _root_env(config_dir, repo_root)
        return root, _core(config_dir, repo_root, root), _addons(config_dir, repo_root, root)
    except (OSError, ValueError, yaml.YAMLError, AttributeError, KeyError, TypeError) as exc:
        raise PurgeError(f"the Compose files of this installation cannot be read: {exc!r}") from exc


def _user(name: str, others: Iterable[Volumes]) -> str | None:
    """Why the volume is, or may be, somebody else's in this installation as well."""
    for other in others:
        if name in other.own or name in other.external:
            return f"{other.who} uses it as well"
        if other.begins(name) and not other.readable:
            return f"{other.who} may use it, and its Compose files cannot be read"
    return None


def _judge(name: str, label: str, mine: Volumes, others: list[Volumes], *, alone: bool,
           prefixes: tuple[str, ...]) -> tuple[str, str] | None:  # fmt: skip
    """`alone`: nobody else can have used the project of `mine`, so its label is enough."""
    declared, ours = name in mine.own, label == mine.project
    if name in mine.external or not (declared or ours or (not label and mine.begins(name))):
        return None
    if label and not ours:
        return KEEP, f"its label names the Compose project {label}"
    user = _user(name, others)
    if user is not None:
        return (KEEP, user) if declared else (SKIP, user)
    if (declared and (ours or name.startswith(prefixes))) or (ours and alone):
        return DROP, "-"
    label_says = (f"its label names the Compose project {label}" if ours
                  else "it carries no label of Compose")
    if declared:
        return KEEP, f"{label_says}, and its name does not say whose it is"
    if not mine.readable:
        return KEEP, f"{label_says}, and the Compose files of {mine.who} cannot be read"
    return LEFT if ours else NOTE, f"{label_says}, and no Compose file declares it"


def plan(config_dir: Path, repo_root: Path, listing: str, *, addon: str | None = None,
         profiles: set[str] | None = None) -> list[tuple[str, str, str]]:  # fmt: skip
    """(kind, name, reason) of every volume in `listing` (one `project label<TAB>name` per
    line) that concerns the data of `addon`, or of the core: all of it, or what only services
    of `profiles` use."""
    root, core, addons = _all(config_dir, repo_root)
    if addon is None:
        # An add-on may mount a volume of the core as `external`; that makes it no owner.
        mine, others = core, [Volumes(a.who, a.project, a.own, frozenset(), a.readable)
                              for a in addons.values()]
    elif addon in addons:
        mine, others = addons[addon], [core, *(a for n, a in addons.items() if n != addon)]
    else:
        raise PurgeError(f"add-on {addon} is not registered")
    unnamed = sorted(key for name, key in mine.own.items() if "$" in name)
    if unnamed:
        raise PurgeError(f"{mine.who}: the name of its volume {', '.join(unnamed)} cannot be told")
    scope = None
    if profiles is not None:
        scope = {f"{core.project}_{key}" for key, owner
                 in backup.resolve_core_volume_owners(repo_root).items()
                 if owner.profiles and set(owner.profiles) <= profiles}
    installation = {core.project, mine.project, addon_core_env.values(root)[addon_core_env.PROJECT]}
    prefixes = tuple(f"{project}{mark}" for project in installation for mark in "_-")
    # The core's label is its own; `papaia-ctl uninstall` always went by it.
    alone = addon is None or (
        mine.project in (addon, deployment.scoped_project(config_dir, addon))
        and all(o.project != mine.project for o in others))
    found = []
    for line in listing.splitlines():
        label, _, name = line.partition("\t")
        label, name = label.strip(), name.strip()
        if not name or (scope is not None and name not in scope):
            continue
        verdict = _judge(name, label, mine, others, alone=alone, prefixes=prefixes)
        if verdict is not None:
            found.append((verdict[0], name, verdict[1]))
    return found


def declared(config_dir: Path, repo_root: Path, addon: str) -> dict[str, str]:
    """Volume name -> key under `volumes:` of what the Compose files of `addon` declare."""
    return dict(_all(config_dir, repo_root)[2][addon].own)


def labels(config_dir: Path, repo_root: Path, name: str) -> dict[str, str]:
    """The labels Compose gives the volume `name`, for a restore that creates it: only when
    exactly one project of this installation declares it, else none. Without Compose's
    `config-hash`: a volume that has none is left as it is by `up`."""
    _root, core, addons = _all(config_dir, repo_root)
    owners = [v for v in (core, *addons.values()) if name in v.own]
    if len(owners) != 1:
        return {}
    return {PROJECT_LABEL: owners[0].project, VOLUME_LABEL: owners[0].own[name]}

"""What `papaia-ctl rollback` takes down before the checkout moves back (lib/sh/upgrade.sh).

The release a rollback goes back to knows neither the services this release added nor, once
restore point R0 is back, the add-ons installed since. What they leave running stays, and so
do their networks; with PAPAIA_SUBNET_POOL the next `start` refuses over them. So the running
release takes everything down first, and afterwards looks for what is left by Compose's
project label. That needs the exact projects of this installation: a guessed name could be
the project of another installation on the same Docker engine.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from . import common, deployment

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
    """The core's project and the active add-ons, each with whether R0 holds it."""
    core = core_project(config_dir, manifest)
    held = manifest.get("addons")
    if not isinstance(held, list):
        raise ScopeError("The restore point does not say which add-ons it holds.")
    found = []
    try:
        for entry in deployment.active_addons(deployment.load(config_dir)):
            name, project = str(entry["name"]), deployment.addon_project(entry, repo_root)
            if not deployment.is_project_name(project):
                raise ScopeError(f"Add-on {name} has no usable Compose project ('{project}').")
            found.append(Addon(name, project, name in held))
    except (yaml.YAMLError, AttributeError, KeyError, TypeError) as exc:
        raise ScopeError(
            f"{config_dir / 'deployment.yaml'} cannot be read, so the add-ons of this "
            f"installation are not known: {exc!r}"
        ) from exc
    return Scope(core, tuple(found))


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

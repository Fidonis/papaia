"""Whose containers and volumes the Compose project of an add-on holds.

Two installations on one Docker engine may record the same project for an add-on: up to core
1.16.1 `addon install` recorded the add-on's name whatever the environment (`--env`) was. A
`docker compose up`, `stop` or `down` of one then acts on the containers of the other. So
papaia-ctl asks here before it acts on an add-on's project.

A container tells by its Compose labels which configuration started it: the core passes the
overrides in `<configuration>/overrides/addons/` to every start, and the root `.env` of the
checkout, which names the configuration. A volume tells nothing. It counts as somebody else's
only when an add-on is installed for the first time (no settings of it in this configuration)
and the project has volumes already, and when a restore would write into volumes of a project
that is not the add-on's any more.

Two configurations that name the same Compose project of the core are one installation: two
cores of one project cannot run next to each other, so the other directory is a copy or the
one this was moved from.

What cannot be told (Docker does not answer, a container without these labels) refuses
nothing.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path

from . import addon_core_env, backup, common, deployment, purge_volumes, status

_PROJECT_LABEL = "com.docker.compose.project"
_PS_FORMAT = "\t".join(
    ("{{.Names}}", '{{.Label "' + _PROJECT_LABEL + '"}}',
     '{{.Label "' + _PROJECT_LABEL + '.config_files"}}',
     '{{.Label "' + _PROJECT_LABEL + '.environment_file"}}', "{{.Networks}}")
)  # fmt: skip
_VOLUME_FORMAT = '{{.Label "' + _PROJECT_LABEL + '"}}\t{{.Name}}'
# Said before any other way out: containers left behind by an installation that was removed
# look like those of a live one, and another project would leave the add-on's data behind.
_LEFT_BEHIND = (
    "If that installation is gone, remove these containers ('docker rm', after 'docker stop'"
    " for one that runs; volumes stay) and run the command again."
)
_OVERRIDE = re.compile(r"(?P<config>.+)/overrides/addons/docker-compose\.[^/]+\.yml")

Run = Callable[[Sequence[str]], status.CommandResult]


def _env_value(path: Path, key: str) -> str | None:
    """The value of `key` in the env file at `path`, "" without it; None when the file cannot
    be read. Only this line is looked at: the file is another installation's."""
    try:
        with path.open(encoding="utf-8", errors="replace") as lines:
            own = [line for line in lines if line.partition("=")[0].strip() == key]
    except OSError:
        return None
    return common.parse_env_text("".join(own)).get(key, "")


def _core_project(config_dir: str | Path) -> str | None:
    """The Compose project of the core of a configuration; None when it cannot be told."""
    value = _env_value(Path(config_dir) / ".env", "COMPOSE_PROJECT_NAME")
    return None if value is None else value or "papaia"


def _configuration(config_files: str, env_files: str) -> str | None:
    """The configuration directory a container was started from, or None."""
    for path in config_files.replace("\\", "/").split(","):
        match = _OVERRIDE.fullmatch(path.strip())
        if match:
            return match["config"]
    for path in env_files.replace("\\", "/").split(","):
        if path.strip().endswith("/src/.env"):
            return _env_value(Path(path.strip()), addon_core_env.CONFIG_DIR) or None
    return None


def _same(one: str, other: str) -> bool:
    return os.path.realpath(one) == os.path.realpath(other)


def foreign_containers(
    config_dir: Path, name: str, project: str, run: Run = status.run_command
) -> dict[str, list[str]]:
    """Configuration directory -> the containers, running or stopped, of `project` that
    another installation started from it."""
    return _foreign(config_dir, name, f"label={_PROJECT_LABEL}={project}", project, run)


def _foreign(
    config_dir: Path, name: str, docker_filter: str, project: str | None, run: Run
) -> dict[str, list[str]]:
    """The same for the containers `docker_filter` finds, of `project` when it is given."""
    done = run(["docker", "ps", "--all", "--filter", docker_filter, "--format", _PS_FORMAT])
    if done.returncode != 0:
        return {}
    found: dict[str, list[str]] = {}
    joined: dict[str, set[str]] = {}
    for line in done.stdout.splitlines():
        fields = line.rstrip("\r").split("\t")
        if len(fields) != 5 or project not in (None, fields[1]):
            continue
        config = _configuration(fields[2], fields[3])
        if config is None or _same(config, str(config_dir)):
            continue
        found.setdefault(config, []).append(fields[0])
        joined.setdefault(config, set()).update(fields[4].split(","))
    core = _core_project(config_dir)
    if core is None:
        return found

    def ours(config: str) -> bool:
        if os.path.isdir(config):
            # A copy of this configuration, or the directory it was moved from.
            return _core_project(config) == core
        # It is gone: moved, when its containers are on the networks of this installation,
        # whose names carry its own project.
        return any(net.startswith(f"{core}-{name}-") for net in joined[config])

    return {config: names for config, names in found.items() if not ours(config)}


def _volumes(project: str, run: Run) -> list[str]:
    done = run(["docker", "volume", "ls", "--format", _VOLUME_FORMAT])
    rows = done.stdout.splitlines() if done.returncode == 0 else []
    return sorted(
        volume for label, _, volume in (row.rstrip("\r").partition("\t") for row in rows)
        if label == project or (not label and volume.startswith(f"{project}_"))
    )


def refusal(
    config_dir: Path, name: str, project: str, *, install: bool = False,
    run: Run = status.run_command,
) -> str | None:  # fmt: skip
    """Why nothing may be done with `project` as the project of add-on `name`, or None.
    `install`: the add-on is about to be registered, so its volumes are looked at too."""
    found = foreign_containers(config_dir, name, project, run)
    if found:
        config, names = next(iter(sorted(found.items())))
        text = (
            f"the Compose project '{project}' of add-on '{name}' belongs to another"
            f" installation on this host: {', '.join(sorted(names))} started from the"
            f" configuration {config}. Nothing was changed. {_LEFT_BEHIND}"
        )
        if install:
            if deployment.has_settings(config_dir, name):
                return (
                    f"{text} Otherwise: this configuration keeps settings of the add-on from"
                    f" before ({config_dir / 'addons' / name}), which name that project."
                    f" 'papaia-ctl addon forget {name}' removes them, or delete the folder when"
                    " the name is not held; generated secrets go with it. In an environment of"
                    " its own (`setup --env`) a later install then gets a project of its own."
                )
            return (
                f"{text} Otherwise: in the default environment an add-on has its name as project."
                " Uninstall it there, or install it in an environment of its own (`setup --env`)."
            )
        other = deployment.scoped_project(config_dir, name)
        return (
            f"{text} Otherwise give the add-on a project of its own in this installation: set"
            f" 'project: {other}' in its entry of {config_dir / 'deployment.yaml'}. It then"
            f" starts with empty volumes; the volumes of '{project}' stay as they are."
        )
    if install and not deployment.has_settings(config_dir, name):
        volumes = _volumes(project, run)
        if volumes:
            return (
                f"the Compose project '{project}' has volumes already ({', '.join(volumes)}),"
                f" and this configuration has no settings of add-on '{name}': they may be the"
                " data of another installation on this host, or of this add-on from before its"
                " name was released with 'addon forget'. Nothing was changed. To use them here,"
                " bring back the settings they were created with"
                f" ({config_dir / 'addons' / name}), for example from a backup. Only volumes"
                " that are surely nobody's go with 'docker volume rm'."
            )
    return None


def _own_project(config_dir: Path, repo_root: Path, name: str) -> str | None:
    """The project of the add-on in this configuration: of its entry, or the one its kept
    settings record. None when nothing here says it."""
    return deployment.addon_project_of(config_dir, repo_root, name) or (
        deployment.recorded_project(config_dir, name)
    )


def restore_refusal(
    config_dir: Path, repo_root: Path, artifacts: Sequence[backup.Artifact], *, whole: bool,
    run: Run = status.run_command,
) -> str | None:  # fmt: skip
    """Why a restore of `artifacts` would overwrite add-on volumes of another installation, or
    None. A restore point names the volumes of the project the add-on had then:

    - Another project than now: the volumes are not the add-on's any more. Refused when one of
      them is there; after the loss of a host none is. A scoped restore (not `whole`) is
      refused either way, because the add-on would not use what it writes.
    - A container, running or stopped, of the project or on one of the volumes that another
      configuration started: refused.
    """
    volumes: dict[str, list[backup.Artifact]] = {}
    for artifact in artifacts:
        if artifact.kind == "volume" and artifact.owner.startswith("addon:"):
            volumes.setdefault(artifact.owner.removeprefix("addon:"), []).append(artifact)
    if not volumes:
        return None
    listing = run(["docker", "volume", "ls", "--format", "{{.Name}}"])
    there = set(listing.stdout.split()) if listing.returncode == 0 else set()
    for name, held in sorted(volumes.items()):
        own = _own_project(config_dir, repo_root, name)
        try:
            declared = purge_volumes.declared(config_dir, repo_root, name)
        except (purge_volumes.PurgeError, KeyError):
            declared = {}
        # A manifest of the first format names no project; nothing is told about it.
        moved = [a for a in held if own and a.project and a.project != own
                 and a.source not in declared and (a.source in there or not whole)]
        if moved:
            then = moved[0].project
            return (
                f"the restore point holds add-on '{name}' under the Compose project '{then}',"
                f" and here it is '{own}': the volumes"
                f" {', '.join(sorted(a.source for a in moved))} may be the data of another"
                " installation on this host. Nothing was changed. Only if they belong to this"
                f" installation, set 'project: {then}' in the entry of the add-on in"
                f" {config_dir / 'deployment.yaml'} (without an entry, write it into"
                f" {config_dir / 'addons' / name / deployment.PROJECT_RECORD}) and run the"
                " command again."
            )
        filters = [(f"label={_PROJECT_LABEL}={project}", project)
                   for project in sorted({a.project for a in held if a.project})]
        filters += [(f"volume={a.source}", None) for a in held]
        for docker_filter, project in filters:
            found = _foreign(config_dir, name, docker_filter, project, run)
            if found:
                config, names = next(iter(sorted(found.items())))
                return (
                    f"the volumes the restore point holds of add-on '{name}'"
                    f" ({', '.join(sorted(a.source for a in held))}) belong to another"
                    f" installation on this host: {', '.join(sorted(names))} started from the"
                    f" configuration {config}. Nothing was changed. {_LEFT_BEHIND}"
                )
    return None

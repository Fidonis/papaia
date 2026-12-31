"""Whose containers and volumes the Compose project of an add-on holds.

Two installations on one Docker engine may record the same project for an add-on: up to core
1.16.1 `addon install` recorded the add-on's name whatever the environment (`--env`) was. A
`docker compose up`, `stop` or `down` of one then acts on the containers of the other. So
papaia-ctl asks here before it acts on an add-on's project.

A container tells by its Compose labels which configuration started it: the core passes the
overrides in `<configuration>/overrides/addons/` to every start, and the root `.env` of the
checkout, which names the configuration. A volume tells nothing. It counts as somebody else's
only when an add-on is installed for the first time (no settings of it in this configuration)
and the project has volumes already.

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

from . import addon_core_env, common, deployment, status

_PROJECT_LABEL = "com.docker.compose.project"
_PS_FORMAT = "\t".join(
    ("{{.Names}}", '{{.Label "' + _PROJECT_LABEL + '"}}',
     '{{.Label "' + _PROJECT_LABEL + '.config_files"}}',
     '{{.Label "' + _PROJECT_LABEL + '.environment_file"}}', "{{.Networks}}")
)  # fmt: skip
_VOLUME_FORMAT = '{{.Label "' + _PROJECT_LABEL + '"}}\t{{.Name}}'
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
            f" configuration {config}. Nothing was changed."
        )
        if install:
            if deployment.has_settings(config_dir, name):
                return (
                    f"{text} This configuration keeps settings of the add-on from before"
                    f" ({config_dir / 'addons' / name}), which name that project. 'papaia-ctl"
                    f" addon forget {name}' removes them, or delete the folder when the name is"
                    " not held; generated secrets go with it. In an environment of its own"
                    " (`setup --env`) a later install then gets a project of its own."
                )
            return (
                f"{text} In the default environment an add-on has its name as project: uninstall"
                " it there, or install it in an environment of its own (`setup --env`)."
            )
        other = deployment.scoped_project(config_dir, name)
        return (
            f"{text} Give the add-on a project of its own in this installation: set"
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

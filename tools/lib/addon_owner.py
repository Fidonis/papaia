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


def _configuration(config_files: str, env_files: str) -> str | None:
    """The configuration directory a container was started from, or None."""
    for path in config_files.replace("\\", "/").split(","):
        match = _OVERRIDE.fullmatch(path.strip())
        if match:
            return match["config"]
    for path in env_files.replace("\\", "/").split(","):
        if path.strip().endswith("/src/.env"):
            try:
                root = common.parse_env_file(Path(path.strip()))
            except (OSError, UnicodeDecodeError):
                return None
            return root.get(addon_core_env.CONFIG_DIR) or None
    return None


def _same(one: str, other: str) -> bool:
    return os.path.realpath(one) == os.path.realpath(other)


def foreign_containers(
    config_dir: Path, name: str, project: str, run: Run = status.run_command
) -> dict[str, list[str]]:
    """Configuration directory -> the containers, running or stopped, of `project` that
    another installation started from it."""
    done = run(["docker", "ps", "--all", "--filter", f"label={_PROJECT_LABEL}={project}",
                "--format", _PS_FORMAT])  # fmt: skip
    if done.returncode != 0:
        return {}
    found: dict[str, list[str]] = {}
    joined: dict[str, set[str]] = {}
    for line in done.stdout.splitlines():
        fields = line.rstrip("\r").split("\t")
        if len(fields) != 5 or fields[1] != project:
            continue
        config = _configuration(fields[2], fields[3])
        if config is None or _same(config, str(config_dir)):
            continue
        found.setdefault(config, []).append(fields[0])
        joined.setdefault(config, set()).update(fields[4].split(","))
    # A configuration directory that was moved: the old one is gone, and the containers are
    # on the networks of this installation, whose names carry its own project.
    core = addon_core_env.values(common.parse_env_file(config_dir / ".env"))[addon_core_env.PROJECT]
    return {
        config: names for config, names in found.items()
        if os.path.isdir(config)
        or not any(net.startswith(f"{core}-{name}-") for net in joined[config])
    }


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
            return text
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
                " data of another installation on this host. Nothing was changed. Volumes"
                " nobody needs any more go with 'docker volume rm'; to use them here, bring"
                f" back the settings they were created with ({config_dir / 'addons' / name})."
            )
    return None

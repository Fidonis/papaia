"""The core profile `connect`: the connection registry (ADR 0021).

`papaia-ctl secrets rotate connect/credentials` replaces the key that seals the
stored credentials: in the running registry it runs `rotate-keys` of papaia-connect,
which makes a new master key active, seals every stored credential again with a new data
key and removes the key files nothing needs any more. The registry journals the change;
papaia-ctl writes one row with the outcome into the host's audit journal. No credential,
key or key id reaches papaia-ctl's output or its row, only the registry's summary line
(counts).

`papaia-ctl addon forget` removes what the registry holds for the service of an
uninstalled module with `remove-service` of papaia-connect (lib/addon_forget.py): a dry
run, the confirmed removal and a second dry run that finds nothing. The command runs with
the owner's login of the database, which the running registry does not have: it is handed
to that one `docker exec` through the environment, never on a command line. The registry
prints counts and account ids, never a value; only lines of that form reach the output.

Both commands need the registry running on this host: it is the only process that holds
the keys, and the key volume is mounted into no other container.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import common, images

PROFILE = "connect"
SERVICE = "connect"
ROTATE_TARGET = "connect/credentials"
ROTATE_TARGETS = (ROTATE_TARGET,)
# The registry's command line inside its image (papaia-connect, `rotate-keys`).
ROTATE_COMMAND = ("/app/.venv/bin/python", "-m", "papaia_connect.main", "rotate-keys")
DOCKER_TIMEOUT_SECONDS = 60
ROTATE_TIMEOUT_SECONDS = 600
_MAX_SUMMARY = 500
# The registry's removal of a service (papaia-connect, `remove-service`), from the first
# release that has it: an older image starts the service on a command it does not know.
REMOVE_COMMAND = ("/app/.venv/bin/python", "-m", "papaia_connect.main", "remove-service")
REMOVE_SINCE = (0, 3, 0)
_IMAGE_VERSION = re.compile(r"papaia-connect:(\d+)\.(\d+)\.(\d+)")
# The owner's login of the registry's database, as `connect-migrate` of the compose file
# builds it (the registry itself refuses to start with it).
OWNER_URL = "CONNECT_MIGRATE_DB_URL"
OWNER_PASSWORD = "CONNECT_OWNER_DB_PASSWORD"
_DB_VOLUME = "connect-db"
# What the registry prints about a service: counts and account ids.
_PLANNED = "dry run, nothing removed: "
_COUNTS = re.compile(
    r"\d+ accounts, \d+ credentials, \d+ mandates, \d+ accounts unbound, \d+ holds?"
)
_ACCOUNT = re.compile(r"  (?:remove account|take the service from account) [A-Za-z0-9._:-]{1,64}")
_CONFIGURED = "a confirmed run is refused: "
# The registry's rule for the name of the person who removes (letters, digits and `._@:-`).
_OPERATOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}")

Runner = Callable[..., subprocess.CompletedProcess]


class ConnectError(Exception):
    """The registry cannot do what was asked; the message says what to do."""


def _container(project: str, run: Runner) -> str:
    try:
        found = run(
            [
                "docker", "ps", "-q",
                "--filter", f"label=com.docker.compose.project={project}",
                "--filter", f"label=com.docker.compose.service={SERVICE}",
                "--filter", "status=running",
            ],
            capture_output=True, text=True, timeout=DOCKER_TIMEOUT_SECONDS, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ConnectError(f"docker did not answer: {exc}") from None
    ids = found.stdout.split() if found.returncode == 0 else []
    if len(ids) != 1:
        raise ConnectError(
            "the registry is not running; start it with 'papaia-ctl start' and run the "
            "command again"
        )
    return ids[0]


def _audit(config_dir: Path, correlation: str, *, failed: bool) -> None:
    """One journal row per rotation; no key, id or value is part of it."""
    event = "connect_credentials_rotated"
    row = images._row("secrets-rotate", event, {"target": ROTATE_TARGET}, correlation)
    row["effect"] = "write"
    if failed:
        row["result"], row["error_code"] = "failed", "rotate_keys_failed"
    images.append_audit(config_dir, row)


def rotate_credentials(
    config_dir: Path, *, correlation: str | None = None, run: Runner = subprocess.run
) -> str:
    """Run `rotate-keys` in the running registry; returns its summary line."""
    config_dir = Path(config_dir)
    correlation = images.correlation_id(correlation)  # checked before anything happens
    root = common.parse_env_file(config_dir / ".env")
    if PROFILE not in common.cluster_profiles(root):
        raise ConnectError(
            "the profile connect is not on; switch it on with "
            "'papaia-ctl setup --connect' first"
        )
    container = _container(root.get("COMPOSE_PROJECT_NAME") or "papaia", run)
    try:
        done = run(
            ["docker", "exec", container, *ROTATE_COMMAND],
            capture_output=True, text=True, timeout=ROTATE_TIMEOUT_SECONDS, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        _audit(config_dir, correlation, failed=True)
        raise ConnectError(f"rotate-keys failed: {type(exc).__name__}") from None
    if done.returncode != 0:
        _audit(config_dir, correlation, failed=True)
        # The registry prints its error code, never a value; only the last line is shown.
        lines = (done.stderr or done.stdout or "").strip().splitlines()
        reason = lines[-1][:_MAX_SUMMARY] if lines else f"exit {done.returncode}"
        raise ConnectError(f"rotate-keys failed: {reason}")
    _audit(config_dir, correlation, failed=False)
    lines = (done.stdout or "").strip().splitlines()
    return lines[-1][:_MAX_SUMMARY] if lines else "rotate-keys finished"


# ─── remove-service ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class Held:
    """What the registry holds for a service: its counts and the accounts, by id."""

    counts: str
    accounts: tuple[str, ...] = ()


def has_database(project: str, run: Runner) -> bool:
    """Whether this host has the registry's database volume: the registry ran here and may
    still hold what it was given while the profile was on."""
    name = f"{project}_{_DB_VOLUME}"
    try:
        found = run(
            ["docker", "volume", "ls", "-q", "--filter", f"name={name}"],
            capture_output=True, text=True, timeout=DOCKER_TIMEOUT_SECONDS, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ConnectError(f"docker did not answer: {exc}") from None
    if found.returncode != 0:
        raise ConnectError("docker does not list the volumes of this host")
    return name in found.stdout.split()


def _removal_container(project: str, run: Runner) -> str:
    """The running registry, when its image has `remove-service`."""
    container = _container(project, run)
    try:
        found = run(
            ["docker", "inspect", "--format", "{{.Config.Image}}", container],
            capture_output=True, text=True, timeout=DOCKER_TIMEOUT_SECONDS, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ConnectError(f"docker did not answer: {exc}") from None
    version = _IMAGE_VERSION.search(found.stdout) if found.returncode == 0 else None
    if version is None or tuple(int(part) for part in version.groups()) < REMOVE_SINCE:
        first = ".".join(str(part) for part in REMOVE_SINCE)
        raise ConnectError(
            f"the running papaia-connect cannot remove a service; that takes {first} or later: "
            "bring the core up to date and run 'papaia-ctl start'"
        )
    return container


def _owner_env(config_dir: Path) -> dict[str, str]:
    """The environment of the `docker exec` that runs with the owner's login."""
    password = ""
    for path in (config_dir / ".env", config_dir / "infra" / "connect" / ".env"):
        password = common.parse_env_file(path).get(OWNER_PASSWORD) or password
    if not password:
        raise ConnectError(f"{OWNER_PASSWORD} is not set; run 'papaia-ctl setup' first")
    url = f"postgresql://connect_owner:{password}@connect-db:5432/connect"
    return {**os.environ, OWNER_URL: url}


def _remove_service(
    config_dir: Path, project: str, service: str, options: list[str], run: Runner
) -> list[str]:
    """One `remove-service` in the running registry: the lines it printed."""
    env = _owner_env(config_dir)
    container = _removal_container(project, run)
    try:
        done = run(
            ["docker", "exec", "-e", OWNER_URL, container, *REMOVE_COMMAND, service, *options],
            capture_output=True, text=True, timeout=ROTATE_TIMEOUT_SECONDS, check=False, env=env,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ConnectError(f"remove-service failed: {type(exc).__name__}") from None
    lines = (done.stdout or "").splitlines()
    if done.returncode != 0:
        # Its own refusal names no value; anything else is not repeated.
        said = next((line for line in lines if line.startswith("not removed: ")), "")
        reason = said[:_MAX_SUMMARY] or f"exit {done.returncode}"
        raise ConnectError(f"remove-service failed: {reason}")
    return lines


def held_for(
    config_dir: Path, project: str, service: str, *, run: Runner = subprocess.run
) -> Held | None:
    """What the registry holds for `service` (a dry run), None when nothing. Raises
    ConnectError when that cannot be told or the registry would refuse the removal."""
    lines = _remove_service(config_dir, project, service, ["--dry-run"], run)
    if f"nothing to remove for service {service}" in lines:
        return None
    counts = ""
    for line in lines:
        if line.startswith(_PLANNED):
            counts = line.removeprefix(_PLANNED)
    if not _COUNTS.fullmatch(counts):
        raise ConnectError("remove-service answered with something that is not a dry run")
    if any(line.startswith(_CONFIGURED) for line in lines):
        raise ConnectError(
            f"papaia-connect still has a client of the service '{service}' configured; take it "
            "out of CONNECT_SERVICE_CLIENTS and CONNECT_DELEGATE_CLIENTS and run "
            "'papaia-ctl start'"
        )
    return Held(counts, tuple(line.strip() for line in lines if _ACCOUNT.fullmatch(line)))


def remove_service(
    config_dir: Path,
    project: str,
    service: str,
    *,
    operator: str,
    reason: str,
    run: Runner = subprocess.run,
) -> None:
    """The confirmed removal; the registry writes its journal entry and audit row."""
    name = operator if _OPERATOR.fullmatch(operator) else "unknown"
    _remove_service(
        config_dir,
        project,
        service,
        ["--confirm", "--operator", name, "--reason", reason],
        run,
    )

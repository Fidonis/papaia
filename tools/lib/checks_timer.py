"""The timer of the host that runs `papaia-ctl checks run` every five minutes.

`papaia-ctl checks timer enable` writes a systemd service and timer for the installation
(`papaia-checks-<project>.service` and `.timer` in /etc/systemd/system), reloads systemd
and starts the timer; `disable` stops it and removes both files; `status` says whether it
is active. Writing system units needs root, as `pki` does for the host's trust store. The
service runs as the owner of the configuration directory, so the files a run writes keep
their owner. A run holds a lock (lib/checks.py), so a run that takes longer than five
minutes is not started twice, and systemd ends a run after TimeoutStartSec.

A host without systemd (a Mac, a WSL distribution without it) gets the command to run from
its own scheduler instead.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from . import status

UNIT_DIR = Path("/etc/systemd/system")
EVERY_MINUTES = 5
TIMEOUT_MINUTES = 30
ACTIVE, INACTIVE, ABSENT, NO_SYSTEMD = "active", "inactive", "absent", "no-systemd"

# Paths systemd takes without quoting or specifier escapes.
_PLAIN_PATH = re.compile(r"\A/[A-Za-z0-9/._+-]+\Z")
_PROJECT = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,62}\Z")

Runner = Callable[[Sequence[str], float], status.CommandResult]


class TimerError(RuntimeError):
    """The timer cannot be written or changed; the message says why."""


@dataclass(frozen=True)
class Host:
    """What the timer touches, replaceable in tests."""

    unit_dir: Path = UNIT_DIR
    run: Runner = status.run_command
    is_root: Callable[[], bool] = lambda: hasattr(os, "geteuid") and os.geteuid() == 0
    has_systemd: Callable[[], bool] = lambda: (
        shutil.which("systemctl") is not None and Path("/run/systemd/system").is_dir()
    )
    owner_of: Callable[[Path], str] = lambda path: _owner_name(path)


def _owner_name(path: Path) -> str:
    import pwd  # POSIX only

    return pwd.getpwuid(path.stat().st_uid).pw_name


def unit_name(project: str) -> str:
    if not _PROJECT.match(project):
        raise TimerError(f"the project name '{project}' cannot name a systemd unit")
    return f"papaia-checks-{project}"


def service_text(repo_root: Path, config_dir: Path, user: str, project: str) -> str:
    for path in (repo_root, config_dir):
        if not _PLAIN_PATH.match(str(path)):
            raise TimerError(
                f"the path '{path}' holds characters a systemd unit would need quoted;"
                " run 'papaia-ctl checks run' from a scheduler of your own instead"
            )
    user_line = f"User={user}\n" if user and user != "root" else ""
    return (
        "# Written by 'papaia-ctl checks timer enable'; removed by 'checks timer disable'.\n"
        "[Unit]\n"
        f"Description=papaia checks of {project} (papaia-ctl checks run)\n"
        "After=docker.service\n"
        "Wants=docker.service\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"{user_line}"
        f"ExecStart={repo_root}/tools/papaia-ctl checks run --config-dir={config_dir}\n"
        f"TimeoutStartSec={TIMEOUT_MINUTES}min\n"
        "Nice=10\n"
    )


def timer_text(project: str) -> str:
    return (
        "# Written by 'papaia-ctl checks timer enable'; removed by 'checks timer disable'.\n"
        "[Unit]\n"
        f"Description=Run the papaia checks of {project} every {EVERY_MINUTES} minutes\n"
        "\n"
        "[Timer]\n"
        f"OnCalendar=*:0/{EVERY_MINUTES}\n"
        "RandomizedDelaySec=30s\n"
        "AccuracySec=30s\n"
        f"Unit={unit_name(project)}.service\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def _systemctl(host: Host, *args: str) -> status.CommandResult:
    return host.run(["systemctl", *args], 60)


def state(project: str, host: Host | None = None) -> str:
    """ACTIVE, INACTIVE (the unit is there, the timer does not run), ABSENT or NO_SYSTEMD."""
    host = host or Host()
    if not host.has_systemd():
        return NO_SYSTEMD
    name = unit_name(project)
    if not (host.unit_dir / f"{name}.timer").exists():
        return ABSENT
    done = _systemctl(host, "is-active", f"{name}.timer")
    return ACTIVE if done.returncode == 0 and done.stdout.strip() == "active" else INACTIVE


def _require(host: Host, verb: str) -> None:
    if not host.has_systemd():
        raise TimerError(
            "this host has no systemd: run 'papaia-ctl checks run' every"
            f" {EVERY_MINUTES} minutes from its own scheduler (cron, launchd)"
        )
    if not host.is_root():
        raise TimerError(f"'checks timer {verb}' writes system units: run it as root (sudo)")


def enable(repo_root: Path, config_dir: Path, project: str, host: Host | None = None) -> str:
    """Write both units and start the timer; idempotent. Returns the timer's name."""
    host = host or Host()
    _require(host, "enable")
    name = unit_name(project)
    user = host.owner_of(Path(config_dir))
    files = {
        host.unit_dir / f"{name}.service": service_text(
            Path(repo_root), Path(config_dir), user, project
        ),
        host.unit_dir / f"{name}.timer": timer_text(project),
    }
    for path, text in files.items():
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(text, encoding="utf-8", newline="\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
    for args in (("daemon-reload",), ("enable", "--now", f"{name}.timer")):
        done = _systemctl(host, *args)
        if done.returncode != 0:
            raise TimerError(
                f"systemctl {' '.join(args)} failed: "
                f"{status.first_line(done.stderr) or done.returncode}"
            )
    return f"{name}.timer"


def leftover(config_dir: Path, project: str, host: Host | None = None) -> str | None:
    """For `uninstall`, before the configuration goes: the timer of this configuration is
    removed when run as root, else the commands that remove it are named. None when there
    is no timer of this configuration."""
    host = host or Host()
    name = unit_name(project)
    service = host.unit_dir / f"{name}.service"
    timer = host.unit_dir / f"{name}.timer"
    try:
        text = service.read_text(encoding="utf-8")
    except OSError:
        return None
    if f"--config-dir={config_dir}\n" not in text:
        return None
    if host.has_systemd() and host.is_root():
        disable(project, host)
        return "The check timer is stopped and removed."
    return (
        f"WARNING: the check timer {name}.timer stays installed; remove it with:\n"
        f"  sudo systemctl disable --now {name}.timer\n"
        f"  sudo rm {timer} {service}\n"
        "  sudo systemctl daemon-reload"
    )


def disable(project: str, host: Host | None = None) -> bool:
    """Stop the timer and remove both units. False when there was none."""
    host = host or Host()
    _require(host, "disable")
    name = unit_name(project)
    paths = [host.unit_dir / f"{name}.timer", host.unit_dir / f"{name}.service"]
    if not any(path.exists() for path in paths):
        return False
    _systemctl(host, "disable", "--now", f"{name}.timer")
    for path in paths:
        path.unlink(missing_ok=True)
    done = _systemctl(host, "daemon-reload")
    if done.returncode != 0:
        raise TimerError(
            f"systemctl daemon-reload failed: {status.first_line(done.stderr) or done.returncode}"
        )
    return True

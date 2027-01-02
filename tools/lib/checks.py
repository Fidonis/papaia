"""Operator alerting: health checks the add-ons declare and the core runs.

A container can be healthy while the service no longer does its job. An add-on declares
checks that look at the job itself, in `papaia-app.yaml`:

    checks:
      - id: mail-fetch-failures            # unique in the add-on
        service: paperless                 # a service of the add-on's compose project
        command: [python3, manage.py, mail_failures, --since, 24h]
        every: 1h                          # 5m to 7d
        severity: high                     # high: a failure; low: a warning
        timeout: 120                       # seconds, default 60, at most 600

`every` takes an interval, not a cron expression: the checks are run by one timer of the
host, and an interval is all it needs to decide what is due. A check exits 0 when all is
well; otherwise it prints a short reason (no personal data) and exits non-zero.

`papaia-ctl checks run`, started by the timer of `papaia-ctl checks timer enable` every
five minutes, runs every check that is due inside the running container of its service,
and the core's own checks next to them: unhealthy or restarting containers, disk space
(also against `ALERT_DISK_PERCENT`) and certificates (`papaia-ctl doctor`'s
`container_health`, `disk_space` and `certs`). One run at a time (a lock in `state/`), and
a run stops starting checks after RUN_BUDGET seconds.

The results go to `state/checks.json` (what the next run compares against, 0600) and to
`platform/checks.json` (format `papaia.checks/1`, the last result of every check, for the
manager; docs/alerting.md). One digest mail per run goes through the internal mail relay
(ADR 0007) to `ALERT_MAIL_TO`: for a new problem, again while one persists
(`ALERT_REPEAT_HOURS`, default 24), and once for a recovery. No mail while all is well. The
subject holds fixed words and the ids of the checks only; what a check prints goes into
the body, without control characters and at most REASON_LIMIT bytes per check.
`ALERT_CHECKS_DISABLED` lists checks (`<addon>/<id>`, `core/<id>`) that do not run.
"""

from __future__ import annotations

import contextlib
import email.message
import email.utils
import json
import os
import re
import socket
import subprocess
import sys
import time
import unicodedata
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from . import common, deployment, status

KEY = "checks"
CORE = "core"
STATE_FILE = Path("state") / "checks.json"
LOCK_FILE = Path("state") / "checks.lock"
RESULTS_FILE = Path("platform") / "checks.json"
RESULTS_FORMAT = "papaia.checks/1"

ENV_MAIL_TO = "ALERT_MAIL_TO"
ENV_REPEAT = "ALERT_REPEAT_HOURS"
ENV_DISK = "ALERT_DISK_PERCENT"
ENV_DISABLED = "ALERT_CHECKS_DISABLED"
DEFAULT_REPEAT_HOURS = 24
MAX_REPEAT_HOURS = 24 * 30
DEFAULT_DISK_PERCENT = 90
MIN_DISK_PERCENT = 50
MAX_DISK_PERCENT = 99

MIN_EVERY = 300
MAX_EVERY = 7 * 86400
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 600
MAX_CHECKS = 32
MAX_ARGS = 32
MAX_ARG = 512
REASON_LIMIT = 1024  # bytes of UTF-8 per check
REASON_LINES = 10
SUBJECT_KEYS = 5
# A run starts no further check after this many seconds; the rest is due next time.
RUN_BUDGET = 15 * 60
SEVERITIES = ("high", "low")

OK, FAIL, WARN, SKIP, OFF, PENDING = "ok", "fail", "warn", "skip", "off", "pending"
PROBLEMS = (FAIL, WARN)
STATUSES = (OK, FAIL, WARN, SKIP, OFF, PENDING)

_FIELDS = frozenset({"id", "service", "command", "every", "severity", "timeout"})
_ID_RE = re.compile(r"\A[a-z][a-z0-9-]{0,47}\Z")
_ADDON_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,62}\Z")
_SERVICE_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}\Z")
_EVERY_RE = re.compile(r"\A([1-9][0-9]{0,4})(m|h|d)\Z")
_UNITS = {"m": 60, "h": 3600, "d": 86400}
_MAIL_RE = re.compile(r"\A[^@\s,;<>\"()\[\]\\]+@[^@\s,;<>\"()\[\]\\]+\.[^@\s,;<>\"()\[\]\\]+\Z")
# Unicode categories removed from what a check prints: controls, formats (bidi overrides,
# zero-width characters), line and paragraph separators, private use, surrogates and
# unassigned code points. A line feed is the only control that stays.
_DROPPED = frozenset({"Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Cn"})


class ChecksError(ValueError):
    """A malformed `checks` declaration."""


class Busy(RuntimeError):
    """Another check run holds the lock."""


@dataclass(frozen=True)
class Check:
    addon: str
    id: str
    service: str
    command: tuple[str, ...]
    every: int  # seconds
    severity: str
    timeout: int

    @property
    def key(self) -> str:
        return f"{self.addon}/{self.id}"


# The core's own checks: `papaia-ctl doctor` checks whose `fail` is a failure and `warn`
# a warning, and the native check of the backup catalogue (NATIVE_CORE). (id, source, every)
CORE_CHECKS: tuple[tuple[str, str, int], ...] = (
    ("containers", "container_health", 300),
    ("disk", "disk_space", 3600),
    ("certificates", "certs", 86400),
    ("backups", "backups", 3600),
)
# Core checks that exist only while what they look at is on, so `checks list` of an
# installation without it stays as it was: (id, source, every), after CORE_CHECKS.
KEY_SERVICE_CHECK = ("key-service", "key-service", 300)


# ── declarations ──────────────────────────────────────────────────────────────


def parse_every(value: object) -> int | None:
    """`5m`, `1h`, `7d` -> seconds, None when it is not one or out of 5m..7d."""
    match = _EVERY_RE.match(value) if isinstance(value, str) else None
    if not match:
        return None
    seconds = int(match.group(1)) * _UNITS[match.group(2)]
    return seconds if MIN_EVERY <= seconds <= MAX_EVERY else None


def every_text(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def declarations(manifest: dict, name: str) -> list[Check]:
    """The checks add-on `name` declares. Raises ChecksError naming the field."""
    raw = manifest.get(KEY) if isinstance(manifest, dict) else None
    if raw is None:
        return []
    if not isinstance(raw, list) or not raw or len(raw) > MAX_CHECKS:
        raise ChecksError(f"checks must list 1 to {MAX_CHECKS} checks")
    found: list[Check] = []
    for index, item in enumerate(raw):
        where = f"checks[{index}]"
        if not isinstance(item, dict):
            raise ChecksError(f"{where} must be a mapping with id, service, command, every")
        if "schedule" in item:
            raise ChecksError(
                f"{where}.schedule is not read: use every: with minutes, hours or days"
                " (5m to 7d) instead of a cron expression"
            )
        unknown = sorted(str(key) for key in set(item) - _FIELDS)
        if unknown:
            raise ChecksError(f"{where} has unknown field(s): {', '.join(unknown)}")
        check_id = item.get("id")
        if not isinstance(check_id, str) or not _ID_RE.match(check_id):
            raise ChecksError(
                f"{where}.id must start with a letter and hold lower-case letters, digits"
                " and '-' (at most 48)"
            )
        if any(check.id == check_id for check in found):
            raise ChecksError(f"{where}.id '{check_id}' is declared twice")
        service = item.get("service")
        if not isinstance(service, str) or not _SERVICE_RE.match(service):
            raise ChecksError(f"{where}.service must name a service of the add-on")
        command = item.get("command")
        if (
            not isinstance(command, list)
            or not command
            or len(command) > MAX_ARGS
            or not all(
                isinstance(arg, str) and arg and len(arg) <= MAX_ARG and "\x00" not in arg
                for arg in command
            )
        ):
            raise ChecksError(
                f"{where}.command must list 1 to {MAX_ARGS} non-empty strings (no shell)"
            )
        every = parse_every(item.get("every"))
        if every is None:
            raise ChecksError(f"{where}.every must be minutes, hours or days (5m to 7d)")
        severity = item.get("severity", "high")
        if severity not in SEVERITIES:
            raise ChecksError(f"{where}.severity must be high or low")
        timeout = item.get("timeout", DEFAULT_TIMEOUT)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, int)
            or not 1 <= timeout <= MAX_TIMEOUT
        ):
            raise ChecksError(f"{where}.timeout must be 1 to {MAX_TIMEOUT} seconds")
        found.append(Check(name, check_id, service, tuple(command), every, severity, timeout))
    return found


def check_manifest(manifest: dict, name: str, services: Sequence[str] | None = None) -> None:
    """For the compatibility gate: raises ChecksError for a malformed declaration, and for
    a check whose service is not one of `services` (the add-on's compose services) when
    they are known."""
    declared = declarations(manifest, name)
    if services is None:
        return
    known = set(services)
    for check in declared:
        if check.service not in known:
            raise ChecksError(
                f"checks: '{check.id}' names the service '{check.service}', which the"
                " add-on's compose file does not have"
            )


def compose_services(addon_path: Path) -> list[str] | None:
    """The services of the add-on's docker-compose.yml, None when the file cannot be read
    (the gate then checks no service)."""
    try:
        doc = yaml.safe_load((Path(addon_path) / "docker-compose.yml").read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    services = doc.get("services") if isinstance(doc, dict) else None
    return [str(name) for name in services] if isinstance(services, dict) else None


# ── settings ──────────────────────────────────────────────────────────────────


def mail_addresses(value: str) -> tuple[list[str], list[str]]:
    """The addresses of `ALERT_MAIL_TO` (comma-separated) and the reason for each that is
    not one: a plain address each, no names, no line breaks."""
    good: list[str] = []
    bad: list[str] = []
    if "\n" in value or "\r" in value:
        return [], [f"{ENV_MAIL_TO} must not contain a line break"]
    for address in (a.strip() for a in value.split(",")):
        if not address:
            continue
        if _MAIL_RE.match(address) and address not in good:
            good.append(address)
        elif address not in good:
            bad.append(f"{ENV_MAIL_TO}: '{_printable(address)}' is not a plain mail address")
    return good, bad


def _printable(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch) not in _DROPPED)[:80]


@dataclass(frozen=True)
class Settings:
    mail_to: tuple[str, ...]
    repeat_seconds: int
    disk_percent: int
    disabled: frozenset[str]
    problems: tuple[str, ...]

    @classmethod
    def from_env(cls, env: dict[str, str]) -> Settings:
        mail_to, problems = mail_addresses(env.get(ENV_MAIL_TO, ""))
        repeat = DEFAULT_REPEAT_HOURS
        raw = env.get(ENV_REPEAT, "").strip()
        if raw:
            if raw.isdigit() and 1 <= int(raw) <= MAX_REPEAT_HOURS:
                repeat = int(raw)
            else:
                problems.append(
                    f"{ENV_REPEAT}: '{_printable(raw)}' is not 1 to {MAX_REPEAT_HOURS} hours;"
                    f" {DEFAULT_REPEAT_HOURS} used"
                )
        disk = DEFAULT_DISK_PERCENT
        raw = env.get(ENV_DISK, "").strip()
        if raw:
            if raw.isdigit() and MIN_DISK_PERCENT <= int(raw) <= MAX_DISK_PERCENT:
                disk = int(raw)
            else:
                problems.append(
                    f"{ENV_DISK}: '{_printable(raw)}' is not {MIN_DISK_PERCENT} to"
                    f" {MAX_DISK_PERCENT} percent; {DEFAULT_DISK_PERCENT} used"
                )
        disabled = frozenset(
            item.strip() for item in env.get(ENV_DISABLED, "").split(",") if item.strip()
        )
        return cls(tuple(mail_to), repeat * 3600, disk, disabled, tuple(problems))

    @classmethod
    def load(cls, config_dir: Path) -> Settings:
        return cls.from_env(common.parse_env_file(Path(config_dir) / ".env"))


# ── collection ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Planned:
    check: Check
    project: str | None  # the add-on's compose project; None for a core check
    doctor: str | None  # the doctor check of a core check


def planned(config_dir: Path, repo_root: Path) -> tuple[list[Planned], list[str]]:
    """Every check of the installation: the core's, then those of the active add-ons in
    deployment order, and a note per add-on whose declaration is malformed."""
    from . import connect_keys

    core = CORE_CHECKS + ((KEY_SERVICE_CHECK,) if connect_keys.enabled(config_dir) else ())
    found = [
        Planned(Check(CORE, cid, "", (), every, "high", DEFAULT_TIMEOUT), None, doctor_name)
        for cid, doctor_name, every in core
    ]
    notes: list[str] = []
    for addon in deployment.active_addons(deployment.load(config_dir) or {}):
        name = addon.get("name")
        if not isinstance(name, str) or not addon.get("path"):
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        if not isinstance(manifest, dict) or manifest.get(KEY) is None:
            continue
        if not _ADDON_RE.match(name):
            notes.append(f"add-on '{_printable(name)}': its name cannot carry checks")
            continue
        try:
            declared = declarations(manifest, name)
        except ChecksError as exc:
            notes.append(f"add-on '{name}': {exc}; its checks do not run")
            continue
        project = deployment.addon_project(addon, repo_root)
        found += [Planned(check, project, None) for check in declared]
    return found, notes


# ── running ───────────────────────────────────────────────────────────────────

Runner = Callable[..., status.CommandResult]


def _exec(
    argv: Sequence[str], timeout: float, stdin: bytes | None = None
) -> status.CommandResult:
    """`docker exec` without a shell, the one place the checks run a command: the argument
    list a check declares, in the running container of its add-on's service, and the relay's
    `sendmail` with the mail on standard input. Never raises: a missing binary and a timeout
    come back as 127 and 124, as from status.run_command."""
    try:
        done = subprocess.run(  # noqa: S603 - argument list, no shell
            list(argv), input=stdin, capture_output=True, timeout=timeout, check=False
        )
    except FileNotFoundError:
        return status.CommandResult(127, "", f"{argv[0]}: command not found")
    except subprocess.TimeoutExpired:
        return status.CommandResult(124, "", f"{argv[0]} timed out after {timeout:g}s")
    except (OSError, subprocess.SubprocessError) as exc:
        return status.CommandResult(126, "", f"{argv[0]}: {exc}")
    return status.CommandResult(
        done.returncode,
        done.stdout.decode("utf-8", "replace"),
        done.stderr.decode("utf-8", "replace"),
    )


def _clean_line(line: str) -> str:
    return "".join(
        " " if ch == "\t" else ch
        for ch in line
        if ch == "\t" or unicodedata.category(ch) not in _DROPPED
    ).rstrip()


def reason_of(text: str) -> str:
    """What a check prints, made safe for a mail body and a JSON file: no control or
    format characters but the line feed, at most REASON_LINES lines and REASON_LIMIT bytes
    of UTF-8 (the end wins: it usually holds the error)."""
    lines = [_clean_line(line) for line in text.replace("\r\n", "\n").split("\n")]
    lines = [line for line in lines if line.strip()][-REASON_LINES:]
    reason = "\n".join(lines)
    data = reason.encode("utf-8")
    if len(data) > REASON_LIMIT:
        reason = data[-REASON_LIMIT:].decode("utf-8", "ignore").lstrip("\n")
    return reason


def _container(run: Runner, project: str, service: str) -> str | None:
    done = run(
        [
            "docker", "ps", "-q",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", f"label=com.docker.compose.service={service}",
            # Not a one-off container of `compose run`: the check belongs to the service.
            "--filter", "label=com.docker.compose.oneoff=False",
            "--filter", "status=running",
        ],
        status.DOCKER_TIMEOUT_SECONDS,
    )
    ids = done.stdout.split() if done.returncode == 0 else []
    return ids[0] if ids else None


def _run_addon_check(item: Planned, probe: Runner, execute: Runner) -> tuple[str, str]:
    check = item.check
    container = _container(probe, item.project or "", check.service)
    if container is None:
        return SKIP, f"the service '{check.service}' does not run"
    done = execute(["docker", "exec", container, *check.command], check.timeout)
    if done.returncode == 0:
        return OK, ""
    problem = FAIL if check.severity == "high" else WARN
    if done.returncode == 124:
        return problem, f"no answer within {check.timeout} s"
    reason = reason_of(done.stdout + "\n" + done.stderr) or f"exit code {done.returncode}"
    return problem, reason


def _disk_over(details: dict, limit: int) -> list[str]:
    """The measured paths of `doctor disk_space` that are at least `limit` percent full."""
    over = []
    for path in details.get("paths") or []:
        total, free = path.get("total_bytes"), path.get("free_bytes")
        if not isinstance(total, int) or not isinstance(free, int) or total <= 0:
            continue
        used = round(100 * (total - free) / total)
        if used >= limit:
            over.append(f"{path.get('label', '?')} {used} % full (limit {limit} %)")
    return over


def check_backups(config_dir: Path) -> tuple[str, str]:
    """The newest restore point of the backup catalogue (`backup.yaml` in the backup target)
    must have ended `ok`: a `partial` or `failed` one is a failure until a later backup ends
    well. Skipped while there is no target or no restore point; an unreadable catalogue is a
    warning. The core records no schedule, so the age of the last backup is not judged."""
    from . import backup  # backup is heavy; only a run needs it

    target = common.parse_env_file(Path(config_dir) / ".env").get("PAPAIA_BACKUP_DIR", "")
    if not target or common.is_placeholder(target):
        return SKIP, "no backup target set (PAPAIA_BACKUP_DIR)"
    try:
        points = backup.load_index(Path(target).expanduser()).get("backups") or []
    except (backup.BackupError, OSError, AttributeError):
        return WARN, "the backup catalogue (backup.yaml) cannot be read"
    points = [point for point in points if isinstance(point, dict)]
    if not points:
        return SKIP, "no restore point yet"
    newest = max(points, key=lambda point: str(point.get("created_at", "")))
    outcome = str(newest.get("result", "?"))
    if outcome == "ok":
        return OK, ""
    return FAIL, reason_of(
        f"the newest restore point {_printable(str(newest.get('id', '?')))}"
        f" ({_printable(str(newest.get('created_at', '?')))}) ended {_printable(outcome)}"
    )


def check_key_service(config_dir: Path) -> tuple[str, str]:
    """The key service of the connection registry (lib/connect_keys.py): a failure while it
    has been sealed for longer than CONNECT_KEYSERVICE_SEALED_MINUTES (15), while it does not
    run or answer, or while a service token ends within CONNECT_KEYSERVICE_TOKEN_WARN_DAYS
    (7). A token that is due is renewed here. Skipped while the profile is off."""
    from . import connect_keys

    repo_root = Path(__file__).resolve().parents[2]
    found, text = connect_keys.evaluate(config_dir, repo_root, auto_renew=True)
    mapping = {"pass": OK, "warn": WARN, "fail": FAIL, "skip": SKIP}
    return mapping[found], reason_of(text) if found != "pass" else ""


NATIVE_CORE: dict[str, Callable[[Path], tuple[str, str]]] = {
    "backups": check_backups,
    "key-service": check_key_service,
}


def _run_core_check(
    item: Planned, config_dir: Path, repo_root: Path, run: Runner, now: datetime,
    settings: Settings,
) -> tuple[str, str]:
    native = NATIVE_CORE.get(item.doctor or "")
    if native is not None:
        return native(config_dir)
    from . import doctor  # doctor is heavy; only a run needs it

    ctx = doctor.Context(config_dir, repo_root, run=run, probes=doctor.Probes(), now=now)
    result = dict(doctor.CHECKS)[item.doctor or ""](ctx)
    mapped = {doctor.FAIL: FAIL, doctor.WARN: WARN, doctor.SKIP: SKIP}.get(result.status, OK)
    reason = "" if mapped in (OK, SKIP) else result.summary
    if item.doctor == "disk_space" and mapped != SKIP:
        over = _disk_over(result.details, settings.disk_percent)
        if over:
            mapped = FAIL
            reason = "; ".join([*over, *([reason] if reason else [])])
    if mapped == SKIP:
        reason = result.summary
    return mapped, reason_of(reason)


def stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_stamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def load_state(config_dir: Path) -> dict:
    path = Path(config_dir) / STATE_FILE
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"checks": {}}
    if not isinstance(doc, dict) or not isinstance(doc.get("checks"), dict):
        return {"checks": {}}
    doc["checks"] = {k: v for k, v in doc["checks"].items() if isinstance(v, dict)}
    return doc


def _due(previous: dict | None, every: int, now: datetime) -> bool:
    # 30 s early: a timer of five minutes must not push a check of five minutes to ten.
    last = parse_stamp((previous or {}).get("last_run"))
    return last is None or (now - last).total_seconds() >= every - 30


@contextlib.contextmanager
def run_lock(config_dir: Path) -> Iterator[None]:
    """One check run at a time: an exclusive lock on `state/checks.lock`. Raises Busy when
    another run holds it."""
    import fcntl  # POSIX only, like the timer that starts a run

    path = Path(config_dir) / LOCK_FILE
    common.ensure_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Busy("another check run is under way") from exc
        yield
    finally:
        os.close(fd)


# ── alert mail ────────────────────────────────────────────────────────────────

Sender = Callable[[Path, str, Sequence[str], bytes], str | None]


def send_through_relay(
    config_dir: Path, sender: str, recipients: Sequence[str], message: bytes,
    probe: Runner = status.run_command, execute: Runner = _exec,
) -> str | None:
    """Hand the message to the `sendmail` of the relay inside its container: no network
    path from the host is needed. Returns None when it was accepted, else the reason."""
    from . import smtp

    container = _container(probe, status.compose_project(config_dir), smtp.SERVICE)
    if container is None:
        return "the mail relay does not run (profile smtp, 'papaia-ctl setup --smtp')"
    done = execute(
        ["docker", "exec", "-i", container, "sendmail", "-i", "-f", sender, "--", *recipients],
        60, message,
    )
    if done.returncode != 0:
        return reason_of(done.stderr) or f"sendmail ended with exit code {done.returncode}"
    return None


def subject(failing: Sequence[str], recovered: Sequence[str]) -> str:
    """Fixed words and the keys of the checks, nothing a check printed."""
    head, keys = ("failing", failing) if failing else ("recovered", recovered)
    shown = [
        key for key in sorted(keys)
        if _ADDON_RE.match(key.partition("/")[0]) and _ID_RE.match(key.partition("/")[2])
    ][:SUBJECT_KEYS]
    more = " and more" if len(keys) > len(shown) else ""
    return f"papaia alert: {head} {', '.join(shown) or 'checks'}{more}"


def _block(key: str, entry: dict) -> list[str]:
    since = entry.get("since") or entry.get("last_run") or "-"
    lines = [f"{str(entry.get('status', '?')).upper():4}  {key}  (since {since})"]
    if entry.get("skipped"):
        lines.append(f"      not run this time: {entry['skipped']}")
    lines += [f"      {line}" for line in (entry.get("reason") or "").splitlines()]
    return lines


def compose_mail(
    host: str, sender: str, recipients: Sequence[str], problems: dict[str, dict],
    recovered: dict[str, dict], now: datetime,
) -> bytes:
    msg = email.message.EmailMessage()
    msg["Subject"] = subject(sorted(problems), sorted(recovered))
    msg["From"] = email.utils.formataddr(("papaia-ctl", sender))
    msg["To"] = ", ".join(recipients)
    msg["Date"] = email.utils.format_datetime(now)
    msg["Message-ID"] = email.utils.make_msgid(domain=sender.rpartition("@")[2] or None)
    lines = [f"Check run of {stamp(now)} on {_clean_line(host)}.", ""]
    if problems:
        lines.append("Failing:")
        for key, entry in sorted(problems.items()):
            lines += _block(key, entry)
        lines.append("")
    if recovered:
        lines.append("Recovered:")
        lines += [f"OK    {key}" for key in sorted(recovered)]
        lines.append("")
    lines += [
        "'papaia-ctl checks list' shows every check and its last result.",
        f"A check is switched off by naming it in {ENV_DISABLED} in the root .env.",
    ]
    msg.set_content("\n".join(lines) + "\n")
    return msg.as_bytes()


def _audit(config_dir: Path, recipients: int, problems: int, recovered: int) -> None:
    from . import images  # images is heavy; only a sent mail needs it

    row = images._row(
        "checks-run", "alert_mail_sent",
        {"recipients": recipients, "failing": problems, "recovered": recovered}, None,
    )
    row["effect"] = "check"
    images.append_audit(config_dir, row)


def _deliver(
    config_dir: Path, settings: Settings, failing: dict[str, dict],
    recovered: dict[str, dict], moment: datetime, *, sender: Sender | None, probe: Runner,
    execute: Runner, host: str | None,
) -> str | None:
    if not settings.mail_to:
        return f"{ENV_MAIL_TO} is not set in the root .env"
    from . import smtp

    relay = smtp.Settings.load(config_dir)
    if not relay.from_address:
        return "the mail relay has no sender address ('papaia-ctl setup --smtp')"
    message = compose_mail(
        host or socket.gethostname(), relay.from_address, settings.mail_to, failing,
        recovered, moment,
    )

    def through_relay(c: Path, f: str, r: Sequence[str], m: bytes) -> str | None:
        return send_through_relay(c, f, r, m, probe, execute)

    reason = (sender or through_relay)(config_dir, relay.from_address, settings.mail_to,
                                       message)
    if reason is None:
        try:
            _audit(config_dir, len(settings.mail_to), len(failing), len(recovered))
        except OSError as exc:
            # The mail is out: losing the run's state would send it again every time.
            print(f"WARNING: the alert mail was sent, but its audit row could not be written:"
                  f" {exc}", file=sys.stderr)
    return reason


# ── run ───────────────────────────────────────────────────────────────────────


def run(
    config_dir: Path,
    repo_root: Path,
    *,
    every_check: bool = False,
    mail: bool = True,
    runner: Runner | None = None,
    sender: Sender | None = None,
    now: datetime | None = None,
    host: str | None = None,
    clock: Callable[[], float] = time.monotonic,
    budget: float = RUN_BUDGET,
) -> dict:
    """Run the checks that are due (all with `every_check`), record the results and send
    one digest mail when something is new, persists past the repeat interval or recovered.
    Returns the results document (RESULTS_FILE). The caller holds `run_lock`. `runner`
    replaces both Docker probes (status.run_command) and `docker exec` (_exec) in tests."""
    config_dir = Path(config_dir)
    probe: Runner = runner or status.run_command
    execute: Runner = runner or _exec
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    started = clock()
    settings = Settings.load(config_dir)
    for problem in settings.problems:
        print(f"WARNING: {problem}", file=sys.stderr)
    items, notes = planned(config_dir, repo_root)
    for note in notes:
        print(f"NOTE: {note}", file=sys.stderr)
    known = {item.check.key for item in items}
    for key in sorted(settings.disabled - known):
        print(f"NOTE: {ENV_DISABLED} names '{_printable(key)}', which is no check here",
              file=sys.stderr)
    previous: dict[str, dict] = load_state(config_dir)["checks"]
    current: dict[str, dict] = {}
    postponed = 0
    now_stamp = stamp(moment)
    for item in items:
        check = item.check
        before = previous.get(check.key)
        base = {"every": check.every, "severity": check.severity}
        if check.key in settings.disabled:
            current[check.key] = {**base, "status": OFF, "reason": "", "last_run": None}
            continue
        if not every_check and not _due(before, check.every, moment):
            current[check.key] = {**(before or {}), **base}
            continue
        if clock() - started > budget:
            postponed += 1
            current[check.key] = (
                {**before, **base} if before
                else {**base, "status": PENDING, "reason": "", "last_run": None}
            )
            continue
        try:
            if item.doctor:
                result, reason = _run_core_check(item, config_dir, repo_root, probe, moment,
                                                 settings)
            else:
                result, reason = _run_addon_check(item, probe, execute)
        except Exception as exc:  # noqa: BLE001 - one broken check must not silence the rest
            result = FAIL if check.severity == "high" else WARN
            reason = reason_of(f"the check could not run: {type(exc).__name__}: {exc}")
        entry: dict[str, Any] = {**base, "status": result, "reason": reason,
                                 "last_run": now_stamp}
        was_problem = before is not None and before.get("status") in PROBLEMS
        if result in PROBLEMS:
            entry["since"] = (before or {}).get("since") if was_problem else now_stamp
            entry["last_alert"] = (before or {}).get("last_alert") if was_problem else None
        elif result == SKIP and before is not None and was_problem:
            # Not known now: what was known stays, so a stopped service neither recovers
            # nor fails anew.
            entry.update(status=before["status"], reason=before.get("reason", ""),
                         skipped=reason, since=before.get("since"),
                         last_alert=before.get("last_alert"))
        elif result == SKIP and before is not None and before.get("recovered"):
            entry["recovered"] = True  # still owed
        elif result == OK and before and (
            (was_problem and before.get("last_alert")) or before.get("recovered")
        ):
            # A recovery is told once, and only after its problem was: a recovery that no
            # mail could tell yet stays owed.
            entry["recovered"] = True
        current[check.key] = entry
    if postponed:
        print(f"NOTE: {postponed} check(s) did not start within {budget:g} s; they are due"
              " at the next run", file=sys.stderr)

    # A problem no mail has told yet, or one whose last mail is older than the repeat
    # interval. What is not sent stays owed: `last_alert` is set only by a sent mail.
    alert = [
        key for key, entry in current.items()
        if entry.get("status") in PROBLEMS and (
            not entry.get("last_alert")
            or (moment - (parse_stamp(entry["last_alert"]) or moment)).total_seconds()
            >= settings.repeat_seconds
        )
    ]
    recovered = {key: entry for key, entry in current.items() if entry.pop("recovered", False)}
    sent = False
    if (alert or recovered) and mail and settings.mail_to:
        failing = {k: e for k, e in current.items() if e.get("status") in PROBLEMS}
        reason = _deliver(config_dir, settings, failing, recovered, moment, sender=sender,
                          probe=probe, execute=execute, host=host)
        if reason is None:
            sent = True
            for key in failing:
                current[key]["last_alert"] = now_stamp
        else:
            print(f"WARNING: no alert mail: {reason}", file=sys.stderr)
    if not sent:
        for key in recovered:
            current[key]["recovered"] = True

    common.atomic_write_private(
        config_dir / STATE_FILE,
        json.dumps({"checks": current}, indent=2, sort_keys=True) + "\n",
    )
    doc = results_document(current, moment)
    common.atomic_write(config_dir / RESULTS_FILE, json.dumps(doc, indent=2, sort_keys=True)
                        + "\n")
    os.chmod(config_dir / RESULTS_FILE, 0o644)
    return doc


def results_document(current: dict[str, dict], moment: datetime) -> dict:
    """What the manager shows: per check its last result, never more than the reason."""
    rows = []
    for key, entry in sorted(current.items()):
        addon, _, check_id = key.partition("/")
        state = entry.get("status")
        rows.append({
            "addon": addon,
            "id": check_id,
            "status": state if state in STATUSES else PENDING,
            "reason": entry.get("reason") or "",
            "last_run": entry.get("last_run"),
            "since": entry.get("since"),
            "severity": entry.get("severity", "high"),
            "every_seconds": entry.get("every"),
        })
    return {"format": RESULTS_FORMAT, "generated_at": stamp(moment), "checks": rows}


def last_run(config_dir: Path) -> datetime | None:
    """When the last check run wrote its results, from RESULTS_FILE."""
    try:
        doc = json.loads((Path(config_dir) / RESULTS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return parse_stamp(doc.get("generated_at")) if isinstance(doc, dict) else None


def listing(config_dir: Path, repo_root: Path) -> dict:
    """Every declared check with its last result, read only."""
    items, notes = planned(config_dir, repo_root)
    settings = Settings.load(config_dir)
    known = load_state(config_dir)["checks"]
    rows = []
    for item in items:
        check = item.check
        entry = known.get(check.key, {})
        rows.append({
            "addon": check.addon,
            "id": check.id,
            "service": check.service or None,
            "every_seconds": check.every,
            "severity": check.severity,
            "disabled": check.key in settings.disabled,
            "status": entry.get("status"),
            "reason": entry.get("reason") or "",
            "last_run": entry.get("last_run"),
            "since": entry.get("since"),
        })
    return {
        "checks": rows,
        "notes": notes + list(settings.problems),
        "mail_to_set": bool(settings.mail_to),
    }


def format_listing(doc: dict, mail_to: Sequence[str]) -> str:
    lines = []
    for row in doc["checks"]:
        state = OFF if row["disabled"] else (row["status"] or "never run")
        lines.append(
            f"{row['addon']}/{row['id']}  every {every_text(row['every_seconds'])}"
            f"  {row['severity']}  [{state}]  last run {row['last_run'] or '-'}"
        )
        lines += [f"    {line}" for line in (row["reason"] or "").splitlines()]
    target = ", ".join(mail_to) or f"nobody ({ENV_MAIL_TO} is not set)"
    lines.append(f"Alerts go to: {target}")
    lines += [f"NOTE: {note}" for note in doc["notes"]]
    return "\n".join(lines)


# ── command ───────────────────────────────────────────────────────────────────

TIMER_HINT = "sudo papaia-ctl checks timer enable"


def _summary(doc: dict) -> str:
    counts = {state: 0 for state in STATUSES}
    for row in doc["checks"]:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    parts = [f"{counts[s]} {s}" for s in STATUSES if counts.get(s)]
    return "checks: " + (", ".join(parts) or "none")


def main(
    config_dir: Path, repo_root: Path, action: str, *, as_json: bool = False,
    mail: bool = True, every_check: bool = False,
) -> int:
    """`papaia-ctl checks run|list|timer enable|timer disable|timer status` and the
    `offer` setup and upgrade print. 0 done, 1 the timer could not be changed."""
    from . import checks_timer

    config_dir, repo_root = Path(config_dir), Path(repo_root)
    if action == "run":
        try:
            with run_lock(config_dir):
                doc = run(config_dir, repo_root, every_check=every_check, mail=mail)
        except Busy as exc:
            print(f"NOTE: {exc}; this one ends", file=sys.stderr)
            return 0
        if as_json:
            print(json.dumps(doc, indent=2, sort_keys=True))
            return 0
        print(_summary(doc))
        for row in doc["checks"]:
            if row["status"] in PROBLEMS:
                first = (row["reason"] or "").splitlines()[:1]
                print(f"  {row['status'].upper():4}  {row['addon']}/{row['id']}"
                      + (f"  {first[0]}" if first else ""))
        return 0
    if action == "list":
        doc = listing(config_dir, repo_root)
        if as_json:
            print(json.dumps(doc, indent=2, sort_keys=True))
        else:
            print(format_listing(doc, Settings.load(config_dir).mail_to))
        return 0
    project = status.compose_project(config_dir)
    if action == "uninstall":
        try:
            message = checks_timer.leftover(config_dir, project)
        except checks_timer.TimerError as exc:
            message = f"WARNING: {exc}"
        if message:
            print(message)
        return 0
    if action == "timer-status":
        found = checks_timer.state(project)
        seen = last_run(config_dir)
        if as_json:
            print(json.dumps({"timer": found, "last_run": stamp(seen) if seen else None}))
        else:
            print(f"check timer: {found}; last check run: {stamp(seen) if seen else 'never'}")
        return 0
    if action == "offer":
        if Settings.load(config_dir).mail_to and checks_timer.state(project) not in (
            checks_timer.ACTIVE, checks_timer.NO_SYSTEMD
        ):
            print(f"INFO: {ENV_MAIL_TO} is set, but no timer runs the checks; start it with"
                  f" '{TIMER_HINT}'.")
        return 0
    try:
        if action == "timer-enable":
            name = checks_timer.enable(repo_root, config_dir, project)
            print(f"The check timer {name} runs 'papaia-ctl checks run' every"
                  f" {checks_timer.EVERY_MINUTES} minutes.")
        elif action == "timer-disable":
            if checks_timer.disable(project):
                print("The check timer is stopped and removed.")
            else:
                print("There is no check timer.")
        else:
            raise ValueError(f"unknown checks action: {action}")
    except checks_timer.TimerError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0

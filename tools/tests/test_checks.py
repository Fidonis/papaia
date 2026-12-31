"""Operator alerting (lib/checks.py, lib/checks_timer.py, `papaia-ctl checks`).

Docker, the relay's `sendmail`, systemd and the doctor checks of the core are replaced by
functions: the runner answers `docker ps` with a container per running service and
`docker exec` with the result a test gives the check; a sender records the mail.
"""

from __future__ import annotations

import email
import email.policy
import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from lib import checks, checks_timer, cli, doctor, images, smtp
from lib.status import CommandResult

TOOLS = Path(__file__).resolve().parents[1]
CHECKS_SH = TOOLS / "lib" / "sh" / "checks.sh"
BASH = shutil.which("bash")
T0 = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)

PAPERLESS_CHECKS = [
    {"id": "mail-fetch-failures", "service": "paperless",
     "command": ["python3", "manage.py", "mail_failures", "--since", "24h"],
     "every": "1h", "severity": "high", "timeout": 120},
    {"id": "inbox-age", "service": "paperless", "command": ["python3", "manage.py", "inbox"],
     "every": "1d", "severity": "low"},
]


# ── fixtures ──────────────────────────────────────────────────────────────────


@pytest.fixture
def config(tmp_path: Path) -> Path:
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(
        "COMPOSE_PROJECT_NAME=papaia-itest\nALERT_MAIL_TO=ops@example.org\n"
        "ALERT_CHECKS_DISABLED=core/containers,core/disk,core/certificates,core/backups\n"
    )
    (config / "deployment.yaml").write_text(yaml.safe_dump({"addons": []}))
    return config


def _addon(tmp_path: Path, config: Path, name: str, declared, active: bool = True) -> Path:
    path = tmp_path / "addons" / name
    path.mkdir(parents=True)
    manifest: dict = {"name": name}
    if declared is not None:
        manifest["checks"] = declared
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))
    deployed = yaml.safe_load((config / "deployment.yaml").read_text())
    deployed["addons"].append({"name": name, "path": str(path), "active": active,
                               "project": name})
    (config / "deployment.yaml").write_text(yaml.safe_dump(deployed))
    return path


def _env(config: Path, **values: str) -> None:
    lines = (config / ".env").read_text().splitlines()
    kept = [line for line in lines if line.split("=", 1)[0] not in values]
    kept += [f"{key}={value}" for key, value in values.items()]
    (config / ".env").write_text("\n".join(kept) + "\n")


class Docker:
    """`docker ps` and `docker exec` of the checks."""

    def __init__(self) -> None:
        self.running = {"paperless"}
        self.results: dict[str, CommandResult] = {}
        self.calls: list[list[str]] = []

    def __call__(self, cmd, timeout=None):
        cmd = list(cmd)
        self.calls.append(cmd)
        if cmd[:2] == ["docker", "ps"]:
            service = next(f.rsplit("=", 1)[1] for f in cmd if "compose.service=" in f)
            return CommandResult(0, f"id-{service}\n" if service in self.running else "")
        if cmd[:2] == ["docker", "exec"]:
            return self.results.get(cmd[3], CommandResult(0))
        raise AssertionError(cmd)

    @property
    def execs(self) -> list[str]:
        return [cmd[3] for cmd in self.calls if cmd[:2] == ["docker", "exec"]]


class Mailbox:
    def __init__(self) -> None:
        self.sent: list[tuple[str, tuple[str, ...], bytes]] = []
        self.refuse: str | None = None

    def __call__(self, config_dir, sender, recipients, message):
        if self.refuse:
            return self.refuse
        self.sent.append((sender, tuple(recipients), message))
        return None

    def last(self) -> email.message.EmailMessage:
        return email.message_from_bytes(self.sent[-1][2], policy=email.policy.default)


@pytest.fixture
def relay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        smtp.Settings, "load",
        classmethod(lambda cls, config_dir: SimpleNamespace(
            from_address="papaia@example.org", profile_on=True, configured=True)),
    )


def _run(config: Path, docker: Docker, mailbox: Mailbox, now: datetime = T0, **kwargs):
    return checks.run(config, config.parent, runner=docker, sender=mailbox, now=now,
                      host="host-1", **kwargs)


def _state(config: Path) -> dict:
    return json.loads((config / checks.STATE_FILE).read_text())["checks"]


# ── declarations ──────────────────────────────────────────────────────────────


def test_a_declaration_is_read_with_its_defaults():
    found = checks.declarations({"checks": PAPERLESS_CHECKS}, "paperless")
    assert [c.key for c in found] == ["paperless/mail-fetch-failures", "paperless/inbox-age"]
    assert found[0].every == 3600 and found[0].timeout == 120 and found[0].severity == "high"
    assert found[1].every == 86400 and found[1].timeout == 60 and found[1].severity == "low"
    assert found[0].command == ("python3", "manage.py", "mail_failures", "--since", "24h")
    assert checks.declarations({"name": "x"}, "x") == []


@pytest.mark.parametrize(
    ("value", "seconds"),
    [("5m", 300), ("90m", 5400), ("1h", 3600), ("7d", 604800),
     ("4m", None), ("8d", None), ("0h", None), ("1w", None), ("0 * * * *", None),
     (5, None), ("", None)],
)
def test_every_takes_minutes_hours_or_days_from_5m_to_7d(value, seconds):
    assert checks.parse_every(value) == seconds


def _one(**changes):
    item = {"id": "a", "service": "web", "command": ["true"], "every": "1h"}
    item.update(changes)
    return {"checks": [{k: v for k, v in item.items() if v is not None}]}


@pytest.mark.parametrize(
    ("manifest", "message"),
    [
        ({"checks": []}, "1 to 32 checks"),
        ({"checks": {"id": "a"}}, "1 to 32 checks"),
        ({"checks": [_one()["checks"][0]] * 33}, "1 to 32 checks"),
        ({"checks": ["a"]}, "must be a mapping"),
        (_one(shell="sh"), "unknown field(s): shell"),
        (_one(id="A"), ".id must start with a letter"),
        (_one(id="1a"), ".id must start with a letter"),
        (_one(id="a" * 49), ".id must start with a letter"),
        ({"checks": [_one()["checks"][0], _one()["checks"][0]]}, "declared twice"),
        (_one(service="bad service"), ".service must name"),
        (_one(command="python3 manage.py"), ".command must list"),
        (_one(command=[]), ".command must list"),
        (_one(command=["ok", ""]), ".command must list"),
        (_one(command=["x"] * 33), ".command must list"),
        (_one(command=["a\x00b"]), ".command must list"),
        (_one(every=None), ".every must be"),
        (_one(every="0 * * * *"), ".every must be"),
        (_one(severity="critical"), ".severity must be high or low"),
        (_one(timeout=0), ".timeout must be 1 to 600"),
        (_one(timeout=601), ".timeout must be 1 to 600"),
        (_one(timeout=True), ".timeout must be 1 to 600"),
        (_one(timeout="60"), ".timeout must be 1 to 600"),
    ],
)
def test_a_malformed_declaration_names_its_field(manifest, message):
    with pytest.raises(checks.ChecksError, match=message.replace("(", r"\(").replace(")", r"\)")):
        checks.declarations(manifest, "web")


def test_a_cron_schedule_is_refused_with_the_field_to_use():
    with pytest.raises(checks.ChecksError) as raised:
        checks.declarations(_one(every=None, schedule="0 * * * *"), "web")
    assert "checks[0].schedule is not read: use every:" in str(raised.value)
    assert "5m to 7d" in str(raised.value)


def test_the_gate_refuses_a_check_on_a_service_the_add_on_does_not_have():
    checks.check_manifest(_one(), "web", services=["web", "db"])
    with pytest.raises(checks.ChecksError, match="names the service 'web'"):
        checks.check_manifest(_one(), "web", services=["db"])


def test_checks_are_generation_25_of_the_contract():
    from lib import compat

    assert compat.GENERATION_FEATURES["checks"] == 25
    assert "`checks:`" in compat.ADDON_API_GENERATIONS[25]
    assert compat.manifest_generation_features({"checks": PAPERLESS_CHECKS}) == [("checks", 25)]
    assert compat.manifest_generation_features({"name": "web"}) == []


def test_a_core_below_generation_25_refuses_an_add_on_with_checks():
    from lib import compat

    manifest = {"name": "web", "requires": {"addon_api": [2]}, **_one()}
    old = compat.CoreTarget(platform_version="1.14.0", addon_api=(1, 24), services=None)
    refused = compat.evaluate_addon("web", manifest, old)
    assert refused.status == compat.STATUS_INCOMPATIBLE
    assert "`checks` (addon_api 25)" in refused.reason
    new = compat.CoreTarget(platform_version="1.15.0", addon_api=(1, 25), services=None)
    assert compat.evaluate_addon("web", manifest, new).status == compat.STATUS_OK


def test_the_gate_names_a_malformed_declaration_and_a_service_the_compose_file_lacks(tmp_path):
    from lib import compat

    core = compat.CoreTarget(platform_version="1.15.0", addon_api=(1, 25), services=None)
    cron = {"name": "web", **_one(every=None, schedule="0 * * * *")}
    result = compat.evaluate_addon("web", cron, core)
    assert result.status == compat.STATUS_ERROR and result.axis == compat.CHECKS_AXIS
    assert "use every:" in result.reason

    manifest = {"name": "web", **_one()}
    (tmp_path / "docker-compose.yml").write_text(yaml.safe_dump({"services": {"db": {}}}))
    result = compat.evaluate_addon("web", manifest, core, addon_path=tmp_path)
    assert result.status == compat.STATUS_ERROR and result.axis == compat.CHECKS_AXIS
    assert "the service 'web'" in result.reason

    (tmp_path / "docker-compose.yml").write_text(yaml.safe_dump({"services": {"web": {}}}))
    assert compat.evaluate_addon("web", manifest, core, addon_path=tmp_path).status != (
        compat.STATUS_ERROR
    )


def test_the_services_of_a_compose_file_are_read_or_unknown(tmp_path):
    assert checks.compose_services(tmp_path) is None
    (tmp_path / "docker-compose.yml").write_text("services: [")
    assert checks.compose_services(tmp_path) is None
    (tmp_path / "docker-compose.yml").write_text(yaml.safe_dump({"services": {"a": {}, "b": {}}}))
    assert checks.compose_services(tmp_path) == ["a", "b"]


# ── settings ──────────────────────────────────────────────────────────────────


def test_alert_addresses_are_plain_addresses_separated_by_commas():
    good, bad = checks.mail_addresses(" ops@example.org, it@example.com ,ops@example.org,")
    assert good == ["ops@example.org", "it@example.com"]
    assert bad == []
    good, bad = checks.mail_addresses("Ops <ops@example.org>,nobody,a@b")
    assert good == []
    assert len(bad) == 3 and all("is not a plain mail address" in b for b in bad)


def test_an_address_with_a_line_break_is_refused_whole():
    good, bad = checks.mail_addresses("ops@example.org\nBcc: x@example.org")
    assert good == [] and bad == ["ALERT_MAIL_TO must not contain a line break"]


def test_settings_fall_back_to_their_defaults_and_say_why():
    settings = checks.Settings.from_env({
        "ALERT_REPEAT_HOURS": "0", "ALERT_DISK_PERCENT": "100",
        "ALERT_CHECKS_DISABLED": " paperless/inbox-age ,core/disk,",
    })
    assert settings.repeat_seconds == 24 * 3600 and settings.disk_percent == 90
    assert settings.disabled == {"paperless/inbox-age", "core/disk"}
    assert any("ALERT_REPEAT_HOURS" in p for p in settings.problems)
    assert any("ALERT_DISK_PERCENT" in p for p in settings.problems)
    settings = checks.Settings.from_env({"ALERT_REPEAT_HOURS": "6", "ALERT_DISK_PERCENT": "80"})
    assert (settings.repeat_seconds, settings.disk_percent, settings.problems) == (6 * 3600, 80, ())


# ── what a check prints ───────────────────────────────────────────────────────


def test_a_reason_keeps_line_feeds_and_drops_every_other_control():
    text = "first\r\nsecond\x1b[31m red\x07\nthird‮evil​ x\tend\n\n"
    assert checks.reason_of(text) == "first\nsecond[31m red\nthirdevilx end"


def test_a_reason_keeps_the_last_lines_and_at_most_1_kib():
    many = "\n".join(f"line {n}" for n in range(30))
    assert checks.reason_of(many).splitlines() == [f"line {n}" for n in range(20, 30)]
    long = "ä" * 2000  # two bytes each
    reason = checks.reason_of(long)
    assert len(reason.encode("utf-8")) <= checks.REASON_LIMIT
    assert set(reason) == {"ä"}


def test_the_subject_holds_fixed_words_and_check_keys_only():
    assert checks.subject(["paperless/mail-fetch-failures"], []) == (
        "papaia alert: failing paperless/mail-fetch-failures"
    )
    assert checks.subject([], ["core/disk"]) == "papaia alert: recovered core/disk"
    keys = [f"a/c{n}" for n in range(7)]
    assert checks.subject(keys, []).endswith("a/c4 and more")
    assert checks.subject(["Bad Name/x\r\nBcc: y"], []) == "papaia alert: failing checks and more"


def test_the_mail_carries_what_a_check_printed_in_the_body_only():
    problems = {"paperless/mail-fetch-failures": {
        "status": "fail", "since": "2026-12-13T11:00:00Z",
        "reason": "3 mails failed\nSubject: injected\nBcc: evil@example.org",
    }}
    raw = checks.compose_mail("host-1", "papaia@example.org", ["ops@example.org"], problems,
                              {"core/disk": {}}, T0)
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    assert msg["Subject"] == "papaia alert: failing paperless/mail-fetch-failures"
    assert msg["To"] == "ops@example.org"
    assert msg["Bcc"] is None
    headers = raw.split(b"\n\n", 1)[0].decode()
    assert "injected" not in headers and "3 mails" not in headers
    body = msg.get_content()
    assert "FAIL  paperless/mail-fetch-failures  (since 2026-12-13T11:00:00Z)" in body
    assert "      Bcc: evil@example.org" in body
    assert "OK    core/disk" in body
    assert "on host-1" in body


def test_the_mail_goes_to_the_sendmail_of_the_running_relay(config):
    docker, handed = Docker(), []
    docker.running = {"smtp-relay"}

    def execute(argv, timeout, stdin=None):
        handed.append((list(argv), timeout, stdin))
        return CommandResult(0)

    reason = checks.send_through_relay(config, "papaia@example.org",
                                       ["ops@example.org", "it@example.org"], b"mail",
                                       probe=docker, execute=execute)
    assert reason is None
    assert handed == [([
        "docker", "exec", "-i", "id-smtp-relay", "sendmail", "-i", "-f", "papaia@example.org",
        "--", "ops@example.org", "it@example.org",
    ], 60, b"mail")]
    assert "label=com.docker.compose.project=papaia-itest" in docker.calls[0]
    assert "label=com.docker.compose.oneoff=False" in docker.calls[0]


def test_a_relay_that_refuses_or_does_not_run_is_named(config):
    docker = Docker()
    docker.running = set()
    assert "the mail relay does not run" in checks.send_through_relay(
        config, "a@example.org", ["b@example.org"], b"m", probe=docker,
        execute=lambda *a: CommandResult(0))
    docker.running = {"smtp-relay"}
    assert checks.send_through_relay(
        config, "a@example.org", ["b@example.org"], b"m", probe=docker,
        execute=lambda *a: CommandResult(75, "", "\x1b[1mdeferred\n")) == "[1mdeferred"
    assert checks.send_through_relay(
        config, "a@example.org", ["b@example.org"], b"m", probe=docker,
        execute=lambda *a: CommandResult(1)) == "sendmail ended with exit code 1"


def test_exec_hands_standard_input_on_and_never_raises():
    upper = [sys.executable, "-I", "-c", "import sys; sys.stdout.write(sys.stdin.read().upper())"]
    done = checks._exec(upper, 30, b"ok\n")
    assert (done.returncode, done.stdout) == (0, "OK\n")
    assert checks._exec(["papaia-no-such-program"], 5).returncode == 127
    slow = [sys.executable, "-I", "-c", "import time; time.sleep(5)"]
    assert checks._exec(slow, 0.5).returncode == 124


# ── a run ─────────────────────────────────────────────────────────────────────


def test_a_new_failure_sends_one_mail_and_is_recorded(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS)
    docker, mailbox = Docker(), Mailbox()
    docker.results["python3"] = CommandResult(1, "3 mails could not be archived\n")
    doc = _run(config, docker, mailbox)
    assert len(mailbox.sent) == 1
    assert mailbox.sent[0][:2] == ("papaia@example.org", ("ops@example.org",))
    msg = mailbox.last()
    # A long subject starts on a line of its own; older Python 3.12 keeps its indent on reading.
    assert msg["Subject"].strip() == (
        "papaia alert: failing paperless/inbox-age, paperless/mail-fetch-failures"
    )
    assert "3 mails could not be archived" in msg.get_content()
    rows = {f"{r['addon']}/{r['id']}": r for r in doc["checks"]}
    assert rows["paperless/mail-fetch-failures"]["status"] == "fail"
    assert rows["paperless/inbox-age"]["status"] == "warn"  # severity low
    assert rows["core/disk"]["status"] == "off"
    state = _state(config)
    assert state["paperless/mail-fetch-failures"]["last_alert"] == "2026-12-13T12:00:00Z"
    assert state["paperless/mail-fetch-failures"]["since"] == "2026-12-13T12:00:00Z"
    assert stat.S_IMODE(os.stat(config / checks.STATE_FILE).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(config / checks.RESULTS_FILE).st_mode) == 0o644


def test_the_results_file_has_the_documented_format(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    _run(config, Docker(), Mailbox())
    doc = json.loads((config / checks.RESULTS_FILE).read_text())
    assert set(doc) == {"format", "generated_at", "checks"}
    assert doc["format"] == "papaia.checks/1" and doc["generated_at"] == "2026-12-13T12:00:00Z"
    row = next(r for r in doc["checks"] if r["addon"] == "paperless")
    assert row == {
        "addon": "paperless", "id": "mail-fetch-failures", "status": "ok", "reason": "",
        "last_run": "2026-12-13T12:00:00Z", "since": None, "severity": "high",
        "every_seconds": 3600,
    }
    assert "ops@example.org" not in (config / checks.RESULTS_FILE).read_text()


def test_a_persisting_failure_is_repeated_after_the_interval_only(tmp_path, config, relay):
    _env(config, ALERT_REPEAT_HOURS="6")
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker, mailbox = Docker(), Mailbox()
    docker.results["python3"] = CommandResult(1, "broken")
    _run(config, docker, mailbox)
    _run(config, docker, mailbox, now=T0 + timedelta(hours=1))
    _run(config, docker, mailbox, now=T0 + timedelta(hours=5))
    assert len(mailbox.sent) == 1
    _run(config, docker, mailbox, now=T0 + timedelta(hours=6))
    assert len(mailbox.sent) == 2
    assert _state(config)["paperless/mail-fetch-failures"]["since"] == "2026-12-13T12:00:00Z"


def test_a_recovery_is_told_once(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker, mailbox = Docker(), Mailbox()
    docker.results["python3"] = CommandResult(1, "broken")
    _run(config, docker, mailbox)
    docker.results.clear()
    _run(config, docker, mailbox, now=T0 + timedelta(hours=1))
    assert len(mailbox.sent) == 2
    assert mailbox.last()["Subject"] == "papaia alert: recovered paperless/mail-fetch-failures"
    _run(config, docker, mailbox, now=T0 + timedelta(hours=2))
    assert len(mailbox.sent) == 2


def test_no_mail_while_all_is_well(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS)
    mailbox = Mailbox()
    _run(config, Docker(), mailbox)
    _run(config, Docker(), mailbox, now=T0 + timedelta(days=2))
    assert mailbox.sent == []


def test_a_check_runs_when_it_is_due_and_every_check_with_all(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS)
    docker = Docker()
    _run(config, docker, Mailbox())
    assert len(docker.execs) == 2
    _run(config, docker, Mailbox(), now=T0 + timedelta(minutes=30))
    assert len(docker.execs) == 2
    _run(config, docker, Mailbox(), now=T0 + timedelta(minutes=59, seconds=31))
    assert len(docker.execs) == 3  # the hourly one, 30 s early is in time
    _run(config, docker, Mailbox(), now=T0 + timedelta(minutes=61), every_check=True)
    assert len(docker.execs) == 5
    assert _state(config)["paperless/inbox-age"]["last_run"] == "2026-12-13T13:01:00Z"


def test_a_switched_off_check_does_not_run(tmp_path, config, relay):
    _env(config, ALERT_CHECKS_DISABLED="paperless/inbox-age,core/containers,core/disk,"
         "core/certificates,core/backups,paperless/gone")
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS)
    docker = Docker()
    doc = _run(config, docker, Mailbox())
    assert docker.execs == ["python3"]
    row = next(r for r in doc["checks"] if r["id"] == "inbox-age")
    assert (row["status"], row["last_run"]) == ("off", None)


def test_a_stopped_service_neither_recovers_nor_fails_anew(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker, mailbox = Docker(), Mailbox()
    docker.results["python3"] = CommandResult(1, "broken")
    _run(config, docker, mailbox)
    docker.running = set()
    _run(config, docker, mailbox, now=T0 + timedelta(hours=1))
    entry = _state(config)["paperless/mail-fetch-failures"]
    assert (entry["status"], entry["reason"]) == ("fail", "broken")
    assert entry["skipped"] == "the service 'paperless' does not run"
    assert entry["since"] == "2026-12-13T12:00:00Z"
    assert len(mailbox.sent) == 1


def test_a_service_that_never_ran_is_skipped(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker = Docker()
    docker.running = set()
    doc = _run(config, docker, Mailbox())
    row = next(r for r in doc["checks"] if r["addon"] == "paperless")
    assert (row["status"], row["reason"]) == ("skip", "the service 'paperless' does not run")


def test_a_check_that_does_not_answer_in_time_fails_with_its_timeout(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker = Docker()
    docker.results["python3"] = CommandResult(124, "", "docker timed out after 120s")
    doc = _run(config, docker, Mailbox())
    row = next(r for r in doc["checks"] if r["addon"] == "paperless")
    assert (row["status"], row["reason"]) == ("fail", "no answer within 120 s")
    assert ["docker", "exec", "id-paperless", "python3"] == docker.calls[1][:4]


def test_an_unsent_alert_and_recovery_stay_owed(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker, mailbox = Docker(), Mailbox()
    docker.results["python3"] = CommandResult(1, "broken")
    mailbox.refuse = "the mail relay does not run"
    _run(config, docker, mailbox)
    assert _state(config)["paperless/mail-fetch-failures"]["last_alert"] is None
    mailbox.refuse = None
    _run(config, docker, mailbox, now=T0 + timedelta(minutes=5))  # not due: still told
    assert len(mailbox.sent) == 1
    docker.results.clear()
    mailbox.refuse = "the mail relay does not run"
    _run(config, docker, mailbox, now=T0 + timedelta(hours=1))
    mailbox.refuse = None
    _run(config, docker, mailbox, now=T0 + timedelta(hours=1, minutes=5))
    assert mailbox.last()["Subject"] == "papaia alert: recovered paperless/mail-fetch-failures"
    _run(config, docker, mailbox, now=T0 + timedelta(hours=1, minutes=10))
    assert len(mailbox.sent) == 2


def test_no_mail_sends_nothing_and_leaves_the_alert_owed(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker, mailbox = Docker(), Mailbox()
    docker.results["python3"] = CommandResult(1, "broken")
    _run(config, docker, mailbox, mail=False)
    assert mailbox.sent == []
    _run(config, docker, mailbox, now=T0 + timedelta(minutes=5))
    assert len(mailbox.sent) == 1


def test_without_an_address_results_are_kept_and_nothing_is_sent(tmp_path, config, relay):
    _env(config, ALERT_MAIL_TO="")
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker, mailbox = Docker(), Mailbox()
    docker.results["python3"] = CommandResult(1, "broken")
    doc = _run(config, docker, mailbox)
    assert mailbox.sent == []
    assert any(r["status"] == "fail" for r in doc["checks"])


def test_a_sent_mail_leaves_an_audit_row_without_its_content(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker = Docker()
    docker.results["python3"] = CommandResult(1, "secret reason")
    _run(config, docker, Mailbox())
    rows = [json.loads(line) for line in (config / images.AUDIT_LOG).read_text().splitlines()]
    assert len(rows) == 1
    assert rows[0]["event"] == "alert_mail_sent" and rows[0]["effect"] == "check"
    assert rows[0]["detail"] == {"recipients": 1, "failing": 1, "recovered": 0}
    assert "secret" not in json.dumps(rows[0]) and "ops@" not in json.dumps(rows[0])


def test_a_run_stops_starting_checks_after_its_budget(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS)
    ticks = iter([0, 0, 1000])
    doc = _run(config, Docker(), Mailbox(), clock=lambda: next(ticks), budget=500)
    states = {r["id"]: r["status"] for r in doc["checks"] if r["addon"] == "paperless"}
    assert states == {"mail-fetch-failures": "ok", "inbox-age": "pending"}


def test_a_malformed_declaration_is_named_and_the_others_run(tmp_path, config, relay, capsys):
    _addon(tmp_path, config, "broken", [{"id": "x", "schedule": "* * * * *"}])
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    _addon(tmp_path, config, "stopped", PAPERLESS_CHECKS[:1], active=False)
    docker = Docker()
    doc = _run(config, docker, Mailbox())
    assert {r["addon"] for r in doc["checks"]} == {"core", "paperless"}
    assert "NOTE: add-on 'broken': checks[0].schedule is not read" in capsys.readouterr().err


def test_a_disk_above_the_limit_fails(config, monkeypatch):
    def disk_space(ctx):
        return doctor.CheckResult("disk_space", doctor.PASS, "fine", {"paths": [
            {"label": "config_dir", "total_bytes": 100, "free_bytes": 9},
            {"label": "backup_dir", "total_bytes": 100, "free_bytes": 50},
        ]})

    monkeypatch.setattr(doctor, "CHECKS", [("disk_space", disk_space)])
    item = checks.Planned(checks.Check("core", "disk", "", (), 3600, "high", 60), None,
                          "disk_space")
    result = checks._run_core_check(item, config, config.parent, Docker(), T0,
                                    checks.Settings.from_env({}))
    assert result == ("fail", "config_dir 91 % full (limit 90 %)")
    result = checks._run_core_check(item, config, config.parent, Docker(), T0,
                                    checks.Settings.from_env({"ALERT_DISK_PERCENT": "95"}))
    assert result == ("ok", "")


def test_a_core_check_maps_the_doctor_result(config, monkeypatch):
    monkeypatch.setattr(doctor, "CHECKS", [
        ("container_health", lambda ctx: doctor.CheckResult(
            "container_health", doctor.WARN, "papaia-x restarting")),
    ])
    item = checks.Planned(checks.Check("core", "containers", "", (), 300, "high", 60), None,
                          "container_health")
    assert checks._run_core_check(item, config, config.parent, Docker(), T0,
                                  checks.Settings.from_env({})) == ("warn", "papaia-x restarting")


def _catalogue(target: Path, *points: dict) -> None:
    target.mkdir(parents=True, exist_ok=True)
    (target / "backup.yaml").write_text(yaml.safe_dump({"version": 1, "backups": list(points)}))


def test_the_backup_check_judges_the_newest_restore_point(tmp_path, config):
    target = tmp_path / "backup"
    assert checks.check_backups(config)[0] == "skip"  # no target in the .env
    _env(config, PAPAIA_BACKUP_DIR="CHANGE_ME")
    assert checks.check_backups(config)[0] == "skip"  # a placeholder is no target
    _env(config, PAPAIA_BACKUP_DIR=str(target))
    assert checks.check_backups(config) == ("skip", "no restore point yet")
    old = {"id": "20261210-0100", "created_at": "2026-12-10T01:00:00Z", "result": "partial"}
    new = {"id": "20261211-0100", "created_at": "2026-12-11T01:00:00Z", "result": "ok"}
    _catalogue(target, old, new)
    assert checks.check_backups(config) == ("ok", "")  # a later good backup ends the problem
    bad = {"id": "20261212-0100", "created_at": "2026-12-12T01:00:00Z", "result": "failed"}
    _catalogue(target, old, new, bad)
    state, reason = checks.check_backups(config)
    assert state == "fail"
    assert reason == "the newest restore point 20261212-0100 (2026-12-12T01:00:00Z) ended failed"
    (target / "backup.yaml").write_text("backups: [")
    assert checks.check_backups(config)[0] == "warn"


def test_a_partial_backup_is_one_mail_and_its_recovery_another(tmp_path, config, relay):
    target = tmp_path / "backup"
    _env(config, PAPAIA_BACKUP_DIR=str(target), ALERT_CHECKS_DISABLED="core/containers,"
         "core/disk,core/certificates")
    _catalogue(target, {"id": "b1", "created_at": "2026-12-13T01:00:00Z", "result": "partial"})
    docker, mailbox = Docker(), Mailbox()
    doc = _run(config, docker, mailbox)
    assert {(r["addon"], r["id"]): r["status"] for r in doc["checks"]} == {
        ("core", "backups"): "fail",
        ("core", "certificates"): "off",
        ("core", "containers"): "off",
        ("core", "disk"): "off",
    }
    assert mailbox.last()["Subject"] == "papaia alert: failing core/backups"
    assert "ended partial" in mailbox.last().get_content()
    _catalogue(target, {"id": "b2", "created_at": "2026-12-13T13:00:00Z", "result": "ok"})
    _run(config, docker, mailbox, now=T0 + timedelta(hours=2))
    assert mailbox.last()["Subject"] == "papaia alert: recovered core/backups"
    assert len(mailbox.sent) == 2


def test_one_run_at_a_time(config, capsys):
    with checks.run_lock(config):
        with pytest.raises(checks.Busy), checks.run_lock(config):
            pass
        assert checks.main(config, config.parent, "run") == 0
    assert "NOTE: another check run is under way; this one ends" in capsys.readouterr().err
    with checks.run_lock(config):
        pass


def test_the_listing_shows_every_check_and_where_alerts_go(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS)
    docker = Docker()
    docker.results["python3"] = CommandResult(1, "broken")
    _run(config, docker, Mailbox())
    doc = checks.listing(config, config.parent)
    assert doc["mail_to_set"] is True
    rows = {f"{r['addon']}/{r['id']}": r for r in doc["checks"]}
    assert rows["core/disk"]["disabled"] is True
    assert rows["paperless/mail-fetch-failures"]["service"] == "paperless"
    text = checks.format_listing(doc, ["ops@example.org"])
    assert "paperless/mail-fetch-failures  every 1h  high  [fail]" in text
    assert "    broken" in text
    assert "core/disk  every 1h  high  [off]" in text
    assert text.splitlines()[-1] == "Alerts go to: ops@example.org"


def test_the_cli_reaches_the_checks(tmp_path, config, relay, capsys):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    code = cli.main(["--repo-root", str(tmp_path), "--config-dir", str(config),
                     "checks", "--action=list", "--json"])
    assert code == 0
    doc = json.loads(capsys.readouterr().out)
    assert any(r["id"] == "mail-fetch-failures" for r in doc["checks"])


# ── the timer ─────────────────────────────────────────────────────────────────


class Systemd:
    def __init__(self, unit_dir: Path, active: bool = True) -> None:
        self.calls: list[list[str]] = []
        self.active = active
        self.host = checks_timer.Host(
            unit_dir=unit_dir, run=self, is_root=lambda: True, has_systemd=lambda: True,
            owner_of=lambda path: "papaia",
        )

    def __call__(self, cmd, timeout=None):
        self.calls.append(list(cmd))
        if cmd[1] == "is-active":
            return CommandResult(0 if self.active else 3,
                                 "active\n" if self.active else "inactive\n")
        return CommandResult(0)


def test_the_timer_is_written_and_started_once(tmp_path):
    units = tmp_path / "units"
    units.mkdir()
    systemd = Systemd(units)
    name = checks_timer.enable(Path("/srv/papaia/repo"), Path("/srv/papaia/config"),
                               "papaia-prod", systemd.host)
    assert name == "papaia-checks-papaia-prod.timer"
    service = (units / "papaia-checks-papaia-prod.service").read_text()
    assert "User=papaia\n" in service
    assert ("ExecStart=/srv/papaia/repo/tools/papaia-ctl checks run"
            " --config-dir=/srv/papaia/config\n") in service
    assert "TimeoutStartSec=30min\n" in service
    timer = (units / "papaia-checks-papaia-prod.timer").read_text()
    assert "OnCalendar=*:0/5\n" in timer and "WantedBy=timers.target\n" in timer
    assert stat.S_IMODE(os.stat(units / "papaia-checks-papaia-prod.timer").st_mode) == 0o644
    assert systemd.calls == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "--now", "papaia-checks-papaia-prod.timer"],
    ]
    before = (units / "papaia-checks-papaia-prod.service").stat().st_mtime_ns
    checks_timer.enable(Path("/srv/papaia/repo"), Path("/srv/papaia/config"), "papaia-prod",
                        systemd.host)
    assert (units / "papaia-checks-papaia-prod.service").stat().st_mtime_ns == before
    assert checks_timer.state("papaia-prod", systemd.host) == checks_timer.ACTIVE
    systemd.active = False
    assert checks_timer.state("papaia-prod", systemd.host) == checks_timer.INACTIVE


def test_a_root_owned_configuration_runs_the_service_as_root():
    text = checks_timer.service_text(Path("/opt/papaia"), Path("/opt/config"), "root", "p")
    assert "User=" not in text


def test_the_timer_is_stopped_and_removed(tmp_path):
    units = tmp_path / "units"
    units.mkdir()
    systemd = Systemd(units)
    assert checks_timer.disable("papaia-prod", systemd.host) is False
    checks_timer.enable(Path("/srv/r"), Path("/srv/c"), "papaia-prod", systemd.host)
    systemd.calls.clear()
    assert checks_timer.disable("papaia-prod", systemd.host) is True
    assert list(units.iterdir()) == []
    assert systemd.calls == [
        ["systemctl", "disable", "--now", "papaia-checks-papaia-prod.timer"],
        ["systemctl", "daemon-reload"],
    ]
    assert checks_timer.state("papaia-prod", systemd.host) == checks_timer.ABSENT


def test_the_timer_needs_root_systemd_and_plain_paths(tmp_path):
    systemd = Systemd(tmp_path)
    no_root = checks_timer.Host(unit_dir=tmp_path, run=systemd, is_root=lambda: False,
                                has_systemd=lambda: True, owner_of=lambda p: "x")
    with pytest.raises(checks_timer.TimerError, match="run it as root"):
        checks_timer.enable(Path("/r"), Path("/c"), "p", no_root)
    no_systemd = checks_timer.Host(unit_dir=tmp_path, run=systemd, is_root=lambda: True,
                                   has_systemd=lambda: False, owner_of=lambda p: "x")
    with pytest.raises(checks_timer.TimerError, match="from its own scheduler"):
        checks_timer.enable(Path("/r"), Path("/c"), "p", no_systemd)
    assert checks_timer.state("p", no_systemd) == checks_timer.NO_SYSTEMD
    with pytest.raises(checks_timer.TimerError, match="quoted"):
        checks_timer.enable(Path("/my papaia"), Path("/c"), "p", systemd.host)
    with pytest.raises(checks_timer.TimerError, match="cannot name a systemd unit"):
        checks_timer.enable(Path("/r"), Path("/c"), "Bad Name", systemd.host)
    assert systemd.calls == []


def test_setup_and_upgrade_offer_the_timer_when_an_address_is_set(config, monkeypatch, capsys):
    monkeypatch.setattr(checks_timer, "state", lambda project, host=None: checks_timer.ABSENT)
    assert checks.main(config, config.parent, "offer") == 0
    assert "sudo papaia-ctl checks timer enable" in capsys.readouterr().out
    monkeypatch.setattr(checks_timer, "state", lambda project, host=None: checks_timer.ACTIVE)
    checks.main(config, config.parent, "offer")
    assert capsys.readouterr().out == ""
    _env(config, ALERT_MAIL_TO="")
    monkeypatch.setattr(checks_timer, "state", lambda project, host=None: checks_timer.ABSENT)
    checks.main(config, config.parent, "offer")
    assert capsys.readouterr().out == ""


def test_a_timer_that_cannot_be_written_ends_with_its_reason(config, monkeypatch, capsys):
    def refuse(*args, **kwargs):
        raise checks_timer.TimerError("'checks timer enable' writes system units: run it as root")

    monkeypatch.setattr(checks_timer, "enable", refuse)
    assert checks.main(config, config.parent, "timer-enable") == 1
    assert "ERROR: 'checks timer enable' writes system units" in capsys.readouterr().err


def test_a_check_that_crashes_is_a_problem_and_the_others_run(tmp_path, config, relay):
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS)
    docker, mailbox = Docker(), Mailbox()

    def broken(cmd, timeout=None):
        if "mail_failures" in cmd:
            raise RuntimeError("boom")
        return docker(cmd, timeout)

    checks.run(config, config.parent, runner=broken, sender=mailbox, now=T0, host="host-1")
    state = _state(config)
    assert state["paperless/mail-fetch-failures"]["status"] == checks.FAIL
    assert "RuntimeError" in state["paperless/mail-fetch-failures"]["reason"]
    assert state["paperless/inbox-age"]["status"] == checks.OK
    assert len(mailbox.sent) == 1


def test_a_sent_mail_is_not_sent_again_when_its_audit_row_fails(
    tmp_path, config, relay, monkeypatch, capsys
):
    def full(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(images, "append_audit", full)
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    docker, mailbox = Docker(), Mailbox()
    docker.results["python3"] = CommandResult(1, "broken")
    _run(config, docker, mailbox)
    _run(config, docker, mailbox, now=T0 + timedelta(hours=1))
    assert len(mailbox.sent) == 1
    assert "audit row could not be written" in capsys.readouterr().err


def test_uninstall_removes_the_timer_of_its_configuration_only(tmp_path):
    units, mine, other = tmp_path / "units", Path("/srv/config"), Path("/srv/other")
    units.mkdir()
    systemd = Systemd(units)
    assert checks_timer.leftover(mine, "papaia", systemd.host) is None
    checks_timer.enable(Path("/srv/papaia"), mine, "papaia", systemd.host)
    assert checks_timer.leftover(other, "papaia", systemd.host) is None
    plain = checks_timer.Host(unit_dir=units, run=systemd, is_root=lambda: False,
                              has_systemd=lambda: True)
    assert "sudo systemctl disable --now papaia-checks-papaia.timer" in (
        checks_timer.leftover(mine, "papaia", plain) or ""
    )
    assert "removed" in (checks_timer.leftover(mine, "papaia", systemd.host) or "")
    assert list(units.iterdir()) == []


def test_doctor_warns_when_an_active_timer_finishes_no_run(tmp_path, config, relay):
    _run(config, Docker(), Mailbox())
    assert _doctor(config, now=T0 + timedelta(minutes=30)).status == doctor.PASS
    result = _doctor(config, now=T0 + timedelta(hours=2))
    assert result.status == doctor.WARN
    assert "journalctl" in result.summary


# ── doctor ────────────────────────────────────────────────────────────────────


def _doctor(config: Path, timer: str = checks_timer.ACTIVE, container: bool = False,
            now: datetime = T0) -> doctor.CheckResult:
    probes = doctor.Probes(checks_timer=lambda path: timer, in_container=lambda: container)
    ctx = doctor.Context(config, config.parent, run=Docker(), probes=probes, now=now)
    return doctor.check_alerting(ctx)


def test_doctor_skips_alerting_without_an_address(config):
    _env(config, ALERT_MAIL_TO="")
    assert _doctor(config).status == doctor.SKIP


def test_doctor_passes_with_the_timer_and_the_relay(config, relay):
    result = _doctor(config)
    assert result.status == doctor.PASS
    assert result.details["recipients"] == 1


def test_doctor_warns_when_nothing_runs_the_checks(tmp_path, config, relay):
    result = _doctor(config, timer=checks_timer.ABSENT)
    assert result.status == doctor.WARN
    assert "sudo papaia-ctl checks timer enable" in result.summary
    _addon(tmp_path, config, "paperless", PAPERLESS_CHECKS[:1])
    _run(config, Docker(), Mailbox())  # a run of a scheduler of the operator's own
    assert _doctor(config, timer=checks_timer.NO_SYSTEMD,
                   now=T0 + timedelta(minutes=10)).status == doctor.PASS
    assert _doctor(config, timer=checks_timer.NO_SYSTEMD,
                   now=T0 + timedelta(minutes=20)).status == doctor.WARN
    assert _doctor(config, timer="?", container=True,
                   now=T0 + timedelta(minutes=10)).status == doctor.PASS


def test_doctor_warns_about_a_bad_address_and_a_missing_relay(config, monkeypatch):
    _env(config, ALERT_MAIL_TO="ops@example.org,Ops <x@example.org>")
    monkeypatch.setattr(
        smtp.Settings, "load",
        classmethod(lambda cls, c: SimpleNamespace(from_address="", profile_on=False,
                                                    configured=False)),
    )
    result = _doctor(config)
    assert result.status == doctor.WARN
    assert "is not a plain mail address" in result.summary
    assert "mail relay, which is not set up" in result.summary


# ── shell ─────────────────────────────────────────────────────────────────────

_HARNESS = """
set -euo pipefail
source "@CHECKS@"
DEFAULT_CONFIG_DIR=/srv/config
error() { echo "ERROR: $*" >&2; }
usage() { :; }
_require_setup_done() { :; }
_topology_mode() { echo "@MODE@"; }
py_cli() { echo "py_cli $*"; }
cmd_checks "$@"
"""


def _shell(*args: str, mode: str = "single") -> subprocess.CompletedProcess:
    script = _HARNESS.replace("@CHECKS@", CHECKS_SH.as_posix()).replace("@MODE@", mode)
    return subprocess.run([BASH, "-c", script, "harness", *args], capture_output=True,
                          text=True, check=False)


@pytest.mark.skipif(BASH is None, reason="bash is not available")
@pytest.mark.parametrize(
    ("args", "called"),
    [
        (("run",), "checks --action=run"),
        (("run", "--json", "--no-mail", "--all"), "checks --action=run --json --no-mail --all"),
        (("list", "--json", "--config-dir=/x"), "checks --action=list --json"),
        (("timer", "enable"), "checks --action=timer-enable"),
        (("timer", "disable"), "checks --action=timer-disable"),
        (("timer", "status", "--json"), "checks --action=timer-status --json"),
    ],
)
def test_the_shell_command_hands_its_options_on(args, called):
    done = _shell(*args)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == f"py_cli {called}"


@pytest.mark.skipif(BASH is None, reason="bash is not available")
@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("check",), "Unknown 'checks' subcommand: 'check'"),
        (("timer",), "Unknown 'checks timer' subcommand: '<none>'"),
        (("list", "--all"), "--all is an option of 'checks run' only"),
        (("timer", "enable", "--json"), "--json is an option of"),
        (("run", "--quiet"), "Unknown option for checks: --quiet"),
    ],
)
def test_the_shell_command_refuses_what_it_does_not_take(args, message):
    done = _shell(*args)
    assert done.returncode == 2
    assert message in done.stderr


@pytest.mark.skipif(BASH is None, reason="bash is not available")
def test_the_shell_command_is_refused_in_a_distributed_installation():
    done = _shell("run", mode="distributed")
    assert done.returncode == 2
    assert "not available in a distributed installation yet" in done.stderr

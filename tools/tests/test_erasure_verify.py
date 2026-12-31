"""`papaia-ctl person verify-erasures`: whether what the erasure journals record as gone is
back after a restore (Keycloak accounts, deactivations, group memberships, add-on data).

Keycloak is a fake Admin API over a list of accounts; the add-ons are the tasks fixture
of test_person.py, once with the check action `erasure-verify` and once without; the
start gate hold goes to a recording runner instead of `docker exec`."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from lib import cli, doctor, module_actions, startgate
from lib import erasure_verify as ev

FIXTURES = Path(__file__).parent / "fixtures"
REPO = Path(__file__).resolve().parents[2]
LIFECYCLE_SH = REPO / "tools" / "lib" / "sh" / "lifecycle.sh"
ANNA = "4c0a9e1d-2b7f-4f53-9d0e-6a1c2b3d4e5f"
BEN = "7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6"
CARL = "9e2f3a4b-5c6d-4e7f-8091-a2b3c4d5e6f7"
GROUP = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"
POINT = "2026-12-01_08-00-00"
BEFORE = datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc)
AFTER = datetime(2026, 12, 5, 9, 0, tzinfo=timezone.utc)


def _at(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def _ref(key: bytes, sub: str) -> str:
    return hmac.new(key, sub.encode("utf-8"), "sha256").hexdigest()


class Install:
    def __init__(self, tmp_path: Path, profiles: str = "lifecycle,audit") -> None:
        self.config = tmp_path / "config"
        self.backup = tmp_path / "backup"
        self.target = self.backup / "erasure-journal"
        self.target.mkdir(parents=True)
        self.config.mkdir()
        (self.config / ".env").write_text(
            f"COMPOSE_PROFILES={profiles}\nPAPAIA_BACKUP_DIR={self.backup}\n", encoding="utf-8"
        )
        self.key = os.urandom(32)
        key_file = self.config / "security" / "erasure-hmac"
        key_file.parent.mkdir()
        key_file.write_text(self.key.hex() + "\n", encoding="ascii")
        key_file.chmod(0o600)
        self.work = tmp_path / "work"
        self.work.mkdir(mode=0o700)
        self.tmp = tmp_path
        self.seq = 0
        self.lines: list[dict] = []
        self.holds: list[list[str]] = []
        self.time = 0.0

    def sleep(self, seconds: float) -> None:
        self.time += seconds

    def journal(self, kind: str, sub: str, *, at: datetime, obj: str | None = None) -> int:
        self.seq += 1
        self.lines.append({
            "id": str(uuid.uuid4()), "module": "identity", "seq": self.seq, "kind": kind,
            "object_ref": obj or f"user:{self.seq}", "subject_ref": _ref(self.key, sub),
            "at": _at(at), "reason": "admin_event",
        })  # fmt: skip
        (self.target / "identity.jsonl").write_text(
            "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in self.lines),
            encoding="utf-8",
        )
        return self.seq

    def addons(self, *, with_check: str | None = None, without: str | None = None) -> None:
        entries = []
        for name, check in ((with_check, True), (without, False)):
            if name is None:
                continue
            path = self.tmp / "addons" / name
            shutil.copytree(FIXTURES / "person" / "addon-tasks", path)
            manifest = yaml.safe_load((path / "papaia-app.yaml").read_text(encoding="utf-8"))
            manifest["name"] = name
            if check:
                manifest["actions"]["erasure-verify"] = {
                    "service": "tasks-admin", "args": ["erasure-verify"],
                }  # fmt: skip
            (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
            (self.target / f"{name}.jsonl").write_text("", encoding="utf-8")
            entries.append({"name": name, "path": str(path), "active": True, "state": "running"})
        (self.config / "deployment.yaml").write_text(
            yaml.safe_dump({"addons": entries}), encoding="utf-8"
        )

    def hold_runner(self, args: list[str]) -> subprocess.CompletedProcess:
        startgate._exec_request(args)  # the request papaia-lifecycle would get
        self.holds.append(args)
        return subprocess.CompletedProcess(args, 0, "{}", "")

    def plan(self, **kwargs) -> list[str]:
        kwargs.setdefault("since_raw", None)
        kwargs.setdefault("trigger", None)
        kwargs.setdefault("point", None)
        return ev.plan(self.config, Path("."), self.work, **kwargs)

    def finish(self, keycloak, gate_runner=None) -> dict:
        tree = {"": {"AUTH_PROVIDER": "internal_keycloak"}}
        return ev.finish(
            self.config, Path("."), self.work, tree, keycloak=keycloak,
            hold_runner=self.hold_runner, gate_runner=gate_runner or _gate("open"),
            sleep=self.sleep, clock=lambda: self.time,
        )  # fmt: skip

    def audit(self) -> list[dict]:
        path = self.config / "audit" / "papaia-ctl.jsonl"
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _no_docker(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(argv, 1, "", "no docker here")


def _gate(*states):
    """papaia-lifecycle's health report, one state per question, the last one for good: a
    status, (status, what failed), or None for a service that gives none."""
    left = list(states)

    def runner(argv: list[str]) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(argv, 0, "abc\n", "")
        state = left.pop(0) if len(left) > 1 else left[0]
        if state is None:
            return subprocess.CompletedProcess(argv, 1, "", "not ready")
        status, failed = state if isinstance(state, tuple) else (state, [])
        report = {"startgate": {"status": status, "failed": failed}}
        return subprocess.CompletedProcess(argv, 0, json.dumps(report) + "\n", "")

    return runner


class FakeAdmin:
    """The realm's Admin API as `MasterAdmin.call`: accounts, their groups, pages of 100."""

    def __init__(self, users: dict[str, dict]) -> None:
        self.users = users
        self.paths: list[str] = []

    def call(self, method: str, path: str, body: object = None):
        assert method == "GET"
        self.paths.append(path)
        if path.startswith("/users?"):
            query = dict(p.split("=") for p in path.split("?", 1)[1].split("&"))
            first, size = int(query["first"]), int(query["max"])
            ids = sorted(self.users)[first:first + size]
            return [{"id": i, "username": f"name-{i}", "enabled": self.users[i]["enabled"]}
                    for i in ids]
        uid, _, rest = path[len("/users/"):].partition("/")
        if rest.startswith("groups"):
            return [{"id": g, "name": "Team"} for g in self.users[uid]["groups"]]
        return {"id": uid, "enabled": self.users[uid]["enabled"]}


def _keycloak(install: Install, users: dict[str, dict]):
    admin = FakeAdmin(users)

    def ask(tree, config_dir, repo_root, expect):
        return ev.keycloak_states(admin.call, install.key, expect)

    ask.admin = admin
    return ask


@pytest.fixture()
def install(tmp_path: Path) -> Install:
    return Install(tmp_path)


# ── input and journal ────────────────────────────────────────────────────────


def test_since_takes_a_date_a_time_or_a_restore_point_id():
    assert ev.parse_since("2026-12-01T08:00:00Z") == datetime(2026, 12, 1, 8, tzinfo=timezone.utc)
    local = datetime(2026, 12, 1, 8).astimezone().astimezone(timezone.utc)
    assert ev.parse_since(POINT) == local
    assert ev.parse_since("2026-12-01T08:00") == local
    assert ev.parse_since(None) is None
    for bad in ("yesterday", "2026-13-01", "x" * 80):
        with pytest.raises(ev.VerifyError):
            ev.parse_since(bad)


def test_deletions_count_over_the_whole_journal_the_rest_from_a_point_in_time(install):
    install.journal("account_delete", ANNA, at=BEFORE)
    install.journal("account_disable", BEN, at=BEFORE)
    install.journal("role_revoke", CARL, at=AFTER, obj=f"group:{GROUP}")
    install.journal("role_revoke", CARL, at=AFTER, obj="role:papaia-admin")
    install.journal("credential_reset", BEN, at=AFTER)
    install.journal("session_revoke", BEN, at=AFTER)
    entries = ev.entries("identity", install.target, None)

    expect, skipped = ev.expectations(entries, None)
    assert set(expect) == {_ref(install.key, ANNA)}
    assert skipped == {"credential_reset": 1, "role_revoke": 1, "without_since": 2}

    expect, skipped = ev.expectations(entries, ev.parse_since("2026-12-01T00:00:00Z"))
    assert set(expect) == {_ref(install.key, CARL)}
    assert expect[_ref(install.key, CARL)].groups == {GROUP: 3}
    assert skipped == {"credential_reset": 1, "role_revoke": 1, "without_since": 0}


def test_keycloak_is_matched_by_reference_and_paged(install):
    users = {str(uuid.UUID(int=i)): {"enabled": True, "groups": []} for i in range(1, 251)}
    users[ANNA] = {"enabled": True, "groups": []}
    users[BEN] = {"enabled": True, "groups": [GROUP]}
    install.journal("account_delete", ANNA, at=AFTER)
    install.journal("account_disable", BEN, at=AFTER)
    install.journal("role_revoke", BEN, at=AFTER, obj=f"group:{GROUP}")
    install.journal("account_delete", CARL, at=AFTER)  # gone for good
    expect, _ = ev.expectations(ev.entries("identity", install.target, None), BEFORE)
    admin = FakeAdmin(users)
    states = ev.keycloak_states(admin.call, install.key, expect)
    assert ev.compare(expect, states) == {
        "account_back": [1], "account_enabled": [2], "group_back": [3],
    }  # fmt: skip
    assert sum(p.startswith("/users?") for p in admin.paths) == 3
    # Only the account that asks for a group is read one by one.
    assert [p for p in admin.paths if not p.startswith("/users?")] == [
        f"/users/{BEN}/groups?briefRepresentation=true"
    ]


def test_on_the_host_the_admin_step_reads_no_key_and_writes_no_file(install):
    """The one-shot container lists ids and reads the groups it is asked for; the
    references are made in papaia-ctl, so neither the key nor a file goes to it."""
    repo = Path(__file__).resolve().parents[2]
    install.journal("account_delete", ANNA, at=AFTER)
    install.journal("role_revoke", BEN, at=AFTER, obj=f"group:{GROUP}")
    install.journal("account_delete", CARL, at=AFTER)
    expect, _ = ev.expectations(ev.entries("identity", install.target, None), BEFORE)
    admin = FakeAdmin({
        ANNA: {"enabled": True, "groups": []},
        BEN: {"enabled": True, "groups": [GROUP, "other"]},
    })  # fmt: skip
    argvs: list[list[str]] = []

    def runner(argv, **_kwargs):
        argvs.append(argv)
        step = argv[argv.index(ev.KEYCLOAK_STEP) + 1:]
        if step:
            uids = step[0].removeprefix("--groups-for=").split(",")
            doc = {"format": ev.STEP_FORMAT, "groups": ev.keycloak_groups(admin.call, uids)}
        else:
            doc = {"format": ev.STEP_FORMAT, "accounts": ev.keycloak_accounts(admin.call)}
        out = "Running in a one-shot container\n" + json.dumps(doc) + "\n"
        return subprocess.CompletedProcess(argv, 0, out, "")

    before = sorted(p.name for p in install.config.rglob("*"))
    tree = {"": {"AUTH_PROVIDER": "internal_keycloak"}}
    states = ev.ask_keycloak(tree, install.config, repo, expect, runner=runner)
    assert ev.compare(expect, states) == {
        "account_back": [1], "account_enabled": [], "group_back": [2],
    }  # fmt: skip
    assert [a[a.index(ev.KEYCLOAK_STEP):] for a in argvs] == [
        [ev.KEYCLOAK_STEP], [ev.KEYCLOAK_STEP, f"--groups-for={BEN}"],
    ]  # fmt: skip
    assert install.key.hex() not in json.dumps(argvs)
    assert sorted(p.name for p in install.config.rglob("*")) == before

    def failing(argv, **_kwargs):
        return subprocess.CompletedProcess(argv, 1, "", "ERROR: Keycloak is not reachable\n")

    with pytest.raises(ev.VerifyError, match="not reachable"):
        ev.ask_keycloak(tree, install.config, repo, expect, runner=failing)


# ── the run ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("profiles, noted", [("keycloak,work", True), ("keycloak", False)])
def test_the_workplace_is_named_as_not_checked(install, profiles, noted):
    with open(install.config / ".env", "a", encoding="utf-8") as env:
        env.write(f"COMPOSE_PROFILES={profiles}\n")
    install.plan()
    result = install.finish(_keycloak(install, {}))
    assert result["exit_code"] == 0
    assert ("the workplace is not checked" in ev.render(result)) is noted


def test_an_account_erased_after_the_restore_point_that_came_back_is_one_finding(install):
    """Restore point Q1, then the erasure of Anna's account, then a restore of Q1: the
    account is back."""
    seq = install.journal("account_delete", ANNA, at=AFTER)
    keycloak = _keycloak(install, {ANNA: {"enabled": True, "groups": []}})
    assert install.plan(trigger="restore", point=POINT) == []
    result = install.finish(keycloak)
    assert result["exit_code"] == 1
    assert result["findings"] == 1
    assert result["identity"]["account_back"] == [seq]
    assert result["hold"] == "set"
    assert install.holds == [
        ["startgate-hold", "--findings=1", f"--correlation-id={result['correlation_id']}"]
    ]
    assert install.time == ev.RECHECKS * ev.RECHECK_SECONDS  # it looked again before it said so
    text = ev.render(result)
    assert "1 erased account(s) back" in text and f"account_delete seq {seq}" in text
    assert "--ack --reason" in text
    rows = install.audit()
    assert [r["event"] for r in rows] == ["erasure_verify"]
    assert rows[0]["detail"]["accounts_back"] == 1 and rows[0]["detail"]["hold"] == "set"
    level, line = ev.doctor_line(install.config)
    assert level == "fail" and "held closed" in line


def test_an_older_lifecycle_image_without_the_hold_is_named_and_the_run_ends(install):
    """A restore on a stack whose papaia-lifecycle predates the hold: its argparse refuses
    the subcommand (exit 2). The run ends with the finding and the text, not a stop."""
    install.journal("account_delete", ANNA, at=AFTER)

    def old_image(args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(args, 2, "", "lifecycle.py: error: invalid choice")

    install.plan(trigger="restore", point=POINT)
    tree = {"": {"AUTH_PROVIDER": "internal_keycloak"}}
    result = ev.finish(
        install.config, Path("."), install.work, tree,
        keycloak=_keycloak(install, {ANNA: {"enabled": True, "groups": []}}),
        hold_runner=old_image, gate_runner=_gate("open"), sleep=lambda _s: None,
    )  # fmt: skip
    assert result["exit_code"] == 1 and result["hold"] == "failed"
    assert "older than this papaia-ctl" in ev.render(result)
    assert install.audit()[0]["detail"]["hold"] == "failed"


def test_a_restore_without_returned_data_is_clean_and_lifts_an_earlier_hold(install):
    install.journal("account_delete", ANNA, at=AFTER)
    install.plan(trigger="restore", point=POINT)
    install.finish(_keycloak(install, {ANNA: {"enabled": True, "groups": []}}))
    install.holds.clear()

    install.plan()  # by hand, after Anna was erased again
    result = install.finish(_keycloak(install, {}))
    assert result["exit_code"] == 0
    assert result["since"] == ev._iso(ev.parse_since(POINT))  # what the held run checked
    assert result["hold"] == "lifted"
    assert install.holds == [["startgate-hold", "--clear"]]
    assert ev.doctor_line(install.config)[0] == "pass"


def test_an_unreadable_target_or_an_unreachable_keycloak_is_exit_2(install, tmp_path):
    install.journal("account_delete", ANNA, at=AFTER)

    def unreachable(*_args):
        raise ev.VerifyError("Keycloak cannot be asked: URLError")

    install.plan(trigger="restore", point=POINT)
    result = install.finish(unreachable)
    assert result["exit_code"] == 2 and result["hold"] == "none"
    assert result["identity"]["state"] == "failed"
    assert install.audit()[-1]["error_code"] == "not_checked"

    shutil.rmtree(install.target)
    install.plan()
    result = install.finish(_keycloak(install, {}))
    assert result["exit_code"] == 2
    assert "not reachable" in result["problems"][0]


def test_add_ons_with_and_without_the_check_action(install):
    install.addons(with_check="tasks", without="planner")
    cid = "0b3c1f6e-8a2d-4c1b-9e7f-5a6b7c8d9e0f"
    os.environ[ev.ENV_CORRELATION] = cid
    try:
        lines = install.plan(trigger="rollback", point=POINT)
    finally:
        del os.environ[ev.ENV_CORRELATION]
    since = ev._iso(ev.parse_since(POINT))
    assert lines == ["\t".join([
        "tasks", "-e", f"PAPAIA_CORRELATION_ID={cid}", "-e", f"PAPAIA_ERASURE_SINCE={since}",
        "tasks-admin", "erasure-verify",
    ])]  # fmt: skip
    # The stub add-on finds three objects of erased persons back.
    (install.work / "tasks.rc").write_text("1\n", encoding="utf-8")
    (install.work / "tasks.out").write_text('{"returned": 3}\n', encoding="utf-8")
    result = install.finish(_keycloak(install, {}))
    assert result["addons"] == {
        "tasks": {"state": "findings", "returned": 3},
        "planner": {"state": "not_checked", "returned": None},
    }
    assert result["exit_code"] == 1 and result["findings"] == 3
    assert "add-on planner: not checked" in ev.render(result)

    (install.work / "tasks.rc").write_text("125\n", encoding="utf-8")
    result = install.finish(_keycloak(install, {}))
    assert result["exit_code"] == 2 and result["hold"] == "kept"


def test_output_state_and_audit_name_no_account(install):
    install.journal("account_delete", ANNA, at=AFTER)
    install.journal("account_disable", BEN, at=AFTER)
    install.plan(trigger="restore", point=POINT)
    users = {ANNA: {"enabled": True, "groups": []}, BEN: {"enabled": True, "groups": []}}
    result = install.finish(_keycloak(install, users))
    assert result["findings"] == 2
    written = [
        ev.render(result),
        json.dumps(result),
        (install.config / ev.STATE_FILE).read_text(encoding="utf-8"),
        (install.config / "audit" / "papaia-ctl.jsonl").read_text(encoding="utf-8"),
    ]
    for text in written:
        for secret in (ANNA, BEN, f"name-{ANNA}", _ref(install.key, ANNA)):
            assert secret not in text


def test_the_acknowledgement_lifts_the_hold_with_one_audit_row(install):
    install.journal("account_delete", ANNA, at=AFTER)
    install.plan(trigger="recover-snapshot")
    result = install.finish(_keycloak(install, {ANNA: {"enabled": True, "groups": []}}))
    assert result["since"] is None and result["hold"] == "set"
    install.holds.clear()
    with pytest.raises(ev.VerifyError):
        ev.acknowledge(install.config, "", runner=install.hold_runner)
    assert ev.acknowledge(install.config, "account kept on legal hold",
                          runner=install.hold_runner) == 0
    assert install.holds == [["startgate-hold", "--clear"]]
    row = install.audit()[-1]
    assert row["event"] == "erasure_verify_acknowledged"
    assert row["detail"]["reason"] == "account kept on legal hold"
    assert ev.doctor_line(install.config)[0] == "warn"


def test_an_external_identity_provider_is_named_not_a_failure(install):
    install.journal("account_delete", ANNA, at=AFTER)
    install.plan()
    result = ev.finish(
        install.config, Path("."), install.work, {"": {"AUTH_PROVIDER": "oidc"}},
        keycloak=None, hold_runner=install.hold_runner, gate_runner=_no_docker,
    )  # fmt: skip
    assert result["exit_code"] == 0 and result["identity"]["state"] == "external"


def test_without_the_lifecycle_profile_a_restore_has_nothing_to_check(tmp_path):
    install = Install(tmp_path, profiles="audit")
    with pytest.raises(ev.NotApplicable):
        install.plan(trigger="restore", point=POINT)


def _wait(install, *states) -> tuple[str | None, float]:
    status = ev.wait_for_gate(install.config, runner=_gate(*states), sleep=install.sleep,
                              clock=lambda: install.time)
    return status, install.time


def test_a_run_after_a_restore_waits_for_the_start_gate(install):
    assert _wait(install, "checking", "behind", "open") == ("open", 10)


@pytest.mark.parametrize("not_yet", [None, "unverified", ("replay_failed", ["identity"])])
def test_the_wait_goes_on_while_the_accounts_are_not_replayed(install, not_yet):
    """No status yet, a target or a Keycloak that did not answer: papaia-lifecycle tries
    again every 60 s, so none of these is the end of the replay (#1138)."""
    assert _wait(install, not_yet, "behind", "open") == ("open", 10)


def test_the_wait_ends_when_only_an_add_on_is_left_or_the_time_is_up(install):
    assert _wait(install, ("replay_failed", ["papaia-flow"])) == ("replay_failed", 0)
    assert _wait(install, None) == (None, ev.GATE_WAIT_SECONDS)


def _replayed_later(install, looks: int):
    """Keycloak with Anna's account back for `looks` looks; then the gate erased it."""
    left = [looks]

    def ask(tree, config_dir, repo_root, expect):
        left[0] -= 1
        users = {ANNA: {"enabled": True, "groups": []}} if left[0] >= 0 else {}
        return ev.keycloak_states(FakeAdmin(users).call, install.key, expect)

    return ask


def test_an_account_the_start_gate_erases_meanwhile_leaves_no_hold(install):
    """The check found the account before the replay was through. The gate is held from
    the first finding on, and opened only by a later look that found nothing (#1138)."""
    install.journal("account_delete", ANNA, at=AFTER)
    install.plan(trigger="restore", point=POINT)
    result = install.finish(_replayed_later(install, 2))
    assert result["exit_code"] == 0 and result["hold"] == "lifted"
    assert [a[1].split("=")[0] for a in install.holds] == ["--findings", "--clear"]
    assert ev.load_state(install.config)["hold"] == "lifted"
    assert [r["detail"]["hold"] for r in install.audit()] == ["set", "lifted"]


def test_a_look_that_cannot_ask_keycloak_lifts_nothing(install):
    install.journal("account_delete", ANNA, at=AFTER)
    first = _replayed_later(install, 1)
    looks = []

    def ask(*args):
        looks.append(1)
        if len(looks) > 1:
            raise ev.VerifyError("Keycloak cannot be asked: URLError")
        return first(*args)

    install.plan(trigger="restore", point=POINT)
    result = install.finish(ask)
    assert result["exit_code"] == 1 and result["hold"] == "set"
    assert len(looks) == 1 + ev.RECHECKS
    assert len(install.holds) == 1 and "--clear" not in install.holds[0]


def test_a_run_by_hand_neither_waits_nor_looks_again(install):
    install.journal("account_delete", ANNA, at=AFTER)
    install.plan()
    result = install.finish(_replayed_later(install, 1), gate_runner=_no_docker)
    assert result["exit_code"] == 1 and install.time == 0


@pytest.mark.parametrize(("code", "hold", "status"), [
    (0, "lifted", 0), (0, "kept", 1), (2, "kept", 1), (2, "none", 2), (1, "failed", 1),
])
def test_the_run_after_a_restore_says_with_its_status_that_the_gate_is_held(
        tmp_path, monkeypatch, capsys, code, hold, status):
    monkeypatch.setattr(ev, "finish", lambda *a, **k: {
        "trigger": "restore", "exit_code": code, "hold": hold})
    monkeypatch.setattr(ev, "render", lambda result: "")
    args = argparse.Namespace(config_dir=str(tmp_path), repo_root=str(REPO), work=str(tmp_path),
                              json=False)
    assert cli.cmd_erasure_verify_finish(args) == status


# ── the shell after a restore ────────────────────────────────────────────────


@pytest.mark.parametrize(("status", "held"), [(0, "0"), (1, "1"), (2, "0"), (3, "0")])
def test_the_shell_keeps_that_the_platform_is_held(tmp_path, status, held):
    body = LIFECYCLE_SH.read_text(encoding="utf-8")
    function = body[body.index("_erasure_verify_after() {"):]
    function = function[: function.index("\n}\n") + 3]
    done = subprocess.run(
        ["bash", "-c", f'''set -euo pipefail
warn() {{ echo "WARN: $*" >&2; }}
_person_verify() {{ exit {status}; }}
{function}
_erasure_verify_after restore {POINT}
echo "held=$_ERASURE_HELD"'''],
        capture_output=True, text=True, check=False, timeout=30,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == f"held={held}"
    if held == "1":
        first = done.stderr.index("papaia-ctl person verify-erasures\n")
        assert first < done.stderr.index("--ack")


def test_the_check_action_is_reserved():
    assert module_actions.is_reserved("erasure-verify")
    assert ev.ACTION == "erasure-verify"


def _state_epoch(install: Install) -> doctor.CheckResult:
    (install.target / "epoch").write_text(json.dumps(
        {"format": "papaia.erasure-epoch/1", "generation": 0, "seq": {"identity": 1}}
    ))  # fmt: skip
    ctx = doctor.Context(install.config, install.tmp, run=lambda *a, **k: None,
                         probes=doctor.Probes(), now=datetime.now(timezone.utc))
    return doctor.check_state_epoch(ctx)


def test_doctor_state_epoch_shows_the_last_run(tmp_path):
    install = Install(tmp_path, profiles="audit")
    install.journal("account_delete", ANNA, at=AFTER)
    (install.config / "deployment.yaml").write_text(yaml.safe_dump({"addons": []}))
    assert "verify-erasures" not in _state_epoch(install).summary
    install.plan()
    install.finish(_keycloak(install, {}))
    result = _state_epoch(install)
    assert result.status == doctor.PASS
    assert "person verify-erasures (by hand" in result.summary and "nothing back" in result.summary
    install.plan()
    (install.config / ev.STATE_FILE).write_text(json.dumps({
        **ev.load_state(install.config), "hold": "set", "findings": 1, "trigger": "restore",
    }))  # fmt: skip
    result = _state_epoch(install)
    assert result.status == doctor.FAIL
    assert "held closed" in result.summary and result.details["erasure_verify"] == "fail"


# ── the hold on the operator's side ─────────────────────────────────────────


def test_the_hold_request_carries_counts_only():
    assert json.loads(startgate._exec_request(
        ["startgate-hold", "--findings=2", "--correlation-id=abc-1"]
    )) == {"hold": True, "findings": 2, "correlation_id": "abc-1"}  # fmt: skip
    assert json.loads(startgate._exec_request(["startgate-hold", "--clear"]))["hold"] is False
    for bad in (["--findings=0", "--correlation-id=a"], ["--findings=2"], ["--reason=x"]):
        with pytest.raises(startgate.StartgateError):
            startgate._exec_request(["startgate-hold", *bad])


def test_doctor_startgate_fails_while_the_gate_is_held():
    gate = {
        "status": "open", "correlation_id": "cid-1", "failed": [], "credential_replay": [],
        "role_replay": [], "revoked_actors": [], "override": None,
        "hold": {"reason": "erasure_verify", "findings": 2, "correlation_id": "cid-2",
                 "at": 1},
    }  # fmt: skip
    level, text = startgate.doctor_result(gate)
    assert level == doctor.FAIL
    assert "CORE-STARTGATE-ERASURE-HOLD cid-2" in text and "(2 Befunde)" in text
    assert startgate.doctor_result({**gate, "hold": None})[0] == doctor.PASS


def test_without_a_run_doctor_has_nothing_to_show(tmp_path):
    assert ev.doctor_line(tmp_path) is None
    assert ev.load_state(tmp_path) is None

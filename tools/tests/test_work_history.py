"""`papaia-ctl work clear-history`: the account of an address, the workplace's commands, the
audit row and the shell command.

Docker and Keycloak are replaced by recorders; the shell command is checked with `py_cli`,
`is_tty` and `confirm` stubbed, as the order of the dry run, the question and the deletion is
what protects the history. Every audit row a test leaves is held to papaia.audit/1 by
conftest.py (audit_row_check.py).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from lib import cli, keycloak_admin_path, status, topology, work_history
from lib import realm_sync as rs
from lib.librechat_history import ClearHistoryError

TOOLS = Path(__file__).resolve().parents[1]
REPO = TOOLS.parent
WORK_SH = TOOLS / "lib" / "sh" / "work.sh"
CTL = TOOLS / "papaia-ctl"
BASH = shutil.which("bash")
needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")

SUB = "4c0a9e1d-2b7f-4f53-9d0e-6a1c2b3d4e5f"
MAIL = "trainee@example.org"
COUNTS = {
    "conversations": 3,
    "messages": 12,
    "files": 2,
    "tool_calls": 4,
    "skipped": 0,
    "journaled": False,
}


class FakeDocker:
    """Answers `docker ps` and `docker exec` and records every call."""

    def __init__(self, *, running: str = "acme-papaia-work-bff-1", rc: int = 0, stderr: str = "",
                 counts: dict | None = None):
        self.running = running
        self.rc = rc
        self.stderr = stderr
        self.counts = COUNTS if counts is None else counts
        self.calls: list[list[str]] = []

    def __call__(self, cmd, stdin, timeout):
        self.calls.append(list(cmd))
        if cmd[:2] == ["docker", "ps"]:
            return status.CommandResult(0, f"{self.running}\n" if self.running else "", "")
        if cmd[:2] == ["docker", "exec"]:
            out = json.dumps({**self.counts, "dry_run": cmd[-1] == "history-count"})
            return status.CommandResult(self.rc, "" if self.rc else out + "\n", self.stderr)
        raise AssertionError(f"unexpected command {cmd}")

    def execs(self) -> list[list[str]]:
        return [c for c in self.calls if c[:2] == ["docker", "exec"]]


@pytest.fixture
def config(tmp_path: Path) -> Path:
    path = tmp_path / "config"
    path.mkdir()
    (path / ".env").write_text(
        "COMPOSE_PROJECT_NAME=acme\nCOMPOSE_PROFILES=keycloak,work\n", encoding="utf-8"
    )
    (path / "deployment.yaml").write_text("core: {}\n", encoding="utf-8")
    return path


def _clear(config: Path, docker: FakeDocker, email: str = MAIL, **kwargs) -> dict:
    kwargs.setdefault("lookup", lambda _repo, _config, _email: SUB)
    return work_history.clear_history(REPO, config, email, runner=docker, **kwargs)


def _rows(config: Path) -> list[dict]:
    path = rs.audit_path(config)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _env(command: list[str]) -> dict[str, str]:
    values = [command[i + 1] for i, part in enumerate(command) if part == "--env"]
    return dict(value.split("=", 1) for value in values)


# -- the workplace ---------------------------------------------------------------------


def test_a_dry_run_counts_in_the_workplaces_container_and_records_nothing(config):
    docker = FakeDocker()

    result = _clear(config, docker, dry_run=True)

    assert (result["dry_run"], result["email"], result["conversations"]) == (True, MAIL, 3)
    ps, run = docker.calls
    assert "label=com.docker.compose.project=acme" in ps
    assert "label=com.docker.compose.service=papaia-work-bff" in ps
    assert run[-3:] == ["acme-papaia-work-bff-1", "papaia-work-bff", "history-count"]
    assert _env(run) == {"PAPAIA_PERSON_SUB": SUB}
    assert MAIL not in " ".join(run)
    assert _rows(config) == []


def test_a_clearing_hands_over_the_date_and_leaves_one_row_with_the_counts(config):
    docker = FakeDocker()

    result = _clear(config, docker, before="2026-06-01")

    assert result["dry_run"] is False
    [run] = docker.execs()
    assert run[-1] == "history-clear"
    env = _env(run)
    assert (env["PAPAIA_PERSON_SUB"], env["PAPAIA_HISTORY_BEFORE"]) == (SUB, "2026-06-01")
    [row] = _rows(config)
    assert row["correlation_id"] == env["PAPAIA_CORRELATION_ID"]
    assert (row["operation"], row["effect"], row["result"]) == (
        "work.clear_history",
        "delete",
        "allowed",
    )
    assert row["object_ref"] == {"type": "person", "id": SUB}
    assert row["detail"] == {"count": 3, "rows": 18}
    assert MAIL not in json.dumps(row)


def test_the_audit_outbox_is_free_while_the_workplace_deletes(config, monkeypatch):
    # A long clearing must not make other papaia-ctl runs give up on the outbox.
    monkeypatch.setattr(rs, "LOCK_TIMEOUT", 0.2)
    docker = FakeDocker()

    def runner(cmd, stdin, timeout):
        if cmd[:2] == ["docker", "exec"]:
            with rs.AuditLog(rs.audit_path(config), rs.new_correlation_id()):
                pass
        return docker(cmd, stdin, timeout)

    _clear(config, runner)

    assert [row["operation"] for row in _rows(config)] == ["work.clear_history"]


def test_a_workplace_that_is_not_running_is_an_error_and_nobody_is_looked_up(config):
    asked: list[str] = []

    with pytest.raises(ClearHistoryError, match="workplace is not running.*papaia-ctl start"):
        _clear(config, FakeDocker(running=""), lookup=lambda *a: asked.append("x") or SUB)
    assert asked == []


def test_a_workplace_without_the_commands_names_the_version_needed(config):
    docker = FakeDocker(rc=2, stderr="usage: papaia-work-bff [serve | erasure-replay]\n")

    with pytest.raises(ClearHistoryError, match="needs 0.6.0 or later"):
        _clear(config, docker, dry_run=True)


@pytest.mark.parametrize(
    "reason",
    ["failed", "work-db is behind the erasure journal; let the core replay the journal first"],
)
def test_a_failed_or_refused_clearing_says_to_run_it_again(config, reason):
    docker = FakeDocker(rc=1, stderr=f"papaia-work-bff history-clear: {reason}\n")

    with pytest.raises(ClearHistoryError, match="run the command again") as raised:
        _clear(config, docker)
    assert reason in str(raised.value)
    # A refusal deletes nothing: the message must not claim otherwise.
    assert "deleted" not in str(raised.value)
    assert _rows(config) == []


def test_an_address_or_date_that_is_not_one_never_reaches_docker(config):
    docker = FakeDocker()
    for email, before in (("nobody", None), (MAIL, ""), (MAIL, "2026-13-01")):
        with pytest.raises(ClearHistoryError):
            _clear(config, docker, email, before=before)
    assert docker.calls == []


# -- the account of an address -----------------------------------------------------------


def test_only_accounts_with_exactly_that_address_count():
    asked: list[str] = []

    def call(method, path):
        asked.append(path)
        return [
            {"id": "a", "email": "Trainee@example.org"},
            {"id": "b", "email": "trainee@example.org.evil"},
            {"id": "c"},
        ]

    assert work_history.account_ids(call, MAIL) == ["a"]
    assert asked == ["/users?email=trainee%40example.org&exact=true"]


def _oneshot(monkeypatch, *, ids=None, code=0, out=None, err=""):
    seen: list[tuple[list[str], str]] = []

    def run_output(root, config_dir, repo_root, command, *, stdin=None, runner=None):
        seen.append((command, stdin))
        answer = {"format": work_history.STEP_FORMAT, "ok": True, "ids": ids or []}
        return code, out if out is not None else f"Running ...\n{json.dumps(answer)}\n", err

    monkeypatch.setattr(keycloak_admin_path, "needs_oneshot", lambda _root: True)
    monkeypatch.setattr(keycloak_admin_path, "run_output", run_output)
    return seen


def test_the_address_reaches_the_admin_step_on_standard_input(config, monkeypatch):
    seen = _oneshot(monkeypatch, ids=[SUB])

    assert work_history.lookup_account(REPO, config, MAIL) == SUB
    [(command, stdin)] = seen
    assert command == ["work-account-step"]
    assert json.loads(stdin) == {"email": MAIL}
    assert "work-account-step" in keycloak_admin_path.ADMIN_COMMANDS


@pytest.mark.parametrize(
    ("given", "message"),
    [
        ({"ids": []}, "no account with the e-mail address"),
        ({"ids": [SUB, "other"]}, "2 accounts.*nothing was deleted"),
        ({"ids": ["a b"]}, "cannot be used"),
        ({"code": 1, "out": "", "err": "cannot run docker: no daemon"}, "no daemon"),
        ({"out": "not json\n"}, "could not be asked"),
    ],
)
def test_an_address_without_one_account_is_refused(config, monkeypatch, given, message):
    _oneshot(monkeypatch, **given)

    with pytest.raises(ClearHistoryError, match=message):
        work_history.lookup_account(REPO, config, MAIL)


def test_keycloak_on_another_node_cannot_be_asked(config, monkeypatch):
    placed = SimpleNamespace(distributed=True, controller="a", node_of=lambda _service: "b")
    monkeypatch.setattr(topology, "load_config", lambda _config: placed)

    with pytest.raises(ClearHistoryError, match="Keycloak runs on node 'b'"):
        work_history.lookup_account(REPO, config, MAIL)


def test_an_external_identity_provider_cannot_be_asked(config):
    (config / ".env").write_text("AUTH_PROVIDER=external_oidc\n", encoding="utf-8")

    with pytest.raises(ClearHistoryError, match="external identity provider"):
        work_history.lookup_account(REPO, config, MAIL)


def test_the_step_answers_a_failure_as_one_line(config):
    answer = json.loads(work_history.cmd_step(REPO, config, "not json"))

    assert (answer["format"], answer["ok"]) == (work_history.STEP_FORMAT, False)


# -- output and command ------------------------------------------------------------------


def test_the_summary_has_the_form_of_the_librechat_command():
    text = work_history.format_result(
        {**COUNTS, "dry_run": True, "email": MAIL, "skipped": 1}, before="2026-06-01"
    )

    lines = text.splitlines()
    assert lines[0] == f"Would remove from {MAIL}'s history last updated before 2026-06-01:"
    assert lines[1:5] == [
        "  conversations      3",
        "  messages           12",
        "  files              2",
        "  tool call records  4",
    ]
    assert "1 conversation(s) in use (for example an answer being written) would be" in lines[5]
    assert lines[-1] == "Nothing was changed (dry run)."
    done = work_history.format_result({**COUNTS, "dry_run": False, "email": MAIL})
    assert done.startswith(f"Removed from {MAIL}'s history:\n")
    assert "Nothing was changed" not in done


def _cli(config: Path, *args: str) -> list[str]:
    return [
        "--repo-root",
        str(REPO),
        "--config-dir",
        str(config),
        "work-clear-history",
        *args,
    ]


def test_the_command_exits_0_1_and_2(config, monkeypatch, capsys):
    monkeypatch.setattr(work_history, "run_with_input", FakeDocker())
    monkeypatch.setattr(work_history, "lookup_account", lambda *_a: SUB)
    assert cli.main(_cli(config, f"--email={MAIL}", "--dry-run")) == 0
    assert "conversations      3" in capsys.readouterr().out

    assert cli.main(_cli(config, "--email=nobody")) == 2
    assert cli.main(_cli(config, f"--email={MAIL}", "--before=1.6.2026")) == 2
    assert "--before must be a date" in capsys.readouterr().err

    monkeypatch.setattr(work_history, "run_with_input", FakeDocker(running=""))
    assert cli.main(_cli(config, f"--email={MAIL}")) == 1
    assert "not running" in capsys.readouterr().err


# The shell state papaia-ctl has when the command runs, with py_cli, is_tty and confirm
# replaced: py_cli reports its call and fails for a dry run when DRY_RC says so.
_HARNESS = """
set -euo pipefail
DEFAULT_CONFIG_DIR="/no/config"
error() { echo "ERROR: $*" >&2; }
usage() { echo "USAGE"; }
_require_setup_done() { :; }
is_tty() { [ "${TTY:-no}" = yes ]; }
confirm() { echo "ASKED"; [ "${ANSWER:-n}" = y ]; }
py_cli() {
    echo "py_cli $*"
    case " $* " in *" --dry-run "*) return "${DRY_RC:-0}" ;; esac
    return 0
}
source "@LIB@"
"""


def _sh(*args: str, tty: bool = False, answer: str = "n", dry_rc: int = 0):
    assert BASH is not None
    harness = _HARNESS.replace("@LIB@", WORK_SH.as_posix())
    quoted = " ".join(f"'{a}'" for a in args)
    env_line = f"TTY={'yes' if tty else 'no'} ANSWER={answer} DRY_RC={dry_rc}"
    return subprocess.run(
        [BASH, "-c", f"{harness}\n{env_line} cmd_work {quoted}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _calls(proc) -> list[str]:
    return [line for line in proc.stdout.splitlines() if line.startswith(("py_cli", "ASKED"))]


ASK = f"py_cli work-clear-history --email={MAIL} --dry-run"
DO = f"py_cli work-clear-history --email={MAIL}"


@needs_bash
@pytest.mark.parametrize(
    ("args", "kwargs", "code", "calls"),
    [
        (("--dry-run",), {}, 0, [ASK]),
        (("-y",), {}, 0, [DO]),
        ((), {}, 2, []),
        ((), {"tty": True, "answer": "y"}, 0, [ASK, "ASKED", DO]),
        ((), {"tty": True, "answer": "n"}, 3, [ASK, "ASKED"]),
        ((), {"tty": True, "answer": "y", "dry_rc": 1}, 1, [ASK]),
        (("--before=", "-y"), {}, 2, []),
        (("--all",), {}, 2, []),
        (("other@example.org",), {}, 2, []),
    ],
)
def test_the_shell_command_asks_before_it_deletes(args, kwargs, code, calls):
    proc = _sh("clear-history", MAIL, *args, **kwargs)

    assert (proc.returncode, _calls(proc)) == (code, calls), proc.stderr


def test_the_dispatcher_and_the_help_know_the_command():
    text = CTL.read_text(encoding="utf-8")

    assert 'work)          cmd_work "$@" ;;' in text
    assert "#   papaia-ctl work clear-history <email>" in text
    assert 'source "$SH_LIB/work.sh"' in text

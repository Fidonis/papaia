"""Service accounts at the Paperless gate (lib/paperless_gate_services.py, Fidonis/papaia#619).

A declared service account with audience mcp-paperless is not admitted by its declaration.
`papaia-ctl paperless-gate approve` by a first host account requests the admission, the
same command by a second host account approves it, read only. The realm sync lists the
approved accounts an active module declares in `security/paperless-gate/services.json`;
a revocation takes the account off on the next run.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from lib import cli
from lib import pairing_approval as pa
from lib import paperless_gate_services as pgs
from lib import realm_sync as rs
from tests.test_ctl_standalone_commands import BASH, CTL, needs_bash
from tests.test_service_accounts import _account, _flow, _paperless

REGISTER = rs.load_register()
REPO = Path(__file__).resolve().parents[2]
AUDIT_SCHEMA = json.loads(
    (REPO / "src/infra/audit/papaia_audit/audit.v1.schema.json").read_text(encoding="utf-8")
)
SUBMISSION = Draft202012Validator(
    {**AUDIT_SCHEMA, "$ref": "#/$defs/submission", "required": [], "allOf": []}
)
ACCOUNT = "svc-flow-events"


def _config(tmp_path: Path, four_eyes: str = "on") -> Path:
    """A configuration directory; four eyes on unless a test asks for off (the default of
    an installation)."""
    config = tmp_path / "papaia-config"
    config.mkdir(mode=0o700)
    _four_eyes(config, four_eyes)
    return config


def _four_eyes(config: Path, value: str) -> None:
    path = config / "overlay" / "platform" / "approvals.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'four_eyes: "{value}"\n', encoding="utf-8")


def _rows(config_dir: Path) -> list[dict]:
    path = rs.audit_path(config_dir)
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _file(config_dir: Path) -> dict:
    return yaml.safe_load(pgs.operator_path(config_dir).read_text(encoding="utf-8"))


def _approved(config_dir: Path) -> None:
    assert pgs.approve(config_dir, ACCOUNT, person="host:anna") == "requested"
    assert pgs.approve(config_dir, ACCOUNT, person="host:ben") == "approved"


def _row(**changes) -> dict:
    row = {
        "account": ACCOUNT,
        "effects": ["read"],
        "state": "approved",
        "requested_by": "host:anna",
        "approved_by": "host:ben",
    }
    row.update(changes)
    return {k: v for k, v in row.items() if v is not None}


def _doc(*rows: dict) -> dict:
    return {"format": pgs.FORMAT, "admissions": list(rows)}


# ─── the operator's file ─────────────────────────────────────────────────


def test_an_approved_and_a_requested_admission_are_read():
    admissions = pgs.parse(
        _doc(_row(), _row(account="svc-flow-notify", state="requested", approved_by=None)), "f"
    )
    assert admissions == [
        pgs.Admission(ACCOUNT, ("read",), "host:anna", "host:ben"),
        pgs.Admission("svc-flow-notify", ("read",), "host:anna"),
    ]
    assert [a.approved for a in admissions] == [True, False]
    assert pgs.parse({"format": pgs.FORMAT, "admissions": None}, "f") == []


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ({"format": "papaia.paperless-gate-services/2", "admissions": []}, "format must be"),
        ({"format": pgs.FORMAT, "admissions": [], "extra": 1}, "unknown key extra"),
        ({"format": pgs.FORMAT, "admissions": {}}, "admissions must be a list"),
        (_doc("svc-flow-events"), "must be a mapping"),
        (_doc(_row(note="x")), "unknown key note"),
        (_doc(_row(account="flow-directory")), "svc-<module>-<purpose>"),
        (_doc(_row(), _row()), "listed twice"),
        (_doc(_row(effects=["read", "write"])), r"write is refused.*papaia-kit#77"),
        (_doc(_row(effects=["delete"])), "delete is refused"),
        (_doc(_row(effects=["look"])), "effects must be distinct values"),
        (_doc(_row(effects=[])), "effects must be distinct values"),
        (_doc(_row(state="pending")), "state must be requested or approved"),
        (_doc(_row(state="requested")), "names no approved_by"),
        (_doc(_row(approved_by=None)), "approved_by must name a host account"),
        (_doc(_row(requested_by="anna")), "requested_by must name a host account"),
    ],
)
def test_an_unusable_file_is_refused(doc, message):
    with pytest.raises(pgs.GateServiceError, match=message):
        pgs.parse(doc, "f")


def test_no_file_admits_nothing(tmp_path):
    assert pgs.load(_config(tmp_path)) == []


def test_the_file_must_not_be_writable_by_others(tmp_path):
    config = _config(tmp_path)
    _approved(config)
    assert pgs.load(config) == [pgs.Admission(ACCOUNT, ("read",), "host:anna", "host:ben")]
    os.chmod(pgs.operator_path(config), 0o620)
    with pytest.raises(rs.RealmSyncError, match="writable by group or others"):
        pgs.load(config)


def test_a_symbolic_link_as_the_file_is_refused(tmp_path):
    config = _config(tmp_path)
    _approved(config)
    path = pgs.operator_path(config)
    path.rename(path.with_name("elsewhere.yaml"))
    path.symlink_to(path.with_name("elsewhere.yaml"))
    with pytest.raises(pgs.GateServiceError, match="cannot be opened safely"):
        pgs.load(config)


# ─── decisions ───────────────────────────────────────────────────────────


def test_the_first_person_requests_and_a_second_person_approves(tmp_path):
    config = _config(tmp_path)

    assert pgs.approve(config, ACCOUNT, person="host:anna") == "requested"
    assert _file(config)["admissions"] == [
        {"account": ACCOUNT, "effects": ["read"], "state": "requested",
         "requested_by": "host:anna"}
    ]  # fmt: skip
    mode = stat.S_IMODE(pgs.operator_path(config).stat().st_mode)
    assert mode == 0o600

    assert pgs.approve(config, ACCOUNT, person="host:ben") == "approved"
    assert _file(config)["admissions"] == [_row()]
    assert pgs.approve(config, ACCOUNT, person="host:carla") == "approved"  # nothing changes

    rows = _rows(config)
    assert [(r["operation"], r["sub"], r["result"]) for r in rows] == [
        ("paperless_gate.request", "host:anna", "allowed"),
        ("paperless_gate.approve", "host:ben", "allowed"),
    ]
    for row in rows:
        assert list(SUBMISSION.iter_errors(row)) == []
        assert row["event"] == "approval_changed"
        assert row["object_ref"] == {"type": "service_account", "id": ACCOUNT}
        assert row["identity_kind"] is None and row["azp"] is None


def test_the_person_who_requested_never_approves(tmp_path):
    config = _config(tmp_path)
    pgs.approve(config, ACCOUNT, person="host:anna")
    before = pgs.operator_path(config).read_bytes()

    with pytest.raises(pgs.GateServiceError, match="a second person must approve it"):
        pgs.approve(config, ACCOUNT, person="host:anna")

    assert pgs.operator_path(config).read_bytes() == before
    denied = _rows(config)[-1]
    assert (denied["operation"], denied["result"], denied["error_code"]) == (
        "paperless_gate.approve", "denied", "same_person"
    )
    assert list(SUBMISSION.iter_errors(denied)) == []


def test_with_four_eyes_off_the_requester_approves_at_once_and_it_counts_only_while_off(
    tmp_path,
):
    config = _config(tmp_path, "off")

    assert pgs.approve(config, ACCOUNT, person="host:anna") == "approved"
    assert _file(config)["admissions"] == [_row(approved_by="host:anna")]
    row = _rows(config)[-1]
    assert (row["operation"], row["result"], row["detail"]) == (
        "paperless_gate.approve", "allowed", {"selbstfreigabe": True}
    )
    assert list(SUBMISSION.iter_errors(row)) == []
    assert pgs.load(config) == [pgs.Admission(ACCOUNT, ("read",), "host:anna", "host:anna")]

    # Four eyes on: the self-approval waits for a second person again.
    _four_eyes(config, "on")
    assert pgs.load(config) == [pgs.Admission(ACCOUNT, ("read",), "host:anna")]
    with pytest.raises(pgs.GateServiceError, match="a second person must approve it"):
        pgs.approve(config, ACCOUNT, person="host:anna")
    assert pgs.approve(config, ACCOUNT, person="host:ben") == "approved"
    assert pgs.load(config) == [pgs.Admission(ACCOUNT, ("read",), "host:anna", "host:ben")]


def test_with_four_eyes_off_a_waiting_admission_is_approved_by_its_requester(tmp_path):
    config = _config(tmp_path)
    assert pgs.approve(config, ACCOUNT, person="host:anna") == "requested"
    _four_eyes(config, "off")

    assert pgs.approve(config, ACCOUNT, person="host:anna") == "approved"
    assert _rows(config)[-1]["detail"] == {"selbstfreigabe": True}


def test_an_unnamed_person_neither_requests_nor_approves(tmp_path):
    config = _config(tmp_path)
    with pytest.raises(pgs.GateServiceError, match="cannot be named"):
        pgs.approve(config, ACCOUNT, person=pa.UNKNOWN)
    pgs.approve(config, ACCOUNT, person="host:anna")
    with pytest.raises(pgs.GateServiceError, match="a second person must approve it"):
        pgs.approve(config, ACCOUNT, person=pa.UNKNOWN)
    assert not _file(config)["admissions"][0].get("approved_by")


@pytest.mark.parametrize(
    ("account", "effects", "message"),
    [
        ("svc-nobody-reads", None, "not a service account of the naming register"),
        ("flow-directory", None, "svc-<module>-<purpose>"),
        (ACCOUNT, ["read", "write"], r"write is refused.*papaia-kit#77"),
        (ACCOUNT, ["delete"], "delete is refused"),
    ],
)
def test_a_decision_that_does_not_fit_is_refused_and_changes_nothing(
    tmp_path, account, effects, message
):
    config = _config(tmp_path)
    with pytest.raises(pgs.GateServiceError, match=message):
        pgs.approve(config, account, effects, person="host:anna")
    assert not pgs.operator_path(config).exists()
    assert _rows(config) == []


def test_revoke_removes_an_admission_whatever_its_state(tmp_path):
    config = _config(tmp_path)
    _approved(config)

    pgs.revoke(config, ACCOUNT, person="host:carla")

    assert _file(config)["admissions"] == []
    assert _rows(config)[-1]["operation"] == "paperless_gate.revoke"
    with pytest.raises(pgs.GateServiceError, match="has no admission"):
        pgs.revoke(config, ACCOUNT, person="host:carla")


# ─── the gate's list ─────────────────────────────────────────────────────


def _plan(*modules: rs.Module) -> rs.Plan:
    return rs.build_plan(REGISTER, list(modules or (_flow(), _paperless())), [])


def _services(config_dir: Path) -> dict:
    return json.loads(pgs.list_path(config_dir).read_text(encoding="utf-8"))


APPROVED = [pgs.Admission(ACCOUNT, ("read",), "host:anna", "host:ben")]


def test_an_approved_account_is_listed_with_the_name_its_tokens_carry(tmp_path):
    config = _config(tmp_path)

    changes = pgs.sync(_plan(), APPROVED, config, apply=True)

    assert [c.operation for c in changes] == ["paperless_services.write"]
    assert _services(config) == {
        "format": pgs.LIST_FORMAT,
        "services": [
            {"name": "service-account-svc-flow-events", "account": ACCOUNT, "effects": ["read"]}
        ],
    }
    assert rs._HEADER_NAME_RE.match(_services(config)["services"][0]["name"])
    assert stat.S_IMODE(pgs.list_path(config).stat().st_mode) == 0o644
    assert pgs.sync(_plan(), APPROVED, config, apply=True) == []


def test_an_account_with_the_paperless_audience_carries_its_name_in_the_token():
    # Keycloak's preferred_username of a service account is service-account-<client id>,
    # the name in services.json; the MCP server refuses a token without it.
    spec = _plan().clients[ACCOUNT]
    assert spec.default_scopes == rs.ACCOUNT_DEFAULT_SCOPES | {"profile"}
    assert not {s for s in spec.default_scopes if rs.is_exchange_scope(s)}


@pytest.mark.parametrize(
    "plan",
    [
        lambda: _plan(_flow(_account(audiences=[])), _paperless()),
        # the audience is declared but no installed module serves it yet
        lambda: _plan(_flow(_account())),
    ],
)
def test_an_account_without_paperless_access_gets_no_profile_scope(plan):
    assert plan().clients[ACCOUNT].default_scopes == set(rs.ACCOUNT_DEFAULT_SCOPES)


def test_users_json_keeps_its_format(tmp_path):
    config = _config(tmp_path)
    assert rs.ensure_paperless_users(config)
    before = rs.paperless_users_path(config).read_bytes()

    pgs.sync(_plan(), APPROVED, config, apply=True)

    assert rs.paperless_users_path(config).read_bytes() == before
    assert json.loads(before)["format"] == rs.PAPERLESS_USERS_FORMAT


@pytest.mark.parametrize(
    "admissions",
    [
        [],
        [pgs.Admission(ACCOUNT, ("read",), "host:anna")],  # requested only
        [pgs.Admission("svc-flow-notify", ("read",), "host:anna", "host:ben")],  # not declared
    ],
)
def test_without_an_approved_declared_account_there_is_no_list(tmp_path, admissions):
    config = _config(tmp_path)
    assert pgs.sync(_plan(), admissions, config, apply=True) == []
    assert not pgs.list_path(config).exists()


def test_an_account_without_the_audience_or_the_effect_is_not_listed(tmp_path, capsys):
    config = _config(tmp_path)
    no_audience = _plan(_flow(_account(audiences=[])), _paperless())
    assert pgs.sync(no_audience, APPROVED, config, apply=True) == []

    other_effect = _plan(_flow(_account(effects=["check"])), _paperless())
    assert pgs.sync(other_effect, APPROVED, config, apply=True) == []
    assert "which it does not declare" in capsys.readouterr().out
    assert not pgs.list_path(config).exists()


def test_a_revocation_takes_the_account_off_and_check_reports_it_first(tmp_path):
    config = _config(tmp_path)
    pgs.sync(_plan(), APPROVED, config, apply=True)

    stale = pgs.sync(_plan(), [], config, apply=False)
    assert [c.name for c in stale] == [pgs.LIST_REF]
    assert pgs.list_path(config).exists()

    with rs.AuditLog(rs.audit_path(config), "run-1") as audit:
        changes = pgs.sync(_plan(), [], config, apply=True, audit=audit)

    assert [c.operation for c in changes] == ["paperless_services.delete"]
    assert not pgs.list_path(config).exists()
    row = _rows(config)[-1]
    assert row["operation"] == "realm_sync.paperless_services.delete"
    assert row["object_ref"] == {"type": "file", "id": pgs.LIST_REF}
    assert "svc-flow-events" not in rs.audit_path(config).read_text(encoding="utf-8")


def test_the_list_goes_when_no_module_serves_mcp_paperless(tmp_path):
    config = _config(tmp_path)
    pgs.sync(_plan(), APPROVED, config, apply=True)

    changes = pgs.sync(_plan(_flow()), APPROVED, config, apply=True)

    assert [c.operation for c in changes] == ["paperless_services.delete"]
    assert not pgs.list_path(config).exists()


def test_the_realm_sync_refuses_an_unusable_file_before_any_change(tmp_path, capsys):
    config = _config(tmp_path)
    path = pgs.operator_path(config)
    path.parent.mkdir(mode=0o700)
    path.write_text(yaml.safe_dump(_doc(_row(state="pending"))), encoding="utf-8")
    os.chmod(path, 0o600)

    assert rs.sync({"": {}}, config, config) == 2

    err = capsys.readouterr().err
    assert "Realm sync refused" in err and "state must be requested or approved" in err


# ─── commands ────────────────────────────────────────────────────────────


def _cli(config: Path, *args: str) -> int:
    return cli.main(["--repo-root", str(REPO), "--config-dir", str(config), *args])


def test_the_commands_request_approve_list_and_revoke(tmp_path, monkeypatch, capsys):
    config = _config(tmp_path)
    monkeypatch.setattr(pa, "acting_person", lambda: "host:anna")
    assert _cli(config, "paperless-gate-approve", "--account", ACCOUNT) == 0
    assert "requested: svc-flow-events" in capsys.readouterr().out
    assert _cli(config, "paperless-gate-approve", "--account", ACCOUNT) == 2
    assert "a second person must approve it" in capsys.readouterr().err

    monkeypatch.setattr(pa, "acting_person", lambda: "host:ben")
    assert _cli(config, "paperless-gate-approve", "--account", ACCOUNT, "--effects", "read") == 0
    assert "approved: svc-flow-events" in capsys.readouterr().out

    assert _cli(config, "paperless-gate-list", "--json") == 0
    assert json.loads(capsys.readouterr().out) == {"admissions": [_row()]}
    assert _cli(config, "paperless-gate-list") == 0
    assert "approved by host:ben" in capsys.readouterr().out

    assert _cli(config, "paperless-gate-revoke", "--account", ACCOUNT) == 0
    assert _cli(config, "paperless-gate-list") == 0
    assert "No service account is admitted" in capsys.readouterr().out


def test_the_command_refuses_write_effects(tmp_path, monkeypatch, capsys):
    config = _config(tmp_path)
    monkeypatch.setattr(pa, "acting_person", lambda: "host:anna")
    assert _cli(config, "paperless-gate-approve", "--account", ACCOUNT, "--effects",
                "read,write") == 2  # fmt: skip
    assert "papaia-kit#77" in capsys.readouterr().err
    assert not pgs.operator_path(config).exists()


_HARNESS = """
set -euo pipefail
DEFAULT_CONFIG_DIR="/no/such/default"
error() { echo "ERROR: $*" >&2; }
usage() { echo "USAGE"; }
py_cli() { echo "py_cli $* CONFIG_DIR=$CONFIG_DIR"; }
_require_setup_done() { :; }
source "@LIB@"
"""


def _shell(*args: str):
    assert BASH is not None
    harness = _HARNESS.replace("@LIB@", (CTL.parent / "lib/sh/paperless_gate.sh").as_posix())
    quoted = " ".join(f"'{a}'" for a in args)
    return subprocess.run([BASH, "-c", f"{harness}\ncmd_paperless_gate {quoted}"],
                          capture_output=True, text=True, timeout=30, check=False)  # fmt: skip


@needs_bash
@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (("list",), "py_cli paperless-gate-list CONFIG_DIR=/c"),
        (("list", "--json"), "py_cli paperless-gate-list --json CONFIG_DIR=/c"),
        (("approve", f"--account={ACCOUNT}"),
         f"py_cli paperless-gate-approve --account={ACCOUNT} CONFIG_DIR=/c"),
        (("approve", f"--account={ACCOUNT}", "--effects=read"),
         f"py_cli paperless-gate-approve --account={ACCOUNT} --effects=read CONFIG_DIR=/c"),
        (("revoke", f"--account={ACCOUNT}"),
         f"py_cli paperless-gate-revoke --account={ACCOUNT} CONFIG_DIR=/c"),
    ],
)  # fmt: skip
def test_the_shell_command_hands_its_arguments_to_py_cli(args, expected):
    result = _shell(*args, "--config-dir=/c")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@needs_bash
@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("approve",), "paperless-gate approve needs --account="),
        (("revoke", "--effects=read", f"--account={ACCOUNT}"), "--effects is an option of"),
        (("approve", "--json", f"--account={ACCOUNT}"), "--json is an option of"),
        (("approve", "-y", f"--account={ACCOUNT}"), "takes no -y"),
        (("grant",), "Unknown 'paperless-gate' subcommand: 'grant'"),
    ],
)
def test_the_shell_command_refuses_bad_arguments(args, message):
    result = _shell(*args)
    assert result.returncode == 2
    assert message in result.stderr


@needs_bash
def test_the_dispatcher_and_help_know_the_command():
    text = CTL.read_text(encoding="utf-8")
    assert '    paperless-gate) cmd_paperless_gate "$@" ;;' in text
    help_text = subprocess.run([BASH, str(CTL), "help"], capture_output=True, text=True,
                               timeout=60, check=False).stdout  # fmt: skip
    assert "papaia-ctl paperless-gate approve --account=svc-<module>-<purpose>" in help_text
    assert "papaia-ctl paperless-gate revoke --account=svc-<module>-<purpose>" in help_text
    assert help_text.rstrip().endswith("(only for the run's R0, with its data-loss confirmation)")

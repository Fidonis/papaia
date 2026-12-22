"""The Paperless gate's name list with an external identity provider (Fidonis/papaia#615).

With `AUTH_PROVIDER=external_oidc` the realm sync has no realm to read; the operator keeps
the names in `security/paperless-gate-users.yaml` and the external path of the sync writes
`security/paperless-gate/users.json` from it. A list kept by hand under older cores is
taken over, never dropped. `doctor paperless_gate` reports a missing, unreadable, stale or
empty list.
"""

from __future__ import annotations

import json
import os
import types
from pathlib import Path

import pytest
import yaml

from lib import doctor
from lib import paperless_gate_users as pgu
from lib import realm_sync as rs

EXTERNAL = {"": {"AUTH_PROVIDER": "external_oidc"}}


def _paperless(roles=()) -> rs.Module:
    entry = {"id": "paperless.documents", "kind": "mcp", "audience": "mcp-paperless"}
    if roles:
        entry["roles"] = [{"name": r} for r in roles]
    return rs.Module("paperless", [entry], {})


@pytest.fixture
def serving(monkeypatch):
    """An active add-on serving mcp-paperless, without a deployment on disk."""
    modules = [_paperless()]
    monkeypatch.setattr(rs, "load_modules", lambda *a, **k: list(modules))
    return modules


def _operator(config_dir: Path, users, **extra) -> Path:
    path = pgu.operator_path(config_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"format": pgu.FORMAT, "users": users, **extra}),
                    encoding="utf-8")  # fmt: skip
    os.chmod(path.parent, 0o700)
    os.chmod(path, 0o644)
    return path


def _users_json(config_dir: Path) -> Path:
    return rs.paperless_users_path(config_dir)


def _hand_list(config_dir: Path, content: str) -> Path:
    path = _users_json(config_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent.parent, 0o700)
    os.chmod(path.parent, 0o755)
    path.write_text(content, encoding="utf-8")
    return path


def _list(config_dir: Path) -> dict:
    return json.loads(_users_json(config_dir).read_text(encoding="utf-8"))


def _rows(config_dir: Path) -> list[dict]:
    path = rs.audit_path(config_dir)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ─── the operator file ───────────────────────────────────────────────────


def test_names_are_sorted_and_repeats_dropped():
    doc = {"format": pgu.FORMAT, "users": ["ben", "anna@example.org", "ben"]}
    assert pgu.parse(doc, "f") == ["anna@example.org", "ben"]
    assert pgu.parse({"format": pgu.FORMAT, "users": None}, "f") == []


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ({"format": "papaia.paperless-users/1", "users": []}, "format must be"),
        ({"format": pgu.FORMAT, "users": [], "services": []}, "unknown key services"),
        ({"format": pgu.FORMAT, "users": "anna"}, "users must be a list"),
        ({"format": pgu.FORMAT, "users": ["anna", "an na"]}, r"users\[2\]"),
        ({"format": pgu.FORMAT, "users": ["-anna"]}, r"users\[1\]"),
        ({"format": pgu.FORMAT, "users": [7]}, r"users\[1\]"),
        ({"format": pgu.FORMAT, "users": ["u"] * (pgu.MAX_USERS + 1)}, "at most"),
    ],
)
def test_an_unusable_operator_list_is_refused(doc, message):
    with pytest.raises(rs.RealmSyncError, match=message):
        pgu.parse(doc, "f")


def test_no_operator_file_is_none(tmp_path):
    assert pgu.load(tmp_path) is None


def test_the_operator_file_must_not_be_writable_by_others(tmp_path):
    path = _operator(tmp_path, ["anna"])
    assert pgu.load(tmp_path) == ["anna"]
    os.chmod(path, 0o664)
    with pytest.raises(rs.RealmSyncError, match="writable by group or others"):
        pgu.load(tmp_path)


def test_a_symbolic_link_as_operator_file_is_refused(tmp_path):
    target = _operator(tmp_path, ["anna"]).with_name("elsewhere.yaml")
    pgu.operator_path(tmp_path).rename(target)
    pgu.operator_path(tmp_path).symlink_to(target)
    with pytest.raises(rs.RealmSyncError, match="cannot be opened safely"):
        pgu.load(tmp_path)


# ─── the sync ────────────────────────────────────────────────────────────


def test_the_list_follows_the_operator_names(tmp_path):
    _operator(tmp_path, ["ben", "anna"])

    changes = pgu.sync(tmp_path, serves=True, apply=True)

    assert [c.operation for c in changes] == ["paperless_users.write"]
    assert _list(tmp_path) == {"format": rs.PAPERLESS_USERS_FORMAT, "users": ["anna", "ben"]}
    assert _users_json(tmp_path).stat().st_mode & 0o777 == 0o644
    assert pgu.sync(tmp_path, serves=True, apply=True) == []


def test_check_reports_a_stale_list_without_writing(tmp_path):
    _operator(tmp_path, ["anna"])
    pgu.sync(tmp_path, serves=True, apply=True)
    _operator(tmp_path, ["anna", "carla"])

    changes = pgu.sync(tmp_path, serves=True, apply=False)

    assert [c.name for c in changes] == [rs.PAPERLESS_USERS_REF]
    assert _list(tmp_path)["users"] == ["anna"]


def test_the_list_goes_when_no_module_serves_mcp_paperless(tmp_path):
    _operator(tmp_path, ["anna"])
    pgu.sync(tmp_path, serves=True, apply=True)

    changes = pgu.sync(tmp_path, serves=False, apply=True)

    assert [c.operation for c in changes] == ["paperless_users.delete"]
    assert not _users_json(tmp_path).exists()
    assert pgu.load(tmp_path) == ["anna"]  # the operator's names stay


def test_without_any_list_an_empty_operator_file_is_created(tmp_path, capsys):
    changes = pgu.sync(tmp_path, serves=True, apply=True)

    ops = [c.operation for c in changes]
    assert ops == ["paperless_gate_users.create", "paperless_users.write"]
    path = pgu.operator_path(tmp_path)
    assert yaml.safe_load(path.read_text(encoding="utf-8")) == {"format": pgu.FORMAT, "users": []}
    assert path.stat().st_mode & 0o777 == 0o600
    assert _list(tmp_path)["users"] == []
    assert "admits no name" in capsys.readouterr().out
    assert pgu.load(tmp_path) == []


def test_a_list_kept_by_hand_is_taken_over_once(tmp_path):
    hand = {"format": rs.PAPERLESS_USERS_FORMAT, "users": ["ben", "anna"]}
    _hand_list(tmp_path, json.dumps(hand))

    with rs.AuditLog(rs.audit_path(tmp_path), "run-1") as audit:
        changes = pgu.sync(tmp_path, serves=True, apply=True, audit=audit)

    assert changes[0].operation == "paperless_gate_users.create"
    assert "2 name(s) taken over" in changes[0].action
    assert pgu.load(tmp_path) == ["anna", "ben"]
    assert _list(tmp_path)["users"] == ["anna", "ben"]
    rows = _rows(tmp_path)
    assert [r["operation"] for r in rows][0] == "realm_sync.paperless_gate_users.create"
    assert "anna" not in rs.audit_path(tmp_path).read_text(encoding="utf-8")
    # From now on the operator file decides.
    _operator(tmp_path, ["anna"])
    pgu.sync(tmp_path, serves=True, apply=True)
    assert _list(tmp_path)["users"] == ["anna"]


def test_a_list_kept_by_hand_is_taken_over_also_when_the_add_on_is_gone(tmp_path):
    _hand_list(tmp_path, json.dumps({"format": rs.PAPERLESS_USERS_FORMAT, "users": ["anna"]}))

    pgu.sync(tmp_path, serves=False, apply=True)

    assert pgu.load(tmp_path) == ["anna"]
    assert not _users_json(tmp_path).exists()


@pytest.mark.parametrize(
    "content",
    [
        "anna\nben\n",
        json.dumps({"format": "other/1", "users": ["anna"]}),
        json.dumps({"format": rs.PAPERLESS_USERS_FORMAT, "users": ["anna", "an na"]}),
        json.dumps(["anna"]),
    ],
)
def test_a_list_kept_by_hand_that_cannot_be_read_completely_stops_the_run(tmp_path, content):
    path = _hand_list(tmp_path, content)

    with pytest.raises(rs.RealmSyncError, match="put its names into"):
        pgu.sync(tmp_path, serves=True, apply=True)

    assert path.read_text(encoding="utf-8") == content
    assert not pgu.operator_path(tmp_path).exists()


# ─── the external path of `realm sync` ───────────────────────────────────


def test_realm_sync_with_an_external_provider_writes_the_list(tmp_path, serving, monkeypatch):
    monkeypatch.setattr(rs.kcs, "_wait_for_keycloak", lambda *a, **k: pytest.fail("contacted"))
    _operator(tmp_path, ["anna"])

    assert rs.sync(EXTERNAL, tmp_path, tmp_path) == 0
    assert _list(tmp_path)["users"] == ["anna"]
    assert rs.sync(EXTERNAL, tmp_path, tmp_path, check=True) == 0

    _operator(tmp_path, ["anna", "ben"])
    assert rs.sync(EXTERNAL, tmp_path, tmp_path, check=True) == 1
    assert _list(tmp_path)["users"] == ["anna"]
    assert rs.sync(EXTERNAL, tmp_path, tmp_path) == 0
    assert _list(tmp_path)["users"] == ["anna", "ben"]
    rows = [r for r in _rows(tmp_path) if r["operation"] == "realm_sync.paperless_users.write"]
    assert len(rows) == 2 and all(r["result"] == "allowed" for r in rows)


def test_realm_sync_refuses_an_unusable_operator_list_before_any_write(
    tmp_path, serving, capsys
):
    _operator(tmp_path, ["an na"])

    assert rs.sync(EXTERNAL, tmp_path, tmp_path) == 2

    assert "Nothing was changed" in capsys.readouterr().err
    assert not _users_json(tmp_path).exists()


def test_realm_sync_without_a_paperless_module_writes_no_list(tmp_path, monkeypatch):
    monkeypatch.setattr(rs, "load_modules", lambda *a, **k: [])
    assert rs.sync(EXTERNAL, tmp_path, tmp_path) == 0
    assert not _users_json(tmp_path).exists()
    assert not pgu.operator_path(tmp_path).exists()


# ─── doctor ──────────────────────────────────────────────────────────────


def _doctor(config_dir: Path, tree=EXTERNAL, *, in_container=False) -> doctor.CheckResult:
    ctx = types.SimpleNamespace(
        configured=True,
        config_dir=config_dir,
        files_dir=config_dir,
        repo_root=config_dir,
        tree=tree,
        probes=types.SimpleNamespace(in_container=lambda: in_container),
    )
    return doctor.check_paperless_gate(ctx)


def test_doctor_skips_without_a_module_serving_mcp_paperless(tmp_path, monkeypatch):
    monkeypatch.setattr(rs, "load_modules", lambda *a, **k: [])
    assert _doctor(tmp_path).status == doctor.SKIP


def test_doctor_skips_inside_a_container(tmp_path, serving):
    assert _doctor(tmp_path, in_container=True).status == doctor.SKIP


def test_doctor_fails_for_a_missing_list(tmp_path, serving):
    result = _doctor(tmp_path)
    assert result.status == doctor.FAIL
    assert "is missing" in result.summary


def test_doctor_fails_for_an_unreadable_list(tmp_path, serving):
    _hand_list(tmp_path, "anna\n")
    result = _doctor(tmp_path)
    assert result.status == doctor.FAIL
    assert "is not a name list" in result.summary


def test_doctor_fails_for_a_stale_list_with_an_external_provider(tmp_path, serving):
    _operator(tmp_path, ["anna"])
    pgu.sync(tmp_path, serves=True, apply=True)
    assert _doctor(tmp_path).status == doctor.PASS

    _operator(tmp_path, ["anna", "ben"])
    result = _doctor(tmp_path)

    assert result.status == doctor.FAIL
    assert "stale" in result.summary
    assert result.details["names"] == 1


def test_doctor_warns_for_names_not_kept_in_the_operator_file(tmp_path, serving):
    _hand_list(tmp_path, json.dumps({"format": rs.PAPERLESS_USERS_FORMAT, "users": ["anna"]}))
    result = _doctor(tmp_path)
    assert result.status == doctor.WARN
    assert pgu.OPERATOR_REF in result.summary


def test_doctor_warns_for_an_empty_list(tmp_path, serving):
    pgu.sync(tmp_path, serves=True, apply=True)
    result = _doctor(tmp_path)
    assert result.status == doctor.WARN
    assert "admits no name" in result.summary


def test_doctor_with_the_bundled_keycloak_leaves_the_comparison_to_the_realm_check(
    tmp_path, serving
):
    rs.write_paperless_users(["anna"], tmp_path, apply=True, master=True)
    result = _doctor(tmp_path, {"": {"AUTH_PROVIDER": "internal_keycloak"}})
    assert result.status == doctor.PASS
    assert "doctor realm" in result.summary
    rs.write_paperless_users([], tmp_path, apply=True, master=True)
    result = _doctor(tmp_path, {"": {}})
    assert result.status == doctor.WARN
    assert "declares no role" in result.summary

"""The request log of agentgateway as far as it concerns one person (lib/model_usage.py):
the pseudonyms, the retention setting, the psql input and the ledger of erasures. The live
run is test_model_usage_docker.py."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from test_model_guard import load_guard

from lib import doctor, model_usage, person_core, status

KEY = b"0" * 64
ANNA = "507f1f77bcf86cd799439011"
# HMAC-SHA256 of ANNA under KEY: model-guard, the host and papaia-replay agree on it.
ANNA_PSEUDONYM = "7682d23b0469b32463b0e678cf1d0ef1f55f52df332d0859788ae771e5e450fc"


def _config(tmp_path: Path, profiles: str) -> Path:
    config = tmp_path / "config"
    key = config / model_usage.PSEUDONYM_KEY_FILE
    key.parent.mkdir(parents=True)
    key.write_bytes(KEY + b"\n")
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    return config


def test_the_guard_and_the_host_make_the_same_pseudonym(tmp_path, monkeypatch):
    config = _config(tmp_path, "agentgateway")
    assert model_usage.pseudonym(model_usage.read_key(config), ANNA) == ANNA_PSEUDONYM
    guard = load_guard(monkeypatch)
    assert guard.pseudonym(guard.read_pseudonym_key(config / model_usage.PSEUDONYM_KEY_FILE),
                           ANNA) == ANNA_PSEUDONYM


@pytest.mark.parametrize("value,days", [(None, 90), ("", 90), ("1", 1), ("365", 365),
                                        ("3650", 3650)])
def test_the_retention_setting(value, days):
    env = {} if value is None else {model_usage.RETENTION_VAR: value}
    assert model_usage.retention_days(env) == days


@pytest.mark.parametrize("value", ["0", "-1", "3651", "1.5", "90d", "010", "99999"])
def test_a_retention_that_is_no_number_of_days_is_refused(value):
    with pytest.raises(model_usage.ModelUsageError):
        model_usage.retention_days({model_usage.RETENTION_VAR: value})


def test_no_id_stands_in_the_statement():
    for operation in model_usage.OPERATIONS:
        sql = model_usage.person_sql(operation, model_usage.pseudonyms(KEY, [ANNA]))
        assert ANNA not in sql and ANNA_PSEUDONYM in sql
        # A database agentgateway has not written yet counts no row.
        assert "to_regclass('public.request_logs')" in sql
    with pytest.raises(model_usage.ModelUsageError):
        model_usage.person_sql("erase", [])
    with pytest.raises(model_usage.ModelUsageError):
        model_usage.person_sql("erase", ["'; DROP TABLE request_logs; --"])


class Docker:
    """`docker ps` and `psql` in the database's container."""

    def __init__(self, deleted: int = 0, code: int = 0):
        self.deleted, self.code, self.statements = deleted, code, []

    def __call__(self, argv, stdin, timeout):
        if argv[1] == "ps":
            return subprocess.CompletedProcess(argv, 0, "itk-agentgateway-db-1\n", "")
        assert argv[:4] == ["docker", "exec", "-i", "itk-agentgateway-db-1"]
        self.statements.append(stdin)
        return subprocess.CompletedProcess(
            argv, self.code, json.dumps({"count": self.deleted, "rows": []}), "")


def _core(config: Path, docker: Docker) -> person_core.DockerCore:
    return person_core.DockerCore(config, Path(__file__).resolve().parents[2], runner=docker)


SUB = "8c7b6a50-0000-4000-8000-000000000001"
SUBJECT = model_usage.pseudonym(KEY, SUB)


def _noted(config: Path) -> list[str]:
    return model_usage.noted(config, SUBJECT)


def test_the_pseudonyms_of_an_erasure_stay_in_the_ledger(tmp_path):
    config = _config(tmp_path, "agentgateway")
    with pytest.raises(person_core.CoreError):
        _core(config, Docker(code=2)).call(person_core.GATEWAY, "erase", {"ids": [SUB, ANNA]})
    ledger = (config / model_usage.LEDGER_FILE).read_text(encoding="utf-8")
    assert ANNA_PSEUDONYM in ledger and SUB not in ledger and ANNA not in ledger

    # The chat account is gone by now: the next request knows the sub alone. It clears
    # nothing, so a restore of a backup made in between is still covered.
    docker = Docker(deleted=3)
    answer = _core(config, docker).call(person_core.GATEWAY, "erase", {"ids": [SUB]})
    assert answer["counts"]["gateway_usage_rows"] == 3
    assert ANNA_PSEUDONYM in docker.statements[-1]
    assert _noted(config) == sorted([SUBJECT, ANNA_PSEUDONYM])


def test_with_the_profile_off_an_erasure_notes_what_it_could_not_delete(tmp_path, monkeypatch):
    config = _config(tmp_path, "litellm")
    monkeypatch.setattr(person_core.DockerCore, "_litellm",
                        lambda self, operation, request: {"counts": {"gateway_end_users": 0}})
    docker = Docker()
    _core(config, docker).call(person_core.GATEWAY, "erase", {"ids": [SUB, ANNA]})
    assert docker.statements == []
    assert ANNA_PSEUDONYM in _noted(config)


def test_without_a_request_log_nothing_is_noted(tmp_path, monkeypatch):
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text("COMPOSE_PROFILES=litellm\n", encoding="utf-8")
    monkeypatch.setattr(person_core.DockerCore, "_litellm",
                        lambda self, operation, request: {"counts": {"gateway_end_users": 0}})
    _core(config, Docker()).call(person_core.GATEWAY, "erase", {"ids": [ANNA]})
    assert not (config / model_usage.LEDGER_FILE).exists()


@pytest.mark.parametrize("operation", ["export", "erase"])
def test_a_request_log_that_does_not_answer_leaves_litellm_asked(
    tmp_path, monkeypatch, operation
):
    config = _config(tmp_path, "litellm,agentgateway")
    asked = []

    def litellm(self, operation, request):
        asked.append((operation, request["ids"]))
        return {"data": {"end_users": []}} if operation == "export" else {
            "counts": {"gateway_end_users": 1}}

    monkeypatch.setattr(person_core.DockerCore, "_litellm", litellm)
    with pytest.raises(person_core.CoreError):
        _core(config, Docker(code=2)).call(person_core.GATEWAY, operation, {"ids": [SUB, ANNA]})
    assert asked == [(operation, [SUB, ANNA])]


@pytest.mark.parametrize("text", [
    "{", "[]", '{"a": 1}', '{"a": {"x": "2026-01-01T00:00:00+00:00"}}',
    '{"a": {"' + "0" * 64 + '": "yesterday"}}', '{"a": {"' + "0" * 64 + '": "2026-01-01"}}',
])
def test_a_ledger_that_cannot_be_read_fails_the_erasure_but_not_the_deletion(tmp_path, text):
    config = _config(tmp_path, "agentgateway")
    (config / model_usage.LEDGER_DIR).mkdir(parents=True)
    (config / model_usage.LEDGER_FILE).write_text(text, encoding="utf-8")
    docker = Docker()
    with pytest.raises(person_core.CoreError):
        _core(config, docker).call(person_core.GATEWAY, "erase", {"ids": [SUB, ANNA]})
    # The chat account may be gone: what the request knows is deleted now.
    assert len(docker.statements) == 1 and ANNA_PSEUDONYM in docker.statements[0]
    assert (config / model_usage.LEDGER_FILE).read_text(encoding="utf-8") == text


def test_the_ledger_keeps_each_erasure_until_the_retention_has_passed(tmp_path):
    config = _config(tmp_path, "agentgateway")
    then = datetime(2026, 1, 1, 12, tzinfo=UTC)
    model_usage.note(config, "first", [ANNA_PSEUDONYM], now=then)
    model_usage.note(config, "second", [SUBJECT], now=then + timedelta(days=89))
    doc = json.loads((config / model_usage.LEDGER_FILE).read_bytes())
    # Another erasure moves no time: rows completed later are not the earlier one's.
    assert doc == {"first": {ANNA_PSEUDONYM: then.isoformat()},
                   "second": {SUBJECT: (then + timedelta(days=89)).isoformat()}}
    model_usage.note(config, "second", [SUBJECT], now=then + timedelta(days=91))
    assert model_usage.noted(config, "first") == []
    assert model_usage.noted(config, "second") == [SUBJECT]
    if os.name != "nt":
        assert stat.S_IMODE((config / model_usage.LEDGER_DIR).stat().st_mode) == 0o700
        assert stat.S_IMODE((config / model_usage.LEDGER_FILE).stat().st_mode) == 0o600


def test_the_upkeep_reads_the_ledger_where_the_host_writes_it():
    folder = Path(__file__).resolve().parents[2] / "src" / "ai" / "agentgateway"
    compose = yaml.safe_load((folder / "docker-compose.yml").read_text(encoding="utf-8"))
    mounts = [v for v in compose["services"]["agentgateway-db-maintenance"]["volumes"]
              if v["target"] == "/run/papaia-erased"]
    assert mounts == [{
        "type": "bind", "source": "${PAPAIA_CONFIG_DIR}/" + model_usage.LEDGER_DIR.as_posix(),
        "target": "/run/papaia-erased", "read_only": True,
        "bind": {"create_host_path": False},
    }]
    sql = (folder / "db" / "maintain.sql").read_text(encoding="utf-8")
    assert f"/run/papaia-erased/{model_usage.LEDGER_FILE.name};" in sql
    assert "r.completed_at <= gone.until" in sql


def test_an_export_takes_every_column_of_a_row():
    sql = model_usage.person_sql("export", [ANNA_PSEUDONYM])
    assert "to_jsonb(r)" in sql and "json_build_object('at'" not in sql


# ── doctor model_usage ─────────────────────────────────────────────────────

SHAPE = {"table": True, "columns": list(model_usage.COLUMNS), "scrub": True, "attach": True}
AGE = {"rows": 4, "oldest_days": 12, "payloads": 0}


class Context:
    """What `check_model_usage` reads of doctor's context."""

    configured = True

    def __init__(self, config: Path, *answers: dict, volume: bool = False):
        self.config_dir = self.files_dir = config
        self.env = dict(line.split("=", 1) for line in
                        (config / ".env").read_text(encoding="utf-8").splitlines())
        self.answers, self.volume = list(answers), volume

    def elsewhere(self, profile: str) -> bool:
        return False  # one host

    def run(self, argv, timeout):
        if argv[1:3] == ["volume", "inspect"]:
            return status.CommandResult(0 if self.volume else 1, "", "")
        return status.CommandResult(0, json.dumps(self.answers.pop(0)), "")


def _check(monkeypatch, tmp_path: Path, *answers: dict, profiles: str = "agentgateway",
           state: str = "running", volume: bool = False) -> doctor.CheckResult:
    monkeypatch.setattr(doctor, "_core_container", lambda ctx, service: ("db-1", state))
    monkeypatch.setattr(status, "compose_project", lambda config: "itk")
    config = _config(tmp_path, profiles)
    return doctor.check_model_usage(Context(config, *answers, volume=volume))


def test_doctor_passes_a_log_of_metadata_within_its_retention(monkeypatch, tmp_path):
    found = _check(monkeypatch, tmp_path, SHAPE, AGE)
    assert found.status == doctor.PASS and found.details["rows"] == 4


@pytest.mark.parametrize("shape,age,status_,words", [
    ({**SHAPE, "scrub": False}, AGE, "fail", "trigger"),
    ({**SHAPE, "attach": False, "table": False}, AGE, "fail", "event trigger"),
    ({**SHAPE, "table": False}, AGE, "warn", "not made"),
    ({**SHAPE, "columns": ["id"]}, AGE, "fail", "agentgateway_user"),
    (SHAPE, {**AGE, "payloads": 1}, "fail", "content"),
    (SHAPE, {**AGE, "oldest_days": 92}, "warn", "older than 90 days"),
])
def test_doctor_names_what_is_wrong_with_the_log(monkeypatch, tmp_path, shape, age, status_,
                                                 words):
    found = _check(monkeypatch, tmp_path, shape, age)
    assert (found.status, words in found.summary) == (status_, True), found.summary


def test_doctor_fails_without_the_database(monkeypatch, tmp_path):
    assert _check(monkeypatch, tmp_path, state="exited").status == doctor.FAIL


@pytest.mark.parametrize("volume,status_", [(True, "warn"), (False, "skip")])
def test_doctor_names_a_log_left_behind_by_the_profile(monkeypatch, tmp_path, volume, status_):
    found = _check(monkeypatch, tmp_path, profiles="litellm", volume=volume)
    assert found.status == status_


@pytest.mark.parametrize("profiles", ["agentgateway", "litellm"])
def test_doctor_names_a_damaged_ledger_also_while_the_profile_is_off(
    monkeypatch, tmp_path, profiles
):
    ledger = tmp_path / "config" / model_usage.LEDGER_FILE
    ledger.parent.mkdir(parents=True)
    ledger.write_text("{", encoding="utf-8")
    answers = (SHAPE, AGE) if profiles == "agentgateway" else ()

    found = _check(monkeypatch, tmp_path, *answers, profiles=profiles)

    assert found.status == doctor.FAIL
    assert model_usage.LEDGER_FILE.as_posix() in found.summary and "damaged" in found.summary


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="root reads anyway")
def test_doctor_does_not_call_a_ledger_it_may_not_open_damaged(monkeypatch, tmp_path):
    ledger = tmp_path / "config" / model_usage.LEDGER_FILE
    ledger.parent.mkdir(parents=True)
    ledger.write_text("{}", encoding="utf-8")
    ledger.chmod(0)

    found = _check(monkeypatch, tmp_path, SHAPE, AGE)

    assert found.status == doctor.WARN and "damaged" not in found.summary


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="root reads anyway")
def test_doctor_stays_quiet_about_a_ledger_folder_without_a_request_log(monkeypatch, tmp_path):
    folder = tmp_path / "config" / model_usage.LEDGER_DIR
    folder.mkdir(parents=True)
    folder.chmod(0)
    try:
        found = _check(monkeypatch, tmp_path, profiles="litellm")
    finally:
        folder.chmod(0o700)

    assert found.status == doctor.SKIP


@pytest.mark.parametrize("profiles,noted", [
    ("librechat,agentgateway", True), ("agentgateway", False), ("librechat,litellm", False),
])
def test_render_notes_a_chat_that_runs_beside_the_request_log(tmp_path, profiles, noted):
    config = _config(tmp_path, profiles)

    model_usage.ensure_ledger_dir(config)

    assert model_usage.chat_ids_possible(config) is noted
    # It stays when the chat goes.
    (config / ".env").write_text("COMPOSE_PROFILES=agentgateway\n", encoding="utf-8")
    model_usage.ensure_ledger_dir(config)
    assert model_usage.chat_ids_possible(config) is noted

"""The window in which the edge serves Keycloak's admin console (ADR 0038, lib/idp_console.py).

Off until the operator sets a maximum, refused under `kritis`, with another identity provider
or proxy and in a distributed installation; the proxy host carries the end time and refuses
`/admin` from then on by itself; every step is one audit row.
"""

from __future__ import annotations

import json
import os
import re
import stat
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

from lib import cli, doctor, idp_console, npm_provision, security_profile

NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
PAST = 1_700_000_000  # a window opened then has ended whenever the test runs


def _root(**values: str) -> dict[str, str]:
    root = {
        "REVERSE_PROXY_PROVIDER": "internal_nginx",
        "AUTH_PROVIDER": "internal_keycloak",
        "COMPOSE_PROFILES": "keycloak,nginx,librechat",
        idp_console.MAX_KEY: "30",
    }
    root.update(values)
    return root


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    (tmp_path / "deployment.yaml").write_text("{}\n", encoding="utf-8")
    return tmp_path


def _audit(config_dir: Path) -> list[dict]:
    path = config_dir / "audit" / "papaia-ctl.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class Apply:
    def __init__(self, ok: bool = True) -> None:
        self.ok = ok
        self.calls = 0

    def __call__(self) -> bool:
        self.calls += 1
        return self.ok


def _open(config_dir: Path, root: dict | None = None, **kwargs) -> idp_console.Window:
    args = {"minutes": 15, "reason": "adjust the login flow", "requested_by": "anna",
            "apply": Apply(), "now": NOW}  # fmt: skip
    args.update(kwargs)
    return idp_console.open_window(root or _root(), config_dir, **args)


# ── the block the proxy enforces ─────────────────────────────────────────────


def test_the_window_block_checks_the_end_time_on_every_admin_request():
    block = idp_console.admin_block(NOW + 900)
    assert "access_by_lua_block {" in block
    assert f"ngx.time() >= {NOW + 900}" in block
    assert 'ngx.re.find(ngx.var.uri, [[^/admin(/|$)]], "jo")' in block
    assert "return ngx.exit(403)" in block
    # No location of its own: the block lives at server level and leaves NPM's `location /`.
    assert "location" not in block


@pytest.mark.parametrize("until", [0, -5, True, "1800000000", 1.5])
def test_the_window_block_needs_an_end_time(until):
    with pytest.raises(ValueError):
        idp_console.admin_block(until)


def test_the_identity_provider_host_carries_the_window_instead_of_the_403_block():
    body = npm_provision.core_host_body(
        "auth.example.org", "keycloak", 8443, "https", False, True, admin_until=NOW + 60
    )
    advanced = body["advanced_config"]
    assert npm_provision.IDP_ADMIN_BLOCK not in advanced
    assert idp_console.admin_block(NOW + 60) in advanced
    assert "proxy_ssl_verify off;" in advanced
    closed = npm_provision.core_host_body(
        "auth.example.org", "keycloak", 8443, "https", False, True
    )
    assert npm_provision.IDP_ADMIN_BLOCK in closed["advanced_config"]


# ── the installation's rules ─────────────────────────────────────────────────


@pytest.mark.parametrize("raw,expected", [("", 0), ("0", 0), ("1", 1), ("120", 120), ("'45'", 45)])
def test_the_maximum_is_a_number_of_minutes_up_to_the_bound(raw, expected):
    assert idp_console.max_minutes({idp_console.MAX_KEY: raw}) == expected


@pytest.mark.parametrize("raw", ["121", "-1", "ten", "1.5"])
def test_a_maximum_outside_the_bound_is_refused(raw):
    with pytest.raises(idp_console.ConsoleError):
        idp_console.max_minutes({idp_console.MAX_KEY: raw})


def test_windows_are_off_by_default(config_dir):
    root = _root()
    del root[idp_console.MAX_KEY]
    assert "windows are off" in idp_console.refusal(root, config_dir)


@pytest.mark.parametrize(
    "values,expected",
    [
        ({"PAPAIA_SECURITY_PROFILE": "kritis"}, "security profile kritis"),
        ({"REVERSE_PROXY_PROVIDER": "external_proxy"}, "another proxy"),
        ({"REVERSE_PROXY_PROVIDER": "no_proxy"}, "direct port access"),
        ({"AUTH_PROVIDER": "external_oidc"}, "not the bundled Keycloak"),
        ({"COMPOSE_PROFILES": "keycloak,librechat"}, "not both part"),
        ({"PAPAIA_SECURITY_PROFILE": "strict"}, "PAPAIA_SECURITY_PROFILE"),
        ({idp_console.MAX_KEY: "500"}, "from 0 to 120"),
    ],
)
def test_the_window_is_refused_where_the_installation_has_none(config_dir, values, expected):
    assert expected in idp_console.refusal(_root(**values), config_dir)


def test_the_window_is_refused_in_a_distributed_installation(config_dir, monkeypatch):
    monkeypatch.setattr(idp_console.topology, "is_distributed", lambda path: True)
    assert "distributed" in idp_console.refusal(_root(), config_dir)


def test_only_the_standard_profile_allows_the_window():
    assert security_profile.PROFILES["standard"].idp_console_window is True
    assert security_profile.PROFILES["kritis"].idp_console_window is False


# ── open and close ───────────────────────────────────────────────────────────


def test_open_records_the_window_corrects_the_proxy_and_writes_one_row(config_dir):
    apply = Apply()
    window = _open(config_dir, apply=apply)

    assert (window.until, window.opened, window.by) == (NOW + 900, NOW, "anna")
    assert apply.calls == 1
    path = idp_console.window_path(config_dir)
    assert idp_console.read_window(config_dir) == window
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    [row] = _audit(config_dir)
    assert row["format"] == "papaia.host-journal/1"
    assert row["event"] == idp_console.EVENT
    assert row["operation"] == "keycloak-console.open"
    assert row["result"] == "allowed" and row["sub"] == "anna"
    assert row["correlation_id"] == window.correlation_id
    assert row["detail"] == {
        "action": "open", "by": "anna", "reason": "adjust the login flow",
        "until": "2027-01-15T08:15:00Z",
    }  # fmt: skip


def test_a_second_open_replaces_the_window_from_now(config_dir):
    _open(config_dir)
    second = _open(config_dir, minutes=5, reason="look at the events", now=NOW + 600)
    assert idp_console.read_window(config_dir) == second
    assert second.until == NOW + 600 + 300


@pytest.mark.parametrize(
    "kwargs,expected",
    [
        ({"minutes": 31}, "from 1 to 30"),
        ({"minutes": 0}, "from 1 to 30"),
        ({"reason": "   "}, "--reason is required"),
        ({"reason": None}, "--reason is required"),
        ({"reason": "x" * 201}, "at most 200"),
    ],
)
def test_open_refuses_bad_arguments_and_records_the_refusal(config_dir, kwargs, expected):
    apply = Apply()
    with pytest.raises(idp_console.ConsoleError, match=re.escape(expected)):
        _open(config_dir, apply=apply, **kwargs)
    assert apply.calls == 0
    assert not idp_console.window_path(config_dir).exists()
    [row] = _audit(config_dir)
    assert (row["result"], row["error_code"], row["detail"]["action"]) == (
        "denied", "refused", "open"
    )


def test_open_under_kritis_is_refused_without_touching_the_proxy(config_dir):
    apply = Apply()
    with pytest.raises(idp_console.ConsoleError, match="kritis"):
        _open(config_dir, _root(PAPAIA_SECURITY_PROFILE="kritis"), apply=apply)
    assert apply.calls == 0
    assert _audit(config_dir)[0]["result"] == "denied"


def test_a_person_with_odd_characters_is_refused(config_dir):
    with pytest.raises(idp_console.ConsoleError, match="requested-by"):
        _open(config_dir, requested_by="anna; rm -rf /")


def test_without_a_person_the_host_login_is_recorded(config_dir, monkeypatch):
    monkeypatch.setattr(idp_console.images, "confirming_user", lambda: "operator")
    assert _open(config_dir, requested_by=None).by == "operator"


def test_a_proxy_that_cannot_be_corrected_leaves_no_window(config_dir):
    with pytest.raises(RuntimeError, match="no window is open"):
        _open(config_dir, apply=Apply(ok=False))
    assert not idp_console.window_path(config_dir).exists()
    [row] = _audit(config_dir)
    assert row["result"] == "failed"


def test_close_removes_the_window_and_corrects_the_proxy(config_dir):
    window = _open(config_dir)
    apply = Apply()
    assert idp_console.close_window(config_dir, requested_by="ben", apply=apply) == window
    assert apply.calls == 1
    assert not idp_console.window_path(config_dir).exists()
    row = _audit(config_dir)[-1]
    assert row["operation"] == "keycloak-console.close"
    assert row["correlation_id"] == window.correlation_id
    assert row["detail"]["by"] == "ben"


def test_close_without_a_window_still_writes_the_403_block(config_dir):
    apply = Apply()
    assert idp_console.close_window(config_dir, requested_by="ben", apply=apply) is None
    assert apply.calls == 1
    assert _audit(config_dir)[-1]["detail"]["note"] == "no window was open"


# ── what start and npm-provision give the proxy ──────────────────────────────


def test_a_running_window_is_kept(config_dir):
    window = _open(config_dir)
    assert idp_console.effective_until(_root(), config_dir, now=NOW + 899) == window.until
    assert len(_audit(config_dir)) == 1


def test_an_ended_window_is_removed_with_a_row(config_dir):
    _open(config_dir)
    assert idp_console.effective_until(_root(), config_dir, now=NOW + 900) is None
    assert not idp_console.window_path(config_dir).exists()
    row = _audit(config_dir)[-1]
    assert row["detail"]["action"] == "expired"
    assert row["sub"] is None and row["role"] == "operator"


def test_a_window_the_installation_no_longer_allows_is_revoked(config_dir):
    _open(config_dir)
    assert idp_console.effective_until(
        _root(**{idp_console.MAX_KEY: "0"}), config_dir, now=NOW + 1
    ) is None
    row = _audit(config_dir)[-1]
    assert row["detail"]["action"] == "revoked"
    assert "windows are off" in row["detail"]["note"]


@pytest.mark.parametrize("content", ["not json", "[]", '{"until": "soon"}', '{"until": 5}'])
def test_an_unreadable_window_file_is_removed(config_dir, content):
    path = idp_console.window_path(config_dir)
    path.parent.mkdir(parents=True)
    path.write_text(content, encoding="utf-8")
    assert idp_console.effective_until(_root(), config_dir, now=NOW) is None
    assert not path.exists()
    assert _audit(config_dir)[-1]["detail"]["action"] == "removed"


def _fake_npm(monkeypatch, hosts: list[dict]) -> list[tuple[str, object, dict]]:
    writes: list[tuple[str, object, dict]] = []
    monkeypatch.setattr(npm_provision, "_wait_for_npm", lambda base_url, timeout=60: None)
    monkeypatch.setattr(npm_provision, "_get_token", lambda base_url, email, password: "t")
    monkeypatch.setattr(npm_provision, "_list_proxy_hosts", lambda base_url, token: hosts)
    monkeypatch.setattr(
        npm_provision, "_put_proxy_host",
        lambda base_url, token, host_id, body: writes.append(("PUT", host_id, body)),
    )
    monkeypatch.setattr(
        npm_provision, "_post_proxy_host",
        lambda base_url, token, body: writes.append(("POST", None, body)),
    )
    return writes


def _tree(config_dir: Path, **values: str) -> dict[str, dict[str, str]]:
    root = _root(AUTH_HOST="https://auth.example.org", COMPOSE_PROFILES="keycloak,nginx")
    root.update(values)
    lines = "".join(f"{key}={value}\n" for key, value in root.items())
    (config_dir / ".env").write_text(lines, encoding="utf-8")
    return {
        "": root,
        "infra/nginx": {
            "NPM_ADMIN_EMAIL": "admin@papaia.local",
            "NPM_ADMIN_PASSWORD": "correct-password",
            "NPM_API_LOCAL_PORT": "8181",
        },
    }


def _idp_host(advanced: str) -> dict:
    body = npm_provision.core_host_body("auth.example.org", "keycloak", 8443, "https", False, False)
    return {**body, "id": 7, "advanced_config": advanced}


def test_correcting_the_host_writes_the_window_and_only_the_owned_fields(config_dir, monkeypatch):
    tree = _tree(config_dir)
    closed = npm_provision.core_host_body(
        "auth.example.org", "keycloak", 8443, "https", False, False
    )["advanced_config"]
    writes = _fake_npm(monkeypatch, [_idp_host(closed)])
    window = idp_console.open_window(
        tree[""], config_dir, minutes=10, reason="flows", requested_by="anna",
        apply=lambda: npm_provision.correct_idp_host(tree, config_dir),
    )  # fmt: skip
    [(method, host_id, body)] = writes
    assert (method, host_id) == ("PUT", 7)
    assert set(body) == set(npm_provision.IDP_OWNED_FIELDS)
    assert idp_console.admin_block(window.until) in body["advanced_config"]
    assert npm_provision.IDP_ADMIN_BLOCK not in body["advanced_config"]


def test_closing_writes_the_403_block_back(config_dir, monkeypatch):
    tree = _tree(config_dir)
    open_block = npm_provision.core_host_body(
        "auth.example.org", "keycloak", 8443, "https", False, False, admin_until=NOW + 600
    )["advanced_config"]
    writes = _fake_npm(monkeypatch, [_idp_host(open_block)])
    idp_console.close_window(
        config_dir, requested_by="anna",
        apply=lambda: npm_provision.correct_idp_host(tree, config_dir),
    )  # fmt: skip
    [(_method, _host_id, body)] = writes
    assert npm_provision.IDP_ADMIN_BLOCK in body["advanced_config"]


def test_an_unreachable_proxy_is_reported(config_dir, monkeypatch):
    tree = _tree(config_dir)

    def _down(base_url, timeout=60):
        raise TimeoutError("NPM API did not become ready")

    monkeypatch.setattr(npm_provision, "_wait_for_npm", _down)
    assert npm_provision.correct_idp_host(tree, config_dir) is False


def test_another_proxy_needs_no_correction(config_dir):
    tree = _tree(config_dir, REVERSE_PROXY_PROVIDER="external_proxy")
    assert npm_provision.correct_idp_host(tree, config_dir) is True


def test_correcting_the_host_after_the_end_writes_the_403_block(config_dir, monkeypatch):
    tree = _tree(config_dir)
    _open(config_dir, tree[""], now=PAST)
    open_block = npm_provision.core_host_body(
        "auth.example.org", "keycloak", 8443, "https", False, False, admin_until=PAST + 900
    )["advanced_config"]
    writes = _fake_npm(monkeypatch, [_idp_host(open_block)])
    assert npm_provision.correct_idp_host(tree, config_dir) is True
    [(_method, _host_id, body)] = writes
    assert npm_provision.IDP_ADMIN_BLOCK in body["advanced_config"]
    assert not idp_console.window_path(config_dir).exists()
    assert _audit(config_dir)[-1]["detail"]["action"] == "expired"


# ── status, doctor and the command line ──────────────────────────────────────


def test_status_shows_the_window_without_changing_anything(config_dir):
    _open(config_dir)
    doc = idp_console.status(_root(), config_dir, now=NOW + 60)
    assert doc["available"] is True and doc["open"] is True and doc["max_minutes"] == 30
    assert doc["window"]["by"] == "anna"
    assert doc["window"]["until"] == "2027-01-15T08:15:00Z"
    ended = idp_console.status(_root(), config_dir, now=NOW + 900)
    assert ended["open"] is False and "next start" in ended["note"]
    assert idp_console.window_path(config_dir).exists()
    assert len(_audit(config_dir)) == 1


def test_status_under_kritis_names_the_refusal(config_dir):
    doc = idp_console.status(_root(PAPAIA_SECURITY_PROFILE="kritis"), config_dir, now=NOW)
    assert doc["available"] is False and doc["max_minutes"] == 0
    assert "kritis" in doc["refusal"]


def _doctor(config_dir: Path, root: dict[str, str], now: int = NOW) -> doctor.CheckResult:
    (config_dir / ".env").write_text("", encoding="utf-8")
    ctx = types.SimpleNamespace(
        configured=True, tree={"": root}, config_dir=config_dir,
        now=datetime.fromtimestamp(now, tz=timezone.utc),
    )  # fmt: skip
    return doctor.check_idp_console(ctx)


def test_doctor_warns_while_a_window_is_open(config_dir):
    _open(config_dir)
    result = _doctor(config_dir, _root(), NOW + 60)
    assert result.status == doctor.WARN
    assert "open at the edge until 2027-01-15T08:15:00Z" in result.summary
    assert "anna" in result.summary


def test_doctor_passes_without_an_open_window(config_dir):
    assert _doctor(config_dir, _root()).status == doctor.PASS
    _open(config_dir)
    ended = _doctor(config_dir, _root(), NOW + 900)
    assert ended.status == doctor.PASS and "ended" in ended.summary


def test_doctor_skips_where_there_are_no_windows(config_dir):
    result = _doctor(config_dir, _root(**{idp_console.MAX_KEY: "0"}))
    assert result.status == doctor.SKIP and "windows are off" in result.summary


def test_doctor_warns_for_a_window_that_is_no_longer_allowed(config_dir):
    _open(config_dir)
    result = _doctor(config_dir, _root(PAPAIA_SECURITY_PROFILE="kritis"), NOW + 60)
    assert result.status == doctor.WARN and "no longer allowed" in result.summary


def test_the_command_line_parses_the_three_verbs():
    parser = cli.build_parser()
    args = parser.parse_args([
        "--repo-root", "r", "--config-dir", "c", "keycloak-console", "--action", "open",
        "--minutes", "20", "--reason", "flows", "--requested-by", "anna",
    ])  # fmt: skip
    assert (args.action, args.minutes, args.reason, args.requested_by) == (
        "open", 20, "flows", "anna"
    )
    assert args.func is cli.cmd_keycloak_console
    with pytest.raises(SystemExit):
        parser.parse_args(["--repo-root", "r", "--config-dir", "c", "keycloak-console",
                           "--action", "extend"])  # fmt: skip


def test_main_reports_a_refusal_with_exit_code_2(config_dir, capsys):
    tree = {"": _root(**{idp_console.MAX_KEY: "0"})}
    code = idp_console.main(
        "open", tree, config_dir, minutes=5, reason="flows", requested_by="anna"
    )
    assert code == idp_console.REFUSED
    assert "windows are off" in capsys.readouterr().err


def test_main_prints_the_status_as_json(config_dir, capsys):
    assert idp_console.main("status", {"": _root()}, config_dir) == 0
    assert json.loads(capsys.readouterr().out)["available"] is True

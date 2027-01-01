"""The module CA of Mein Bereich after the first `addon start` (Fidonis/papaia#746), and for
the personal area of a declaration of contract 2 (`kind: me` entry, Fidonis/papaia#713).

The render that writes `personal-settings/registry.yaml` and `module-ca/` runs before the
platform PKI issues the certificates of an add-on that starts for the first time, so the
module was listed but its CA was missing until the next render. `pki-issue` now copies the
module CAs after it issued (lib/cli_pki.py), which covers `setup`, `start`, `addon start`,
`addon upgrade`, `addon rollback` and `pki renew` alike.

`me-web` reads a module's CA when it first calls the module and keeps it while it runs. On
one host, these commands restart a running me-web that started before `module-ca/` last
changed (`me_area.reload_due`, `_me_web_reload_module_ca` in lib/sh/lifecycle.sh). The shell
half runs in the harness of tests/test_addon_start_core.py.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from lib import cli, me_area
from lib import realm_sync as rs
from tests.test_addon_start_core import _HARNESS, ATTACHES, DOCS_OVERRIDE, _override
from tests.test_addon_start_egress import ADDON_SH, BASH, LIFECYCLE_SH, TOOLS

SERVICE = "paperless-mcp"
SETTINGS = {
    "api": 1,
    "module": "paperless",
    "title": {"de": "Dokumente", "en": "Documents"},
    "endpoint": {
        "service": SERVICE,
        "scheme": "https",
        "port": 8443,
        "base_path": "/api/v1/me/settings",
        "audience": "papaia-paperless",
    },
    "data": {"erasure": "request"},
    "groups": [],
}
PKI = {"services": [{"name": SERVICE, "uid": 1000, "server": {"dns": [SERVICE]}}]}

needs_openssl = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="openssl is not available"
)


def _install(tmp_path: Path, profiles: str = "keycloak,me") -> tuple[Path, Path]:
    """A checkout without core requests, a configuration directory and the add-on
    `paperless`, active, with a personal area served over https and its `pki:` request."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    addon = tmp_path / "addons" / "paperless"
    addon.mkdir(parents=True)
    (addon / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": "paperless", "personal_settings": SETTINGS, "pki": PKI})
    )
    # As every installed add-on has: the compose file that declares the service it asks a
    # certificate for.
    (addon / "docker-compose.yml").write_text(yaml.safe_dump({"services": {SERVICE: {}}}))
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(
        f"COMPOSE_PROFILES={profiles}\nPAPAIA_SECURITY_PROFILE=standard\n", encoding="utf-8"
    )
    (config / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": [{"name": "paperless", "path": str(addon), "active": True}]})
    )
    return repo, config


def _pki_issue(config: Path, repo: Path, *extra: str) -> int:
    return cli.main(["--config-dir", str(config), "--repo-root", str(repo), "pki-issue", *extra])


def _module_ca(config: Path) -> Path:
    return config / "personal-settings" / "module-ca" / "paperless.pem"


def _issued_ca(config: Path) -> Path:
    return config / "pki" / "paperless" / SERVICE / "ca.crt"


# ── the copy follows the PKI ─────────────────────────────────────────────────


@needs_openssl
def test_the_ca_issued_in_the_same_start_reaches_the_area(tmp_path):
    repo, config = _install(tmp_path)
    # The render of `addon start` runs first: the module is listed, its CA not issued yet.
    me_area.render(config, repo)
    assert [m["module"] for m in me_area.registry(config, repo)[0]["modules"]] == ["paperless"]
    assert not _module_ca(config).exists()

    assert _pki_issue(config, repo) == 0

    assert _issued_ca(config).is_file()
    assert _module_ca(config).read_bytes() == _issued_ca(config).read_bytes()
    # Nothing is left to write: the render that follows changes nothing.
    assert me_area.render(config, repo) is False


@needs_openssl
def test_a_run_with_nothing_to_issue_leaves_the_area_alone(tmp_path):
    repo, config = _install(tmp_path)
    assert _pki_issue(config, repo) == 0
    _module_ca(config).unlink()  # only the render of the command itself writes it now
    audit = rs.audit_path(config)
    rows = audit.read_text().count("me_area.") if audit.exists() else 0

    assert _pki_issue(config, repo) == 0

    assert not _module_ca(config).exists()
    assert audit.read_text().count("me_area.") == rows


@needs_openssl
def test_a_new_ca_in_the_bundle_reaches_the_area(tmp_path):
    repo, config = _install(tmp_path)
    assert _pki_issue(config, repo) == 0
    before = _module_ca(config).read_bytes()

    # Staged: every bundle trusts the new CA next to the old one.
    assert _pki_issue(config, repo, "--rotate-ca") == 0

    after = _module_ca(config).read_bytes()
    assert after != before and after == _issued_ca(config).read_bytes()
    assert after.count(b"BEGIN CERTIFICATE") == 2


@needs_openssl
def test_without_the_profile_the_pki_writes_no_area(tmp_path):
    repo, config = _install(tmp_path, profiles="keycloak")

    assert _pki_issue(config, repo) == 0

    assert _issued_ca(config).is_file()
    assert not (config / "personal-settings").exists()


@needs_openssl
def test_an_area_that_cannot_be_written_leaves_the_certificates_issued(tmp_path, capsys):
    repo, config = _install(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (config / "personal-settings").symlink_to(elsewhere)

    assert _pki_issue(config, repo) == 0

    assert _issued_ca(config).is_file()
    assert "the module CAs were not copied" in capsys.readouterr().err
    assert list(elsewhere.iterdir()) == []


# ── the personal area of a declaration of contract 2 (ADR 0044) ───────────────

FAKE_CA = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBszCCAVmgAwIBAgIUXRTEST0000000000000000000000000wCgYIKoZIzj0E\n"
    "-----END CERTIFICATE-----\n"
)
ME_ENTRY = {
    "id": "paperless.me",
    "kind": "me",
    "title": {"de": "Dokumente in Mein Bereich", "en": "Documents in my area"},
    "address": {"service": SERVICE, "port": 8443, "scheme": "https", "path": "/api/v1/me"},
    "audience": "mcp-paperless-me",
    "identity": ["person"],
}
TOOLS_ENTRY = {
    "id": "paperless.tools",
    "kind": "api",
    "address": {"service": SERVICE, "port": 8443, "scheme": "https", "path": "/mcp"},
    "audience": "mcp-paperless",
    "identity": ["person", "service"],
}
SETTINGS_V2 = {
    "api": 2,
    "module": "paperless",
    "title": {"de": "Dokumente", "en": "Documents"},
    "exposes": "paperless.me",
    "data": {"erasure": "request"},
    "groups": [],
}


def _install_v2(
    tmp_path: Path,
    *,
    settings: dict | None = None,
    exposes: list[dict] | None = None,
    pki: dict | None = PKI,
    profiles: str = "keycloak,me",
) -> tuple[Path, Path]:
    """As `_install`, with a personal area of contract 2: `exposes:` names the entry."""
    repo, config = _install(tmp_path, profiles)
    _write_v2(tmp_path, settings=settings, exposes=exposes, pki=pki)
    return repo, config


def _write_v2(
    tmp_path: Path,
    *,
    settings: dict | None = None,
    exposes: list[dict] | None = None,
    pki: dict | None = PKI,
) -> None:
    """The manifest of the add-on `paperless` of `_install`, with a personal area of
    contract 2."""
    manifest = {
        "name": "paperless",
        "personal_settings": SETTINGS_V2 if settings is None else settings,
        "exposes": [ME_ENTRY, TOOLS_ENTRY] if exposes is None else exposes,
    }
    if pki is not None:
        manifest["pki"] = pki
    (tmp_path / "addons" / "paperless" / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))


def _issue_fake(config: Path, service: str = SERVICE) -> None:
    folder = config / "pki" / "paperless" / service
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "ca.crt").write_text(FAKE_CA)


def _listed(config: Path, repo: Path) -> list[str]:
    return [m["module"] for m in me_area.registry(config, repo)[0]["modules"]]


def test_the_ca_of_the_service_a_kind_me_entry_names_is_copied(tmp_path):
    repo, config = _install_v2(tmp_path)
    _issue_fake(config)

    assert me_area.render(config, repo) is True

    assert _module_ca(config).read_text() == FAKE_CA
    assert _listed(config, repo) == ["paperless"]
    assert me_area.render(config, repo) is False  # nothing left to write


def test_the_service_of_the_entry_is_the_one_whose_ca_is_copied(tmp_path):
    other = {**ME_ENTRY, "address": {**ME_ENTRY["address"], "service": "paperless-me"}}
    pki = {"services": [*PKI["services"], {"name": "paperless-me", "uid": 1000}]}
    repo, config = _install_v2(tmp_path, exposes=[other, TOOLS_ENTRY], pki=pki)
    _issue_fake(config)  # the tool server's certificate: not the one of this area
    folder = config / "pki" / "paperless" / "paperless-me"
    folder.mkdir(parents=True)
    (folder / "ca.crt").write_text(FAKE_CA.replace("TEST", "DONE"))

    me_area.render(config, repo)

    assert "DONE" in _module_ca(config).read_text()


def test_an_entry_over_plain_http_gets_no_ca(tmp_path):
    http = {**ME_ENTRY, "address": {"service": SERVICE, "port": 8000}}
    repo, config = _install_v2(tmp_path, exposes=[http])
    _issue_fake(config)

    me_area.render(config, repo)

    assert not _module_ca(config).exists()
    assert _listed(config, repo) == ["paperless"]


def test_a_named_entry_of_another_kind_gets_no_ca(tmp_path):
    repo, config = _install_v2(tmp_path, settings={**SETTINGS_V2, "exposes": "paperless.tools"})
    _issue_fake(config)

    me_area.render(config, repo)

    # The tool server is served over https as well, but it is no personal area.
    assert not _module_ca(config).exists()


@pytest.mark.parametrize("named", ["paperless.nowhere", None, 7])
def test_a_declaration_that_names_no_entry_gets_no_ca(tmp_path, named):
    settings = {**SETTINGS_V2, "exposes": named}
    repo, config = _install_v2(tmp_path, settings=settings)
    _issue_fake(config)

    me_area.render(config, repo)

    assert not _module_ca(config).exists()


def test_an_endpoint_in_a_declaration_of_contract_2_is_not_read(tmp_path):
    endpoint = {"service": "legacy", "scheme": "https", "port": 1, "base_path": "/x",
                "audience": "flow"}
    http = {**ME_ENTRY, "address": {"service": SERVICE, "port": 8000}}
    repo, config = _install_v2(
        tmp_path, settings={**SETTINGS_V2, "endpoint": endpoint}, exposes=[http]
    )
    _issue_fake(config, "legacy")

    me_area.render(config, repo)

    assert not _module_ca(config).exists()


def test_a_declaration_of_contract_1_still_reads_its_endpoint(tmp_path):
    repo, config = _install(tmp_path)  # SETTINGS: api 1, endpoint https on SERVICE
    # An `exposes` entry of kind me next to it is not what a version 1 reads.
    manifest = yaml.safe_load((tmp_path / "addons" / "paperless" / "papaia-app.yaml").read_text())
    manifest["exposes"] = [{**ME_ENTRY, "address": {"service": "elsewhere", "port": 1}}]
    (tmp_path / "addons" / "paperless" / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))
    _issue_fake(config)

    me_area.render(config, repo)

    assert _module_ca(config).read_text() == FAKE_CA


def test_the_ca_goes_when_the_entry_is_no_longer_served_over_https(tmp_path):
    repo, config = _install_v2(tmp_path)
    _issue_fake(config)
    me_area.render(config, repo)
    assert _module_ca(config).exists()

    http = {**ME_ENTRY, "address": {"service": SERVICE, "port": 8000}}
    _write_v2(tmp_path, exposes=[http])
    assert me_area.render(config, repo) is True

    assert not _module_ca(config).exists()


def test_an_https_entry_without_a_certificate_request_is_named_in_a_warning(tmp_path, caplog):
    repo, config = _install_v2(tmp_path, pki=None)

    me_area.render(config, repo)

    assert not _module_ca(config).exists()
    [warning] = [r.getMessage() for r in caplog.records if "pki:" in r.getMessage()]
    assert _listed(config, repo) == ["paperless"]
    assert "paperless" in warning and SERVICE in warning


def test_a_certificate_that_is_only_not_issued_yet_is_no_warning(tmp_path, caplog):
    # The first render of an add-on runs before the PKI: the request is there, the file not.
    repo, config = _install_v2(tmp_path)

    me_area.render(config, repo)

    assert not _module_ca(config).exists()
    assert not [r for r in caplog.records if "pki:" in r.getMessage()]


def test_a_declaration_of_contract_1_without_a_request_warns_as_well(tmp_path, caplog):
    repo, config = _install(tmp_path)
    manifest = yaml.safe_load((tmp_path / "addons" / "paperless" / "papaia-app.yaml").read_text())
    del manifest["pki"]
    (tmp_path / "addons" / "paperless" / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))

    me_area.render(config, repo)

    assert [r for r in caplog.records if "pki:" in r.getMessage()]


@needs_openssl
def test_the_ca_of_a_kind_me_entry_issued_in_the_same_start_reaches_the_area(tmp_path):
    repo, config = _install_v2(tmp_path)
    # The render of `addon start` runs first: the module is listed, its certificate not issued.
    me_area.render(config, repo)
    assert _listed(config, repo) == ["paperless"]
    assert not _module_ca(config).exists()

    assert _pki_issue(config, repo) == 0

    assert _issued_ca(config).is_file()
    assert _module_ca(config).read_bytes() == _issued_ca(config).read_bytes()
    assert me_area.render(config, repo) is False


@needs_openssl
def test_a_new_ca_reaches_the_area_of_a_kind_me_entry(tmp_path):
    repo, config = _install_v2(tmp_path)
    assert _pki_issue(config, repo) == 0
    before = _module_ca(config).read_bytes()

    assert _pki_issue(config, repo, "--rotate-ca") == 0

    after = _module_ca(config).read_bytes()
    assert after != before and after == _issued_ca(config).read_bytes()


# ── whether a running me-web has to start again ──────────────────────────────


def _folder(config: Path, mtime_ns: int) -> Path:
    folder = config / "personal-settings" / "module-ca"
    folder.mkdir(parents=True)
    (folder / "paperless.pem").write_text("pem\n")
    os.utime(folder / "paperless.pem", ns=(mtime_ns, mtime_ns))
    os.utime(folder, ns=(mtime_ns, mtime_ns))
    return folder


# 2026-12-14T19:00:00Z
_T = 1_797_274_800 * 1_000_000_000


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-14T19:00:00Z", _T),
        ("2026-12-14T19:00:00.123456789Z", _T + 123_456_789),
        ("2026-12-14T19:00:00.5Z", _T + 500_000_000),
        ("2026-12-14T20:00:00.000000001+01:00", _T + 1),
        ("2026-12-14T19:00:00.123456789Z\n", _T + 123_456_789),
        ("", None),
        ("<no value>", None),
        ("2026-12-14 19:00:00Z", None),
        ("2026-12-14T19:00:00.1234567890Z", None),
    ],
)
def test_the_start_time_of_a_container_is_read_to_the_nanosecond(value, expected):
    assert me_area.started_ns(value) == expected


def test_a_me_web_that_started_before_the_change_starts_again(tmp_path):
    _folder(tmp_path, _T + 2)
    assert me_area.reload_due(tmp_path, "2026-12-14T19:00:00.000000001Z") is True
    # Started after the change (a restart, or created by `up` after the copy): nothing to do.
    assert me_area.reload_due(tmp_path, "2026-12-14T19:00:00.000000002Z") is False
    assert me_area.reload_due(tmp_path, "2026-12-14T19:00:01Z") is False


def test_a_removed_module_ca_counts_as_a_change(tmp_path):
    folder = _folder(tmp_path, _T)
    (folder / "paperless.pem").unlink()
    os.utime(folder, ns=(_T + 10, _T + 10))
    assert me_area.reload_due(tmp_path, "2026-12-14T19:00:00.000000005Z") is True


def test_without_the_folder_nothing_is_due(tmp_path):
    assert me_area.module_ca_changed_ns(tmp_path) is None
    assert me_area.reload_due(tmp_path, "2026-12-14T19:00:00Z") is False


def test_the_command_answers_with_its_exit_code(tmp_path, capsys):
    _folder(tmp_path, _T + 2)
    args = ["--config-dir", str(tmp_path), "--repo-root", str(tmp_path), "me-module-ca-due"]
    assert cli.main([*args, "--started-at=2026-12-14T19:00:00Z"]) == 0
    assert cli.main([*args, "--started-at=2026-12-14T19:00:01Z"]) == 1
    assert cli.main([*args, "--started-at=never"]) == 2
    assert "not a start time" in capsys.readouterr().err


# ── the restart on one host ──────────────────────────────────────────────────

_DUE_LINE = '        me-module-ca-due) log py_cli "$@"; return 1 ;;\n'
_RESTART_LINE = '            *" restart "*) return 0 ;;\n'


def _run(
    tmp_path: Path,
    command: str = "cmd_addon_start docs",
    *,
    due_rc: int = 0,
    restart_rc: int = 0,
    running: str = "papaia-work-bff nginx-proxy-manager me-web",
    mode: str = "single",
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    if BASH is None:
        pytest.skip("bash is not available")
    assert _HARNESS.count(_DUE_LINE) == 1 and _HARNESS.count(_RESTART_LINE) == 1
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    _override(config, DOCS_OVERRIDE, ATTACHES, ["papaia-docs-net"])
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    addon = tmp_path / "addons" / "docs"
    addon.mkdir(parents=True, exist_ok=True)
    (addon / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    harness = (
        _HARNESS.replace(_DUE_LINE, _DUE_LINE.replace("return 1", f"return {due_rc}"))
        .replace(_RESTART_LINE, _RESTART_LINE.replace("return 0", f"return {restart_rc}"))
        .replace("@CONFIG@", config.as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@ADDON_PATH@", addon.as_posix())
        .replace("@TOOLS@", TOOLS.as_posix())
        .replace("@PYTHON@", Path(sys.executable).as_posix())
        .replace("@MODE@", mode)
        .replace("@EXISTING@", "papaia-docs-net")
        .replace("@CORE_RUNNING@", "1")
        .replace("@RUNNING@", running)
        .replace("@VERIFY_RC@", "0")
        .replace("@UP_RC@", "0")
        .replace("@NPM_RC@", "0")
        .replace("@SYNC_RC@", "0")
        .replace("@LOG@", log.as_posix())
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@LIFECYCLE@", LIFECYCLE_SH.as_posix())
    )
    done = subprocess.run(
        [BASH, "-c", f"{harness}\n{command}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return done, [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def _restarts(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("compose|-f|") and "|restart|" in c]


def _asks(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("py_cli|me-module-ca-due|")]


def test_addon_start_restarts_a_me_web_that_started_before_the_ca(tmp_path):
    done, calls = _run(tmp_path)

    assert done.returncode == 0, done.stderr
    (restart,) = _restarts(calls)
    assert restart.endswith("|restart|me-web|")
    override = tmp_path / "config" / "overrides" / DOCS_OVERRIDE
    assert f"|-f|{override}|" in restart
    # The start time of the running container is what is compared.
    assert "inspect|--format|{{.State.StartedAt}}|0123456789ab|" in calls
    assert _asks(calls) == [
        "py_cli|me-module-ca-due|--started-at=2026-12-14T19:00:00.123456789Z|"
    ]
    # After the add-on and the core services joining its networks.
    addon_up = next(i for i, c in enumerate(calls) if c.startswith("compose|-p|docs|"))
    core_up = next(i for i, c in enumerate(calls) if c.startswith("compose|-f|") and "|up|" in c)
    assert addon_up < core_up < calls.index(restart)
    assert "Restarting me-web" in done.stdout


def test_a_me_web_that_trusts_the_current_cas_is_left_alone(tmp_path):
    done, calls = _run(tmp_path, due_rc=1)

    assert done.returncode == 0, done.stderr
    assert len(_asks(calls)) == 1 and _restarts(calls) == []


def test_an_unreadable_start_time_restarts_nothing(tmp_path):
    done, calls = _run(tmp_path, due_rc=2)

    assert done.returncode == 0, done.stderr
    assert _restarts(calls) == []


def test_a_me_web_that_does_not_run_is_not_started(tmp_path):
    done, calls = _run(tmp_path, running="papaia-work-bff nginx-proxy-manager")

    assert done.returncode == 0, done.stderr
    assert _asks(calls) == [] and _restarts(calls) == []
    assert not any(c.startswith("inspect|") for c in calls)


def test_a_failed_restart_is_a_warning(tmp_path):
    done, calls = _run(tmp_path, restart_rc=1)

    assert done.returncode == 0, done.stderr
    assert len(_restarts(calls)) == 1
    assert "me-web did not restart" in done.stderr


def test_a_distributed_installation_restarts_nothing(tmp_path):
    done, calls = _run(tmp_path, mode="distributed")

    assert _asks(calls) == [] and _restarts(calls) == []


@pytest.mark.parametrize("command", ["cmd_keycloak_role_sync", "cmd_realm_sync"])
def test_the_realm_sync_commands_heal_a_stale_me_web(tmp_path, command):
    done, calls = _run(tmp_path, command)

    assert done.returncode == 0, done.stderr
    assert len(_restarts(calls)) == 1


def test_a_check_only_realm_sync_restarts_nothing(tmp_path):
    done, calls = _run(tmp_path, "cmd_realm_sync --check")

    assert done.returncode == 0, done.stderr
    assert _asks(calls) == [] and _restarts(calls) == []


def test_a_second_run_finds_nothing_to_do(tmp_path):
    # The restarted me-web started after the change: the next command restarts nothing.
    _, calls = _run(tmp_path)
    assert len(_restarts(calls)) == 1
    done, calls = _run(tmp_path, due_rc=1)
    assert done.returncode == 0, done.stderr
    assert _restarts(calls) == []


# ── the TLS bridge of the search server (ADR 0048 decision 14) ─────────────────


def _search_ca(config: Path) -> Path:
    return config / "personal-settings" / "module-ca" / "qdrant.collections.pem"


def _issue_bridge(config: Path) -> None:
    folder = config / "pki" / "core" / "qdrant-mcp-tls"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "ca.crt").write_text(FAKE_CA)


def test_the_ca_of_the_search_bridge_is_copied_for_its_catalog_entry(tmp_path):
    # Me calls qdrant.collections at https://qdrant-mcp-tls:8443/mcp under every security
    # profile and trusts `module-ca/<entry id>.pem` for that entry alone.
    repo, config = _install(tmp_path, "keycloak,me,rag")
    _issue_bridge(config)

    assert me_area.render(config, repo) is True

    assert _search_ca(config).read_text() == FAKE_CA
    assert _listed(config, repo) == ["paperless"]  # no module of the area: only the CA
    assert me_area.render(config, repo) is False


def test_the_ca_of_the_search_bridge_goes_with_the_profile_rag(tmp_path):
    repo, config = _install(tmp_path, "keycloak,me,rag")
    _issue_bridge(config)
    me_area.render(config, repo)
    (config / ".env").write_text(
        "COMPOSE_PROFILES=keycloak,me\nPAPAIA_SECURITY_PROFILE=standard\n", encoding="utf-8"
    )

    assert me_area.render(config, repo) is True

    assert not _search_ca(config).exists()


def test_no_ca_of_the_search_bridge_before_the_pki_issued_it(tmp_path):
    repo, config = _install(tmp_path, "keycloak,me,rag")

    me_area.render(config, repo)

    assert not _search_ca(config).exists()


def test_the_bridge_is_the_service_of_the_catalog_entry():
    exposes = yaml.safe_load((TOOLS.parent / "src" / "ai" / "rag" / "exposes.yaml").read_text())
    entry = next(e for e in exposes["exposes"] if e["id"] == "qdrant.collections")
    pki_doc = yaml.safe_load((TOOLS.parent / "src" / "ai" / "rag" / "pki.yaml").read_text())
    profile, service = me_area.CORE_ENTRY_CAS["qdrant.collections"]
    assert entry["address"] == {
        "service": service, "port": 8443, "scheme": "https", "path": "/mcp",
    }
    assert pki_doc["profile"] == profile
    assert pki_doc["pki"]["services"][0] == {"name": service, "server": {"dns": [service]}}
    # Besides the bridge of the ingester's tool server (Fidonis/papaia#868), which Me does
    # not call, the other entries are client certificates.
    others = [s["name"] for s in pki_doc["pki"]["services"][1:] if "server" in s]
    assert others == ["qdrant-ingest-tls"]
    assert "qdrant.ingest" not in me_area.CORE_ENTRY_CAS


@needs_openssl
def test_a_held_add_on_does_not_stop_the_area_of_another(tmp_path):
    """The name of one add-on's request is taken: that add-on alone is left out, and the module
    CA of the other reaches the personal area as before."""
    repo, config = _install(tmp_path)
    (repo / "src" / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"clash-db": {}}})
    )
    clash = tmp_path / "addons" / "clash"
    clash.mkdir(parents=True)
    (clash / "papaia-app.yaml").write_text(yaml.safe_dump({"name": "clash", "pki": {"services": [
        {"name": "clash-db", "uid": 1000, "server": {"dns": ["clash-db"]}},
    ]}}))
    (clash / "docker-compose.yml").write_text(yaml.safe_dump({"services": {"clash-db": {}}}))
    deployment = config / "deployment.yaml"
    doc = yaml.safe_load(deployment.read_text())
    doc["addons"].append({"name": "clash", "path": str(clash), "active": True})
    deployment.write_text(yaml.safe_dump(doc))

    assert _pki_issue(config, repo) == 0

    assert _module_ca(config).read_bytes() == _issued_ca(config).read_bytes()
    assert not (config / "pki" / "clash" / "clash-db" / "tls.crt").exists()

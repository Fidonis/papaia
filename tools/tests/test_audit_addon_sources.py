"""The audit client certificate of a module add-on (docs/audit.md, "Certificates of the
sources").

Studio, Data, Flow and the assistant deliver their audit rows as the source of their own
name, with a certificate of the ingest CA in `infra/audit/clients/<add-on>`. The bundle
mounts that folder (created when missing), and the module's init copies the files for
its service user as root. `addon install`, `addon start` and `start` issue the
certificate when the folder holds no usable one, before the add-on's containers start, so
Docker never creates the folder for root and no manual `audit cert` is needed. A usable
certificate is kept; `audit cert` stays the rotation, which the module takes at its next
`addon start`.
"""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path

import pytest
import yaml

from lib import audit, cli, cli_addon, envtree
from tests.test_audit_source_certs import (
    KNOWN,
    REPO,
    _clients,
    _mode,
    _Owners,
    _prepared,
    _rows,
)

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is needed")

FIXTURES_DIR = Path(__file__).parent / "fixtures"
ADDON_PAPERLESS = FIXTURES_DIR / "addon-paperless"


def _run(config: Path, addons, profiles=()) -> audit.SourceCertificates:
    return audit.ensure_source_certificates(config, list(profiles), known_profiles=KNOWN,
                                            addons=addons)  # fmt: skip


def test_the_add_on_sources_are_the_modules_and_never_a_core_source():
    assert audit.ADDON_SOURCES == ("papaia-studio", "papaia-data", "papaia-flow", "papaia-assist")
    core = {s for sources in audit.PROFILE_SOURCES.values() for s in sources}
    for source in audit.ADDON_SOURCES:
        assert source in audit.SOURCES
        assert source not in core and source not in audit.SOURCE_READERS


def test_a_missing_certificate_of_an_add_on_source_is_issued(tmp_path):
    config = _prepared(tmp_path)

    result = _run(config, ["papaia-flow"])

    assert [(e.source, e.reason) for e in result.issued] == [("papaia-flow", "missing")]
    assert result.warnings == []
    folder = _clients(config) / "papaia-flow"
    assert _mode(folder) == 0o700
    assert _mode(folder / "client.key") == 0o600
    ingest_ca = config / "infra" / "audit" / "pki" / "ca.crt"
    assert (folder / "ca.crt").read_bytes() == ingest_ca.read_bytes()
    assert audit.load_sources(config)["papaia-flow"] == [audit.fingerprint(folder / "client.crt")]
    rows = _rows(config)
    assert [r["operation"] for r in rows] == ["audit_cert.issue_missing"]
    assert rows[0]["writer"] == audit.CERT_WRITER
    assert "PRIVATE KEY" not in (config / "audit").joinpath("outbox").joinpath(
        "papaia-ctl.jsonl").read_text(encoding="utf-8")  # fmt: skip


def test_a_usable_certificate_is_kept_and_an_unusable_one_replaced(tmp_path):
    config = _prepared(tmp_path)
    _run(config, ["papaia-data"])
    folder = _clients(config) / "papaia-data"
    first = audit.fingerprint(folder / "client.crt")

    assert _run(config, ["papaia-data"]).issued == []
    assert audit.fingerprint(folder / "client.crt") == first

    (folder / "client.key").unlink()
    assert [(e.source, e.reason) for e in _run(config, ["papaia-data"]).issued] == [
        ("papaia-data", "missing")
    ]
    assert audit.fingerprint(folder / "client.crt") != first


@pytest.mark.parametrize("name", ["papaia-ctl", "papaia-audit", "papaia-me", "paperless", "x"])
def test_only_a_module_add_on_is_an_add_on_source(tmp_path, name):
    config = _prepared(tmp_path)
    with pytest.raises(audit.AuditError, match="not an add-on that is an audit source"):
        _run(config, [name])
    assert not (_clients(config) / name).exists()


def test_profiles_and_add_ons_are_issued_in_one_run(tmp_path):
    config = _prepared(tmp_path)
    issued = _run(config, ["papaia-assist"], ["keycloak", "audit", "me"]).issued
    assert [e.source for e in issued] == ["papaia-me", "papaia-assist"]


def test_nothing_is_handed_over_for_an_add_on_source(tmp_path, monkeypatch):
    # Run as root: the folder becomes root's (0700); the module's init reads it as root.
    owners = _Owners(monkeypatch, euid=0)
    config = _prepared(tmp_path)
    _run(config, ["papaia-flow"])
    folder = _clients(config) / "papaia-flow"
    assert [call for call in owners.calls if call[0] != folder] == []
    assert _mode(folder) == 0o700
    # A second run as root keeps it: no `wrong_owner` without a reader.
    assert _run(config, ["papaia-flow"]).issued == []


def test_another_account_leaves_a_folder_issued_as_root_alone(tmp_path, monkeypatch):
    config = _prepared(tmp_path)
    _run(config, ["papaia-flow"])
    folder = _clients(config) / "papaia-flow"
    owners = _Owners(monkeypatch, euid=1000)
    owners.own(folder, 0)

    result = _run(config, ["papaia-flow"])

    assert result.issued == [] and result.warnings == []


def test_a_folder_docker_created_for_root_stops_with_the_way_out(tmp_path, monkeypatch):
    config = _prepared(tmp_path)
    folder = _clients(config) / "papaia-flow"
    folder.mkdir(parents=True, mode=0o755)
    folder.chmod(0o755)
    owners = _Owners(monkeypatch, euid=1000)
    owners.own(folder, 0)

    with pytest.raises(audit.AuditError, match="belongs to uid 0") as caught:
        _run(config, ["papaia-flow"])
    assert "Docker creates a missing folder as root" in str(caught.value)
    assert not (folder / "client.crt").exists()


# ── the commands ─────────────────────────────────────────────────────────


def _module(tmp_path: Path, name: str, manifest_name: str | None = None) -> Path:
    """The paperless fixture as a module add-on of another name."""
    addon = tmp_path / name
    shutil.copytree(ADDON_PAPERLESS, addon)
    manifest_path = addon / "papaia-app.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    manifest["name"] = manifest_name or name
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return addon


def _deployment(config: Path, entries: list[dict]) -> None:
    (config / "deployment.yaml").write_text(yaml.safe_dump({"addons": entries}), "utf-8")


def test_the_active_add_on_sources_are_named_by_add_on_and_manifest(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    flow = _module(tmp_path, "papaia-flow")
    data = _module(tmp_path, "papaia-data")
    other = _module(tmp_path, "papaia-studio", manifest_name="something-else")
    _deployment(config, [
        {"name": "papaia-flow", "path": str(flow), "active": True},
        {"name": "papaia-data", "path": str(data), "active": False},
        {"name": "papaia-studio", "path": str(other), "active": True},
        {"name": "paperless", "path": str(ADDON_PAPERLESS), "active": True},
    ])
    assert cli_addon.audit_addon_sources(config, REPO) == ["papaia-flow"]


def test_the_start_step_issues_for_the_active_add_on_sources(tmp_path, capsys):
    config = _prepared(tmp_path)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,audit,egress\n", encoding="utf-8")
    flow = _module(tmp_path, "papaia-flow")
    _deployment(config, [{"name": "papaia-flow", "path": str(flow), "active": True}])
    args = ["--repo-root", str(REPO), "--config-dir", str(config), "audit-source-certs"]

    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert "issued the audit certificate of papaia-flow (missing)" in out
    assert (_clients(config) / "papaia-flow" / "client.crt").is_file()
    assert cli.main(args) == 0
    assert capsys.readouterr() == ("", "")


def _install(config: Path, repo_root: Path, name: str, path: Path) -> argparse.Namespace:
    return argparse.Namespace(config_dir=str(config), repo_root=str(repo_root), name=name,
                              path=str(path), version=None, force=False)  # fmt: skip


def _start(config: Path, repo_root: Path, name: str) -> argparse.Namespace:
    return argparse.Namespace(config_dir=str(config), repo_root=str(repo_root), name=name,
                              force=False, no_keycloak=True)  # fmt: skip


def test_install_and_start_issue_the_certificate_before_up(
    tmp_path, repo_root, config_dir, capsys
):
    envtree.init(config_dir, repo_root, env_name="papaia")
    flow = _module(tmp_path, "papaia-flow")
    folder = _clients(config_dir) / "papaia-flow"

    assert cli_addon.cmd_addon_install(_install(config_dir, repo_root, "papaia-flow", flow)) == 0
    assert "issued the audit certificate of papaia-flow (missing)" in capsys.readouterr().out
    first = audit.fingerprint(folder / "client.crt")

    # `audit cert` rotates; `addon start` keeps the new one for the module's init to copy.
    audit.issue_source_certificate(config_dir, "papaia-flow")
    rotated = audit.fingerprint(folder / "client.crt")
    assert rotated != first
    assert cli_addon.cmd_addon_start(_start(config_dir, repo_root, "papaia-flow")) == 0
    assert audit.fingerprint(folder / "client.crt") == rotated

    # Gone (the operator removed it): the next start issues it again, before `up`.
    shutil.rmtree(folder)
    assert cli_addon.cmd_addon_start(_start(config_dir, repo_root, "papaia-flow")) == 0
    assert (folder / "client.crt").is_file()
    (flow / ".env").unlink(missing_ok=True)


def test_an_add_on_that_is_no_source_gets_no_folder(tmp_path, repo_root, config_dir):
    envtree.init(config_dir, repo_root, env_name="papaia")
    assert cli_addon.cmd_addon_install(
        _install(config_dir, repo_root, "paperless", ADDON_PAPERLESS)
    ) == 0
    assert cli_addon.cmd_addon_start(_start(config_dir, repo_root, "paperless")) == 0
    assert not _clients(config_dir).exists()
    (ADDON_PAPERLESS / ".env").unlink(missing_ok=True)


def test_a_certificate_that_cannot_be_issued_stops_the_start(
    tmp_path, repo_root, config_dir, monkeypatch, capsys
):
    envtree.init(config_dir, repo_root, env_name="papaia")
    flow = _module(tmp_path, "papaia-flow")
    assert cli_addon.cmd_addon_install(_install(config_dir, repo_root, "papaia-flow", flow)) == 0
    shutil.rmtree(_clients(config_dir) / "papaia-flow")
    capsys.readouterr()

    def refuse(config_dir, source):
        raise audit.AuditError("openssl req failed: no entropy")

    monkeypatch.setattr(audit, "issue_source_certificate", refuse)
    assert cli_addon.cmd_addon_start(_start(config_dir, repo_root, "papaia-flow")) == 2
    err = capsys.readouterr().err
    assert "addon 'papaia-flow': audit certificate" in err and "no entropy" in err
    assert not (flow / ".env").exists()

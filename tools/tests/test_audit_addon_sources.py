"""The audit client certificate of a module add-on (docs/audit.md, "Certificates of the
sources").

Studio, Data, Flow, the assistant and the messenger deliver their audit rows as the source
of their own name, with a certificate of the ingest CA in `infra/audit/clients/<add-on>`. The bundle
mounts that folder (created when missing), and the module's init copies the files for
its service user as root. `addon install`, `addon start` and `start` issue the
certificate when the folder holds no usable one, before the add-on's containers start, so
Docker never creates the folder for root and no manual `audit cert` is needed. A usable
certificate is kept; `audit cert` stays the rotation, which the module takes at its next
`addon start`.

The MCP sources (`mcp-paperless`, ...) go to the one active add-on whose `exposes` serves
the audience of that name, never by the add-on's name, and are revoked when that add-on is
removed or uninstalled.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import audit, cli, cli_addon, envtree, realm_sync
from tests.install_helpers import supply_placeholders
from tests.test_audit import core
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
    assert audit.MODULE_SOURCES == (
        "papaia-studio", "papaia-data", "papaia-flow", "papaia-assist", "papaia-messenger"
    )
    assert audit.AUDIENCE_SOURCES == audit.register_mcp_audiences()
    assert {"mcp-paperless", "mcp-qdrant", "mcp-mssql"} <= set(audit.AUDIENCE_SOURCES)
    assert audit.ADDON_SOURCES == audit.MODULE_SOURCES + audit.AUDIENCE_SOURCES
    assert len(set(audit.SOURCES)) == len(audit.SOURCES)
    profiles = {s for sources in audit.PROFILE_SOURCES.values() for s in sources}
    # An audience a core profile serves itself (its exposes.yaml) is issued by that profile:
    # the search server of rag delivers as mcp-qdrant.
    served = {"mcp-qdrant"}
    assert audit.PROFILE_SOURCES["rag"] == ("mcp-qdrant",)
    for source in audit.ADDON_SOURCES:
        assert source in audit.SOURCES
        if source in served:
            continue
        assert source not in profiles and source not in audit.SOURCE_READERS
        # papaia-audit takes it as a source name.
        assert core.SOURCE_RE.fullmatch(source)


def test_every_mcp_audience_of_an_add_on_in_the_register_is_an_audit_source():
    """A tool server the kit registers needs no change of the core (#729)."""
    register = json.loads(audit.NAMES_REGISTER.read_text(encoding="utf-8"))
    expected = [
        e["name"] for e in register["entries"]
        if e["kind"] == "audience" and e["name"].startswith("mcp-")
        and e["owner"] not in realm_sync.CORE_OWNERS
    ]
    assert list(audit.AUDIENCE_SOURCES) == list(dict.fromkeys(expected))


def _register(tmp_path: Path, entries: list[object]) -> Path:
    path = tmp_path / "names_register.json"
    path.write_text(json.dumps({"format": "papaia.names-register-snapshot/1",
                                "entries": entries}), encoding="utf-8")  # fmt: skip
    return path


def test_the_mcp_sources_follow_the_register(tmp_path):
    path = _register(tmp_path, [
        {"name": "mcp-paperless", "kind": "audience", "owner": "paperless-mcp-rbac"},
        {"name": "mcp-paperless", "kind": "client", "owner": "paperless-mcp-rbac"},
        # The tool server of the espocrm add-on, once the kit registers it.
        {"name": "mcp-espocrm", "kind": "audience", "owner": "espocrm-mcp-rbac"},
        {"name": "mcp-espocrm", "kind": "client", "owner": "espocrm-mcp-rbac"},
        # Not an MCP audience, not an audience, the core's own, no source name, malformed.
        {"name": "papaia-flow-use", "kind": "audience", "owner": "papaia-flow"},
        {"name": "mcp-role", "kind": "role", "owner": "espocrm-mcp-rbac"},
        {"name": "mcp-core", "kind": "audience", "owner": "papaia"},
        {"name": "mcp-me", "kind": "audience", "owner": "papaia-me"},
        {"name": "mcp-Upper", "kind": "audience", "owner": "x"},
        {"name": "mcp-" + "x" * 60, "kind": "audience", "owner": "x"},
        {"name": 7, "kind": "audience", "owner": "x"},
        "mcp-text",
    ])
    assert audit.register_mcp_audiences(path) == ("mcp-paperless", "mcp-espocrm")


def test_an_mcp_audience_new_in_the_register_goes_to_the_add_on_that_serves_it(tmp_path):
    """An audience the old fixed list did not name: the add-on serving it gets the
    certificate of that source, issued like that of mcp-paperless."""
    config = _prepared(tmp_path)
    wiki = _server(tmp_path, "mediawiki", audience="mcp-wiki")
    _deployment(config, [{"name": "mediawiki", "path": str(wiki), "active": True}])

    assert cli_addon.addon_source_owners(config, REPO) == {"mcp-wiki": "mediawiki"}
    result = _run(config, ["mcp-wiki"])
    assert [(e.source, e.reason) for e in result.issued] == [("mcp-wiki", "missing")]
    folder = _clients(config) / "mcp-wiki"
    assert audit.load_sources(config)["mcp-wiki"] == [audit.fingerprint(folder / "client.crt")]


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
    issued = _run(config, ["papaia-assist"], ["keycloak", "me"]).issued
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


def test_the_messenger_is_a_source_under_its_own_name_only(tmp_path):
    config = _prepared(tmp_path)
    own = _module(tmp_path, "papaia-messenger")
    _deployment(config, [{"name": "papaia-messenger", "path": str(own), "active": True}])
    assert cli_addon.audit_addon_sources(config, REPO) == ["papaia-messenger"]
    issued = _run(config, ["papaia-messenger"]).issued
    assert [(e.source, e.reason) for e in issued] == [("papaia-messenger", "missing")]

    _deployment(config, [{"name": "messenger", "path": str(own), "active": True}])
    assert cli_addon.audit_addon_sources(config, REPO) == []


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
    """The arguments of `addon start`, once the operator has set the values the install
    left as placeholders."""
    supply_placeholders(config, name)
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


# ── the MCP sources: the add-on that serves the audience ─────────────────

ADDON_EXPOSES = FIXTURES_DIR / "catalog" / "addon-paperless-exposes"


def _server(tmp_path: Path, name: str, audience: str = "mcp-paperless") -> Path:
    """The Paperless fixture with `exposes`, as add-on `name` serving `audience`."""
    addon = tmp_path / name
    shutil.copytree(ADDON_EXPOSES, addon)
    manifest_path = addon / "papaia-app.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    manifest["name"] = name
    for entry in manifest["exposes"]:
        entry["audience"] = audience
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return addon


def test_the_mcp_source_goes_to_the_add_on_that_serves_its_audience(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    # Under any name: the alternative add-on serving the same archive qualifies too.
    connect = _server(tmp_path, "paperless-connect")
    flow = _module(tmp_path, "papaia-flow")
    _deployment(config, [
        {"name": "papaia-flow", "path": str(flow), "active": True},
        {"name": "paperless-connect", "path": str(connect), "active": True},
        # Declares no MCP audience: nothing.
        {"name": "paperless", "path": str(ADDON_PAPERLESS), "active": True},
    ])

    assert cli_addon.addon_source_owners(config, REPO) == {
        "papaia-flow": "papaia-flow", "mcp-paperless": "paperless-connect",
    }
    assert cli_addon.audit_addon_sources(config, REPO) == ["papaia-flow", "mcp-paperless"]


def test_an_add_on_named_like_an_mcp_source_does_not_get_it_by_its_name(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    other = _server(tmp_path, "mcp-paperless", audience="papaia-flow-use")
    _deployment(config, [{"name": "mcp-paperless", "path": str(other), "active": True}])

    assert cli_addon.addon_source_owners(config, REPO) == {}


def test_an_audience_with_two_servers_has_no_owner(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    _deployment(config, [
        {"name": "paperless", "path": str(_server(tmp_path, "paperless")), "active": True},
        {"name": "paperless-connect", "path": str(_server(tmp_path, "paperless-connect")),
         "active": True},
        # Inactive: it serves nothing.
        {"name": "qdrant-x", "path": str(_server(tmp_path, "qdrant-x", "mcp-qdrant")),
         "active": False},
    ])

    assert cli_addon.addon_source_owners(config, REPO) == {}


def test_an_audience_the_core_serves_never_goes_to_an_add_on(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    qdrant = _server(tmp_path, "qdrant-ingest", audience="mcp-qdrant")
    _deployment(config, [{"name": "qdrant-ingest", "path": str(qdrant), "active": True}])
    assert cli_addon.addon_source_owners(config, REPO) == {"mcp-qdrant": "qdrant-ingest"}

    # The core's RAG profile serves mcp-qdrant itself (src/ai/rag/exposes.yaml).
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,rag\n", encoding="utf-8")

    assert cli_addon.addon_source_owners(config, REPO) == {}


def test_the_start_step_issues_the_mcp_source_of_the_serving_add_on(tmp_path, capsys):
    config = _prepared(tmp_path)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,audit,egress\n", encoding="utf-8")
    server = _server(tmp_path, "paperless")
    _deployment(config, [{"name": "paperless", "path": str(server), "active": True}])
    args = ["--repo-root", str(REPO), "--config-dir", str(config), "audit-source-certs"]

    assert cli.main(args) == 0

    assert "issued the audit certificate of mcp-paperless (missing)" in capsys.readouterr().out
    folder = _clients(config) / "mcp-paperless"
    verified = subprocess.run(
        ["openssl", "verify", "-CAfile", str(audit.audit_dir(config) / "pki" / "ca.crt"),
         "-purpose", "sslclient", str(folder / "client.crt")],
        capture_output=True, text=True, check=False,
    )
    assert verified.stdout.rstrip().endswith(": OK"), verified.stderr
    assert audit.load_sources(config)["mcp-paperless"] == [
        audit.fingerprint(folder / "client.crt")
    ]


def _ingest_source(config: Path, folder: Path) -> str | None:
    """The source papaia-audit takes a request of this client certificate for, decided
    as its ingest route does (papaia_audit.__main__, Handler._source): the certificate's
    fingerprint listed in sources.json (core.parse_sources) and its common name the same
    source."""
    listed = core.parse_sources(json.loads(
        (audit.audit_dir(config) / "service" / "sources.json").read_text(encoding="utf-8")))
    source = listed.get(audit.fingerprint(folder / "client.crt"))
    subject = subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-nameopt", "multiline",
         "-in", str(folder / "client.crt")],
        capture_output=True, text=True, check=True,
    ).stdout
    names = [line.split("=", 1)[1].strip() for line in subject.splitlines()
             if line.strip().startswith("commonName")]  # fmt: skip
    return source if source and names == [source] else None


def _mcp_row(writer: str) -> bytes:
    row = {
        "format": "papaia.audit/1", "time": "2026-12-10T09:14:03.120Z", "source_seq": 1,
        "correlation_id": "c0a8-4e2f-91", "writer": writer, "role": "caller",
        "sub": "4c0a9e1d-2b7f-4f53-9d0e-6a1c2b3d4e5f", "identity_kind": "person",
        "service_account": None, "azp": "flow-engine", "catalog_id": "paperless.documents",
        "operation": "search", "effect": "read", "result": "allowed", "event": "operation",
    }
    return json.dumps(row).encode("utf-8")


def test_papaia_audit_takes_rows_of_the_issued_mcp_certificate_for_that_source_only(
    tmp_path, capsys
):
    # Issued by the real start step to the add-on serving the audience, next to a module.
    config = _prepared(tmp_path)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,audit,egress\n", encoding="utf-8")
    server = _server(tmp_path, "paperless")
    flow = _module(tmp_path, "papaia-flow")
    _deployment(config, [{"name": "paperless", "path": str(server), "active": True},
                         {"name": "papaia-flow", "path": str(flow), "active": True}])
    args = ["--repo-root", str(REPO), "--config-dir", str(config), "audit-source-certs"]
    assert cli.main(args) == 0
    capsys.readouterr()
    check = core.SubmissionCheck()

    # The certificate of mcp-paperless is the source mcp-paperless at papaia-audit ...
    source = _ingest_source(config, _clients(config) / "mcp-paperless")
    assert source == "mcp-paperless"
    taken = core.ingest(_Store(), check, source, [_mcp_row("mcp-paperless/server")])
    assert taken.refused is None and taken.acknowledged == [{"source_seq": 1, "seq": 1}]
    # ... and writes for no other source with it.
    other = core.ingest(_Store(), check, source, [_mcp_row("mcp-qdrant/server")])
    assert other.acknowledged == [] and other.refused.code == core.INVALID
    # The module's own certificate is its own source and cannot write as mcp-paperless.
    module = _ingest_source(config, _clients(config) / "papaia-flow")
    assert module == "papaia-flow"
    foreign = core.ingest(_Store(), check, module, [_mcp_row("mcp-paperless/server")])
    assert foreign.acknowledged == [] and foreign.refused.code == core.INVALID


class _Store:
    """papaia-audit's store for one request: numbers what it is given."""

    def __init__(self) -> None:
        self.rows: list[tuple[str, str]] = []

    def append(self, source: str, canonical: str) -> int:
        self.rows.append((source, canonical))
        return len(self.rows)


def _remove(config: Path, repo_root: Path, name: str) -> argparse.Namespace:
    return argparse.Namespace(config_dir=str(config), repo_root=str(repo_root), name=name,
                              purge_data=False)  # fmt: skip


def _installed_server(tmp_path, repo_root, config_dir, name="paperless") -> Path:
    # The core's real contract window: the fixture is built against addon_api 12.
    shutil.copy(REPO / "ADDON_API", repo_root / "ADDON_API")
    envtree.init(config_dir, repo_root, env_name="papaia")
    server = _server(tmp_path, name)
    assert cli_addon.cmd_addon_install(_install(config_dir, repo_root, name, server)) == 0
    return server


def test_install_and_start_issue_the_mcp_source_of_the_serving_add_on(
    tmp_path, repo_root, config_dir, capsys
):
    server = _installed_server(tmp_path, repo_root, config_dir)
    assert "issued the audit certificate of mcp-paperless (missing)" in capsys.readouterr().out
    folder = _clients(config_dir) / "mcp-paperless"
    first = audit.fingerprint(folder / "client.crt")

    assert cli_addon.cmd_addon_start(_start(config_dir, repo_root, "paperless")) == 0
    # A usable certificate is kept.
    assert audit.fingerprint(folder / "client.crt") == first
    assert sorted(p.name for p in _clients(config_dir).iterdir()) == ["mcp-paperless"]
    (server / ".env").unlink(missing_ok=True)


@pytest.mark.parametrize("command", ["remove", "uninstall"])
def test_taking_the_add_on_out_revokes_its_mcp_source(
    tmp_path, repo_root, config_dir, capsys, command
):
    _installed_server(tmp_path, repo_root, config_dir)
    folder = _clients(config_dir) / "mcp-paperless"
    print_ = audit.fingerprint(folder / "client.crt")
    capsys.readouterr()

    verb = cli_addon.cmd_addon_remove if command == "remove" else cli_addon.cmd_addon_uninstall
    assert verb(_remove(config_dir, repo_root, "paperless")) == 0

    assert "revoked the audit certificate of mcp-paperless" in capsys.readouterr().out
    assert not folder.exists()
    assert "mcp-paperless" not in audit.load_sources(config_dir)
    row = [r for r in _rows(config_dir) if r["operation"] == "audit_cert.revoke"][-1]
    assert row["object_ref"]["id"] == f"mcp-paperless/{print_}"
    assert row["effect"] == "delete" and row["result"] == "allowed"


@pytest.mark.parametrize("command", ["remove", "uninstall"])
def test_a_revocation_that_fails_keeps_the_add_on_and_a_second_run_retries(
    tmp_path, repo_root, config_dir, capsys, monkeypatch, command
):
    _installed_server(tmp_path, repo_root, config_dir)
    folder = _clients(config_dir) / "mcp-paperless"
    verb = cli_addon.cmd_addon_remove if command == "remove" else cli_addon.cmd_addon_uninstall
    real = audit.revoke_source_certificate

    def broken(config, source):
        raise OSError("read-only file system")

    monkeypatch.setattr(audit, "revoke_source_certificate", broken)
    assert verb(_remove(config_dir, repo_root, "paperless")) == 2

    # Nothing was taken out: the add-on is still registered and active, its source listed.
    assert "cannot be revoked: read-only file system" in capsys.readouterr().err
    (entry,) = yaml.safe_load((config_dir / "deployment.yaml").read_text())["addons"]
    assert entry["name"] == "paperless" and entry["active"] is True
    assert "mcp-paperless" in audit.load_sources(config_dir) and folder.is_dir()
    assert [r["result"] for r in _rows(config_dir)
            if r["operation"] == "audit_cert.revoke"] == ["error"]  # fmt: skip

    monkeypatch.setattr(audit, "revoke_source_certificate", real)
    assert verb(_remove(config_dir, repo_root, "paperless")) == 0
    assert "mcp-paperless" not in audit.load_sources(config_dir) and not folder.exists()


@pytest.mark.parametrize("command", ["remove", "uninstall"])
@pytest.mark.parametrize("roots", ["service", "clients", "folder"])
def test_after_a_start_as_root_another_account_is_told_to_revoke_as_root(
    tmp_path, repo_root, config_dir, capsys, monkeypatch, command, roots
):
    """papaia/650: after a `start` as root, papaia-audit's `service/` folder, `clients/`
    and the client folder stay root's; another account cannot revoke there. It is told so
    before anything changes, instead of failing halfway."""
    _installed_server(tmp_path, repo_root, config_dir)
    base = audit.audit_dir(config_dir)
    folder = _clients(config_dir) / "mcp-paperless"
    owners = _Owners(monkeypatch, euid=4242)
    paths = {"service": base / "service", "clients": folder.parent, "folder": folder}
    for name, path in paths.items():
        owners.own(path, 0 if name == roots else 4242)
    capsys.readouterr()

    verb = cli_addon.cmd_addon_remove if command == "remove" else cli_addon.cmd_addon_uninstall
    assert verb(_remove(config_dir, repo_root, "paperless")) == 2

    err = capsys.readouterr().err
    assert "belongs to uid 0, not to uid 4242" in err and "run this command as root" in err
    (entry,) = yaml.safe_load((config_dir / "deployment.yaml").read_text())["addons"]
    assert entry["name"] == "paperless" and entry["active"] is True
    assert "mcp-paperless" in audit.load_sources(config_dir) and folder.is_dir()
    assert owners.calls == []


def test_another_account_revokes_what_it_owns(tmp_path, repo_root, config_dir, monkeypatch):
    _installed_server(tmp_path, repo_root, config_dir)
    base = audit.audit_dir(config_dir)
    folder = _clients(config_dir) / "mcp-paperless"
    # The account running the test: the steps after the revocation check the owner of
    # other keys against it as well.
    euid = os.geteuid()
    owners = _Owners(monkeypatch, euid=euid)
    for path in (base / "service", folder.parent, folder):
        owners.own(path, euid)

    assert cli_addon.cmd_addon_remove(_remove(config_dir, repo_root, "paperless")) == 0
    assert "mcp-paperless" not in audit.load_sources(config_dir) and not folder.exists()


def test_start_revokes_an_mcp_source_no_active_add_on_serves(tmp_path, capsys):
    # As left by an `addon remove` from before the revocation, or one whose revocation
    # never ran: the add-on is out, its certificate is still listed.
    config = _prepared(tmp_path)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,audit,egress\n", encoding="utf-8")
    server = _server(tmp_path, "paperless")
    flow = _module(tmp_path, "papaia-flow")
    _deployment(config, [{"name": "paperless", "path": str(server), "active": True},
                         {"name": "papaia-flow", "path": str(flow), "active": True}])
    args = ["--repo-root", str(REPO), "--config-dir", str(config), "audit-source-certs"]
    assert cli.main(args) == 0
    print_ = audit.fingerprint(_clients(config) / "mcp-paperless" / "client.crt")
    _deployment(config, [{"name": "paperless", "path": str(server), "active": False},
                         {"name": "papaia-flow", "path": str(flow), "active": False}])
    capsys.readouterr()

    assert cli.main(args) == 0

    assert "revoked the audit certificate of mcp-paperless" in capsys.readouterr().out
    assert "mcp-paperless" not in audit.load_sources(config)
    assert not (_clients(config) / "mcp-paperless").exists()
    row = [r for r in _rows(config) if r["operation"] == "audit_cert.revoke"][-1]
    assert row["object_ref"]["id"] == f"mcp-paperless/{print_}"
    # A module source keeps its certificate, as with `addon remove`.
    assert "papaia-flow" in audit.load_sources(config)
    # Nothing left to revoke: a second start is silent.
    assert cli.main(args) == 0
    assert "revoked" not in capsys.readouterr().out


def _issued_paperless(tmp_path, capsys) -> tuple[Path, Path, list[str]]:
    config = _prepared(tmp_path)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,audit,egress\n", encoding="utf-8")
    server = _server(tmp_path, "paperless")
    _deployment(config, [{"name": "paperless", "path": str(server), "active": True}])
    args = ["--repo-root", str(REPO), "--config-dir", str(config), "audit-source-certs"]
    assert cli.main(args) == 0
    capsys.readouterr()
    return config, server, args


def test_start_never_revokes_an_mcp_source_two_add_ons_serve(tmp_path, capsys):
    config, server, args = _issued_paperless(tmp_path, capsys)
    second = _server(tmp_path, "paperless-connect")
    _deployment(config, [{"name": "paperless", "path": str(server), "active": True},
                         {"name": "paperless-connect", "path": str(second), "active": True}])

    assert cli.main(args) == 0

    # Ambiguous, not unserved: no owner gets it, and the certificate stays.
    assert "revoked" not in capsys.readouterr().out
    assert "mcp-paperless" in audit.load_sources(config)
    assert (_clients(config) / "mcp-paperless").is_dir()


@pytest.mark.parametrize("broken", ["missing", "not a mapping"])
def test_start_revokes_nothing_while_an_active_manifest_cannot_be_read(
    tmp_path, capsys, broken
):
    config, server, args = _issued_paperless(tmp_path, capsys)
    if broken == "missing":  # the checkout of the add-on is gone
        shutil.rmtree(server)
    else:
        (server / "papaia-app.yaml").write_text("- a list\n", encoding="utf-8")

    assert cli.main(args) == 0

    captured = capsys.readouterr()
    assert "revoked" not in captured.out
    assert "the manifest of the add-on 'paperless' cannot be read" in captured.err
    assert "mcp-paperless" in audit.load_sources(config)


def test_a_module_source_keeps_its_certificate_when_the_module_is_removed(
    tmp_path, repo_root, config_dir
):
    envtree.init(config_dir, repo_root, env_name="papaia")
    flow = _module(tmp_path, "papaia-flow")
    assert cli_addon.cmd_addon_install(_install(config_dir, repo_root, "papaia-flow", flow)) == 0

    assert cli_addon.cmd_addon_remove(_remove(config_dir, repo_root, "papaia-flow")) == 0

    assert (_clients(config_dir) / "papaia-flow" / "client.crt").is_file()
    assert "papaia-flow" in audit.load_sources(config_dir)


def test_only_an_add_on_source_can_be_revoked(tmp_path):
    config = _prepared(tmp_path)
    audit.issue_source_certificate(config, "litellm")

    with pytest.raises(audit.AuditError):
        audit.revoke_source_certificate(config, "litellm")
    assert "litellm" in audit.load_sources(config)
    assert audit.revoke_source_certificate(config, "mcp-mssql") is None


# ── the name list of the Paperless gate before the first realm sync ───────────


def test_the_start_of_the_paperless_server_creates_the_gate_list_first(
    tmp_path, repo_root, config_dir, capsys
):
    """On the first `start` the add-ons come up before the realm sync can write the list;
    the gate bind-mounts its directory, and Docker refuses a missing bind source."""
    from lib import realm_sync

    server = _installed_server(tmp_path, repo_root, config_dir)
    path = realm_sync.paperless_users_path(config_dir)
    path.unlink(missing_ok=True)  # fresh: as before any sync
    capsys.readouterr()

    assert cli_addon.cmd_addon_start(_start(config_dir, repo_root, "paperless")) == 0

    assert json.loads(path.read_text(encoding="utf-8")) == {
        "format": realm_sync.PAPERLESS_USERS_FORMAT, "users": [],
    }
    assert "Paperless name list written (0 name(s)) until the realm sync" in (
        capsys.readouterr().out
    )
    row = [r for r in _rows(config_dir) if r["operation"] == "realm_sync.paperless_users.write"]
    assert len(row) == 1 and row[0]["object_ref"]["id"] == "security/paperless-gate/users.json"

    # A list the sync wrote is never touched, and no row is written for it.
    path.write_text('{"format": "papaia.paperless-users/1", "users": ["anna"]}\n')
    assert cli_addon.cmd_addon_start(_start(config_dir, repo_root, "paperless")) == 0
    assert json.loads(path.read_text())["users"] == ["anna"]
    assert len([r for r in _rows(config_dir)
                if r["operation"] == "realm_sync.paperless_users.write"]) == 1  # fmt: skip
    (server / ".env").unlink(missing_ok=True)


def test_an_add_on_that_does_not_serve_the_archive_gets_no_gate_list(
    tmp_path, repo_root, config_dir
):
    from lib import realm_sync

    envtree.init(config_dir, repo_root, env_name="papaia")
    flow = _module(tmp_path, "papaia-flow")
    assert cli_addon.cmd_addon_install(_install(config_dir, repo_root, "papaia-flow", flow)) == 0
    assert cli_addon.cmd_addon_start(_start(config_dir, repo_root, "papaia-flow")) == 0

    assert not realm_sync.paperless_users_path(config_dir).parent.exists()

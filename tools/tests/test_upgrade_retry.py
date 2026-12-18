"""An upgrade that stops can be retried, and stops before anything is touched.

- the platform version is stamped only after the render (a refused render leaves the
  version the configuration is at, so `upgrade --version=<target>` still has a target);
- a run an earlier release began, with R0 written unencrypted and no rollback key, needs
  no operator key to be retried;
- the preflight of stage 0 reports what stage 1 and the render would refuse, at once;
- the chat relay accepts the issuer of an external provider's realm.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest
import yaml

from lib import backup, backup_crypt, cli, deployment, envtree, module_actions, render_core
from lib import upgrade_stages as us
from tests.test_chat_relay import cr

# ─────────────────────────────────────────────────────────────────────────
# platform version
# ─────────────────────────────────────────────────────────────────────────


def _manifest(config_dir: Path, version: str) -> Path:
    path = config_dir / "deployment.yaml"
    path.write_text(yaml.safe_dump({"platform_version": version, "core": {}}), encoding="utf-8")
    return path


def test_sync_manifest_leaves_the_version_when_asked(tmp_path, monkeypatch):
    monkeypatch.setattr(envtree, "resolve_platform_version", lambda _root: "1.10.1")
    path = _manifest(tmp_path, "1.10.0")
    deployment.sync_manifest(tmp_path, {"": {"COMPOSE_PROFILES": "librechat"}}, tmp_path,
                             stamp_version=False)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert data["platform_version"] == "1.10.0"
    assert data["core"]["profiles"] == ["librechat"]


def test_stamp_platform_version_writes_the_checkout_release(tmp_path, monkeypatch):
    monkeypatch.setattr(envtree, "resolve_platform_version", lambda _root: "1.10.1")
    path = _manifest(tmp_path, "1.10.0")
    deployment.stamp_platform_version(tmp_path, tmp_path)
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["platform_version"] == "1.10.1"


def test_stamp_platform_version_without_a_manifest_writes_nothing(tmp_path):
    deployment.stamp_platform_version(tmp_path, tmp_path)
    assert not (tmp_path / "deployment.yaml").exists()


def test_setup_stamps_the_version_after_the_render():
    """The order in cmd_setup: sync without the version, render, then the stamp."""
    source = Path(cli.__file__).read_text(encoding="utf-8")
    sync = source.index(
        "deployment.sync_manifest(config_dir, tree, repo_root, stamp_version=False)"
    )
    render = source.index("render_core.render(config_dir, repo_root)", sync)
    stamp = source.index("deployment.stamp_platform_version(config_dir, repo_root)", sync)
    assert sync < render < stamp


# ─────────────────────────────────────────────────────────────────────────
# a run taken over from an earlier release
# ─────────────────────────────────────────────────────────────────────────


def _point(config_dir: Path, name: str, manifest: dict) -> None:
    backup_dir = config_dir / "backup"
    (backup_dir / name).mkdir(parents=True)
    (backup_dir / name / backup.MANIFEST_NAME).write_text(yaml.safe_dump(manifest),
                                                          encoding="utf-8")
    (config_dir / ".env").write_text(f"PAPAIA_BACKUP_DIR={backup_dir}\n", encoding="utf-8")


def test_an_unencrypted_restore_point_is_plain(tmp_path):
    _point(tmp_path, "2026-12-02_19-08-09", {"id": "2026-12-02_19-08-09"})
    assert us.restore_point_is_plain(tmp_path, "2026-12-02_19-08-09")


def test_a_sealed_restore_point_is_not_plain(tmp_path):
    _point(tmp_path, "r0", {"id": "r0", "encryption": {"recipients": [{"name": "ops"}]}})
    assert not us.restore_point_is_plain(tmp_path, "r0")


@pytest.mark.parametrize("point", ["", "missing"])
def test_an_unreadable_restore_point_counts_as_sealed(tmp_path, point):
    _point(tmp_path, "r0", {"id": "r0"})
    assert not us.restore_point_is_plain(tmp_path, point)


def test_without_a_backup_directory_the_point_counts_as_sealed(tmp_path):
    assert not us.restore_point_is_plain(tmp_path, "r0")


# ─────────────────────────────────────────────────────────────────────────
# preflight
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture
def clean(monkeypatch, tmp_path):
    """Every check passes; a test breaks one of them."""
    monkeypatch.setattr(render_core, "BASE_RENDER_TARGETS", ["ai/litellm/config.yaml"])
    (tmp_path / "src" / "ai" / "litellm").mkdir(parents=True)
    (tmp_path / "src" / "ai" / "litellm" / "config.yaml").write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(render_core, "_active_layers", lambda _config: [])
    monkeypatch.setattr(render_core, "_effective_text", lambda *a, **k: "")
    monkeypatch.setattr(backup_crypt, "require_recipients", lambda _config: ["ops"])
    monkeypatch.setattr(cli, "_resolve_backup_dir", lambda _config, _override: tmp_path)
    monkeypatch.setattr(backup_crypt, "check_target", lambda _config, _dir: "id")
    monkeypatch.setattr(backup_crypt, "check_free_space", lambda _dir: None)
    return tmp_path


def _refused(*_args, **_kwargs):
    raise render_core.RenderError(
        "model gateway: litellm_settings.success_callback may name only prometheus"
    )


def _missing(_config):
    raise backup.BackupError("No backup recipient is configured")


def _unconfirmed(_config, _dir):
    raise backup.BackupError("not a confirmed backup target")


def test_preflight_passes_when_nothing_is_refused(clean):
    assert cli.upgrade_preflight_findings(
        clean, clean, kept_restore_point=False, migrations_due=False
    ) == ([], [])


def test_preflight_reports_every_finding_at_once(clean, monkeypatch):
    monkeypatch.setattr(render_core, "_effective_text", _refused)
    monkeypatch.setattr(backup_crypt, "require_recipients", _missing)
    monkeypatch.setattr(backup_crypt, "check_target", _unconfirmed)
    findings, warnings = cli.upgrade_preflight_findings(
        clean, clean, kept_restore_point=False, migrations_due=False
    )
    assert warnings == []
    assert len(findings) == 3
    assert "success_callback" in findings[0]
    assert "recipient" in findings[1]
    assert "confirmed backup target" in findings[2]


def test_a_refused_render_is_a_warning_while_migrations_are_due(clean, monkeypatch):
    monkeypatch.setattr(render_core, "_effective_text", _refused)
    findings, warnings = cli.upgrade_preflight_findings(
        clean, clean, kept_restore_point=False, migrations_due=True
    )
    assert findings == []
    assert len(warnings) == 1


def test_a_kept_restore_point_skips_the_backup_checks(clean, monkeypatch):
    monkeypatch.setattr(backup_crypt, "require_recipients", _missing)
    monkeypatch.setattr(backup_crypt, "check_target", _unconfirmed)
    assert cli.upgrade_preflight_findings(
        clean, clean, kept_restore_point=True, migrations_due=False
    ) == ([], [])


def _pending(config_dir: Path, modules: dict[str, list[str]]) -> None:
    (config_dir / module_actions.MARKER).write_text(
        json.dumps({
            "format": module_actions.FORMAT,
            "trigger": "recover-snapshot",
            "correlation_id": "6f2f4e0c-9a58-4a52-b8a6-1d1d6c3a7c10",
            "restore_point": "2026-12-01_10-00-00",
            "modules": modules,
        }),
        encoding="utf-8",
    )


def test_the_preflight_names_every_add_on_with_a_step_due(clean):
    _pending(clean, {"papaia-flow": ["erasure-replay"],
                     "papaia-data": ["erasure-replay", "post-restore"]})
    findings, warnings = cli.upgrade_preflight_findings(
        clean, clean, kept_restore_point=False, migrations_due=False
    )
    # A warning, never a refusal: the upgrade goes on and leaves the add-on down.
    assert findings == []
    assert len(warnings) == 2
    assert warnings[0].startswith("add-on papaia-data has a step due before it starts "
                                  "(erasure-replay, post-restore, trigger recover-snapshot)")
    assert "papaia-flow" in warnings[1]
    for text in warnings:
        assert "papaia-ctl addon start " in text
        assert "upgrade " in text and "knows the trigger recover-snapshot" in text


def test_the_preflight_says_nothing_without_a_step_due(clean):
    assert cli.upgrade_preflight_findings(
        clean, clean, kept_restore_point=False, migrations_due=False
    ) == ([], [])


def test_the_preflight_warns_about_a_file_of_due_steps_it_cannot_read(clean):
    (clean / module_actions.MARKER).write_text("{not json", encoding="utf-8")
    findings, warnings = cli.upgrade_preflight_findings(
        clean, clean, kept_restore_point=False, migrations_due=False
    )
    assert findings == []
    assert len(warnings) == 1
    assert "cannot be read" in warnings[0]


def test_the_preflight_command_prints_the_step_due_as_a_warning(clean, capsys):
    _pending(clean, {"papaia-flow": ["erasure-replay"]})
    args = argparse.Namespace(config_dir=str(clean), repo_root=str(clean),
                              kept_restore_point=False, migrations_due=False,
                              external_proxy_checked=False)
    assert cli.cmd_upgrade_preflight(args) == 0
    assert "WARNING: add-on papaia-flow has a step due" in capsys.readouterr().err


def test_the_preflight_command_exits_3_with_findings(clean, monkeypatch, capsys):
    monkeypatch.setattr(backup_crypt, "require_recipients", _missing)
    args = argparse.Namespace(config_dir=str(clean), repo_root=str(clean),
                              kept_restore_point=False, migrations_due=False,
                              external_proxy_checked=False)
    assert cli.cmd_upgrade_preflight(args) == 3
    assert "ERROR: No backup recipient" in capsys.readouterr().err


def test_the_preflight_command_is_registered():
    args = cli.build_parser().parse_args(
        ["--repo-root", "/r", "--config-dir", "/c", "upgrade-preflight", "--migrations-due"]
    )
    assert args.func is cli.cmd_upgrade_preflight
    assert args.migrations_due and not args.kept_restore_point


# ─────────────────────────────────────────────────────────────────────────
# chat relay
# ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("issuer", "realm"),
    [
        ("https://auth.example.test/realms/papaia", "papaia"),
        ("https://sso.example.test/realms/company", "company"),
        ("https://sso.example.test/auth/realms/company", "company"),
    ],
)
def test_the_relay_takes_the_realm_from_the_issuer(issuer, realm):
    assert cr.realm_of(issuer) == realm


@pytest.mark.parametrize(
    "issuer",
    [
        "http://sso.example.test/realms/company",
        "https://sso.example.test/company",
        "https://sso.example.test/realms/",
        "https://sso.example.test/realms/a/b",
        "https://sso.example.test/realms/company?x=1",
    ],
)
def test_the_relay_refuses_an_issuer_without_a_realm(issuer):
    with pytest.raises(cr.RelayError):
        cr.realm_of(issuer)

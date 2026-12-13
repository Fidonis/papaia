"""`external_proxy` across the 1.10 removal of the core ports: the upgrade stops first.

Releases before 1.10 published a host port per core service; an external proxy forwarded
to them. From 1.10 on the services publish none, so such a proxy (on another host most of
all) answers 502 for every core host. The preflight of stage 0 names that before the
stack is backed up, stopped or moved (lib/external_proxy.py).
"""

from __future__ import annotations

import argparse

import pytest
import yaml

from lib import backup_crypt, cli, direct_ports, external_proxy, render_core

EXTERNAL = {
    "REVERSE_PROXY_PROVIDER": "external_proxy",
    "KEYCLOAK_EXT_PORT": "8110",
    "LIBRECHAT_EXT_PORT": "8000",
    "MANAGER_EXT_PORT": "8120",
}


@pytest.mark.parametrize(
    ("from_version", "to_version", "crosses"),
    [
        ("1.9.0", "1.10.0", True),
        ("1.9.5", "1.12.0", True),
        ("1.10.0", "1.12.0", False),
        ("1.11.1", "1.12.0", False),
        ("1.9.0", "1.9.5", False),
        ("1.9.0", "1.10.0-rc.1", False),
        ("not-a-version", "1.12.0", False),
    ],
)
def test_the_line_is_the_removal_of_the_core_ports(from_version, to_version, crosses):
    assert external_proxy.crosses_port_removal(from_version, to_version) is crosses


def test_an_external_proxy_crossing_the_line_stops_the_upgrade():
    finding = external_proxy.upgrade_finding(EXTERNAL, "1.9.0", "1.12.0", acknowledged=False)
    assert finding is not None
    assert "502" in finding
    assert "KEYCLOAK_EXT_PORT=8110" in finding
    assert "internal_nginx" in finding
    assert "docker network connect papaia-net" in finding
    assert external_proxy.ACK_FLAG in finding


@pytest.mark.parametrize("provider", ["internal_nginx", "no_proxy", ""])
def test_other_providers_are_not_stopped(provider):
    root = {**EXTERNAL, "REVERSE_PROXY_PROVIDER": provider}
    assert external_proxy.upgrade_finding(root, "1.9.0", "1.12.0", acknowledged=False) is None


def test_an_installation_already_past_the_line_is_not_stopped():
    assert external_proxy.upgrade_finding(EXTERNAL, "1.10.0", "1.12.0", acknowledged=False) is None


def test_the_acknowledgement_lets_the_upgrade_go_on():
    assert external_proxy.upgrade_finding(EXTERNAL, "1.9.0", "1.12.0", acknowledged=True) is None


def test_the_ports_named_are_the_core_ones_the_root_env_sets():
    root = {"KEYCLOAK_EXT_PORT": " 9443 ", "LITELLM_EXT_PORT": "", "UNRELATED_PORT": "1"}
    assert external_proxy.ports_in_use(root) == ["KEYCLOAK_EXT_PORT=9443"]
    # Every variable it looks for is one a direct-ports override publishes.
    assert {p.variable for p in direct_ports.CORE_DIRECT_PORTS} >= {
        v.split("=")[0] for v in external_proxy.ports_in_use(EXTERNAL)
    }


def test_the_message_still_stops_when_no_port_is_set():
    root = {"REVERSE_PROXY_PROVIDER": "external_proxy"}
    finding = external_proxy.upgrade_finding(root, "1.9.0", "1.10.0", acknowledged=False)
    assert finding is not None
    assert "the root .env sets" not in finding


# ─────────────────────────────────────────────────────────────────────────
# the preflight of stage 0
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture
def installation(monkeypatch, tmp_path):
    """A configuration directory at 1.9.0 behind an external proxy, a target tree at 1.12.0,
    and every other preflight check passing."""
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(
        "".join(f"{k}={v}\n" for k, v in EXTERNAL.items()), encoding="utf-8"
    )
    (config / "deployment.yaml").write_text(
        yaml.safe_dump({"platform_version": "1.9.0", "core": {}}), encoding="utf-8"
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "VERSION").write_text("1.12.0\n", encoding="utf-8")
    monkeypatch.setattr(render_core, "BASE_RENDER_TARGETS", [])
    monkeypatch.setattr(render_core, "_active_layers", lambda _config: [])
    monkeypatch.setattr(backup_crypt, "require_recipients", lambda _config: ["ops"])
    monkeypatch.setattr(cli, "_resolve_backup_dir", lambda _config, _override: tmp_path)
    monkeypatch.setattr(backup_crypt, "check_target", lambda _config, _dir: "id")
    monkeypatch.setattr(backup_crypt, "check_free_space", lambda _dir: None)
    return config, repo


def _preflight(installation, **extra):
    config, repo = installation
    return cli.upgrade_preflight_findings(
        config, repo, kept_restore_point=False, migrations_due=False, **extra
    )


def test_the_preflight_stops_an_external_proxy_before_the_stack_is_touched(installation):
    findings, warnings = _preflight(installation)
    assert warnings == []
    assert len(findings) == 1
    assert "external_proxy" in findings[0]
    assert "1.9.0 -> 1.12.0" in findings[0]


def test_the_preflight_passes_with_the_acknowledgement(installation):
    assert _preflight(installation, external_proxy_checked=True) == ([], [])


def test_the_preflight_passes_for_the_bundled_proxy(installation):
    config, _repo = installation
    (config / ".env").write_text("REVERSE_PROXY_PROVIDER=internal_nginx\n", encoding="utf-8")
    assert _preflight(installation) == ([], [])


def test_the_finding_comes_with_the_others(installation, monkeypatch):
    def missing(_config):
        raise cli.backup.BackupError("No backup recipient is configured")

    monkeypatch.setattr(backup_crypt, "require_recipients", missing)
    findings, _warnings = _preflight(installation)
    assert len(findings) == 2
    assert "external_proxy" in findings[0]
    assert "recipient" in findings[1]


def test_the_preflight_command_takes_the_acknowledgement():
    args = cli.build_parser().parse_args(
        ["--repo-root", "/r", "--config-dir", "/c", "upgrade-preflight",
         "--external-proxy-checked"]
    )
    assert args.func is cli.cmd_upgrade_preflight
    assert args.external_proxy_checked is True
    assert isinstance(args, argparse.Namespace)


def test_the_upgrade_command_passes_the_acknowledgement_on():
    from pathlib import Path

    source = (Path(cli.__file__).parent / "sh" / "upgrade.sh").read_text(encoding="utf-8")
    assert "--external-proxy-checked) external_proxy_checked=1" in source
    assert "preflight_flags+=(--external-proxy-checked)" in source


def test_the_proxy_list_note_names_the_way_out():
    note = external_proxy.proxy_list_note()
    assert "another host" in note
    assert "internal_nginx" in note

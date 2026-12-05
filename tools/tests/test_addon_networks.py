"""`py_cli addon-networks`: every add-on network a core override joins.

`papaia-ctl start` chooses the core's overrides before the add-ons are up, counting the
networks this command names as present. It named only the app and front networks, so on
a first start the overrides joining an isolated network (addon_api 16) or the egress
network of an add-on were left out of the core's `up` ("Addon not running — skipping
override") and joined only at the next start, without its image check.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import yaml

from lib import cli_addon, deployment

APP = "${PAPAIA_PROJECT:-papaia}-reader-net"
ISOLATED = "${PAPAIA_PROJECT:-papaia}-reader-reader-net"
EGRESS = "${PAPAIA_PROJECT:-papaia}-reader-egress"


def _config(tmp_path: Path, project: str = "papaia") -> Path:
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / ".env").write_text(f"PAPAIA_PROJECT={project}\n", encoding="utf-8")
    return config_dir


def _addon(tmp_path: Path, config_dir: Path, networks: dict, compose_networks: dict) -> None:
    path = tmp_path / "addons" / "reader"
    path.mkdir(parents=True)
    manifest = {"name": "reader", "version": "1.0.0", "requires": {"addon_api": [16]},
                "networks": networks}  # fmt: skip
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    compose = {
        "services": {"reader": {"image": "busybox", "networks": sorted(compose_networks)}},
        "networks": compose_networks,
    }
    (path / "docker-compose.yml").write_text(yaml.safe_dump(compose), encoding="utf-8")
    deployed = deployment.load(config_dir) or {"addons": []}
    deployed["addons"] = [{"name": "reader", "path": str(path), "active": True}]
    deployment.save(config_dir, deployed)


def _networks(config_dir: Path, tmp_path: Path, capsys) -> list[str]:
    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(tmp_path))
    assert cli_addon.cmd_addon_networks(args) == 0
    return capsys.readouterr().out.split()


def _declared() -> tuple[dict, dict]:
    networks = {
        "app_network": APP,
        "attach": ["keycloak"],
        "isolated": [{"network": ISOLATED, "attach": ["litellm"]}],
        "egress": {"network": EGRESS},
    }
    compose_networks = {
        "app": {"name": APP},
        "iso": {"name": ISOLATED, "internal": True},
        "egress": {"name": EGRESS, "internal": True},
    }
    return networks, compose_networks


def test_the_isolated_and_the_egress_network_are_named(tmp_path, capsys):
    config_dir = _config(tmp_path)
    _addon(tmp_path, config_dir, *_declared())
    assert _networks(config_dir, tmp_path, capsys) == [
        "papaia-reader-net",
        "papaia-reader-reader-net",
        "papaia-reader-egress",
    ]


def test_the_names_follow_the_deployment_scope(tmp_path, capsys):
    config_dir = _config(tmp_path, project="acme")
    _addon(tmp_path, config_dir, *_declared())
    assert _networks(config_dir, tmp_path, capsys) == [
        "acme-reader-net",
        "acme-reader-reader-net",
        "acme-reader-egress",
    ]


def test_a_declaration_the_check_refuses_is_left_out(tmp_path, capsys):
    # Neither network is `internal: true` in the compose file: the compatibility check and
    # the override generation refuse both, so no core override joins them.
    networks, compose_networks = _declared()
    compose_networks["iso"] = {"name": ISOLATED}
    compose_networks["egress"] = {"name": EGRESS}
    config_dir = _config(tmp_path)
    _addon(tmp_path, config_dir, networks, compose_networks)
    assert _networks(config_dir, tmp_path, capsys) == ["papaia-reader-net"]


def test_an_add_on_with_the_app_network_only_is_unchanged(tmp_path, capsys):
    config_dir = _config(tmp_path)
    _addon(tmp_path, config_dir, {"app_network": APP, "attach": ["keycloak"]},
           {"app": {"name": APP}})  # fmt: skip
    assert _networks(config_dir, tmp_path, capsys) == ["papaia-reader-net"]

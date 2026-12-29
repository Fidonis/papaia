"""What `papaia-ctl rollback` takes down: the Compose projects of exactly this installation
(lib/rollback_scope.py). The command itself is in test_rollback_cli.py."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import rollback_scope as rs


def _config(tmp_path: Path, env: str, addons: list[dict] | None = None) -> Path:
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(env, encoding="utf-8")
    (config / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": addons or []}), encoding="utf-8")
    return config


def test_the_core_project_is_the_configured_one(tmp_path):
    config = _config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n")
    assert rs.core_project(config, {"core_project": "kunde"}) == "kunde"
    assert rs.core_project(config, {}) == "kunde"


def test_a_cut_off_env_leaves_the_project_of_the_restore_point(tmp_path):
    config = _config(tmp_path, "DOMAIN=example.test\nCOMPOSE_PRO")
    assert rs.core_project(config, {"core_project": "kunde"}) == "kunde"


@pytest.mark.parametrize("env, recorded", [
    ("", None),                                        # never a default
    ("COMPOSE_PROJECT_NAME=kunde\n", "papaia"),        # two answers
    ("COMPOSE_PROJECT_NAME=Not A Name\n", None),
])
def test_an_unknown_project_is_refused(tmp_path, env, recorded):
    with pytest.raises(rs.ScopeError):
        rs.core_project(_config(tmp_path, env), {"core_project": recorded})


def test_every_active_add_on_with_whether_the_restore_point_holds_it(tmp_path):
    config = _config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n", [
        {"name": "papaia-data", "path": "../data", "project": "papaia-data", "active": True},
        # Installed by an early core: the project is the name of its folder.
        {"name": "docs", "path": "../docs-folder", "active": True},
        {"name": "gone", "path": "../gone", "project": "gone", "active": False},
    ])
    found = rs.scope(config, tmp_path / "papaia", {"core_project": "kunde",
                                                   "addons": ["papaia-data"]})
    assert found == rs.Scope("kunde", (
        rs.Addon("papaia-data", "papaia-data", True), rs.Addon("docs", "docs-folder", False)))


@pytest.mark.parametrize("text", ["addons: [", "addons: 1\n", "addons: [{active: true}]\n"])
def test_a_deployment_that_cannot_be_read_is_never_no_add_ons(tmp_path, text):
    config = _config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n")
    (config / "deployment.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(rs.ScopeError):
        rs.scope(config, tmp_path, {"addons": []})


def test_a_restore_point_that_lists_no_add_ons_at_all_is_refused(tmp_path):
    with pytest.raises(rs.ScopeError, match="does not say which add-ons"):
        rs.scope(_config(tmp_path, "COMPOSE_PROJECT_NAME=kunde\n"), tmp_path, {})


ENV = "COMPOSE_PROJECT_NAME=kunde\nDOCKER_NETWORK=kunde-net\n"


@pytest.mark.parametrize("present, written", [
    (None, True),
    ("", True),
    ("COMPOSE_PROJECT_NAME=kunde\n", True),
    (ENV.replace("NAME=kunde", "NAME=other"), True),
    # Whole and this installation's: left as the containers were started with.
    (ENV + "OLDER=1\n", False),
])
def test_the_env_of_the_checkout_is_repaired_only_when_it_is_not_whole(
    tmp_path, present, written
):
    config = _config(tmp_path, ENV)
    target = tmp_path / "papaia" / "src" / ".env"
    target.parent.mkdir(parents=True)
    if present is not None:
        target.write_text(present, encoding="utf-8")
    assert rs.repair_checkout_env(config, tmp_path / "papaia", "kunde") is written
    assert target.read_text(encoding="utf-8") == (ENV if written else present)


def test_a_configuration_cut_off_still_gives_an_env_with_the_project(tmp_path):
    config = _config(tmp_path, "DOCKER_NETWORK=kunde-net\nCOMPOSE_PRO")
    target = tmp_path / "papaia" / "src" / ".env"
    target.parent.mkdir(parents=True)
    assert rs.repair_checkout_env(config, tmp_path / "papaia", "kunde")
    assert target.read_text(encoding="utf-8").endswith("\nCOMPOSE_PROJECT_NAME=kunde\n")

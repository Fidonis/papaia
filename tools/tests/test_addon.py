from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

import pytest
import yaml

from lib import cli_addon, common, envtree, gen_override
from lib.cli import cmd_override_external_nets
from lib.cli_addon import (
    cmd_active_addons,
    cmd_addon_check,
    cmd_addon_install,
    cmd_addon_networks,
    cmd_addon_override_files,
    cmd_addon_path,
    cmd_addon_remove,
    cmd_addon_start,
    cmd_addon_uninstall,
)
from tests.install_helpers import supply_placeholders

FIXTURES_DIR = Path(__file__).parent / "fixtures"
ADDON_PAPERLESS = FIXTURES_DIR / "addon-paperless"
ADDON_INCOMPATIBLE = FIXTURES_DIR / "addon-incompatible"
REPO_NEXT = FIXTURES_DIR / "repo-next"
REPO_V1_8_0 = FIXTURES_DIR / "repo-v1.8.0"
ADDON_GENERATION_12 = FIXTURES_DIR / "addon-generation-12"
REAL_REPO = Path(__file__).resolve().parents[2]


def _install_args(
    config_dir: Path,
    repo_root: Path,
    *,
    name: str = "paperless",
    path: str | None = None,
    force: bool = False,
) -> argparse.Namespace:
    return argparse.Namespace(
        config_dir=str(config_dir),
        repo_root=str(repo_root),
        name=name,
        path=path or str(ADDON_PAPERLESS),
        version=None,
        force=force,
    )


def _name_args(
    config_dir: Path,
    repo_root: Path,
    *,
    name: str = "paperless",
    force: bool = False,
    no_keycloak: bool = False,
) -> argparse.Namespace:
    return argparse.Namespace(
        config_dir=str(config_dir),
        repo_root=str(repo_root),
        name=name,
        force=force,
        no_keycloak=no_keycloak,
    )


def _check_args(config_dir: Path, repo_root: Path, **overrides) -> argparse.Namespace:
    defaults = dict(
        config_dir=str(config_dir),
        repo_root=str(repo_root),
        target_core=None,
        target_version=None,
        target_addon_api=None,
        target_min_addon_api=None,
        json=False,
        force=False,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def _setup(repo_root: Path, config_dir: Path) -> None:
    envtree.init(config_dir, repo_root, env_name="papaia")


# ── install ───────────────────────────────────────────────────────────────────


def test_install_creates_deployment_entry(repo_root, config_dir):
    _setup(repo_root, config_dir)
    result = cmd_addon_install(_install_args(config_dir, repo_root))
    assert result == 0

    deployment = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    addons = deployment.get("addons", [])
    assert len(addons) == 1
    entry = addons[0]
    assert entry["name"] == "paperless"
    assert entry["active"] is True
    assert Path(entry["path"]).is_absolute()


def test_install_seeds_env_into_config_bundle(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    # .env must be in the config bundle, not in the addon checkout
    bundle_env = config_dir / "addons" / "paperless" / ".env"
    assert bundle_env.is_file(), "config bundle .env must be created by install"
    checkout_env = ADDON_PAPERLESS / ".env"
    assert not checkout_env.exists(), "addon checkout must stay git-pristine after install"

    parsed = common.parse_env_file(bundle_env)
    # GENERATE_* keys must receive a real secret
    assert "PAPERLESS_DBPASS" in parsed
    assert not common.marks_generated_secret(parsed["PAPERLESS_DBPASS"])
    assert parsed["PAPERLESS_DBPASS"] != ""
    # KC secrets use REPLACE_WITH_* (imported from Keycloak, not generated)
    assert parsed["KC_PAPERLESS_CLIENT_SECRET"] == "REPLACE_WITH_KC_PAPERLESS_CLIENT_SECRET"
    # Literal defaults are copied verbatim
    assert parsed["PAPERLESS_EXT_PORT"] == "8010"
    assert parsed["PAPERLESS_DBUSER"] == "paperless"
    # Keys with default_from_core are auto-filled from the core .env in non-interactive mode
    assert parsed["OIDC_ISSUER"] == "http://host.docker.internal:8110/realms/papaia"
    # A key the core owns is not seeded: every compose of the add-on gets it from the core
    # (lib/addon_core_env.py)
    assert "PAPAIA_CONFIG_DIR" not in parsed
    # Keys without default_from_core stay as CHANGE_ME until set manually
    assert parsed["PAPERLESS_PUBLIC_URL"] == "CHANGE_ME"
    # Section banner is present
    env_content = bundle_env.read_text(encoding="utf-8")
    assert "Addon: paperless" in env_content


def test_install_is_idempotent(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    bundle_env = config_dir / "addons" / "paperless" / ".env"
    secret_after_first = common.parse_env_file(bundle_env)["PAPERLESS_DBPASS"]

    cmd_addon_install(_install_args(config_dir, repo_root))
    secret_after_second = common.parse_env_file(bundle_env)["PAPERLESS_DBPASS"]

    assert secret_after_first == secret_after_second


def test_install_reactivates_inactive_entry(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    cmd_addon_remove(_name_args(config_dir, repo_root))

    deployment = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    assert deployment["addons"][0]["active"] is False

    cmd_addon_install(_install_args(config_dir, repo_root))
    deployment = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    assert deployment["addons"][0]["active"] is True
    assert len(deployment["addons"]) == 1


def test_install_requires_path_for_new_addon(repo_root, config_dir):
    _setup(repo_root, config_dir)
    args = argparse.Namespace(
        config_dir=str(config_dir),
        repo_root=str(repo_root),
        name="paperless",
        path=None,
        version=None,
        force=False,
    )
    result = cmd_addon_install(args)
    assert result == 2


def _bundles(config_dir: Path) -> list[str]:
    folder = config_dir / "addons"
    return sorted(p.name for p in folder.glob("*")) if folder.exists() else []


def test_install_refuses_a_name_that_is_not_the_manifest_name_before_writing(
    repo_root, config_dir, capsys
):
    _setup(repo_root, config_dir)
    before = (config_dir / "deployment.yaml").read_text(encoding="utf-8")
    bundles_before = _bundles(config_dir)

    result = cmd_addon_install(_install_args(config_dir, repo_root, name="pl"))

    assert result == 2
    err = capsys.readouterr().err
    assert "is the manifest of 'paperless', not of 'pl'" in err
    assert (config_dir / "deployment.yaml").read_text(encoding="utf-8") == before
    assert not (config_dir / "addons" / "pl").exists()
    assert not (config_dir / "addons" / "paperless").exists()
    bundles_after = _bundles(config_dir)
    assert bundles_after == bundles_before


def test_install_with_the_manifest_name_is_unchanged_and_silent(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)

    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    err = capsys.readouterr().err
    assert "is the manifest of" not in err and "registered under a name" not in err


def test_install_warns_about_personal_data_the_manifest_does_not_declare(
    repo_root, config_dir, monkeypatch, capsys
):
    _setup(repo_root, config_dir)
    monkeypatch.setattr(cli_addon.person, "undeclared_warning",
                        lambda manifest: f"{manifest['name']} declares no stored personal data")

    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    assert "WARNING: addon 'paperless': paperless declares no stored" in capsys.readouterr().err


def test_only_a_version_put_in_place_anew_is_checked_for_its_widgets(
    repo_root, config_dir, monkeypatch
):
    """An add-on already registered from this directory keeps installing when a widget of it
    can no longer be offered (Fidonis/papaia#938)."""
    _setup(repo_root, config_dir)
    asked: list[str] = []
    monkeypatch.setattr(cli_addon, "_widgets_refuse", lambda name, _: asked.append(name) or False)

    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    assert asked == ["paperless"]
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    assert asked == ["paperless"]


def test_install_of_an_entry_under_another_name_warns_and_keeps_one_bundle(
    repo_root, config_dir, capsys
):
    """An entry an earlier core registered under a name other than the manifest's keeps
    working, with a warning that names the manifest name; the bundle seeded is the one every
    later step reads, the registered name's."""
    _setup(repo_root, config_dir)
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    deployed.setdefault("addons", []).append(
        {"name": "pl", "path": str(ADDON_PAPERLESS), "active": True}
    )
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed), encoding="utf-8")

    assert cmd_addon_install(_install_args(config_dir, repo_root, name="pl")) == 0

    err = capsys.readouterr().err
    assert "WARNING: addon 'pl' is registered under a name other than its manifest's" in err
    assert "is the manifest of 'paperless'" in err
    assert (config_dir / "addons" / "pl" / ".env").is_file()
    assert not (config_dir / "addons" / "paperless").exists()


# ── compatibility gate ────────────────────────────────────────────────────────


def test_install_rejects_incompatible_addon(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    deployment_before = (config_dir / "deployment.yaml").read_text(encoding="utf-8")

    result = cmd_addon_install(
        _install_args(config_dir, repo_root, name="broken", path=str(ADDON_INCOMPATIBLE))
    )
    assert result == 2
    assert "incompatible" in capsys.readouterr().err

    # A refused install must leave no trace: deployment.yaml untouched,
    # nothing seeded into the config bundle.
    deployment_after = (config_dir / "deployment.yaml").read_text(encoding="utf-8")
    assert deployment_after == deployment_before
    assert "broken" not in deployment_after
    assert not (config_dir / "addons" / "broken").exists()


def test_install_force_overrides_incompatible(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)

    result = cmd_addon_install(
        _install_args(
            config_dir, repo_root, name="broken", path=str(ADDON_INCOMPATIBLE), force=True
        )
    )
    assert result == 0
    assert "WARNING" in capsys.readouterr().err

    deployment = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    assert any(a["name"] == "broken" and a["active"] for a in deployment["addons"])


def test_install_warn_mode_degrades_incompatible(repo_root, config_dir, monkeypatch):
    _setup(repo_root, config_dir)
    monkeypatch.setenv("PAPAIA_COMPAT_MODE", "warn")

    result = cmd_addon_install(
        _install_args(config_dir, repo_root, name="broken", path=str(ADDON_INCOMPATIBLE))
    )
    assert result == 0


def test_addon_start_rechecks_after_core_upgrade(repo_root, config_dir):
    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    supply_placeholders(config_dir, "paperless")

    # Simulate the core moving under the installed addon: without the
    # VERSION file the fixture core resolves to 0.7.0 again, which no
    # longer satisfies the addon's ">=0.8.0".
    (repo_root / "VERSION").unlink()

    assert cmd_addon_start(_name_args(config_dir, repo_root)) == 2
    assert cmd_addon_start(_name_args(config_dir, repo_root, force=True)) == 0

    # cleanup: remove the .env materialized into the shared fixture checkout
    (ADDON_PAPERLESS / ".env").unlink(missing_ok=True)


# ── start ─────────────────────────────────────────────────────────────────────


def test_start_materializes_env_into_checkout(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    supply_placeholders(config_dir, "paperless")

    checkout_env = ADDON_PAPERLESS / ".env"
    assert not checkout_env.exists()

    result = cmd_addon_start(_name_args(config_dir, repo_root))
    assert result == 0
    assert checkout_env.is_file(), "start must materialize .env into checkout"

    bundle_env = config_dir / "addons" / "paperless" / ".env"
    assert checkout_env.read_text(encoding="utf-8") == bundle_env.read_text(encoding="utf-8")

    # cleanup: remove the materialized .env so the fixture stays clean
    checkout_env.unlink(missing_ok=True)


def _managed_paperless(tmp_path: Path) -> Path:
    """A copy of the paperless fixture whose client is named under `client_secrets`."""
    addon = tmp_path / "paperless"
    shutil.copytree(ADDON_PAPERLESS, addon)
    (addon / "integration" / "keycloak").mkdir(parents=True, exist_ok=True)
    (addon / "integration" / "keycloak" / "paperless.json").write_text(
        json.dumps({"clientId": "paperless"}), encoding="utf-8"
    )
    manifest_path = addon / "papaia-app.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    integration = manifest.setdefault("integration", {})
    integration["keycloak"] = {
        "clients": ["integration/keycloak/paperless.json"],
        "client_secrets": {
            "integration/keycloak/paperless.json": {"secret_env": "KC_PAPERLESS_CLIENT_SECRET"}
        },
    }
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return addon


@pytest.mark.parametrize("no_keycloak", [True, False])
def test_start_fills_a_managed_secret_before_it_materializes_the_env(
    tmp_path, repo_root, config_dir, monkeypatch, capsys, no_keycloak
):
    _setup(repo_root, config_dir)
    addon = _managed_paperless(tmp_path)
    assert cmd_addon_install(_install_args(config_dir, repo_root, path=str(addon))) == 0
    supply_placeholders(config_dir, "paperless")
    bundle_env = config_dir / "addons" / "paperless" / ".env"
    # As an install from before the add-on named its client: the placeholder is still there.
    common.write_env_file(
        bundle_env, {"KC_PAPERLESS_CLIENT_SECRET": "REPLACE_WITH_KC_PAPERLESS_CLIENT_SECRET"}
    )
    calls = []

    def _sync(tree, config_dir, repo_root, names=None, **kwargs):
        calls.append(names)
        return False  # Keycloak not reachable

    # The step itself, here or in the one-shot container on the stack network.
    monkeypatch.setattr(cli_addon, "_sync_addon_clients", _sync)
    capsys.readouterr()

    assert cmd_addon_start(_name_args(config_dir, repo_root, no_keycloak=no_keycloak)) == 0

    secret = common.parse_env_file(bundle_env)["KC_PAPERLESS_CLIENT_SECRET"]
    assert len(secret) == 48
    assert common.parse_env_file(addon / ".env")["KC_PAPERLESS_CLIENT_SECRET"] == secret
    err = capsys.readouterr().err
    if no_keycloak:
        # `start`: its keycloak-role-sync step after `up` creates the client.
        assert calls == []
        assert "not in place yet" not in err
    else:
        assert calls == [{"paperless"}]
        assert "the Keycloak clients of 'paperless' are not in place yet" in err


def _distributed(config_dir: Path, *, node: str) -> None:
    """The installation as one with the bundled Keycloak on node `hub`, the add-on on `node`."""
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    deployed.setdefault("core", {})["profiles"] = ["keycloak"]
    deployed["topology"] = {
        "mode": "distributed",
        "controller": "hub",
        "nodes": {
            "hub": {"address": "10.0.0.1", "executor": "local"},
            "edge": {"address": "10.0.0.2"},
        },
        "placement": {"keycloak": "hub"},
    }
    deployed["addons"][0]["node"] = node
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed), encoding="utf-8")


@pytest.mark.parametrize("node", ["hub", "edge"])
def test_start_names_the_import_for_an_addon_off_the_node_of_keycloak(
    tmp_path, repo_root, config_dir, monkeypatch, capsys, node
):
    _setup(repo_root, config_dir)
    addon = _managed_paperless(tmp_path)
    assert cmd_addon_install(_install_args(config_dir, repo_root, path=str(addon))) == 0
    supply_placeholders(config_dir, "paperless")
    _distributed(config_dir, node=node)
    monkeypatch.setattr(cli_addon, "_sync_addon_clients", lambda *a, **k: False)
    capsys.readouterr()

    assert cmd_addon_start(_name_args(config_dir, repo_root)) == 0

    err = capsys.readouterr().err
    if node == "hub":
        # Keycloak's node: `keycloak-role-sync` reaches the add-on, as on a single host.
        assert "the Keycloak clients of 'paperless' are not in place yet" in err
        assert "Run 'papaia-ctl keycloak-role-sync' once Keycloak is up." in err
        return
    assert "keycloak-role-sync' once Keycloak is up" not in err
    assert "'paperless' runs on node 'edge', Keycloak on node 'hub'" in err
    assert str(addon / "integration" / "keycloak" / "paperless.json") in err
    assert "KC_PAPERLESS_CLIENT_SECRET" in err and "papaia-ctl addon start paperless" in err
    # The key, never the value `start` generated for it.
    secret = common.parse_env_file(config_dir / "addons" / "paperless" / ".env")[
        "KC_PAPERLESS_CLIENT_SECRET"
    ]
    assert secret not in err


def test_start_returns_2_for_unregistered_addon(repo_root, config_dir):
    _setup(repo_root, config_dir)
    result = cmd_addon_start(_name_args(config_dir, repo_root, name="unknown"))
    assert result == 2


# ── remove ────────────────────────────────────────────────────────────────────


def test_remove_marks_inactive_and_removes_override(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    override = config_dir / "overrides" / "docker-compose.paperless.override.yml"
    assert override.is_file()

    result = cmd_addon_remove(_name_args(config_dir, repo_root))
    assert result == 0

    deployment = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    assert deployment["addons"][0]["active"] is False
    assert not override.exists()


def test_remove_keeps_config_bundle(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    bundle_env = config_dir / "addons" / "paperless" / ".env"
    assert bundle_env.is_file()

    cmd_addon_remove(_name_args(config_dir, repo_root))
    assert bundle_env.is_file(), "remove must not delete the config bundle"


def test_remove_unknown_addon_returns_2(repo_root, config_dir):
    _setup(repo_root, config_dir)
    args = argparse.Namespace(
        config_dir=str(config_dir),
        repo_root=str(repo_root),
        name="unknown",
    )
    result = cmd_addon_remove(args)
    assert result == 2


# ── uninstall ─────────────────────────────────────────────────────────────────


def test_uninstall_keeps_the_bundle_and_deletes_the_deployment_entry(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    bundle_env = config_dir / "addons" / "paperless" / ".env"
    before = bundle_env.read_text(encoding="utf-8")

    result = cmd_addon_uninstall(_name_args(config_dir, repo_root))
    assert result == 0

    assert bundle_env.read_text(encoding="utf-8") == before, "the kept volumes need the bundle"
    deployment = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    assert all(a.get("name") != "paperless" for a in deployment.get("addons", []))


def test_uninstall_with_purge_data_deletes_the_bundle(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    bundle_dir = config_dir / "addons" / "paperless"
    assert bundle_dir.is_dir()

    args = _name_args(config_dir, repo_root)
    args.purge_data = True
    assert cmd_addon_uninstall(args) == 0

    assert not bundle_dir.exists(), "--purge-data deletes the bundle with the volumes"
    deployment = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    assert all(a.get("name") != "paperless" for a in deployment.get("addons", []))


def test_install_after_uninstall_keeps_the_generated_values(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    bundle_env = config_dir / "addons" / "paperless" / ".env"
    first = common.parse_env_file(bundle_env)
    assert first["PAPERLESS_DBPASS"] and not first["PAPERLESS_DBPASS"].startswith("GENERATE_")

    assert cmd_addon_uninstall(_name_args(config_dir, repo_root)) == 0
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0

    again = common.parse_env_file(bundle_env)
    # The database in the kept volume was created with these; new ones would lock it out.
    assert again["PAPERLESS_DBPASS"] == first["PAPERLESS_DBPASS"]
    assert again["PAPERLESS_SECRET_KEY"] == first["PAPERLESS_SECRET_KEY"]
    assert again == first


def test_uninstall_removes_override(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    override = config_dir / "overrides" / "docker-compose.paperless.override.yml"
    assert override.is_file()

    cmd_addon_uninstall(_name_args(config_dir, repo_root))
    assert not override.exists()


def test_uninstall_removes_the_egress_attachment(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    # Written by an earlier render for an add-on that declared an egress network.
    attachment = config_dir / "overrides" / "docker-compose.paperless.egress.override.yml"
    attachment.write_text("services: {}\n", encoding="utf-8")

    cmd_addon_uninstall(_name_args(config_dir, repo_root))

    assert not attachment.exists()


def test_uninstall_unknown_addon_returns_2(repo_root, config_dir):
    _setup(repo_root, config_dir)
    args = argparse.Namespace(
        config_dir=str(config_dir),
        repo_root=str(repo_root),
        name="unknown",
    )
    result = cmd_addon_uninstall(args)
    assert result == 2


# ── addon-networks ────────────────────────────────────────────────────────────


def test_addon_networks_returns_network_for_active_addon(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    addon_dst = repo_root / "addons" / "papaia-addon-paperless"
    shutil.copytree(ADDON_PAPERLESS, addon_dst)

    cmd_addon_install(_install_args(config_dir, repo_root, path=str(addon_dst)))

    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(repo_root))
    result = cmd_addon_networks(args)
    assert result == 0
    out = capsys.readouterr().out
    assert "papaia-paperless-net" in out


def test_addon_networks_empty_when_no_active_addons(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(repo_root))
    result = cmd_addon_networks(args)
    assert result == 0
    assert capsys.readouterr().out.strip() == ""


def test_addon_networks_resolves_templated_name_per_deployment(
    repo_root, config_dir, capsys, tmp_path
):
    _setup(repo_root, config_dir)
    env = common.parse_env_file(config_dir / ".env")
    env["PAPAIA_PROJECT"] = "papaia-dev"
    common.write_env_file(config_dir / ".env", env)

    addon_dir = tmp_path / "addon-templated"
    addon_dir.mkdir()
    (addon_dir / "papaia-app.yaml").write_text(
        "name: templated\n"
        "networks:\n"
        '  app_network: "${PAPAIA_PROJECT:-papaia}-templated-net"\n'
        "  attach: [librechat]\n",
        encoding="utf-8",
    )
    deployment_path = config_dir / "deployment.yaml"
    dep = yaml.safe_load(deployment_path.read_text(encoding="utf-8")) or {}
    dep["addons"] = [{"name": "templated", "path": str(addon_dir), "active": True}]
    common.atomic_write(deployment_path, yaml.safe_dump(dep, sort_keys=False))

    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(repo_root))
    assert cmd_addon_networks(args) == 0
    assert capsys.readouterr().out.strip() == "papaia-dev-templated-net"


# ── active-addons ─────────────────────────────────────────────────────────────


def test_active_addons_lists_only_active_entries(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    addon_dst = repo_root / "addons" / "papaia-addon-paperless"
    shutil.copytree(ADDON_PAPERLESS, addon_dst)
    cmd_addon_install(_install_args(config_dir, repo_root, path=str(addon_dst)))
    capsys.readouterr()

    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(repo_root))
    assert cmd_active_addons(args) == 0
    assert capsys.readouterr().out.split() == ["paperless"]

    # remove deactivates the entry -> no longer listed
    cmd_addon_remove(_name_args(config_dir, repo_root))
    capsys.readouterr()
    assert cmd_active_addons(args) == 0
    assert capsys.readouterr().out.strip() == ""


def test_active_addons_empty_without_deployment(repo_root, config_dir, capsys):
    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(repo_root))
    assert cmd_active_addons(args) == 0
    assert capsys.readouterr().out.strip() == ""


# ── addon-override-files ──────────────────────────────────────────────────────


def _override_files_ns(root: Path, name: str) -> argparse.Namespace:
    return argparse.Namespace(config_dir=str(root), repo_root=str(root), name=name)


def _register_addons(root: Path, names: list[str]) -> None:
    (root / "deployment.yaml").write_text(
        yaml.safe_dump(
            {"addons": [{"name": n, "path": f"/opt/{n}", "active": True} for n in names]}
        ),
        encoding="utf-8",
    )


def _make_addon_override(root: Path, segment: str) -> None:
    d = root / "overrides" / "addons"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"docker-compose.{segment}.override.yml").write_text(
        "services: {}\n", encoding="utf-8"
    )


def test_override_files_does_not_cross_a_shared_name_prefix(tmp_path, capsys):
    # addon "qdrant" must not pick up addon "qdrant-ingest"'s override files
    # just because the names share the "qdrant-" prefix.
    _register_addons(tmp_path, ["qdrant", "qdrant-ingest"])
    _make_addon_override(tmp_path, "qdrant-ssl-cert")
    _make_addon_override(tmp_path, "qdrant-ingest-ports")
    _make_addon_override(tmp_path, "qdrant-ingest-ssl-cert")

    assert cmd_addon_override_files(_override_files_ns(tmp_path, "qdrant")) == 0
    out = capsys.readouterr().out
    assert Path(out.strip()).name == "docker-compose.qdrant-ssl-cert.override.yml"
    assert "qdrant-ingest" not in out


def test_override_files_lists_every_file_of_the_owning_addon(tmp_path, capsys):
    _register_addons(tmp_path, ["qdrant", "qdrant-ingest"])
    _make_addon_override(tmp_path, "qdrant-ssl-cert")
    _make_addon_override(tmp_path, "qdrant-ingest")  # exact name, no suffix
    _make_addon_override(tmp_path, "qdrant-ingest-ports")
    _make_addon_override(tmp_path, "qdrant-ingest-ssl-cert")

    assert cmd_addon_override_files(_override_files_ns(tmp_path, "qdrant-ingest")) == 0
    names = sorted(Path(p).name for p in capsys.readouterr().out.split())
    assert names == [
        "docker-compose.qdrant-ingest-ports.override.yml",
        "docker-compose.qdrant-ingest-ssl-cert.override.yml",
        "docker-compose.qdrant-ingest.override.yml",
    ]


def test_override_files_attributes_untagged_operator_file_to_longest_prefix(tmp_path, capsys):
    # No addon is named "qdrant-extra", so the file falls to the longest
    # registered name that prefixes it -- "qdrant".
    _register_addons(tmp_path, ["qdrant", "qdrant-ingest"])
    _make_addon_override(tmp_path, "qdrant-extra")

    assert cmd_addon_override_files(_override_files_ns(tmp_path, "qdrant")) == 0
    assert Path(capsys.readouterr().out.strip()).name == "docker-compose.qdrant-extra.override.yml"


def test_override_files_empty_when_no_overrides_dir(tmp_path, capsys):
    _register_addons(tmp_path, ["qdrant"])
    assert cmd_addon_override_files(_override_files_ns(tmp_path, "qdrant")) == 0
    assert capsys.readouterr().out.strip() == ""


# ── override-external-nets ────────────────────────────────────────────────────


def test_override_external_nets_prints_external_networks(tmp_path, capsys):
    override = tmp_path / "docker-compose.paperless.override.yml"
    override.write_text(
        yaml.safe_dump(
            {
                "services": {"nginx": {"networks": ["papaia-paperless-net"]}},
                "networks": {
                    "papaia-paperless-net": {"external": True},
                    "papaia-net": None,
                },
            }
        ),
        encoding="utf-8",
    )
    args = argparse.Namespace(
        config_dir=str(tmp_path), repo_root=str(tmp_path), file=str(override)
    )
    assert cmd_override_external_nets(args) == 0
    assert capsys.readouterr().out.split() == ["papaia-paperless-net"]


def test_override_external_nets_missing_file_is_empty(tmp_path, capsys):
    args = argparse.Namespace(
        config_dir=str(tmp_path), repo_root=str(tmp_path), file=str(tmp_path / "nope.yml")
    )
    assert cmd_override_external_nets(args) == 0
    assert capsys.readouterr().out.strip() == ""


# ── addon-path ────────────────────────────────────────────────────────────────


def test_addon_path_returns_registered_path(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    result = cmd_addon_path(_name_args(config_dir, repo_root))
    assert result == 0


def test_addon_path_unknown_returns_2(repo_root, config_dir):
    _setup(repo_root, config_dir)
    args = argparse.Namespace(
        config_dir=str(config_dir),
        repo_root=str(repo_root),
        name="unknown",
    )
    result = cmd_addon_path(args)
    assert result == 2


# ── gen_override repo_root fix ───────────────────────────────────────────────


def test_generate_overrides_uses_repo_root(repo_root, config_dir):
    """generate_overrides() must resolve addon paths via repo_root, not CWD."""
    envtree.init(config_dir, repo_root, env_name="papaia")

    deployment_path = config_dir / "deployment.yaml"
    deployment = yaml.safe_load(deployment_path.read_text(encoding="utf-8")) or {}
    deployment["addons"] = [
        {"name": "paperless", "path": str(ADDON_PAPERLESS), "active": True}
    ]
    import yaml as _yaml

    common.atomic_write(
        deployment_path,
        _yaml.safe_dump(deployment, sort_keys=False, default_flow_style=False),
    )

    written = gen_override.generate_overrides(config_dir, repo_root)
    assert len(written) == 1
    override = yaml.safe_load(written[0].read_text(encoding="utf-8"))
    assert override["services"]["nginx-proxy-manager"]["networks"] == ["papaia-paperless-net"]
    assert override["networks"]["papaia-paperless-net"]["external"] is True


def test_generate_overrides_absolute_path_without_repo_root(repo_root, config_dir):
    """Absolute addon paths work even without passing repo_root."""
    envtree.init(config_dir, repo_root, env_name="papaia")

    deployment_path = config_dir / "deployment.yaml"
    deployment = yaml.safe_load(deployment_path.read_text(encoding="utf-8")) or {}
    deployment["addons"] = [
        {"name": "paperless", "path": str(ADDON_PAPERLESS), "active": True}
    ]
    import yaml as _yaml

    common.atomic_write(
        deployment_path,
        _yaml.safe_dump(deployment, sort_keys=False, default_flow_style=False),
    )

    written = gen_override.generate_overrides(config_dir)
    assert len(written) == 1


# ── CHANGE_ME prompts ────────────────────────────────────────────────────────


def test_install_warns_about_change_me_in_noninteractive_mode(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    err = capsys.readouterr().err
    # Only PAPERLESS_PUBLIC_URL (no default_from_core) still triggers the warning
    assert "CHANGE_ME" in err
    assert "PAPERLESS_PUBLIC_URL" in err
    # PAPAIA_CONFIG_DIR and OIDC_ISSUER are auto-filled from the core .env
    assert "PAPAIA_CONFIG_DIR" not in err
    assert "OIDC_ISSUER" not in err

    bundle_env = config_dir / "addons" / "paperless" / ".env"
    parsed = common.parse_env_file(bundle_env)
    assert "PAPAIA_CONFIG_DIR" not in parsed  # the core's (lib/addon_core_env.py)
    assert parsed["OIDC_ISSUER"] == "http://host.docker.internal:8110/realms/papaia"
    assert parsed["PAPERLESS_PUBLIC_URL"] == "CHANGE_ME"


def test_install_applies_prompted_values(repo_root, config_dir, monkeypatch):
    _setup(repo_root, config_dir)

    # Two CHANGE_ME keys in fixture order: OIDC_ISSUER, PAPERLESS_PUBLIC_URL. PAPAIA_CONFIG_DIR,
    # the third of the fixture, is the core's (lib/addon_core_env.py): not seeded, not asked.
    answers = iter(["https://kc.example.com/realms/papaia", "http://localhost:8010"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    cmd_addon_install(_install_args(config_dir, repo_root))

    bundle_env = config_dir / "addons" / "paperless" / ".env"
    parsed = common.parse_env_file(bundle_env)
    assert "PAPAIA_CONFIG_DIR" not in parsed
    assert parsed["OIDC_ISSUER"] == "https://kc.example.com/realms/papaia"
    assert parsed["PAPERLESS_PUBLIC_URL"] == "http://localhost:8010"


def test_install_uses_default_when_input_is_empty(repo_root, config_dir, monkeypatch):
    _setup(repo_root, config_dir)

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "")

    cmd_addon_install(_install_args(config_dir, repo_root))

    bundle_env = config_dir / "addons" / "paperless" / ".env"
    parsed = common.parse_env_file(bundle_env)
    assert parsed["PAPERLESS_PUBLIC_URL"] == "http://host.docker.internal:8010"


# ── REPLACE_WITH hints ───────────────────────────────────────────────────────


def test_install_prints_replace_with_hints(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    out = capsys.readouterr().out
    assert "KC_PAPERLESS_CLIENT_SECRET" in out
    assert "Keycloak → Clients → paperless → Credentials → Client Secret" in out


def test_install_replace_with_values_preserved_in_bundle(repo_root, config_dir):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))

    bundle_env = config_dir / "addons" / "paperless" / ".env"
    parsed = common.parse_env_file(bundle_env)
    assert parsed["KC_PAPERLESS_CLIENT_SECRET"] == "REPLACE_WITH_KC_PAPERLESS_CLIENT_SECRET"


# ── addon-check ───────────────────────────────────────────────────────────────


def test_addon_check_reports_ok_for_installed_addon(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    capsys.readouterr()

    result = cmd_addon_check(_check_args(config_dir, repo_root))
    assert result == 0
    out = capsys.readouterr().out
    assert "paperless" in out
    assert "OK" in out


def test_addon_check_without_setup_returns_2(repo_root, config_dir):
    result = cmd_addon_check(_check_args(config_dir, repo_root))
    assert result == 2


def test_addon_check_no_active_addons_passes(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    result = cmd_addon_check(_check_args(config_dir, repo_root))
    assert result == 0
    assert "No active addons." in capsys.readouterr().out


def test_addon_check_target_addon_api_detects_drop(repo_root, config_dir, tmp_path):
    _setup(repo_root, config_dir)
    # An addon that declares the contract generation it is built against.
    addon_dir = tmp_path / "addon-apized"
    addon_dir.mkdir()
    (addon_dir / "papaia-app.yaml").write_text(
        "name: apized\nrequires:\n  addon_api: 1\n", encoding="utf-8"
    )
    assert (
        cmd_addon_install(_install_args(config_dir, repo_root, name="apized", path=str(addon_dir)))
        == 0
    )

    # The current core serves [1..1].
    assert cmd_addon_check(_check_args(config_dir, repo_root)) == 0
    # A target serving only generation 2 drops the addon; without an
    # explicit min the window is assumed closed (pessimistic).
    assert cmd_addon_check(_check_args(config_dir, repo_root, target_addon_api=2)) == 2
    # The escape hatch degrades the refusal to a warning.
    assert (
        cmd_addon_check(_check_args(config_dir, repo_root, target_addon_api=2, force=True)) == 0
    )


def test_addon_check_target_core_detects_service_rename(repo_root, config_dir, capsys):
    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    capsys.readouterr()

    # repo-next renamed nginx-proxy-manager; paperless still attaches to it.
    result = cmd_addon_check(_check_args(config_dir, repo_root, target_core=str(REPO_NEXT)))
    assert result == 2
    out = capsys.readouterr().out
    assert "core has no service 'nginx-proxy-manager'" in out


def test_addon_check_target_core_v1_8_0_names_missing_generation_12(
    repo_root, config_dir, capsys
):
    # The core under test serves the real window of this checkout.
    shutil.copy(REAL_REPO / "ADDON_API", repo_root / "ADDON_API")
    _setup(repo_root, config_dir)
    install = _install_args(config_dir, repo_root, name="gen12", path=str(ADDON_GENERATION_12))
    assert cmd_addon_install(install) == 0
    assert cmd_addon_check(_check_args(config_dir, repo_root)) == 0
    capsys.readouterr()

    result = cmd_addon_check(_check_args(config_dir, repo_root, target_core=str(REPO_V1_8_0)))
    assert result == 2
    out = capsys.readouterr().out
    assert "INCOMPATIBLE" in out
    assert "[1..3]" in out
    assert "missing generations 4, 5, 6, 7, 8, 9, 10, 11, 12" in out
    assert "`integration.nginx`" in out


def test_addon_check_json_shape(repo_root, config_dir, capsys):
    import json

    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    capsys.readouterr()

    assert cmd_addon_check(_check_args(config_dir, repo_root, json=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 1
    assert payload[0]["name"] == "paperless"
    assert payload[0]["status"] == "OK"
    assert set(payload[0]) == {"name", "axis", "requirement", "core_value", "status", "reason"}


def test_addon_check_json_emitted_even_on_exit_2(repo_root, config_dir, capsys):
    import json

    _setup(repo_root, config_dir)
    cmd_addon_install(_install_args(config_dir, repo_root))
    capsys.readouterr()

    result = cmd_addon_check(
        _check_args(config_dir, repo_root, target_core=str(REPO_NEXT), json=True)
    )
    assert result == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["status"] == "INCOMPATIBLE"
    assert payload[0]["reason"]


# ── requires.addons ───────────────────────────────────────────────────────────


def _dependent_addon(tmp_path: Path, requires: list) -> Path:
    path = tmp_path / "addon-dependent"
    path.mkdir()
    manifest = {
        "name": "dependent",
        "version": "1.0.0",
        "papaia_compat": ">=0.8.0",
        "requires": {"addons": requires},
    }
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return path


def test_install_refuses_while_required_addon_is_missing(repo_root, config_dir, tmp_path, capsys):
    _setup(repo_root, config_dir)
    deployment_before = (config_dir / "deployment.yaml").read_text(encoding="utf-8")
    dependent = _dependent_addon(tmp_path, ["paperless"])

    result = cmd_addon_install(
        _install_args(config_dir, repo_root, name="dependent", path=str(dependent))
    )
    assert result == 2
    assert "'paperless' is not installed and active" in capsys.readouterr().err
    assert (config_dir / "deployment.yaml").read_text(encoding="utf-8") == deployment_before
    assert not (config_dir / "addons" / "dependent").exists()


def test_install_proceeds_once_the_required_addon_is_active(repo_root, config_dir, tmp_path):
    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    dependent = _dependent_addon(tmp_path, [{"name": "paperless", "version": ">=1.0.0"}])

    result = cmd_addon_install(
        _install_args(config_dir, repo_root, name="dependent", path=str(dependent))
    )
    assert result == 0


def test_install_refuses_a_too_old_required_addon(repo_root, config_dir, tmp_path, capsys):
    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    dependent = _dependent_addon(tmp_path, [{"name": "paperless", "version": ">=2.0.0"}])

    result = cmd_addon_install(
        _install_args(config_dir, repo_root, name="dependent", path=str(dependent))
    )
    assert result == 2
    assert "does not satisfy '>=2.0.0'" in capsys.readouterr().err


def test_install_force_skips_a_missing_required_addon(repo_root, config_dir, tmp_path, capsys):
    _setup(repo_root, config_dir)
    dependent = _dependent_addon(tmp_path, ["paperless"])

    result = cmd_addon_install(
        _install_args(config_dir, repo_root, name="dependent", path=str(dependent), force=True)
    )
    assert result == 0
    assert "WARNING" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("requires", "join", "error"),
    [
        (
            {"addon_api": 4},
            [{"addon": "paperless", "services": ["job"]}],
            "'paperless' is not listed in requires.addons",
        ),
        (None, [{"addon": "paperless", "services": []}], "services must be a non-empty list"),
    ],
)
def test_join_addons_is_checked_without_requires_addons(
    repo_root, config_dir, tmp_path, capsys, requires, join, error
):
    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    path = tmp_path / "addon-joiner"
    path.mkdir()
    manifest: dict = {
        "name": "joiner",
        "version": "1.0.0",
        "papaia_compat": ">=0.8.0",
        "networks": {"join_addons": join},
    }
    if requires is not None:
        manifest["requires"] = requires
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    capsys.readouterr()

    result = cmd_addon_install(
        _install_args(config_dir, repo_root, name="joiner", path=str(path), force=True)
    )

    # A malformed manifest stays fatal with --force, as with requires.addons present.
    assert result == 2
    assert error in capsys.readouterr().err


def test_check_reports_an_unmet_requirement(repo_root, config_dir, tmp_path, capsys):
    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    dependent = _dependent_addon(tmp_path, ["paperless"])
    assert (
        cmd_addon_install(
            _install_args(config_dir, repo_root, name="dependent", path=str(dependent))
        )
        == 0
    )
    deployment = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    for addon in deployment["addons"]:
        if addon["name"] == "paperless":
            addon["active"] = False
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployment), encoding="utf-8")
    capsys.readouterr()

    assert cmd_addon_check(_check_args(config_dir, repo_root)) == 2
    assert "'paperless' is not installed and active" in capsys.readouterr().out


def _dependents_args(config_dir: Path, repo_root: Path, *, force: bool = False):
    return argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name="paperless", force=force
    )


def test_dependents_refuses_while_another_addon_requires_it(
    repo_root, config_dir, tmp_path, capsys
):
    from lib.cli_addon import cmd_addon_dependents

    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    dependent = _dependent_addon(tmp_path, ["paperless"])
    assert (
        cmd_addon_install(
            _install_args(config_dir, repo_root, name="dependent", path=str(dependent))
        )
        == 0
    )
    capsys.readouterr()

    assert cmd_addon_dependents(_dependents_args(config_dir, repo_root)) == 2
    assert "required by 'dependent'" in capsys.readouterr().err
    assert cmd_addon_dependents(_dependents_args(config_dir, repo_root, force=True)) == 0


def test_dependents_passes_without_dependents(repo_root, config_dir):
    from lib.cli_addon import cmd_addon_dependents

    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    assert cmd_addon_dependents(_dependents_args(config_dir, repo_root)) == 0


# ── env_prompts.*.default_from_addon / exports ───────────────────────────────


def _provider_and_consumer(tmp_path: Path, *, exports: list | None = None) -> tuple[Path, Path]:
    provider = tmp_path / "addon-provider"
    provider.mkdir()
    provider_manifest = {"name": "provider", "version": "1.0.0", "papaia_compat": ">=0.8.0"}
    if exports is not None:
        provider_manifest["exports"] = exports
    (provider / "papaia-app.yaml").write_text(yaml.safe_dump(provider_manifest), "utf-8")
    (provider / ".env.example").write_text(
        "PROVIDER_API_KEY=GENERATE_SECRET\nPROVIDER_DB_PASSWORD=GENERATE_SECRET\n", "utf-8"
    )
    consumer = tmp_path / "addon-consumer"
    consumer.mkdir()
    consumer_manifest = {
        "name": "consumer",
        "version": "1.0.0",
        "papaia_compat": ">=0.8.0",
        "requires": {"addons": ["provider"]},
        "env_prompts": {
            "PROVIDER_API_KEY": {
                "label": "API key of the provider",
                "default_from_addon": "provider:PROVIDER_API_KEY",
                "secret": True,
            }
        },
    }
    (consumer / "papaia-app.yaml").write_text(yaml.safe_dump(consumer_manifest), "utf-8")
    (consumer / ".env.example").write_text("PROVIDER_API_KEY=CHANGE_ME\n", "utf-8")
    return provider, consumer


def test_install_fills_a_prompt_from_an_exported_value(repo_root, config_dir, tmp_path):
    _setup(repo_root, config_dir)
    provider, consumer = _provider_and_consumer(tmp_path, exports=["PROVIDER_API_KEY"])
    args = _install_args(config_dir, repo_root, name="provider", path=str(provider))
    assert cmd_addon_install(args) == 0
    provider_env = common.parse_env_file(config_dir / "addons" / "provider" / ".env")

    args = _install_args(config_dir, repo_root, name="consumer", path=str(consumer))
    assert cmd_addon_install(args) == 0

    consumer_env = common.parse_env_file(config_dir / "addons" / "consumer" / ".env")
    assert consumer_env["PROVIDER_API_KEY"] == provider_env["PROVIDER_API_KEY"]
    assert not (consumer / ".env").exists()


def test_install_refuses_a_key_the_provider_does_not_export(
    repo_root, config_dir, tmp_path, capsys
):
    _setup(repo_root, config_dir)
    provider, consumer = _provider_and_consumer(tmp_path, exports=["SOMETHING_ELSE"])
    args = _install_args(config_dir, repo_root, name="provider", path=str(provider))
    assert cmd_addon_install(args) == 0
    deployment_before = (config_dir / "deployment.yaml").read_text(encoding="utf-8")

    args = _install_args(config_dir, repo_root, name="consumer", path=str(consumer))
    assert cmd_addon_install(args) == 2
    assert "does not export 'PROVIDER_API_KEY'" in capsys.readouterr().err
    assert (config_dir / "deployment.yaml").read_text(encoding="utf-8") == deployment_before
    assert not (config_dir / "addons" / "consumer").exists()


def test_install_force_leaves_an_unresolvable_prompt_unset(
    repo_root, config_dir, tmp_path, capsys
):
    _setup(repo_root, config_dir)
    _, consumer = _provider_and_consumer(tmp_path, exports=["PROVIDER_API_KEY"])

    args = _install_args(config_dir, repo_root, name="consumer", path=str(consumer), force=True)
    assert cmd_addon_install(args) == 0
    assert "WARNING" in capsys.readouterr().err
    consumer_env = common.parse_env_file(config_dir / "addons" / "consumer" / ".env")
    assert consumer_env["PROVIDER_API_KEY"] == "CHANGE_ME"


# ── actions ───────────────────────────────────────────────────────────────────


def _action_addon(tmp_path: Path, extra_actions: dict | None = None) -> Path:
    path = tmp_path / "addon-actions"
    path.mkdir()
    manifest = {
        "name": "acting",
        "version": "1.0.0",
        "papaia_compat": ">=0.8.0",
        "actions": {
            "reset": {
                "service": "job",
                "args": ["--reset-existing"],
                "description": "Reset",
                "destructive": True,
            },
            **(extra_actions or {}),
        },
    }
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return path


def _action_args(config_dir: Path, repo_root: Path, action: str) -> argparse.Namespace:
    return argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name="acting", action=action
    )


def test_addon_action_prints_service_and_arguments(repo_root, config_dir, tmp_path, capsys):
    from lib.cli_addon import cmd_addon_action

    _setup(repo_root, config_dir)
    addon = _action_addon(tmp_path)
    install = _install_args(config_dir, repo_root, name="acting", path=str(addon))
    assert cmd_addon_install(install) == 0
    capsys.readouterr()

    assert cmd_addon_action(_action_args(config_dir, repo_root, "reset")) == 0
    assert capsys.readouterr().out == "job\0--reset-existing\0"


def test_addon_action_refuses_an_undeclared_action(repo_root, config_dir, tmp_path, capsys):
    from lib.cli_addon import cmd_addon_action

    _setup(repo_root, config_dir)
    addon = _action_addon(tmp_path)
    install = _install_args(config_dir, repo_root, name="acting", path=str(addon))
    assert cmd_addon_install(install) == 0
    capsys.readouterr()

    assert cmd_addon_action(_action_args(config_dir, repo_root, "purge")) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Declared: reset." in captured.err


def test_addon_actions_lists_as_json(repo_root, config_dir, tmp_path, capsys):
    from lib.cli_addon import cmd_addon_actions

    _setup(repo_root, config_dir)
    addon = _action_addon(tmp_path)
    install = _install_args(config_dir, repo_root, name="acting", path=str(addon))
    assert cmd_addon_install(install) == 0
    capsys.readouterr()

    args = argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name="acting", json=True
    )
    assert cmd_addon_actions(args) == 0
    assert yaml.safe_load(capsys.readouterr().out) == [
        {
            "name": "reset",
            "service": "job",
            "description": "Reset",
            "destructive": True,
            "on_uninstall": False,
        }
    ]


_PURGE = {"purge": {"service": "job", "args": ["purge", "--all"], "on_uninstall": True}}


def _install_acting(config_dir: Path, repo_root: Path, addon: Path) -> None:
    # An action marked on_uninstall needs a core that serves addon_api 19.
    shutil.copy(REAL_REPO / "ADDON_API", repo_root / "ADDON_API")
    args = _install_args(config_dir, repo_root, name="acting", path=str(addon))
    assert cmd_addon_install(args) == 0


def _uninstall_action_args(config_dir: Path, repo_root: Path) -> argparse.Namespace:
    return argparse.Namespace(config_dir=str(config_dir), repo_root=str(repo_root), name="acting")


def test_uninstall_action_prints_name_service_and_arguments(
    repo_root, config_dir, tmp_path, capsys
):
    from lib.cli_addon import cmd_addon_uninstall_action

    _setup(repo_root, config_dir)
    addon = _action_addon(tmp_path, _PURGE)
    _install_acting(config_dir, repo_root, addon)
    bundle = config_dir / "addons" / "acting"
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / ".env").write_text("A=1\n", encoding="utf-8")
    capsys.readouterr()

    assert cmd_addon_uninstall_action(_uninstall_action_args(config_dir, repo_root)) == 0
    assert capsys.readouterr().out == "purge\0job\0purge\0--all\0"
    # The action runs with the add-on's own env, like `addon run`.
    assert (addon / ".env").read_text(encoding="utf-8") == "A=1\n"


def test_uninstall_action_also_resolves_for_a_removed_addon(
    repo_root, config_dir, tmp_path, capsys
):
    from lib.cli_addon import cmd_addon_uninstall_action

    _setup(repo_root, config_dir)
    addon = _action_addon(tmp_path, _PURGE)
    _install_acting(config_dir, repo_root, addon)
    _deactivate(config_dir, "acting")
    capsys.readouterr()

    assert cmd_addon_uninstall_action(_uninstall_action_args(config_dir, repo_root)) == 0
    assert capsys.readouterr().out.startswith("purge\0")


def test_uninstall_action_of_a_removed_addon_gets_its_join_override_back(
    repo_root, config_dir, tmp_path, capsys
):
    from lib.cli_addon import cmd_addon_uninstall_action

    _setup(repo_root, config_dir)
    wiki = tmp_path / "wiki"
    wiki.mkdir()
    (wiki / "papaia-app.yaml").write_text(
        yaml.safe_dump(
            {
                "name": "wiki",
                "version": "1.0.0",
                "papaia_compat": ">=0.8.0",
                "networks": {"app_network": "papaia-wiki-net"},
            }
        ),
        encoding="utf-8",
    )
    wiki_args = _install_args(config_dir, repo_root, name="wiki", path=str(wiki))
    assert cmd_addon_install(wiki_args) == 0
    acting = _action_addon(tmp_path, _PURGE)
    manifest = yaml.safe_load((acting / "papaia-app.yaml").read_text(encoding="utf-8"))
    manifest["requires"] = {"addons": ["wiki"]}
    manifest["networks"] = {"join_addons": [{"addon": "wiki", "services": ["job"]}]}
    (acting / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (acting / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"job": {"image": "busybox"}}}), encoding="utf-8"
    )
    _install_acting(config_dir, repo_root, acting)
    join = config_dir / "overrides" / "addons" / "docker-compose.acting-join.override.yml"
    assert join.is_file()
    assert cmd_addon_remove(_name_args(config_dir, repo_root, name="acting")) == 0
    assert not join.exists()
    capsys.readouterr()

    assert cmd_addon_uninstall_action(_uninstall_action_args(config_dir, repo_root)) == 0
    assert capsys.readouterr().out.startswith("purge\0")
    # The action reaches wiki over the joined network, as it would while active.
    override = yaml.safe_load(join.read_text(encoding="utf-8"))
    assert "papaia-wiki-net" in override["services"]["job"]["networks"]
    # The add-on stays removed; only its overrides are back for the run.
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    assert [a["active"] for a in deployed["addons"] if a["name"] == "acting"] == [False]


def test_uninstall_action_prints_nothing_without_a_marked_action(
    repo_root, config_dir, tmp_path, capsys
):
    from lib.cli_addon import cmd_addon_uninstall_action

    _setup(repo_root, config_dir)
    addon = _action_addon(tmp_path)
    _install_acting(config_dir, repo_root, addon)
    capsys.readouterr()

    assert cmd_addon_uninstall_action(_uninstall_action_args(config_dir, repo_root)) == 0
    assert capsys.readouterr().out == ""


def test_uninstall_action_of_an_addon_without_manifest_warns(
    repo_root, config_dir, tmp_path, capsys
):
    from lib.cli_addon import cmd_addon_uninstall_action

    _setup(repo_root, config_dir)
    addon = _action_addon(tmp_path, _PURGE)
    _install_acting(config_dir, repo_root, addon)
    (addon / "papaia-app.yaml").unlink()
    capsys.readouterr()

    assert cmd_addon_uninstall_action(_uninstall_action_args(config_dir, repo_root)) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no clean-up action" in captured.err


def test_uninstall_action_refuses_two_marked_actions(repo_root, config_dir, tmp_path, capsys):
    from lib.cli_addon import cmd_addon_uninstall_action

    _setup(repo_root, config_dir)
    addon = _action_addon(tmp_path, _PURGE)
    _install_acting(config_dir, repo_root, addon)
    manifest = yaml.safe_load((addon / "papaia-app.yaml").read_text(encoding="utf-8"))
    manifest["actions"]["reset"]["on_uninstall"] = True
    (addon / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    capsys.readouterr()

    assert cmd_addon_uninstall_action(_uninstall_action_args(config_dir, repo_root)) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "only one action may set on_uninstall" in captured.err


def _install_dependent(repo_root, config_dir, tmp_path, requires: list) -> None:
    dependent = _dependent_addon(tmp_path, requires)
    assert (
        cmd_addon_install(
            _install_args(config_dir, repo_root, name="dependent", path=str(dependent))
        )
        == 0
    )


def _deactivate(config_dir: Path, name: str) -> dict:
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    for addon in deployed["addons"]:
        if addon["name"] == name:
            addon["active"] = False
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed), encoding="utf-8")
    return deployed


def test_list_gives_the_verdict_check_gives(repo_root, config_dir, tmp_path, capsys):
    from lib.cli_addon import cmd_addon_list

    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    _install_dependent(repo_root, config_dir, tmp_path, ["paperless"])
    _deactivate(config_dir, "paperless")
    capsys.readouterr()

    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(repo_root), json=True)
    assert cmd_addon_list(args) == 0
    rows = {row["name"]: row for row in json.loads(capsys.readouterr().out)["addons"]}
    assert rows["dependent"]["compat"]["status"] == "INCOMPATIBLE"
    assert rows["dependent"]["compat"]["axis"] == "requires"
    assert rows["paperless"]["compat"]["status"] == "OK"


def test_an_unmet_requirement_is_not_called_a_core_incompatibility(
    repo_root, config_dir, tmp_path, capsys
):
    _setup(repo_root, config_dir)
    dependent = _dependent_addon(tmp_path, ["paperless"])

    assert (
        cmd_addon_install(
            _install_args(config_dir, repo_root, name="dependent", path=str(dependent))
        )
        == 2
    )
    err = capsys.readouterr().err
    assert "has an unmet add-on requirement" in err
    assert "incompatible with this core" not in err


def test_a_core_incompatibility_and_an_unmet_requirement_are_both_reported(
    repo_root, config_dir, tmp_path, capsys
):
    _setup(repo_root, config_dir)
    path = tmp_path / "both"
    path.mkdir()
    manifest = {
        "name": "both",
        "version": "1.0.0",
        "papaia_compat": ">=99.0.0",
        "requires": {"addons": ["paperless"]},
    }
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")

    assert (
        cmd_addon_install(_install_args(config_dir, repo_root, name="both", path=str(path)))
        == 2
    )
    err = capsys.readouterr().err
    assert ">=99.0.0" in err
    assert "'paperless' is not installed and active" in err


def _gate(name: str, manifest: dict, config_dir: Path, repo_root: Path, *, force=False):
    from lib.cli_addon import _evaluate_gate

    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    return _evaluate_gate(name, manifest, deployed, repo_root, force=force, dependents=True)


@pytest.mark.parametrize(
    ("required", "new_version", "refused"),
    [
        ("^1.0.0", "2.0.0", True),  # upgrade past the range
        (">=1.0.0", "0.9.0", True),  # rollback below it
        ("^1.0.0", "1.4.0", False),
        (None, "2.0.0", False),  # a requirement without a range is met by any version
    ],
)
def test_upgrade_and_rollback_check_what_dependents_require(
    repo_root, config_dir, tmp_path, required, new_version, refused
):
    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    entry = "paperless" if required is None else {"name": "paperless", "version": required}
    _install_dependent(repo_root, config_dir, tmp_path, [entry])
    manifest = yaml.safe_load((ADDON_PAPERLESS / "papaia-app.yaml").read_text(encoding="utf-8"))
    manifest["version"] = new_version

    result, exit_code = _gate("paperless", manifest, config_dir, repo_root)

    assert (exit_code == 2) is refused
    if refused:
        assert result.axis == "requires"
        assert "addon 'dependent' requires 'paperless" in result.reason
        assert _gate("paperless", manifest, config_dir, repo_root, force=True)[1] == 0


def _paperless_at(tmp_path: Path, version: str) -> Path:
    path = tmp_path / f"paperless-{version}"
    shutil.copytree(ADDON_PAPERLESS, path)
    manifest_file = path / "papaia-app.yaml"
    manifest = yaml.safe_load(manifest_file.read_text(encoding="utf-8"))
    manifest["version"] = version
    manifest_file.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return path


def _registered_path(config_dir: Path, name: str) -> str:
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text(encoding="utf-8"))
    return next(a["path"] for a in deployed["addons"] if a["name"] == name)


@pytest.mark.parametrize(
    ("required", "new_version", "refused"),
    [
        ("^1.0.0", "2.0.0", True),
        (">=1.0.0", "0.9.0", True),
        ("^1.0.0", "1.4.0", False),
    ],
)
def test_install_path_re_pointing_an_addon_checks_what_dependents_require(
    repo_root, config_dir, tmp_path, capsys, required, new_version, refused
):
    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    _install_dependent(
        repo_root, config_dir, tmp_path, [{"name": "paperless", "version": required}]
    )
    before = _registered_path(config_dir, "paperless")
    new_path = str(_paperless_at(tmp_path, new_version))
    capsys.readouterr()

    exit_code = cmd_addon_install(_install_args(config_dir, repo_root, path=new_path))

    assert (exit_code == 2) is refused
    if refused:
        assert "addon 'dependent' requires 'paperless" in capsys.readouterr().err
        assert _registered_path(config_dir, "paperless") == before
        forced = _install_args(config_dir, repo_root, path=new_path, force=True)
        assert cmd_addon_install(forced) == 0
    assert _registered_path(config_dir, "paperless") != before


def test_a_fresh_install_ignores_ranges_on_an_addon_not_yet_installed(
    repo_root, config_dir, tmp_path
):
    _setup(repo_root, config_dir)
    # The requirement itself is unmet (nothing installed), so only --force gets the
    # dependent in; the later first install of the required addon is not re-pointing.
    dependent = _dependent_addon(tmp_path, [{"name": "paperless", "version": "^1.0.0"}])
    forced = _install_args(
        config_dir, repo_root, name="dependent", path=str(dependent), force=True
    )
    assert cmd_addon_install(forced) == 0

    new_path = str(_paperless_at(tmp_path, "2.0.0"))
    assert cmd_addon_install(_install_args(config_dir, repo_root, path=new_path)) == 0


@pytest.mark.parametrize(
    ("requires", "error"),
    [
        ({"addon_api": 1, "addons": "not-a-list"}, "requires.addons must be a list"),
        ({"addon_api": "abc"}, "requires.addon_api entries must be integers"),
    ],
)
def test_a_malformed_manifest_stays_fatal_when_it_also_breaks_a_dependent(
    repo_root, config_dir, tmp_path, requires, error
):
    _setup(repo_root, config_dir)
    assert cmd_addon_install(_install_args(config_dir, repo_root)) == 0
    _install_dependent(
        repo_root, config_dir, tmp_path, [{"name": "paperless", "version": "^1.0.0"}]
    )
    manifest = yaml.safe_load((ADDON_PAPERLESS / "papaia-app.yaml").read_text(encoding="utf-8"))
    manifest["version"] = "2.0.0"
    manifest["requires"] = requires

    result, exit_code = _gate("paperless", manifest, config_dir, repo_root, force=True)

    # The dependent's unmet range must not hide the malformed field: --force never
    # lets an ERROR through.
    assert exit_code == 2
    assert result.status == "ERROR"
    assert error in result.reason


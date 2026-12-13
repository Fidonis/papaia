"""`addon start` refuses an add-on whose `.env` still holds CHANGE_ME or REPLACE_WITH_.

A non-interactive `addon install` registers an add-on while keys of its `.env` still hold
a placeholder and only warns. Started like that, an add-on restarts in a loop or runs with
the placeholder as its value. `addon start` now checks the `.env` as `up` would read it,
after what the start fills itself (generated secrets, secrets of managed clients, the model
key, the keys the core owns), and refuses with exit 2, naming the keys and where to set
them. `start` runs the same step for every active add-on and leaves such an add-on out
(lib/sh/lifecycle.sh: "could not be prepared"), so the core and the other add-ons start.
"""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path

import yaml

from lib import addons, common, deployment, envtree
from lib.cli_addon import cmd_addon_install, cmd_addon_start

FIXTURES_DIR = Path(__file__).parent / "fixtures"
# A stand-in for the value copied from Keycloak: any text that is not a placeholder.
SECRET = "-".join(("copied", "from", "keycloak"))


def _addon(tmp_path: Path, *, extra_env: str = "", prompts: dict | None = None) -> Path:
    """A copy of the paperless fixture (its client secret is REPLACE_WITH_, its URL and
    issuer CHANGE_ME), with more keys in `.env.example` and prompts in the manifest."""
    addon = tmp_path / "addons" / "paperless"
    shutil.copytree(FIXTURES_DIR / "addon-paperless", addon)
    if extra_env:
        with open(addon / ".env.example", "a", encoding="utf-8") as fh:
            fh.write(extra_env)
    if prompts:
        path = addon / "papaia-app.yaml"
        manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
        manifest.setdefault("env_prompts", {}).update(prompts)
        path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return addon


def _install(repo_root: Path, config_dir: Path, addon: Path) -> Path:
    envtree.init(config_dir, repo_root, env_name="papaia")
    args = argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name="paperless",
        path=str(addon), version=None, force=False,
    )
    assert cmd_addon_install(args) == 0
    return config_dir / "addons" / "paperless" / ".env"


def _start(repo_root: Path, config_dir: Path) -> int:
    return cmd_addon_start(argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name="paperless",
        force=False, no_keycloak=True,
    ))


def _supplied(bundle: Path, **values: str) -> None:
    """What the operator does after the install: the values the install could not set."""
    defaults = {
        "KC_PAPERLESS_CLIENT_SECRET": SECRET,
        "OIDC_ISSUER": "https://auth.example.test/realms/papaia",
        "PAPERLESS_PUBLIC_URL": "https://paperless.example.test",
    }
    left = {k: v for k, v in defaults.items()
            if common.parse_env_file(bundle).get(k, "").startswith(addons.PLACEHOLDER_PREFIXES)}
    left.update(values)
    common.write_env_file(bundle, left)


def _state(config_dir: Path) -> str | None:
    entry = next(a for a in deployment.load(config_dir)["addons"] if a["name"] == "paperless")
    return entry.get("state")


def test_a_client_secret_not_yet_copied_in_keeps_the_addon_down(
    tmp_path, repo_root, config_dir, capsys
):
    addon = _addon(tmp_path)
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle, KC_PAPERLESS_CLIENT_SECRET="REPLACE_WITH_KC_PAPERLESS_CLIENT_SECRET")
    state = _state(config_dir)
    capsys.readouterr()

    assert _start(repo_root, config_dir) == 2

    err = capsys.readouterr().err
    assert "addon 'paperless' is not started" in err
    assert ("  KC_PAPERLESS_CLIENT_SECRET: the secret of its Keycloak client, copied from "
            "Keycloak after the client import") in err
    assert f"Set them in {bundle}" in err
    assert "papaia-ctl addon start paperless" in err
    # Nothing written for `up`: no .env in the checkout, the recorded state unchanged.
    assert not (addon / ".env").exists()
    assert _state(config_dir) == state


def test_a_change_me_value_is_named_as_a_value_to_supply(tmp_path, repo_root, config_dir, capsys):
    addon = _addon(tmp_path, extra_env="EMBEDDING_API_KEY=CHANGE_ME\n")
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle)
    capsys.readouterr()

    assert _start(repo_root, config_dir) == 2

    err = capsys.readouterr().err
    assert "1 key(s)" in err
    assert "  EMBEDDING_API_KEY: a value to supply" in err
    assert "KC_PAPERLESS_CLIENT_SECRET" not in err


def test_a_value_that_only_begins_with_the_placeholder_counts_too(
    tmp_path, repo_root, config_dir, capsys
):
    addon = _addon(tmp_path, extra_env="TOKEN=CHANGE_ME_TO_THE_TOKEN\n")
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle)
    capsys.readouterr()

    assert _start(repo_root, config_dir) == 2
    assert "  TOKEN: a value to supply" in capsys.readouterr().err


def test_with_every_value_set_the_addon_starts(tmp_path, repo_root, config_dir):
    addon = _addon(tmp_path, extra_env="EMBEDDING_API_KEY=CHANGE_ME\n")
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle, EMBEDDING_API_KEY="sk-real")

    assert _start(repo_root, config_dir) == 0

    env = common.parse_env_file(addon / ".env")
    assert env["KC_PAPERLESS_CLIENT_SECRET"] == SECRET
    assert env["EMBEDDING_API_KEY"] == "sk-real"


def test_a_key_the_manifest_declares_optional_does_not_block(tmp_path, repo_root, config_dir):
    addon = _addon(tmp_path, extra_env="EMBEDDING_API_KEY=CHANGE_ME\n",
                   prompts={"EMBEDDING_API_KEY": {"optional": True}})
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle)

    assert _start(repo_root, config_dir) == 0
    assert common.parse_env_file(addon / ".env")["EMBEDDING_API_KEY"] == "CHANGE_ME"


def test_only_a_literal_true_makes_a_key_optional(tmp_path, repo_root, config_dir):
    addon = _addon(tmp_path, extra_env="EMBEDDING_API_KEY=CHANGE_ME\n",
                   prompts={"EMBEDDING_API_KEY": {"optional": "yes"}})
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle)

    assert _start(repo_root, config_dir) == 2


def test_a_key_the_core_owns_is_not_the_operators_to_set(tmp_path, repo_root, config_dir):
    """An earlier core seeded PAPAIA_PKI_DIR as CHANGE_ME; the copy `up` reads carries the
    core's value (lib/addon_core_env.py), so it is no reason to refuse."""
    addon = _addon(tmp_path)
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle, PAPAIA_PKI_DIR="CHANGE_ME")

    assert addons.unset_placeholders(config_dir, "paperless", {}) == []
    assert _start(repo_root, config_dir) == 0


def test_a_managed_client_secret_is_generated_not_refused(tmp_path, repo_root, config_dir):
    addon = _addon(tmp_path)
    (addon / "integration" / "keycloak").mkdir(parents=True, exist_ok=True)
    (addon / "integration" / "keycloak" / "paperless.json").write_text(
        '{"clientId": "paperless"}', encoding="utf-8"
    )
    path = addon / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    manifest.setdefault("integration", {})["keycloak"] = {
        "clients": ["integration/keycloak/paperless.json"],
        "client_secrets": {
            "integration/keycloak/paperless.json": {"secret_env": "KC_PAPERLESS_CLIENT_SECRET"}
        },
    }
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle, KC_PAPERLESS_CLIENT_SECRET="REPLACE_WITH_KC_PAPERLESS_CLIENT_SECRET")

    assert _start(repo_root, config_dir) == 0
    assert not common.parse_env_file(bundle)["KC_PAPERLESS_CLIENT_SECRET"].startswith(
        "REPLACE_WITH_"
    )


def test_the_check_reads_the_env_as_up_reads_it(tmp_path, repo_root, config_dir):
    """A key filled after `up` (here the managed secret, still empty) stands in, so only
    what the operator has to set is listed."""
    addon = _addon(tmp_path)
    bundle = _install(repo_root, config_dir, addon)
    _supplied(bundle, KC_PAPERLESS_CLIENT_SECRET="REPLACE_WITH_X", OTHER="REPLACE_WITH_Y")
    manifest = {"integration": {"keycloak": {
        "clients": ["c.json"], "client_secrets": {"c.json": {"secret_env": "OTHER"}},
    }}}

    assert addons.unset_placeholders(config_dir, "paperless", manifest) == [
        "KC_PAPERLESS_CLIENT_SECRET"
    ]

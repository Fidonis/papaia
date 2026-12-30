"""The key folders of the service accounts an add-on declares (`service_accounts`).

A service of the add-on may mount the folder of such an account
(`security/service-accounts/<id>`), and Docker refuses a bind mount whose source does not
exist. On the first `start` the realm sync, which puts the key in, runs after the first
`up`; so the folder is made before the containers start, empty, as the key store makes it
(lib/service_account_keys.py).
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
from pathlib import Path

import pytest
import yaml

from lib import cli, cli_addon, config_owner, envtree, realm_sync
from lib import service_account_keys as sak
from tests.install_helpers import supply_placeholders
from tests.test_audit_source_certs import _rows

FIXTURES_DIR = Path(__file__).parent / "fixtures"
CHECKOUT = Path(__file__).resolve().parents[2]
ACCOUNT = "svc-flow-notify"
OPERATION = "realm_sync.service_account_folder.write"


def _manifest(*ids: object) -> dict:
    return {"exposes": [{"service_accounts": [{"id": i} for i in ids]}]}


def _ensure(config_dir: Path, manifest: dict, name: str = "papaia-flow") -> int:
    return cli_addon._ensure_service_account_folders(config_dir, name, manifest)


def _folder(config_dir: Path, account: str = ACCOUNT) -> Path:
    return realm_sync.keystore(config_dir).folder(account)


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _folder_rows(config_dir: Path) -> list[dict]:
    if not realm_sync.audit_path(config_dir).exists():
        return []
    return [r for r in _rows(config_dir) if r["operation"] == OPERATION]


@pytest.fixture
def configured(config_dir: Path) -> Path:
    config_dir.mkdir()
    return config_dir


def test_a_declared_account_gets_an_empty_folder_like_the_key_stores(configured, capsys):
    old = os.umask(0o022)
    try:
        assert _ensure(configured, _manifest(ACCOUNT)) == 0
    finally:
        os.umask(old)

    folder = _folder(configured)
    assert folder.is_dir() and not list(folder.iterdir())
    assert (_mode(folder), _mode(folder.parent)) == (0o700, 0o700)
    assert folder.stat().st_uid == os.geteuid()
    # The key store has nothing to complain about and finds no key yet.
    assert realm_sync.keystore(configured).public_jwk(ACCOUNT) is None
    assert f"security/service-accounts/{ACCOUNT}" in capsys.readouterr().out
    [row] = _folder_rows(configured)
    assert row["object_ref"]["id"] == f"security/service-accounts/{ACCOUNT}"
    assert row["result"] == "allowed"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is needed")
def test_the_key_store_puts_its_key_into_the_folder(configured):
    assert _ensure(configured, _manifest(ACCOUNT)) == 0
    keys = realm_sync.keystore(configured)
    keys.generate(ACCOUNT)
    keys.generate("svc-flow-other")  # a folder the key store makes itself
    made, own = _folder(configured), _folder(configured, "svc-flow-other")
    assert (_mode(made), made.stat().st_uid) == (_mode(own), own.stat().st_uid)
    assert keys.public_jwk(ACCOUNT) is not None


def test_an_existing_folder_is_left_alone(configured, capsys):
    folder = _folder(configured)
    folder.mkdir(parents=True)
    folder.chmod(0o750)
    (folder / "private-key.pem").write_text("kept", "utf-8")

    assert _ensure(configured, _manifest(ACCOUNT)) == 0

    assert _mode(folder) == 0o750
    assert (folder / "private-key.pem").read_text("utf-8") == "kept"
    assert capsys.readouterr().out == ""
    assert _folder_rows(configured) == []


def test_a_second_start_makes_and_records_nothing(configured):
    assert _ensure(configured, _manifest(ACCOUNT)) == 0
    assert _ensure(configured, _manifest(ACCOUNT)) == 0
    assert len(_folder_rows(configured)) == 1


def test_whatever_else_stands_at_the_folders_path_is_left_to_the_sync(configured, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    folder = _folder(configured)
    folder.parent.mkdir(parents=True)
    folder.symlink_to(elsewhere)

    assert _ensure(configured, _manifest(ACCOUNT)) == 0

    assert folder.is_symlink() and not list(elsewhere.iterdir())
    assert _folder_rows(configured) == []


@pytest.mark.parametrize("declared", [
    "svc-studio-notify",  # registered, of another module
    "svc-flow-unknown",  # not registered
    "../outside",
    "svc-flow-notify/../../x",
    "flow-control",  # registered, but not a declarable name
    7,
    None,
])
def test_an_account_the_add_on_may_not_declare_gets_no_folder(configured, declared):
    assert _ensure(configured, _manifest(declared)) == 0
    assert not (configured / "security").exists()
    assert _folder_rows(configured) == []


@pytest.mark.parametrize("manifest", [
    {}, {"exposes": None}, {"exposes": [None, "x", {"service_accounts": "svc"}, {}]},
])
def test_without_declared_accounts_nothing_happens(configured, manifest):
    assert _ensure(configured, manifest) == 0
    assert not (configured / "security").exists()


def test_a_folder_that_cannot_be_made_stops_the_start(configured, tmp_path, capsys):
    """The folder of all accounts is a symbolic link: the key store refuses it."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    root = realm_sync.keystore(configured).root
    root.parent.mkdir(parents=True)
    root.symlink_to(elsewhere)

    assert _ensure(configured, _manifest(ACCOUNT)) == 2

    assert f"the key folder of {ACCOUNT}" in capsys.readouterr().err
    assert not list(elsewhere.iterdir())
    assert [r["result"] for r in _folder_rows(configured)] == ["error"]


def test_the_key_store_leaves_what_stands_there(tmp_path):
    keys = sak.KeyStore(tmp_path / "service-accounts")
    assert keys.ensure_folder(ACCOUNT) is True
    assert keys.ensure_folder(ACCOUNT) is False
    with pytest.raises(ValueError):
        keys.ensure_folder("../outside")


@pytest.fixture
def as_root(tmp_path, monkeypatch) -> dict[int, tuple[int, int]]:
    """A root run with simulated owners, by inode: the configuration directory `tmp_path` is
    another account's, and what root hands over is recorded."""
    owners = {os.stat(tmp_path).st_ino: (1000, 1000)}
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(config_owner, "owner_of", lambda st: owners.get(st.st_ino, (0, 0)))
    monkeypatch.setattr(
        os, "fchown", lambda fd, uid, gid: owners.__setitem__(os.fstat(fd).st_ino, (uid, gid))
    )
    return owners


def test_a_root_run_hands_a_new_folder_to_the_owner_of_the_folder_it_is_in(tmp_path, as_root):
    """Whoever holds the keys there runs the realm sync (lib/keycloak_admin_path.py) and has
    to be able to write into the new folder: the account that set the installation up, or
    root after `sudo papaia-ctl setup`, also in a configuration directory of another account."""
    keys = sak.KeyStore(tmp_path / "security" / "service-accounts")

    def owner(path: Path) -> tuple[int, int]:
        return as_root[os.stat(path).st_ino]

    assert keys.ensure_folder(ACCOUNT) is True
    made = [tmp_path / "security", keys.root, keys.folder(ACCOUNT)]
    assert [owner(path) for path in made] == [(1000, 1000)] * 3
    assert [_mode(path) for path in made] == [0o700] * 3

    as_root[os.stat(keys.root).st_ino] = (0, 0)
    assert keys.ensure_folder("svc-flow-other") is True
    assert owner(keys.folder("svc-flow-other")) == (0, 0)


def test_a_root_run_follows_no_link_below_the_configuration(tmp_path, as_root):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "security").symlink_to(elsewhere)

    with pytest.raises(sak.KeyFileError, match="symbolic link"):
        sak.KeyStore(tmp_path / "security" / "service-accounts").ensure_folder(ACCOUNT)

    assert not list(elsewhere.iterdir())


# ── through `addon start`, and the recreate of `addon upgrade` and `rollback` ──


def _module(tmp_path: Path) -> Path:
    """A module add-on `papaia-flow` that declares the account it mounts."""
    addon = tmp_path / "papaia-flow"
    shutil.copytree(FIXTURES_DIR / "addon-paperless", addon)
    manifest_path = addon / "papaia-app.yaml"
    manifest = yaml.safe_load(manifest_path.read_text("utf-8"))
    manifest["name"] = "papaia-flow"
    manifest["requires"] = {"addon_api": [7]}
    manifest["exposes"] = [{
        "id": "flow.runs",
        "kind": "rest",
        "title": {"de": "Flow", "en": "Flow"},
        "description": {"de": "Flow", "en": "Flow"},
        "identity": ["service"],
        "address": {"service": "paperless", "port": 8080, "path": "/"},
        "audience": "flow",
        "operations": [{
            "name": "start_run", "version": 1, "title": {"de": "Start", "en": "Start"},
            "via": "rest", "method": "POST", "path": "/runs", "effect": "read", "retry": "safe",
            "input_schema": {"type": "object"}, "output_schema": {"type": "object"},
            "data_class_max": "internal", "rights_check": "server",
        }],
        "service_accounts": [{
            "id": ACCOUNT,
            "purpose": {"de": "Benachrichtigungen", "en": "Notifications"},
            "owner_sub": "dora",
            "deputy_sub": "anna",
            "roles": [],
            "audiences": ["flow"],
            "effects": ["read"],
            "realm_management_roles": [],
            "credential": "private_key_jwt",
        }],
    }]
    manifest_path.write_text(yaml.safe_dump(manifest), "utf-8")
    return addon


@pytest.fixture
def installed(tmp_path: Path, repo_root: Path, config_dir: Path) -> Path:
    shutil.copy(CHECKOUT / "ADDON_API", repo_root / "ADDON_API")
    envtree.init(config_dir, repo_root, env_name="papaia")
    addon = _module(tmp_path)
    assert cli_addon.cmd_addon_install(argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name="papaia-flow",
        path=str(addon), version=None, force=False,
    )) == 0
    supply_placeholders(config_dir, "papaia-flow")
    return addon


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is needed")
def test_the_first_addon_start_makes_the_folder_before_up(installed, repo_root, config_dir):
    assert not _folder(config_dir).exists()

    assert cli_addon.cmd_addon_start(argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name="papaia-flow",
        force=False, no_keycloak=True,
    )) == 0

    assert _folder(config_dir).is_dir()
    assert len(_folder_rows(config_dir)) == 1


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is needed")
def test_the_recreate_step_makes_the_folders_of_the_registered_version(
    installed, repo_root, config_dir
):
    args = ["--repo-root", str(repo_root), "--config-dir", str(config_dir),
            "addon-account-folders", "--name"]

    assert cli.main([*args, "papaia-flow"]) == 0
    assert _folder(config_dir).is_dir()
    assert cli.main([*args, "not-installed"]) == 2

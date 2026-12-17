"""The private keys of Keycloak's TLS live in keys/, never in certs/ (lib/local_ca.py)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from lib import local_ca

pytestmark = pytest.mark.skipif(os.name == "nt", reason="file modes are not POSIX on Windows")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _legacy(config: Path) -> Path:
    """The layout of a configuration directory written by 1.13 or earlier."""
    certs = config / "certs"
    (certs / "trust").mkdir(parents=True)
    (certs / "local-ca.crt").write_text("ca certificate\n", encoding="ascii")
    (certs / "keycloak.crt").write_text("keycloak certificate\n", encoding="ascii")
    (certs / "trust" / "ca-bundle.pem").write_text("bundle\n", encoding="ascii")
    (certs / "local-ca.key").write_text("old ca key\n", encoding="ascii")
    (certs / "keycloak.key").write_text("old keycloak key\n", encoding="ascii")
    (certs / "local-ca.key").chmod(0o600)
    (certs / "keycloak.key").chmod(0o644)
    return certs


def test_the_keys_of_an_earlier_release_leave_certs(tmp_path):
    certs = _legacy(tmp_path)

    moved = local_ca.secure(tmp_path)

    assert moved == ["local-ca.key", "keycloak.key"]
    assert sorted(p.name for p in certs.iterdir()) == ["keycloak.crt", "local-ca.crt", "trust"]
    assert local_ca.ca_key_path(tmp_path).read_text() == "old ca key\n"
    assert local_ca.keycloak_key_path(tmp_path).read_text() == "old keycloak key\n"
    assert _mode(tmp_path / "keys") == 0o700
    assert _mode(local_ca.ca_key_path(tmp_path)) == 0o600
    assert local_ca.keys_in_certs(tmp_path) == []


def test_a_second_run_changes_nothing(tmp_path):
    _legacy(tmp_path)
    local_ca.secure(tmp_path)
    before = {p.name: (p.read_bytes(), _mode(p)) for p in (tmp_path / "keys").iterdir()}

    assert local_ca.secure(tmp_path) == []
    assert {p.name: (p.read_bytes(), _mode(p)) for p in (tmp_path / "keys").iterdir()} == before


def test_a_key_restored_into_certs_replaces_the_one_in_keys(tmp_path):
    # A restore point of 1.13 brings the keys back into certs/, next to the certificates
    # they belong to; the key a later release left in keys/ may belong to other ones.
    _legacy(tmp_path)
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    (keys / "keycloak.key").write_text("newer key\n", encoding="ascii")

    local_ca.secure(tmp_path)

    assert (keys / "keycloak.key").read_text() == "old keycloak key\n"
    assert not (tmp_path / "certs" / "keycloak.key").exists()


def test_an_empty_folder_docker_made_for_the_missing_key_is_replaced(tmp_path):
    _legacy(tmp_path)
    (tmp_path / "keys" / "keycloak.key").mkdir(parents=True)

    local_ca.secure(tmp_path)

    assert local_ca.keycloak_key_path(tmp_path).read_text() == "old keycloak key\n"


def test_an_external_identity_provider_gets_no_keys_folder(tmp_path):
    (tmp_path / "certs").mkdir()
    assert local_ca.secure(tmp_path) == []
    assert not (tmp_path / "keys").exists()


def test_keycloaks_key_is_private_where_its_container_user_can_read_such_a_file(
    tmp_path, monkeypatch
):
    _legacy(tmp_path)
    monkeypatch.setattr(local_ca.platform, "system", lambda: "Darwin")
    local_ca.secure(tmp_path)
    assert _mode(local_ca.keycloak_key_path(tmp_path)) == 0o600


def test_keycloaks_key_belonging_to_its_container_user_is_private(tmp_path, monkeypatch):
    _legacy(tmp_path)
    monkeypatch.setattr(local_ca.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_ca, "KEYCLOAK_UID", os.getuid())
    if os.geteuid() == 0:
        pytest.skip("a root run hands the key to Keycloak's user instead")
    local_ca.secure(tmp_path)
    assert _mode(local_ca.keycloak_key_path(tmp_path)) == 0o600


def test_keycloaks_key_of_another_account_stays_readable_inside_the_private_folder(
    tmp_path, monkeypatch
):
    # Linux, papaia-ctl as an account other than Keycloak's user and not root: Keycloak
    # could not read a 0600 key. The folder keys/ (0700) keeps it from the host's other
    # accounts, and only Keycloak mounts it.
    if os.geteuid() == 0:
        pytest.skip("a root run hands the key to Keycloak's user instead")
    _legacy(tmp_path)
    monkeypatch.setattr(local_ca.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_ca, "KEYCLOAK_UID", os.getuid() + 1)
    local_ca.secure(tmp_path)
    assert _mode(local_ca.keycloak_key_path(tmp_path)) == 0o644
    assert _mode(tmp_path / "keys") == 0o700


def test_a_root_run_hands_keycloaks_key_to_keycloaks_user(tmp_path, monkeypatch):
    _legacy(tmp_path)
    owners: list[tuple[str, int]] = []
    monkeypatch.setattr(local_ca.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_ca, "_is_root", lambda: True)
    real_stat = Path.stat

    def stat_as_root(self, *args, **kwargs):
        st = real_stat(self, *args, **kwargs)
        if self == tmp_path:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0,
                                   st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
        return st

    monkeypatch.setattr(Path, "stat", stat_as_root)
    monkeypatch.setattr(local_ca.os, "chown",
                        lambda path, uid, gid: owners.append((Path(path).name, uid)))
    local_ca.secure(tmp_path)
    assert ("keycloak.key", local_ca.KEYCLOAK_UID) in owners
    assert _mode(local_ca.keycloak_key_path(tmp_path)) == 0o600


def test_a_root_run_leaves_the_keys_with_the_account_of_the_configuration(
    tmp_path, monkeypatch
):
    # sudo in the configuration directory of another account: keys/ and both keys, also
    # those an earlier run with sudo left to root, go to that account, so that the next run
    # without sudo and papaia-manager can set their modes.
    _legacy(tmp_path)
    owners: list[tuple[str, int, int]] = []
    monkeypatch.setattr(local_ca.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_ca, "_is_root", lambda: True)
    real_stat = Path.stat

    def stat_of_another_account(self, *args, **kwargs):
        st = real_stat(self, *args, **kwargs)
        if self == tmp_path:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 4242, 4343,
                                   st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
        return st

    monkeypatch.setattr(Path, "stat", stat_of_another_account)
    monkeypatch.setattr(local_ca.os, "chown",
                        lambda path, uid, gid: owners.append((Path(path).name, uid, gid)))
    local_ca.secure(tmp_path)
    for name in ("keys", "local-ca.key", "keycloak.key"):
        assert (name, 4242, 4343) in owners
    assert not any(uid == local_ca.KEYCLOAK_UID for _, uid, _ in owners)


def test_a_run_without_sudo_keeps_going_past_a_key_another_account_owns(
    tmp_path, monkeypatch
):
    _legacy(tmp_path)
    local_ca.secure(tmp_path)
    real_chmod = os.chmod

    def chmod_of_a_stranger(path, mode, *args, **kwargs):
        if Path(path).name.endswith(".key"):
            raise PermissionError(1, "Operation not permitted", str(path))
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(local_ca, "_is_root", lambda: False)
    monkeypatch.setattr(local_ca.os, "chmod", chmod_of_a_stranger)
    assert local_ca.secure(tmp_path) == []


def test_a_private_key_in_certs_is_found_by_name_and_by_content(tmp_path):
    certs = tmp_path / "certs"
    (certs / "trust").mkdir(parents=True)
    (certs / "local-ca.crt").write_text("-----BEGIN CERTIFICATE-----\n", encoding="ascii")
    (certs / "extra.key").write_text("anything\n", encoding="ascii")
    (certs / "trust" / "company.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n"
        "-----BEGIN EC PRIVATE KEY-----\nAA\n-----END EC PRIVATE KEY-----\n",
        encoding="ascii",
    )
    assert local_ca.keys_in_certs(tmp_path) == [
        certs / "extra.key", certs / "trust" / "company.pem"
    ]

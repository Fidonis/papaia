"""The private keys of the bundled Keycloak's TLS: where they live and who may read them.

`<config>/certs/` is mounted read-only into many services, of the core and of the add-ons,
so that they trust the local CA, the edge CA and the trust bundle. It holds certificates
only. The two private keys that `papaia-ctl setup` makes for Keycloak's internal HTTPS
listener (tools/lib/sh/certs.sh) live beside it, in a folder of their own:

    <config>/keys/                 0700, read by papaia-ctl
    <config>/keys/local-ca.key     the local CA's key: 0600, mounted into no container
    <config>/keys/keycloak.key     Keycloak's server key: mounted into Keycloak alone, as
                                   a single file

Releases up to 1.13 kept both keys in `certs/`. `secure` moves them on every render
(`setup`, `upgrade`, `start`, a start after the restore of an older restore point) and
sets the modes. A key in `certs/` replaces the one in `keys/`: it was written together with
the certificates next to it, which an older release or a restore point brought back.

Keycloak runs as uid 1000 in its image. Its key is 0600 wherever Keycloak can read a file
of that mode: on Docker Desktop (the file owner is mapped to the container user), when the
key belongs to uid 1000, or when papaia-ctl runs as root in a configuration directory root
owns (the key is then handed to uid 1000). Otherwise it stays 0644; the folder `keys/` (0700)
keeps it from the other accounts of the host, and no container but Keycloak mounts it.
"""

from __future__ import annotations

import contextlib
import errno
import os
import platform
import shutil
from pathlib import Path

from . import common

KEYS_DIR = "keys"
CA_KEY = "local-ca.key"
KEYCLOAK_KEY = "keycloak.key"
# The user Keycloak runs as in quay.io/keycloak/keycloak.
KEYCLOAK_UID = 1000
# The keys that releases up to 1.13 wrote into certs/.
LEGACY_KEYS = (CA_KEY, KEYCLOAK_KEY)


def keys_dir(config_dir: Path) -> Path:
    return config_dir / KEYS_DIR


def ca_key_path(config_dir: Path) -> Path:
    return keys_dir(config_dir) / CA_KEY


def keycloak_key_path(config_dir: Path) -> Path:
    return keys_dir(config_dir) / KEYCLOAK_KEY


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _make_keys_dir(config_dir: Path) -> Path:
    directory = keys_dir(config_dir)
    created = not directory.is_dir()
    common.ensure_dir(directory)
    os.chmod(directory, 0o700)
    if created and _is_root():
        # A root run in the configuration directory of another account (a pairing approved
        # with sudo) hands the folder to that account, as everything else it writes there.
        st = config_dir.stat()
        os.chown(directory, st.st_uid, st.st_gid)
    return directory


def _move(source: Path, target: Path) -> None:
    # Docker makes a missing bind source an empty folder when a container restarts.
    if target.is_dir() and not target.is_symlink():
        target.rmdir()
    try:
        os.replace(source, target)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        shutil.copy2(source, target)
        source.unlink()


def _keycloak_key_mode(config_dir: Path, key: Path) -> int:
    if platform.system() == "Darwin":
        return 0o600
    if _is_root() and config_dir.stat().st_uid == 0:
        os.chown(key, KEYCLOAK_UID, -1)
        return 0o600
    return 0o600 if key.stat().st_uid == KEYCLOAK_UID else 0o644


def _to_config_owner(config_dir: Path, path: Path) -> None:
    # A root run in the configuration directory of another account (a pairing approved
    # with sudo, `sudo papaia-ctl start`) leaves keys/ and its keys with that account, also
    # those an earlier run with sudo left to root: the next run without sudo and
    # papaia-manager set their modes as that account.
    if not _is_root():
        return
    st = config_dir.stat()
    if st.st_uid != 0 and path.stat().st_uid != st.st_uid:
        os.chown(path, st.st_uid, st.st_gid)


def _chmod(path: Path, mode: int) -> None:
    # A file another account owns keeps its mode; `doctor` names a key left in certs/.
    with contextlib.suppress(PermissionError):
        os.chmod(path, mode)


def secure(config_dir: Path) -> list[str]:
    """Moves the keys an older release left in `certs/` to `keys/` and sets the modes of
    `keys/` and of both keys. Returns the names of the keys it moved. Does nothing on a
    configuration directory without either key (external identity provider)."""
    if os.name == "nt":
        return []
    certs = config_dir / "certs"
    moved: list[str] = []
    for name in LEGACY_KEYS:
        legacy = certs / name
        if legacy.is_file() or legacy.is_symlink():
            _move(legacy, _make_keys_dir(config_dir) / name)
            moved.append(name)
    directory = keys_dir(config_dir)
    if not directory.is_dir():
        return moved
    _to_config_owner(config_dir, directory)
    _chmod(directory, 0o700)
    ca_key = ca_key_path(config_dir)
    if ca_key.is_file():
        _to_config_owner(config_dir, ca_key)
        _chmod(ca_key, 0o600)
    keycloak_key = keycloak_key_path(config_dir)
    if keycloak_key.is_file():
        _to_config_owner(config_dir, keycloak_key)
        _chmod(keycloak_key, _keycloak_key_mode(config_dir, keycloak_key))
    return moved


def keys_in_certs(config_dir: Path) -> list[Path]:
    """Files below `certs/` that hold a private key: by name (`*.key`) or by content
    (a PEM `PRIVATE KEY` block). `certs/` is mounted into services; none belongs there."""
    certs = config_dir / "certs"
    if not certs.is_dir():
        return []
    found: list[Path] = []
    for path in sorted(certs.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix == ".key":
            found.append(path)
            continue
        try:
            with open(path, "rb") as handle:
                head = handle.read(1024 * 1024)
        except OSError:
            continue
        if b"PRIVATE KEY-----" in head:
            found.append(path)
    return found

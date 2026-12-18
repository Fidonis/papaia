"""Whether the services can read the files papaia-ctl made for them, before they start.

The certificates of the platform PKI (lib/pki.py) and the client folders of the audit
sources (lib/audit.py) hold keys of mode 0600. A service that runs as a user of its own
reads them only once they are that user's, and only root can hand them over. Without it the
services restart without end, so `start` refuses first and names the command.
"""

from __future__ import annotations

import os
import platform
import stat
from pathlib import Path

from . import audit, common, envtree, pki, topology


def _euid() -> int | None:
    return os.geteuid() if hasattr(os, "geteuid") else None


def _stat(path: Path) -> os.stat_result:
    return os.lstat(path)


def _cannot_read(key: Path, uid: int) -> bool:
    """Whether the key is there and a process of `uid` cannot read it. A folder this
    account cannot look into counts as handed over only when it is `uid`'s."""
    try:
        info = _stat(key)
    except FileNotFoundError:
        return False
    except PermissionError:
        return _stat(key.parent).st_uid != uid
    return info.st_uid != uid and not info.st_mode & stat.S_IROTH


def _owner_is_ignored() -> bool:
    """Docker Desktop on Linux shares files through a VM that does not enforce the owner.
    Inside WSL 2 the distribution's own files keep theirs, also with Docker Desktop."""
    return "microsoft" not in platform.release().lower() and envtree._is_docker_desktop()


def _elsewhere(config_dir: Path, repo_root: Path) -> set[str]:
    """The `module/service` labels and audit sources whose services run on another node than
    this one: their files here are not read by them."""
    if not topology.is_distributed(config_dir):
        return set()
    topo = topology.load_config(config_dir)
    return {
        request.label
        for request in pki.collect(config_dir, repo_root)
        if request.module == "core" and topo.node_of(request.name) != topo.controller
    }


def unreadable(
    config_dir: Path, repo_root: Path, profiles: list[str] | None = None
) -> list[str]:
    """One line per certificate directory and audit client folder that a service of the
    enabled profiles (`profiles`, else the installation's) cannot read. Empty as root,
    outside Linux and where the file sharing does not enforce the owner."""
    euid = _euid()
    if euid in (None, 0) or platform.system() != "Linux":
        return []
    if profiles is None:
        env = common.parse_env_file(config_dir / ".env")
        profiles = sorted(common.cluster_profiles(env))
    found: list[str] = []
    elsewhere = _elsewhere(config_dir, repo_root)
    for request in pki.collect(config_dir, repo_root, set(profiles)):
        uid = request.uid
        if uid is None or uid in (0, euid) or request.label in elsewhere:
            continue
        directory = pki.pki_dir(config_dir) / request.module / request.name
        keys = [
            directory / f"{kind}.key"
            for kind, wanted in (("tls", bool(request.dns)), ("client", request.client))
            if wanted
        ]
        if any(_cannot_read(key, uid) for key in keys):
            found.append(f"certificate {request.label} (service uid {uid}): {directory}")
    for profile, sources in audit.PROFILE_SOURCES.items():
        if profile not in profiles:
            continue
        for source in sources:
            uid = audit.source_reader(config_dir, source)
            if uid is None or uid in (0, euid):
                continue
            folder = audit.audit_dir(config_dir) / "clients" / source
            if _cannot_read(folder / "client.key", uid):
                found.append(f"audit client folder of {source} (service uid {uid}): {folder}")
    if found and _owner_is_ignored():
        return []
    return found

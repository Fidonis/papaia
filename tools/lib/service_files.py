"""Whether the services can read the files papaia-ctl made for them, before they start.

The certificates of the platform PKI (lib/pki.py) and the client folders of the audit
sources (lib/audit.py) hold keys of mode 0600. A service that runs as a user of its own
reads them only once they are that user's, and only root can hand them over. Without it the
services restart without end, so `start` and `addon start` refuse first and name the command.
"""

from __future__ import annotations

import os
import platform
import stat
from collections.abc import Iterable
from pathlib import Path

from . import audit, common, deployment, envtree, pki, topology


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


def unreadable_keys(keys: Iterable[Path], uid: int) -> list[Path]:
    """Those of `keys` that a process of `uid` without capabilities cannot read (uid 0
    included). None outside Linux and where the file sharing does not enforce the owner."""
    if _euid() is None or platform.system() != "Linux":
        return []
    found = [key for key in keys if _cannot_read(key, uid)]
    if found and _owner_is_ignored():
        return []
    return found


def _elsewhere(config_dir: Path, repo_root: Path) -> tuple[set[str], set[str]]:
    """The `module/service` labels and the core profiles whose services run on another node
    than the controller: their files here are not read by them. A node is chosen per
    placement unit of the topology, which a certificate request and a profile belong to."""
    if not topology.is_distributed(config_dir):
        return set(), set()
    topo = topology.load_config(config_dir)

    def away(profile: str) -> bool:
        return topo.node_of(topology.service_of_profile(profile) or profile) != topo.controller

    services = {s.name: s.profiles for s in topology.compose_services(repo_root)}
    addons = {
        str(e.get("name") or ""): e
        for e in deployment.active_addons(deployment.load(config_dir))
    }
    labels = set()
    for request in pki.collect(config_dir, repo_root):
        if request.module in addons:
            if topology.addon_node(topo, addons[request.module]) != topo.controller:
                labels.add(request.label)
        elif any(away(p) for p in services.get(request.name, ())):
            labels.add(request.label)
    return labels, {profile for profile in audit.PROFILE_SOURCES if away(profile)}


def unreadable(
    config_dir: Path,
    repo_root: Path,
    profiles: list[str] | None = None,
    addon: str | None = None,
) -> list[str]:
    """One line per certificate directory and audit client folder that a service of the
    enabled profiles (`profiles`, else the installation's) cannot read; with `addon` only the
    certificate directories of that add-on. Empty as root, outside Linux and where the file
    sharing does not enforce the owner."""
    euid = _euid()
    if euid in (None, 0) or platform.system() != "Linux":
        return []
    if profiles is None:
        env = common.parse_env_file(config_dir / ".env")
        profiles = sorted(common.cluster_profiles(env))
    found: list[str] = []
    elsewhere, away = _elsewhere(config_dir, repo_root)
    for request in pki.collect(config_dir, repo_root, set(profiles)):
        if addon is not None and request.module != addon:
            continue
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
        if addon is not None or profile not in profiles or profile in away:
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

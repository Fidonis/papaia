"""What an add-on on another node than the controller reads of the configuration directory.

An add-on mounts parts of `$PAPAIA_CONFIG_DIR`: its certificates of the platform PKI, its
audit certificate, the platform catalog, the keys of its service accounts. Only the
controller has that directory. For an add-on that runs apart from core services it attaches
to (ADR 0062), or that has certificates (`pki:`), the node's bundle carries what its compose
file mounts, and `node.json` says what the node's shim (lib/node_shell.py) has to prepare
before the containers start:

* folders that have to exist, since Docker would create them for root, and the ones Docker has
  to create, since a service running as root without capabilities writes there;
* files of a service with a numeric user of its own (`pki:` in the manifest), which only
  that user may read. The node's account owns every file of the bundle, so the shim hands
  these over through a container, as the account may not change an owner itself;
* the user the add-on's containers run as where the compose file says `${UID}`: the root
  `.env` names the controller's account, whose files these are not on the node.

A mount outside this list is refused by the placement check (`problem`). A folder that holds
more than the add-on's own is carried as far as the add-on may see it: of `security/`, which
holds the keys of every module, the operator's list of protected hosts and nothing else.
"""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import audit, common, deployment, erasure_journal, pki, topology

MANIFEST_KEY = "addon_files"
# `${PAPAIA_CONFIG_DIR...}/<rel>` and `${PAPAIA_PKI_DIR...}/<rel>` of a compose file.
_SOURCE_RE = re.compile(
    r"^\$\{(PAPAIA_CONFIG_DIR|PAPAIA_PKI_DIR)(?::?[-?+][^}]*)?\}/?([^:]*)(?::.*)?$"
)
_ACCOUNTS = "security/service-accounts"
_CLIENTS = "infra/audit/clients"
_AZP = "security/addon-azp"
# Public certificates next to local-ca.crt that an add-on's overrides name.
_PUBLIC_CERTS = ("edge-trust.crt", "trust/ca-bundle.pem")


@dataclass
class Carry:
    """What one add-on needs on its node, by path below its configuration directory."""

    files: list[str] = field(default_factory=list)
    folders: list[str] = field(default_factory=list)
    # Folders that must belong to root on the node, which only Docker can make there.
    root_folders: list[str] = field(default_factory=list)
    # Service directory -> the numeric user of its private files.
    owners: dict[str, int] = field(default_factory=dict)
    journal: bool = False

    def as_dict(self) -> dict:
        return {
            "folders": sorted(self.folders),
            "root_folders": sorted(self.root_folders),
            "owners": dict(sorted(self.owners.items())),
            "journal": self.journal,
        }


def mounts(addon_path: Path) -> dict[str, bool]:
    """The paths below the configuration directory the add-on's services mount, those of the
    platform PKI under `pki/`; True for one that a service running as root writes to."""
    try:
        doc = yaml.safe_load((addon_path / "docker-compose.yml").read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    services = doc.get("services") if isinstance(doc, dict) else None
    found: dict[str, bool] = {}
    for body in (services.values() if isinstance(services, dict) else ()):
        root = str((body or {}).get("user") or "").partition(":")[0] in ("0", "root")
        for volume in (body or {}).get("volumes") or []:
            source = volume.get("source") if isinstance(volume, dict) else volume
            match = _SOURCE_RE.match(str(source or "").strip())
            if match is None:
                continue
            rel = match.group(2).strip("/")
            if match.group(1) == "PAPAIA_PKI_DIR":
                rel = f"pki/{rel}".rstrip("/")
            read_only = (
                volume.get("read_only") is True if isinstance(volume, dict)
                else volume.rstrip().endswith(":ro")
            )
            found[rel] = found.get(rel, False) or (root and not read_only)
    return found


def declared_accounts(manifest: dict) -> set[str]:
    return {
        str(account.get("id"))
        for entry in manifest.get("exposes") or () if isinstance(entry, dict)
        for account in entry.get("service_accounts") or () if isinstance(account, dict)
    }


def _audiences(manifest: dict) -> set[str]:
    return {
        str(entry["audience"]) for entry in manifest.get("exposes") or ()
        if isinstance(entry, dict) and entry.get("audience")
    }


def _allowed(name: str, manifest: dict, rel: str) -> bool:
    """Whether the bundle may carry the mounted path `rel` to the add-on's node."""
    if ".." in Path(rel).parts:
        return False
    if rel in ("certs", "platform", "state", "security", "security/erasure-hmac",
               "security/protected-hosts.yaml", "pki/ca-bundle.crt"):
        return True
    parent, _, last = rel.rpartition("/")
    if parent == _ACCOUNTS:
        return last in declared_accounts(manifest)
    if parent == _AZP:
        return last in _audiences(manifest)
    if parent == _CLIENTS:
        # Its own certificate: of the module, or of an audience it serves. Never a core one.
        return (last == name or last in _audiences(manifest)) and (
            last in audit.ADDON_SOURCES or audit.former_addon_source(last)
        )
    return rel == f"addons/{name}" or rel.startswith((f"addons/{name}/", f"pki/{name}/"))


def problem(name: str, manifest: dict, addon_path: Path) -> str | None:
    """Why the add-on cannot run on another node than the controller, or None."""
    outside = [rel or "." for rel in mounts(addon_path) if not _allowed(name, manifest, rel)]
    if not outside:
        return None
    return (
        f"it mounts {', '.join(outside)} of the configuration directory, which only the"
        " controller has"
    )


def _copy(source: Path, staging: Path, rel: str) -> None:
    if source.is_dir():
        shutil.copytree(source, staging / rel, dirs_exist_ok=True)
    elif source.is_file():
        (staging / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, staging / rel)


def _own_files(manifest: dict) -> set[str]:
    """What the add-on writes itself below `addons/<name>/`: it stays on its node."""
    declared = manifest.get("client_keys")
    return {
        str(entry.get("jwks_file")) for entry in (declared if isinstance(declared, list) else ())
        if isinstance(entry, dict)
    }


def _operator_files(source: Path, target: Path, own: set[str]) -> None:
    """The files the operator put beside the add-on's `.env` (a policy, a certificate)."""
    for path in sorted(source.rglob("*")) if source.is_dir() else ():
        rel = path.relative_to(source).as_posix()
        if path.is_file() and not path.is_symlink() and rel not in own \
                and not path.name.startswith(".env"):
            _copy(path, target, rel)


def ship(
    config_dir: Path, staging: Path, name: str, manifest: dict, addon_path: Path
) -> Carry:
    """Put what the add-on mounts into the bundle of its node."""
    carry = Carry()
    for rel, root_writes in mounts(addon_path).items():
        if not _allowed(name, manifest, rel):
            continue  # refused before the add-on got this far
        if root_writes and rel.startswith(f"addons/{name}/"):
            carry.root_folders.append(rel)
            continue
        source = config_dir / rel
        if rel == "certs":
            for cert in _PUBLIC_CERTS:
                _copy(source / cert, staging, f"certs/{cert}")
            continue
        if rel == "security":
            _copy(source / "protected-hosts.yaml", staging, "security/protected-hosts.yaml")
            carry.folders.append(rel)
            continue
        if rel == "state":
            _copy(source / "halt.json", staging, "state/halt.json")
            carry.folders.append(rel)
            continue
        if rel.startswith(f"addons/{name}"):
            if rel.endswith("/.env"):
                continue  # in the bundle already
            carry.folders.append(rel)
            if rel == f"addons/{name}":
                _operator_files(source, staging / rel, _own_files(manifest))
            continue
        if rel.startswith(f"{_ACCOUNTS}/"):
            # The key travels alone (topology._ship_account_keys), never one of a rotation.
            carry.folders.append(rel)
            continue
        if source.is_dir() or not source.exists():
            carry.folders.append(rel)
        _copy(source, staging, rel)
    for request in pki.parse_request(
        manifest.get("pki"), name, f"{name}/papaia-app.yaml", addon=True
    ):
        rel = f"pki/{name}/{request.name}"
        if request.uid is not None and (staging / rel).is_dir():
            carry.owners[rel] = request.uid
    return carry


def move_journal(
    config_dir: Path, staging: Path, name: str, node_backup: str
) -> bool:
    """Point the override of the add-on's erasure journal at the node's backup directory. The
    journal stays on the add-on's node, as the one of Keycloak's node does (docs/lifecycle.md).
    False when the add-on has none."""
    source = erasure_journal.override_path(config_dir, name)
    target = staging / deployment.ADDON_OVERRIDES / source.name
    if not target.is_file():
        return False
    folder = Path(node_backup) / erasure_journal.JOURNAL_FOLDER
    services = list(yaml.safe_load(target.read_text(encoding="utf-8"))["services"])
    common.atomic_write(target, common.generated_override_text(
        erasure_journal.module_override(folder, name, services)))
    return True


def needed(
    topo: topology.Topology, repo_root: Path, manifest: dict, node: str, active: list[str]
) -> bool:
    """Whether the add-on runs on another node than the controller and apart from a core
    service it attaches to, or has certificates of the platform PKI there. Any other add-on
    beside its services gets the bundle it always got."""
    if node == topo.controller:
        return False
    return bool(manifest.get("pki")) or any(
        service in active and node not in topo.nodes_of(service)
        for service in topology._served(topology.attached_services(repo_root, manifest), active)
    )

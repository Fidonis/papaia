"""The signed revocation list for the servers of add-ons (ADR 0043).

`papaia-lifecycle` writes the list, its signature and the public key a second time into
the volume `${PAPAIA_PROJECT:-papaia}-revocations`, which holds nothing else
(docs/lifecycle.md, "The revocation list"). An add-on names the services that run the
kit's check chain under `revocations:`. While the profile `lifecycle` is on, the core
mounts that volume read-only into them
(`overrides/addons/docker-compose.<name>-revocations.override.yml`) and sets
`PAPAIA_REVOCATIONS_DIR` to the folder; with the profile off no list exists and the
override is removed. Each write and removal of an override is one `papaia.audit/1` row.

Only the core mounts the two volumes of the list: an add-on compose file that names one
of them is refused by the compatibility gate (lib/compat.py). The gate reads the file as
written; a mount that only appears when Compose resolves a variable, `extends` or `include`
passes it. `doctor lifecycle` therefore also reads the mounts of the running containers
(`inspect_mounts`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import common

MANIFEST_KEY = "revocations"
# The compose key and, behind the project name, the name of the volume of the add-ons.
VOLUME = "papaia-revocations"
# The volume the core modules read; it also holds the start gate's lease.
CORE_VOLUME = "papaia-security-state"
LIFECYCLE_PROFILE = "lifecycle"
# The folder the core modules find the list in, the same in an add-on service.
CONTAINER_DIR = "/var/lib/papaia-security-state"
DIR_VARIABLE = "PAPAIA_REVOCATIONS_DIR"
OVERRIDE_TAG = "revocations"
MAX_SERVICES = 8
WRITER = "papaia-ctl/revocations"

# The services that write the volumes: the service and the one-shot that makes its folders.
WRITER_SERVICES = ("papaia-lifecycle", "papaia-lifecycle-init")
# What `doctor` reports; the same words as lib/doctor.py.
FAIL = "fail"
WARN = "warn"

_SERVICE_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}\Z")
# The volume of the add-ons under any project name, and no volume that only ends like it.
_PROJECT_COPY_RE = re.compile(
    r"\A\$(?:\{PAPAIA_PROJECT(?:[:?-][^}]*)?\}|PAPAIA_PROJECT)-revocations\Z"
)
_DEFAULT_REF_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::?-([^}]*))?\}")


class RevocationsError(Exception):
    """A declaration the core cannot act on, or an override it cannot record."""


def declared_services(manifest: dict) -> list[str]:
    """The services `revocations:` names; none without the key."""
    declared = manifest.get(MANIFEST_KEY)
    if declared is None:
        return []
    if (
        not isinstance(declared, list)
        or not 0 < len(declared) <= MAX_SERVICES
        or not all(isinstance(s, str) and _SERVICE_RE.match(s) for s in declared)
        or len(set(declared)) != len(declared)
    ):
        raise RevocationsError(
            f"{MANIFEST_KEY}: a list of 1 to {MAX_SERVICES} different service names of the"
            " add-on's compose file"
        )
    return list(declared)


def person_entries(manifest: dict) -> list[str]:
    """The ids of the entries of `exposes:` that accept persons and are a tool server (`mcp`)
    or an interface (`rest`) of the add-on: the servers that check a person's token."""
    section = manifest.get("exposes")
    found = []
    for entry in section if isinstance(section, list) else []:
        if (
            isinstance(entry, dict)
            and entry.get("kind") in ("mcp", "rest")
            and isinstance(entry.get("identity"), list)
            and "person" in entry["identity"]
            and isinstance(entry.get("id"), str)
        ):
            found.append(entry["id"])
    return found


def _compose(addon_path: Path) -> dict:
    try:
        document = yaml.safe_load((Path(addon_path) / "docker-compose.yml").read_text("utf-8"))
    except (OSError, yaml.YAMLError):
        return {}  # a missing or broken file is reported where it is started
    return document if isinstance(document, dict) else {}


def _services(addon_path: Path) -> set[str]:
    services = _compose(addon_path).get("services")
    return {str(s) for s in services} if isinstance(services, dict) else set()


def unknown_services(manifest: dict, addon_path: Path) -> list[str]:
    """Declared services the add-on's compose file does not have."""
    present = _services(addon_path)
    return [s for s in declared_services(manifest) if s not in present]


def _core_volume(name: str) -> bool:
    """Whether `name`, as a compose file writes it, is one of the two volumes of the list
    under whatever project name."""
    if _PROJECT_COPY_RE.match(name):
        return True
    plain = _DEFAULT_REF_RE.sub(lambda match: match.group(1) or "", name)
    return plain in (VOLUME, CORE_VOLUME) or plain.endswith(f"_{CORE_VOLUME}")


def compose_problems(addon_path: Path) -> list[str]:
    """Volumes of the add-on's compose file that are one of the core's volumes of the list:
    an external volume or one with a `name` of its own, a bind of its `device`, or a mount
    of its folder on the host. The key `VOLUME` is the core's too, as a volume or as the
    source of a mount: the override defines it in the add-on's project, so every other
    mount of that key would reach the list, read-write."""
    document = _compose(addon_path)
    problems: list[str] = []
    volumes = document.get("volumes")
    for key, body in (volumes.items() if isinstance(volumes, dict) else ()):
        if key == VOLUME:
            problems.append(f"volume '{key}' is the key of the core's own mount")
            continue
        body = body if isinstance(body, dict) else {}
        options = body.get("driver_opts")
        device = options.get("device") if isinstance(options, dict) else None
        # A volume without `external` and `name` is the add-on's own, under its project.
        external = body.get("external")
        name = body.get("name") or (str(key) if external else None)
        if isinstance(external, dict):
            name = external.get("name") or name
        if isinstance(name, str) and _core_volume(name):
            problems.append(f"volume '{key}' is {name}")
        elif isinstance(device, str) and CORE_VOLUME in device:
            problems.append(f"volume '{key}' binds {device}")
    services = document.get("services")
    for service, body in (services.items() if isinstance(services, dict) else ()):
        mounts = body.get("volumes") if isinstance(body, dict) else None
        for mount in mounts if isinstance(mounts, list) else ():
            source = mount.get("source") if isinstance(mount, dict) else mount
            if isinstance(source, str):
                source = _DEFAULT_REF_RE.sub(lambda match: match.group(1) or "", source)
            host = source.split(":")[0] if isinstance(source, str) else ""
            if host == VOLUME:
                problems.append(f"service '{service}' mounts {source}")
            # A host path into the folder of one of the two volumes.
            elif host.startswith("/") and (CORE_VOLUME in host or "-revocations/_data" in host):
                problems.append(f"service '{service}' mounts {source}")
    return problems


def volume_name(env: dict[str, str]) -> str:
    return f"{env.get('PAPAIA_PROJECT') or 'papaia'}-revocations"


def state_volume_name(env: dict[str, str]) -> str:
    """The volume the core modules read, as Compose names it in the project of the core."""
    return f"{env.get('COMPOSE_PROJECT_NAME') or 'papaia'}_{CORE_VOLUME}"


@dataclass(frozen=True)
class MountFinding:
    status: str  # FAIL | WARN
    text: str


_DOCKER_VOLUME_PATH_RE = re.compile(r"/volumes/([^/]+)/_data(?:/|\Z)")


def mounted_volume(mount: object) -> str | None:
    """The Docker volume a mount of `docker inspect` (`.Mounts`) stands for: a volume by its
    name, a bind of the folder Docker keeps a volume in by the name in that path."""
    if not isinstance(mount, dict):
        return None
    if mount.get("Type") == "volume":
        name = mount.get("Name")
    elif mount.get("Type") == "bind":
        source = mount.get("Source")
        found = _DOCKER_VOLUME_PATH_RE.search(source) if isinstance(source, str) else None
        name = found.group(1) if found else None
    else:
        return None
    return name if isinstance(name, str) else None


def inspect_mounts(
    container: str,
    mounts: list,
    env: dict[str, str],
    *,
    service: str,
    addon: str | None = None,
    declared: bool = False,
) -> list[MountFinding]:
    """What the mounts of one container say about the two volumes of the list.

    `fail`: any container but `papaia-lifecycle` and its init that can write one of them.
    `warn`: a container that reads a volume it has no claim to (a core service the add-on
    volume, an add-on service the volume of the core modules or the add-on volume without
    naming the service under `revocations:`), and a declared service that runs without the
    list (the container is older than the override: `addon start` makes it again).

    `service` is the compose service, `addon` the name of the add-on the container belongs
    to (None for the core), `declared` whether that add-on names the service under
    `revocations:`."""
    # By name, and only in the core: an add-on service that is called like the writer is not it.
    if addon is None and service in WRITER_SERVICES:
        return []
    for_addons, for_core = volume_name(env), state_volume_name(env)
    found: list[MountFinding] = []
    has_list = False
    for mount in mounts if isinstance(mounts, list) else []:
        volume = mounted_volume(mount)
        if volume not in (for_addons, for_core):
            continue
        target = mount.get("Destination")
        where = f" at {target}" if isinstance(target, str) else ""
        if mount.get("RW") is not False:
            found.append(MountFinding(
                FAIL, f"{container} can write the volume {volume}{where}; only "
                f"papaia-lifecycle may"))
        elif volume == for_addons and addon is not None and declared:
            has_list = has_list or target == CONTAINER_DIR
        elif volume == for_addons and addon is not None:
            found.append(MountFinding(
                WARN, f"{container} ({addon}) reads the volume {volume}{where} without "
                f"naming its service under `revocations:`"))
        elif volume == for_addons:
            found.append(MountFinding(
                WARN, f"{container} reads the volume {volume}{where}, which is for the "
                f"servers of add-ons"))
        elif addon is not None:
            found.append(MountFinding(
                WARN, f"{container} ({addon}) reads the volume {volume}{where}, which holds "
                f"the state of the core modules and the start gate's lease"))
    if addon is not None and declared and not has_list and not any(
            f.status == FAIL for f in found):
        found.append(MountFinding(
            WARN, f"{container} ({addon}) is declared under `revocations:` but runs without "
            f"the list; 'papaia-ctl addon start {addon}' makes it again"))
    return found


def _lifecycle_on(env: dict[str, str]) -> bool:
    profiles = {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",")}
    return LIFECYCLE_PROFILE in profiles


def override_path(config_dir: Path, name: str) -> Path:
    return (
        Path(config_dir) / "overrides" / "addons"
        / f"docker-compose.{name}-{OVERRIDE_TAG}.override.yml"
    )


def module_override(volume: str, services: list[str]) -> dict:
    """The compose override that hands `services` the list, read-only."""
    mount = {
        "type": "volume",
        "source": VOLUME,
        "target": CONTAINER_DIR,
        "read_only": True,
        "volume": {"nocopy": True},
    }
    return {
        "services": {
            s: {"environment": {DIR_VARIABLE: CONTAINER_DIR}, "volumes": [dict(mount)]}
            for s in services
        },
        "volumes": {VOLUME: {"external": True, "name": volume}},
    }


def _active_services(addon: dict, name: str, repo_root: Path) -> list[str]:
    from . import deployment  # deployment imports compat, which imports this module

    if not addon.get("active") or not addon.get("path"):
        return []
    path = deployment.resolve_addon_path(addon, repo_root)
    manifest, _ = deployment.load_addon_manifest(path)
    if not manifest:
        return []
    try:
        declared = declared_services(manifest)
    except RevocationsError as exc:
        raise RevocationsError(f"add-on '{name}': {exc}") from None
    present = _services(path)
    return [s for s in declared if s in present]


def _orphans(config_dir: Path, names: set[str]) -> list[Path]:
    """The overrides written here for add-ons that are no longer in the deployment (an
    uninstall drops the entry before the render). Only files with the marker line: an
    operator's own file may carry the same suffix."""
    folder = override_path(config_dir, "x").parent
    return [
        path
        for path in sorted(folder.glob(f"docker-compose.*-{OVERRIDE_TAG}.override.yml"))
        if path.name[len("docker-compose."):-len(f"-{OVERRIDE_TAG}.override.yml")] not in names
        and common.is_generated_override(path.read_text(encoding="utf-8"))
    ]


def generate_overrides(config_dir: Path, repo_root: Path) -> list[Path]:
    """Write the override of every active add-on that declares `revocations:`; remove the
    one of every other add-on, and of all while the profile `lifecycle` is off. Returns the
    overrides that exist afterwards."""
    from . import deployment  # deployment imports compat, which imports this module

    config_dir = Path(config_dir)
    env = common.parse_env_file(config_dir / ".env")
    deployed = deployment.load(config_dir) or {}
    on = _lifecycle_on(env)
    kept: list[Path] = []
    # (file, its new text or None to remove it)
    pending: list[tuple[Path, str | None]] = []
    names: set[str] = set()
    for addon in deployed.get("addons") or []:
        name = addon.get("name") if isinstance(addon, dict) else None
        if not isinstance(name, str) or not name or "/" in name:
            continue
        names.add(name)
        out = override_path(config_dir, name)
        services = _active_services(addon, name, repo_root) if on else []
        text = None
        if services:
            override = module_override(volume_name(env), services)
            text = common.generated_override_text(override)
            kept.append(out)
        current = out.read_text(encoding="utf-8") if out.is_file() else None
        if text != current:
            pending.append((out, text))
    pending += [(out, None) for out in _orphans(config_dir, names)]
    if not pending:
        return kept
    from . import realm_sync as rs  # the audit log; needs the runtime environment

    try:
        with rs.AuditLog(
            rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER
        ) as audit:
            for out, text in pending:
                ref = out.relative_to(config_dir).as_posix()
                if text is None:
                    out.unlink()
                    change = rs.Change("file", ref, "revocation list mount removed",
                                       "override.delete", effect="delete")
                else:
                    out.parent.mkdir(parents=True, exist_ok=True)
                    common.atomic_write(out, text)
                    change = rs.Change("file", ref, "revocation list mount written",
                                       "override.write")
                audit.write(change, "allowed", host=True)
    except rs.RealmSyncError as exc:
        raise RevocationsError(str(exc)) from None
    return kept

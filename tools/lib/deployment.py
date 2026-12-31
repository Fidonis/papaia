"""Single owner of $PAPAIA_CONFIG_DIR/deployment.yaml.

Every production read or write of the deployment manifest goes through this
module. Before it existed the file was parsed independently in cli.py,
gen_override.py, render_core.py and inline python in the bash dispatcher --
four parsers with subtly different fallback behaviour is exactly the drift
risk this module removes.

Also owns the two lookups that hang off deployment entries: resolving an
addon's checkout path and loading its papaia-app.yaml manifest.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from . import common, compat


def load(config_dir: Path) -> dict:
    """Parse deployment.yaml, or {} when the config dir has none yet."""
    deployment_path = config_dir / "deployment.yaml"
    if not deployment_path.is_file():
        return {}
    return yaml.safe_load(deployment_path.read_text(encoding="utf-8")) or {}


def save(config_dir: Path, deployment: dict) -> None:
    common.atomic_write(
        config_dir / "deployment.yaml",
        yaml.safe_dump(deployment, sort_keys=False, default_flow_style=False),
    )


def active_addons(deployment: dict) -> list[dict]:
    """The deployment entries of all addons currently marked active."""
    return [a for a in (deployment.get("addons") or []) if a.get("active")]


def resolve_addon_path(addon: dict, repo_root: Path) -> Path:
    p = Path(addon["path"])
    if not p.is_absolute():
        p = repo_root / p
    return p.resolve()


# The Compose project of an add-on, recorded in its deployment entry by `addon install`.
PROJECT_KEY = "project"
# Docker Compose's rule for a project name.
_PROJECT_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,62}\Z")


def addon_project(addon: dict, repo_root: Path) -> str:
    """The Compose project of an installed add-on: its containers, networks and volumes
    carry this name. `addon install` records it in the entry (`project`): the add-on's own
    name, or that name behind the core's project (`new_addon_project`). An entry without it
    was installed by an earlier core, which used the name of the add-on's directory; that
    name stays its project, so its volumes stay where they are.
    Several module bundles share one directory name (`deploy/papaia-addon`), which is why a
    new add-on no longer gets it."""
    recorded = addon.get(PROJECT_KEY)
    if isinstance(recorded, str) and _PROJECT_RE.match(recorded):
        return recorded
    return resolve_addon_path(addon, repo_root).name


# In the settings of an add-on (`addons/<name>/`), which outlive `addon uninstall` with its
# volumes: the project those volumes belong to.
PROJECT_RECORD = "compose-project"
_DEFAULT_CORE_PROJECT = "papaia"


def _core_project(config_dir: Path) -> str:
    env = common.parse_env_file(config_dir / ".env")
    return env.get("COMPOSE_PROJECT_NAME") or _DEFAULT_CORE_PROJECT


def scoped_project(config_dir: Path, name: str) -> str:
    """The Compose project of add-on `name` that no other installation on the host has."""
    return f"{_core_project(config_dir)}-{name}"


def has_settings(config_dir: Path, name: str) -> bool:
    """Whether `config_dir` holds settings of the add-on, installed or kept from before."""
    folder = config_dir / "addons" / name
    return (folder / ".env").is_file() or (folder / PROJECT_RECORD).is_file()


def recorded_project(config_dir: Path, name: str) -> str | None:
    """The project kept with the settings of the add-on, or None."""
    record = config_dir / "addons" / name / PROJECT_RECORD
    if not record.is_file():
        return None
    recorded = record.read_text(encoding="utf-8").strip()
    return recorded if is_project_name(recorded) else None


def new_addon_project(config_dir: Path, name: str) -> str:
    """The Compose project `addon install` records for an add-on that is not registered: its
    name, and in an environment of its own (`setup --env`) its name behind the core's
    project, so two installations on one host do not share it. An add-on whose settings were
    kept by `addon uninstall` gets the project it had, because its volumes were kept too:
    the recorded one, or its name, the only one before core 1.16.2."""
    recorded = recorded_project(config_dir, name)
    if recorded is not None:
        return recorded
    if _core_project(config_dir) == _DEFAULT_CORE_PROJECT or has_settings(config_dir, name):
        return name
    return scoped_project(config_dir, name)


def record_project(config_dir: Path, name: str, project: str) -> None:
    """Keep `project` with the settings of the add-on."""
    folder = config_dir / "addons" / name
    common.ensure_owned_dir(folder)
    common.atomic_write(folder / PROJECT_RECORD, f"{project}\n")


def is_project_name(value: object) -> bool:
    return isinstance(value, str) and bool(_PROJECT_RE.match(value))


def addon_project_of(config_dir: Path, repo_root: Path, name: str) -> str | None:
    """The Compose project of the registered add-on `name`, or None."""
    for entry in load(config_dir).get("addons") or []:
        if entry.get("name") == name and entry.get("path"):
            return addon_project(entry, repo_root)
    return None


ADDON_OVERRIDES = Path("overrides") / "addons"


def addon_override_files(config_dir: Path, name: str, deployed: dict | None = None) -> list[Path]:
    """The overrides/addons/ compose files of one add-on, the files `addon start` hands
    docker compose after its own docker-compose.yml.

    Files there are named docker-compose.<segment>.override.yml, where <segment> is the
    add-on name, optionally followed by a "-<suffix>" tag (the generated "-ssl-cert", or
    an operator's own e.g. "-ports"). Add-on names contain hyphens themselves, so a bare
    "<name>-*" glob cannot tell add-on "qdrant" apart from "qdrant-ingest". Each file is
    attributed to the longest registered add-on name that equals <segment> or is a
    prefix of it before a "-"; only the files owned by `name` are returned."""
    folder = config_dir / ADDON_OVERRIDES
    if not folder.is_dir():
        return []
    if deployed is None:
        deployed = load(config_dir) or {}
    names = {a.get("name") for a in (deployed.get("addons") or []) if a.get("name")}
    # The add-on being started is registered by then, but tolerate a caller that races
    # an install.
    names.add(name)
    prefix, suffix = "docker-compose.", ".override.yml"
    owned = []
    for path in sorted(folder.glob(f"{prefix}*{suffix}")):
        segment = path.name[len(prefix) : -len(suffix)]
        owner = max(
            (n for n in names if segment == n or segment.startswith(f"{n}-")),
            key=len,
            default=None,
        )
        if owner == name:
            owned.append(path)
    return owned


def load_addon_manifest(addon_path: Path) -> tuple[dict | None, str | None]:
    """Load an addon's papaia-app.yaml. Returns (manifest, None) on success,
    (None, reason) when the file is missing or not valid YAML."""
    manifest_path = addon_path / "papaia-app.yaml"
    if not manifest_path.is_file():
        return None, f"{manifest_path} not found."
    try:
        return yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}, None
    except yaml.YAMLError as exc:
        return None, f"{manifest_path} is not valid YAML: {exc}"


def seed(deployment_path: Path, repo_root: Path, env_name: str) -> None:
    """Seed a fresh deployment.yaml from tools/deployment.template.yaml."""
    # Local import: envtree-side code calls seed() during init, so a
    # top-level import here would be circular.
    from . import envtree

    template_path = repo_root / "tools" / "deployment.template.yaml"
    manifest = yaml.safe_load(template_path.read_text(encoding="utf-8"))
    manifest["customer"] = env_name
    manifest["platform_version"] = envtree.resolve_platform_version(repo_root)
    common.atomic_write(
        deployment_path,
        yaml.safe_dump(manifest, sort_keys=False, default_flow_style=False),
    )


def stamp_platform_version(config_dir: Path, repo_root: Path) -> None:
    """Record the checkout's release as the version the configuration is at.

    `upgrade` reads this field as the installed version, so it is written only once the
    configuration of that release was rendered: a render that fails leaves the previous
    version, and the retry of the upgrade still sees a release to move to."""
    # Local import: see seed().
    from . import envtree

    deployment_path = config_dir / "deployment.yaml"
    if not deployment_path.is_file():
        return
    manifest = yaml.safe_load(deployment_path.read_text(encoding="utf-8")) or {}
    version = envtree.resolve_platform_version(repo_root)
    if manifest.get("platform_version") == version:
        return
    manifest["platform_version"] = version
    common.atomic_write(
        deployment_path, yaml.safe_dump(manifest, sort_keys=False, default_flow_style=False)
    )


def sync_manifest(config_dir: Path, tree, repo_root: Path, *, stamp_version: bool = True) -> None:
    """Mirror the resolved core state (profiles, platform version, served
    addon-api generation) into deployment.yaml after a setup run. `tree` is
    the resolved env tree (see envtree.EnvTree). With `stamp_version=False` the
    platform version is left as it is (see stamp_platform_version)."""
    # Local import: see seed().
    from . import envtree

    deployment_path = config_dir / "deployment.yaml"
    if not deployment_path.is_file():
        return
    manifest = yaml.safe_load(deployment_path.read_text(encoding="utf-8")) or {}
    root = tree.get("", {})
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    manifest.setdefault("core", {})["profiles"] = profiles
    if stamp_version:
        manifest["platform_version"] = envtree.resolve_platform_version(repo_root)
    # Display only -- the compatibility gate always reads the live ADDON_API
    # file of the core it evaluates, never this stamped copy.
    window = compat.resolve_addon_api_window(repo_root)
    if window is not None:
        manifest["core"]["addon_api"] = window[1]
    common.atomic_write(
        deployment_path, yaml.safe_dump(manifest, sort_keys=False, default_flow_style=False)
    )

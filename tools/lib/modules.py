"""The modules (the chat, the model gateways, LocalAI, web search, RAG, the mail relay, voice,
the knowledge map, the sandbox, Mein Bereich, the connection registry): what each owns.

Switching a module off removes its containers and keeps everything else (`stop --clean-up`,
then `setup --no-<module>`). Two things can follow, and they are separate on purpose:

* **Delete the module's data**: its named Docker volumes. `stop --clean-up --volumes
  --profiles=<profile>` removes the anonymous volumes of its containers with them, and
  `purge_data` removes the named ones by name, from the compose files' own table of who mounts
  what (`backup.resolve_core_volume_owners`), so a volume of a module that is already off is
  found as well.
* **Delete the module's settings**: `reset_config` puts the module's `.env` files back to what
  the release ships, removes the files it keeps outside them (the mail password, the RAG
  catalog, the rendered knowledge map) and regenerates its secrets where that is safe.

A module can also have **operator files**: what the operator wrote by hand for it, such as the
knowledge map's declarations, overrides, governance records and gold set. They are neither
settings nor data, and neither of the two deletes them: `purge_operator_files` does, on its own
explicit request only. The rendered knowledge map goes with them, since it carries their
content.

A module's settings and its data can be bound to each other. The RAG system encrypts the
ingester's stored credentials with `QI_CONNECTIONS_SECRET` and keeps the grants of its
collections in the Qdrant volume; settings reset with the data kept would leave data nobody can
read. The connection registry is bound the same way: its two database logins carry the
generated passwords, and its credentials open only with the keys in its own volume.
`ModuleSpec.settings_need_data` marks such a module, and `purge` refuses its settings
without its data. Mein Bereich is not bound: the settings reset keeps the generated password
its database was created with (the module regenerates no secret), and nothing else in its
settings decides how the stored preferences are read.

A module can also have **questions**: the ones `setup` asks when the module is switched on
(the public URL of LocalAI, of Qdrant). `info` lists them with the value that would be
stored and whether the question is still open, so a caller that switches the module on (the
manager's Modules tab) can ask them in a dialog and hand the answers to `setup`. A question is
open when the stored value is empty, a placeholder or what the release ships (`setup` does not
keep such a value either); the settings reset puts the values back to that state.

A native LocalAI (`LOCALAI_RUNTIME=native`, ADR 0012) keeps its data in directories on the Mac
instead of volumes: `<home>/models` and `<home>/backends`. `info` lists them under `directories`
and `purge_data` deletes them; this works from the manager's container too, which mounts the
workspace at the same path.

Nothing here touches another module, the stack's always-on services, Keycloak or the
Nginx Proxy Manager. The documents folder of the RAG system holds the operator's own files and is
never deleted.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import (
    backup,
    common,
    direct_ports,
    envtree,
    gateway_address,
    knowledge_map,
    localai_native,
    me_profile,
    memory_profile,
    model_usage,
    resolve,
    secrets,
)


class ModuleError(Exception):
    """A request the module operations refuse or cannot finish. The message says why."""


@dataclass(frozen=True)
class Question:
    """A question `setup` asks when a module is switched on: the public URL of a service."""

    key: str  # the key of the root `.env` that holds the answer
    option: str  # the `setup` option that sets it
    label: str  # the question, as `setup` words it
    derive: Callable[[str, str], str]  # (app host, port) -> the default
    port_key: str
    default_port: str
    edge_label: str = ""  # the service's name on the bundled edge (resolve.EDGE_LABELS)


@dataclass(frozen=True)
class ModuleSpec:
    name: str
    profile: str
    # Directories (relative to `src/`) whose `.env` belongs to the module alone.
    env_dirs: tuple[str, ...]
    # Keys of the root `.env` the module's settings own.
    root_keys: tuple[str, ...] = ()
    # Files under the configuration directory removed with the settings (a trailing `/*`
    # means the files directly inside that directory, `/**` every file below it; the
    # directory itself stays).
    files: tuple[str, ...] = ()
    # Whether regenerating the module's secrets is safe for the rest of the stack.
    regenerate_secrets: bool = False
    # Whether settings reset with the data kept would leave data that cannot be read.
    settings_need_data: bool = False
    # What `setup` asks when the module is switched on.
    questions: tuple[Question, ...] = ()
    # Files under the configuration directory the operator wrote by hand for the module.
    # Removed only on their own request (`purge_operator_files`), never with the settings.
    operator_files: tuple[str, ...] = ()
    # Files derived from the operator files, removed together with them (same patterns as
    # `files`).
    operator_derived: tuple[str, ...] = ()
    # A mandatory component (Mein Bereich): always on, so never switched off, and its data
    # and settings are never deleted (both need the module off).
    mandatory: bool = False


MODULES: dict[str, ModuleSpec] = {
    "librechat": ModuleSpec(
        name="librechat",
        profile=resolve.CHAT_PROFILE,
        env_dirs=("ai/librechat",),
        # No secret is regenerated: the client secret is also in the realm, and the keys
        # that encrypt the stored credentials and sessions open only the data they wrote.
        # Kept, they leave the chat's data readable after a settings reset, so the
        # settings do not need the data.
    ),
    "agentgateway": ModuleSpec(
        name="agentgateway",
        profile=gateway_address.AGENTGATEWAY,
        env_dirs=(),
        # The model gateway of the stack: no setting switches it off. Beside LiteLLM it runs
        # for as long as the installation may switch to it.
        mandatory=True,
    ),
    "litellm": ModuleSpec(
        name="litellm",
        profile=gateway_address.LITELLM,
        # Nothing to reset: ai/litellm/.env holds the keys of the model providers, which
        # agentgateway reads as well, the master key the stack shares and the key that
        # opens what the database holds. Its data, the keys, models, budgets and usage
        # history of its database, can be deleted once it is switched off.
        env_dirs=(),
    ),
    "localai": ModuleSpec(
        name="localai",
        profile="localai",
        env_dirs=("ai/localai",),
        root_keys=("LOCALAI_IMAGE_VARIANT", "LOCALAI_PUBLIC_URL"),
        questions=(
            Question(
                key="LOCALAI_PUBLIC_URL",
                option="--localai-host",
                label="Public URL of LocalAI",
                derive=resolve.derive_localai_url_default,
                port_key="LOCALAI_EXT_PORT",
                default_port="8080",
                edge_label="localai",
            ),
        ),
    ),
    "web-search": ModuleSpec(
        name="web-search",
        profile=resolve.WEB_SEARCH_PROFILE,
        env_dirs=("services/searxng", "services/firecrawl", "ai/jinaai"),
    ),
    "rag": ModuleSpec(
        name="rag",
        profile="rag",
        env_dirs=("ai/rag",),
        root_keys=("QDRANT_PUBLIC_URL",),
        files=("ai/rag/catalog/*",),
        regenerate_secrets=True,
        settings_need_data=True,
        questions=(
            Question(
                key="QDRANT_PUBLIC_URL",
                option="--qdrant-host",
                label="Public URL of Qdrant",
                derive=resolve.derive_qdrant_url_default,
                port_key="QDRANT_EXT_PORT",
                default_port="6333",
                edge_label="qdrant",
            ),
        ),
    ),
    "mail": ModuleSpec(
        name="mail",
        profile="smtp",
        env_dirs=("infra/smtp-relay",),
        files=("infra/smtp-relay/upstream-password",),
    ),
    "voice": ModuleSpec(
        name="voice",
        profile="voice",
        env_dirs=("ai/voice",),
        # The accelerator choice lives in the root .env (like LOCALAI_IMAGE_VARIANT),
        # so a module reset must restore it to the template's cpu default too.
        root_keys=("VOICE_TTS_IMAGE_VARIANT",),
    ),
    "knowledge-map": ModuleSpec(
        name="knowledge-map",
        profile="knowledge-map",
        env_dirs=("ai/knowledge-map",),
        # The rendered map: a fresh render rebuilds it once the module is on again.
        files=(f"{knowledge_map.MAP_DIR}/**",),
        # Only the admin token and the embedding key, which `setup` copies from LiteLLM's
        # master key again; nothing outside the module holds the admin token.
        regenerate_secrets=True,
        operator_files=(
            knowledge_map.SOURCES_REL_PATH,
            knowledge_map.OVERRIDES_REL_PATH,
            knowledge_map.GOVERNANCE_REL_PATH,
            knowledge_map.GOLDSET_REL_PATH,
        ),
        operator_derived=(f"{knowledge_map.MAP_DIR}/**",),
    ),
    "memory": ModuleSpec(
        name="memory",
        profile="memory",
        env_dirs=(),
        files=tuple(rel.as_posix() for rel in memory_profile.FILE_SECRETS),
        # The owner's password opened the database: a new one with the data kept would lock
        # the schema step out.
        settings_need_data=True,
    ),
    "sandbox": ModuleSpec(
        name="sandbox",
        profile="sandbox",
        env_dirs=(),
    ),
    "me": ModuleSpec(
        name="me",
        profile="me",
        env_dirs=("infra/me",),
        mandatory=True,
        # Derived by `setup` (me.<domain>), never asked: a reset brings back the derivation.
        root_keys=("ME_PUBLIC_URL",),
        # The module list and the module CAs (lib/me_area.py), which the render writes again
        # while the profile is on, and the file of the database password, which every start
        # writes again from the kept value.
        files=(
            "personal-settings/**",
            *(rel.as_posix() for rel in me_profile.FILE_SECRETS.values()),
        ),
        # No secret is regenerated: the database was created with PREFS_DB_PASSWORD, and
        # the module's secrets are regenerated together or not at all. Kept, the password
        # leaves the preferences readable after a settings reset, so the settings do not
        # need the data.
    ),
    "work": ModuleSpec(
        name="work",
        profile="work",
        env_dirs=("infra/work",),
        mandatory=True,
        # Derived by `setup` (work.<domain>), never asked: a reset brings back the derivation.
        root_keys=("WORK_PUBLIC_URL",),
        # No secret is regenerated: the database was created with WORK_DB_PASSWORD, and the
        # stored mail and tool credentials open only with the keys that encrypted them.
    ),
    "connect": ModuleSpec(
        name="connect",
        profile="connect",
        env_dirs=("infra/connect",),
        # Both database logins were created with the generated passwords, and the
        # credentials in the database open only with the keys in its key volume: new
        # settings with the data kept would lock the registry out of its own data.
        settings_need_data=True,
    ),
}

# Named volumes are `<project>_<key>` and the key is a plain compose name. Checked before a
# name reaches `docker volume rm`.
_VOLUME_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]


def _docker(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        argv, capture_output=True, text=True, timeout=60, check=False
    )


def spec(name: str) -> ModuleSpec:
    found = MODULES.get(name)
    if found is None:
        raise ModuleError(f"unknown module {name!r} (one of {', '.join(sorted(MODULES))})")
    return found


def _project(config_dir: Path) -> str:
    return common.parse_env_file(config_dir / ".env").get("COMPOSE_PROJECT_NAME") or "papaia"


def _active_profiles(config_dir: Path) -> set[str]:
    raw = common.parse_env_file(config_dir / ".env").get("COMPOSE_PROFILES", "")
    return {p.strip() for p in raw.split(",") if p.strip()}


def _refuse_mandatory(module: ModuleSpec) -> None:
    """A mandatory component is always on: its data, settings and operator files stay."""
    if module.mandatory:
        raise ModuleError(
            f"{module.name} is a mandatory component and always on; nothing of it is deleted"
        )


def volume_keys(repo_root: Path, module: ModuleSpec) -> list[str]:
    """The named volumes the module's services mount, by their key in the compose files.

    Selected by profile, not by module label: the web search profile covers four modules and
    only one of them owns volumes."""
    owners = backup.resolve_core_volume_owners(repo_root)
    return sorted(key for key, owner in owners.items() if module.profile in owner.profiles)


def _existing_volumes(runner: Runner) -> set[str] | None:
    """The names of the Docker volumes that exist, or None when Docker cannot be asked."""
    try:
        done = runner(["docker", "volume", "ls", "--format", "{{.Name}}"])
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return {line.strip() for line in done.stdout.splitlines() if line.strip()}


def _native_localai_home(config_dir: Path, name: str) -> Path | None:
    """The home of a native LocalAI when `name` is LocalAI and it runs natively."""
    if name != "localai":
        return None
    root = common.parse_env_file(config_dir / ".env")
    if localai_native.runtime(root) != localai_native.NATIVE:
        return None
    try:
        return localai_native.localai_home(root)
    except localai_native.InstallError as exc:
        raise ModuleError(f"the native LocalAI has no directory: {exc}") from exc


def _default(question: Question, root: dict[str, str], app_host: str, port: str) -> str:
    """What `setup` derives: the name on the bundled edge where that applies (no service
    publishes a port there), else the app host with the service's port."""
    if question.edge_label:
        try:
            edge = resolve.edge_url_default(
                question.edge_label,
                app_host,
                root.get("COMPOSE_PROJECT_NAME", ""),
                root,
                provider=root.get("REVERSE_PROXY_PROVIDER") or None,
                allow_direct=direct_ports.direct_mode(root) == direct_ports.ALLOW_FLAG,
            )
        except resolve.SetupError:
            edge = None
        if edge:
            return edge
    return question.derive(app_host, port)


def questions(config_dir: Path, name: str) -> list[dict]:
    """What `setup` asks for the module, with the default and whether it is still open.

    `value` is what is stored when that is worth keeping (`setup` keeps a stored URL unless it
    is empty, a placeholder or the one the release ships); `default` is what `setup` would
    derive from the stack's host. `ask` is true when there is no such stored value."""
    module = spec(name)
    root = common.parse_env_file(config_dir / ".env")
    app_host = root.get("PAPAIA_HOST", "")
    if name == "localai" and root.get("LOCALAI_RUNTIME", "").strip() == "native":
        # The native process has a fixed URL on the Mac (ADR 0012); nothing to ask.
        return []
    found = []
    for question in module.questions:
        port = root.get(question.port_key) or question.default_port
        kept = resolve.sticky_service_url(root.get(question.key, ""), question.derive, port)
        found.append(
            {
                "key": question.key,
                "option": question.option,
                "label": question.label,
                "default": _default(question, root, app_host, port),
                "value": kept,
                "ask": not kept,
            }
        )
    return found


def info(config_dir: Path, repo_root: Path, name: str, *, runner: Runner | None = None) -> dict:
    """What switching the module off could delete, for the dialog that asks.

    `exists` is None when Docker cannot be asked (a manager without the socket, a host without
    Docker): the volumes are then listed by name only."""
    module = spec(name)
    project = _project(config_dir)
    volumes = []
    directories = []
    native_home = _native_localai_home(config_dir, name)
    if native_home is not None:
        directories = [
            {"path": str(native_home / sub), "exists": (native_home / sub).is_dir()}
            for sub in localai_native.DATA_DIRS
        ]
    else:
        existing = _existing_volumes(runner or _docker)
        for key in volume_keys(repo_root, module):
            real = f"{project}_{key}"
            volumes.append(
                {"key": key, "name": real, "exists": None if existing is None else real in existing}
            )
    return {
        "module": module.name,
        "profile": module.profile,
        "active": module.profile in _active_profiles(config_dir),
        "mandatory": module.mandatory,
        "volumes": volumes,
        "directories": directories,
        "settings": {
            "dirs": list(module.env_dirs),
            "root_keys": list(module.root_keys),
            "files": list(module.files),
            "regenerates_secrets": module.regenerate_secrets,
        },
        "settings_need_data": module.settings_need_data,
        "questions": questions(config_dir, name),
        # Listed with `exists`, so a dialog can name the files that would really go.
        "operator_files": [
            {"path": rel, "exists": (config_dir / rel).is_file()} for rel in module.operator_files
        ],
    }


def purge_data(
    config_dir: Path, repo_root: Path, name: str, *, runner: Runner | None = None
) -> list[str]:
    """Remove the module's named volumes. Returns the names that were removed.

    Refused while the module's profile is still on: its containers hold the volumes, and the
    caller switches the module off first. A volume that is still in use is reported, never
    forced. A native LocalAI has directories instead; their absolute paths are returned."""
    module = spec(name)
    _refuse_mandatory(module)
    if module.profile in _active_profiles(config_dir):
        raise ModuleError(
            f"{module.name} is still switched on; switch it off before deleting its data"
        )
    native_home = _native_localai_home(config_dir, name)
    if native_home is not None:
        try:
            return [str(path) for path in localai_native.purge_data(native_home)]
        except OSError as exc:
            raise ModuleError(f"could not remove the LocalAI data in {native_home}: {exc}") from exc
    run = runner or _docker
    project = _project(config_dir)
    existing = _existing_volumes(run)
    if existing is None:
        raise ModuleError("Docker did not answer, so no volume was removed")
    removed: list[str] = []
    failed: list[str] = []
    for key in volume_keys(repo_root, module):
        real = f"{project}_{key}"
        if real not in existing:
            continue
        if not _VOLUME_NAME_RE.match(real):
            raise ModuleError(f"refusing to remove a volume named {real!r}")
        done = run(["docker", "volume", "rm", real])
        if done.returncode == 0:
            removed.append(real)
        else:
            lines = (done.stderr or done.stdout).strip().splitlines()
            failed.append(f"{real}: {lines[-1] if lines else 'failed'}"[:200])
    if failed:
        raise ModuleError("could not remove " + "; ".join(failed))
    if module.name == "litellm":
        # No record of a person is left in it to name (lib/person.py).
        (config_dir / model_usage.LITELLM_SEEN_FILE).unlink(missing_ok=True)
    return removed


def _placeholder_keys(seed_dir: dict[str, str]) -> set[str]:
    return {key for key, value in seed_dir.items() if value.startswith("GENERATE_")}


def reset_config(config_dir: Path, repo_root: Path, name: str) -> list[str]:
    """Put the module's settings back to what the release ships. Returns what was touched.

    Operator-chosen values go back to the shipped defaults. Generated secrets stay as they
    are (other modules hold copies of some of them), unless the module regenerates them. The
    module's files outside the `.env` files are removed. Does not run `setup`: a later `setup`
    fills what is missing, so the module's `.env` is never absent for long."""
    module = spec(name)
    _refuse_mandatory(module)
    if module.profile in _active_profiles(config_dir):
        raise ModuleError(
            f"{module.name} is still switched on; switch it off before resetting its settings"
        )
    seed = envtree.load_seed_tree(repo_root)
    tree = envtree.load_config_dir_tree(config_dir, repo_root)
    touched: list[str] = []

    for rel_dir in module.env_dirs:
        shipped = seed.get(rel_dir)
        if shipped is None:
            continue
        current = tree.get(rel_dir, {})
        generated = _placeholder_keys(shipped)
        fresh = dict(shipped)
        if not module.regenerate_secrets:
            for key in generated:
                fresh[key] = current.get(key, shipped[key])
        tree[rel_dir] = fresh
        touched.append(f"{rel_dir}/.env")

    if module.root_keys:
        root = tree.setdefault("", {})
        for key in module.root_keys:
            root[key] = seed.get("", {}).get(key, "")
        touched.append(".env")

    if module.regenerate_secrets:
        tree = secrets.generate_missing_secrets(tree, seed)

    dirs = [*module.env_dirs, *([""] if module.root_keys else [])]
    for rel_dir in dirs:
        template = (
            repo_root / "src" / rel_dir / ".env.example"
            if rel_dir
            else repo_root / "src" / ".env.example"
        )
        for target in (
            config_dir / rel_dir / ".env" if rel_dir else config_dir / ".env",
            repo_root / "src" / rel_dir / ".env" if rel_dir else repo_root / "src" / ".env",
        ):
            common.write_env_file(
                target, tree[rel_dir], template_path=template if template.is_file() else None
            )

    touched.extend(_remove_files(config_dir, module.files))
    return touched


def _remove_files(config_dir: Path, entries: tuple[str, ...]) -> list[str]:
    """Remove the files the entries name (see `ModuleSpec.files`). Returns what was removed,
    relative to the configuration directory. A directory named with `/*` or `/**` stays; one
    `/**` emptied of its files loses its empty subdirectories too."""
    removed: list[str] = []
    for entry in entries:
        if entry.endswith(("/*", "/**")):
            recursive = entry.endswith("/**")
            directory = config_dir / entry.rsplit("/", 1)[0]
            if not directory.is_dir():
                continue
            found = directory.rglob("*") if recursive else directory.iterdir()
            for item in sorted(found):
                if item.is_file() or item.is_symlink():
                    item.unlink()
                    removed.append(item.relative_to(config_dir).as_posix())
            if recursive:
                # Deepest first, so a parent is empty once its children are gone.
                subdirs = sorted(
                    (p for p in directory.rglob("*") if p.is_dir()),
                    key=lambda p: len(p.parts),
                    reverse=True,
                )
                for sub in subdirs:
                    if not any(sub.iterdir()):
                        sub.rmdir()
        else:
            target = config_dir / entry
            if target.is_file():
                target.unlink()
                removed.append(entry)
    return removed


def purge_operator_files(config_dir: Path, name: str) -> list[str]:
    """Remove the files the operator wrote for the module, and what was derived from them.
    Returns what was removed, relative to the configuration directory.

    Asked for on its own, never implied by a settings reset: these are the operator's work
    (the knowledge map's declarations, governance records and gold set). Refused while the
    module is on, and for a module that has none."""
    module = spec(name)
    if not module.operator_files:
        raise ModuleError(f"{module.name} keeps no operator files")
    if module.profile in _active_profiles(config_dir):
        raise ModuleError(
            f"{module.name} is still switched on; switch it off before deleting its operator files"
        )
    return _remove_files(config_dir, module.operator_files + module.operator_derived)

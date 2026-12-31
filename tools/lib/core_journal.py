"""The erasure journals of the core modules that keep personal data: the workplace (profile
`work`, Fidonis/papaia#521) and the search server (profile `rag`, Fidonis/papaia#1090).

An add-on's journal (lib/erasure_journal.py) is one file at the backup target that the
add-on alone writes. The workplace has the same, `erasure-journal/papaia-work.jsonl`,
written by papaia-work-bff. The core keeps it once the profiles `work` and `lifecycle` are
on, on one host, and the pinned papaia-work is `since` or newer. With an older pin nothing
changes, and `doctor erasure_journal` says that a restore can undo an erasure in the
workplace.

Keeping it takes a generated override of the core (OVERRIDE):

* The service runs as the account that owns the configuration directory instead of its
  image's user: the journal file is mode 0600 and that account's, like every other one. Its
  TLS and audit keys are handed to that account too (lib/pki.py, lib/audit.py).
* It reads the installation key `security/erasure-hmac` and sees its journal file, and
  nothing else of the backup target.
* In place of the folder `state/` it mounts `state/signals/`, which holds copies of the halt
  file and the write lock alone (lib/halt.py): the owner of the configuration directory could
  read what else lies in `state/`.
* Its own copy of the journal lives in a volume that no backup holds. A one-shot service,
  run by `start` alone, hands that volume to the account.

`restore`, `rollback` and `recover-snapshot` leave `erasure-replay` and `post-restore` due
in `module-actions.pending` (lib/module_actions.py) under the module's name. `start` runs
them against the database before the module comes up, and does not create the module's
services while a step is due or its journal cannot be used (`plan`).

The search server's journal `knowledge-base` differs (`host_applied`): no service of the
module writes or applies it. `papaia-ctl person erase` writes it, and `start` applies it
through a one-off container of the search server (lib/knowledge_journal.py), so it takes no
setting of the service, no one-shot service and no volume of its own. In place of those the
override names it under HOST_JOURNALS. A restore leaves `erasure-replay` alone due, and the
search server is held only while that step is due.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import common, erasure_journal, images, module_actions, semver


@dataclass(frozen=True)
class CoreModule:
    """A core module with an erasure journal of its own."""

    name: str  # the journal `<name>.jsonl` and the module its entries name
    title: str
    profile: str
    compose: str  # the fragment under the repository that pins the image
    backend: str  # the service that writes the journal and runs the module actions
    frontend: str  # the service that needs the backend
    database: str
    data_volume: str  # the volume of the database, as the compose file names it
    env_prefix: str  # of the service's settings: `<prefix>_ERASURE_KEY_FILE` and so on
    since: tuple[int, int, int]  # first image version whose commands fit this core
    # Written and applied by `papaia-ctl`, not by a service of the module.
    host_applied: bool = False

    @property
    def product(self) -> str:
        """What the pinned version is one of, in words for the operator."""
        return self.backend if self.host_applied else self.name

    @property
    def volume(self) -> str:
        return f"{self.profile}-erasure"

    @property
    def init_service(self) -> str:
        return f"{self.name}-erasure-init"

    @property
    def local_dir(self) -> str:
        return f"/var/lib/{self.name}-erasure"


WORKPLACE = CoreModule(
    name="papaia-work",
    title="workplace",
    profile="work",
    compose="src/infra/work/docker-compose.yml",
    backend="papaia-work-bff",
    frontend="work-web",
    database="work-db",
    data_volume="work-pgdata",
    env_prefix="WORK",
    since=(0, 6, 0),
)
# The search server of the profile rag: the personal documents its persons keep there
# (qdrant-mcp-rbac 0.7.0 and newer), in the database `qdrant`.
KNOWLEDGE = CoreModule(
    name="knowledge-base",
    title="search server",
    profile="rag",
    compose="src/ai/rag/docker-compose.yml",
    backend="qdrant-mcp",
    frontend="qdrant-mcp-tls",
    database="qdrant",
    data_volume="qdrant-storage",
    env_prefix="",
    since=(0, 7, 0),
    host_applied=True,
)
MODULES: tuple[CoreModule, ...] = (WORKPLACE, KNOWLEDGE)
# In the override: the journals `papaia-ctl` applies itself that the render keeps. A
# release without them rewrites the file, so the render after it notices and marks their
# replay due (`generate_override`). Compose ignores an `x-` key.
HOST_JOURNALS = "x-papaia-host-journals"

# Not named like the other overrides: an older release loads every
# `docker-compose.*.override.yml`, and its workplace keeps no journal. This release loads it
# by name (lib/sh/lifecycle.sh, _core_journal_override).
OVERRIDE = Path("overrides") / "core-erasure-journal.compose.yml"
# A profile nothing switches on: the one-shot service is only ever run by name, so `up`
# never leaves a container of it behind.
INIT_PROFILE = "core-journal-init"
# Its image is the one the lifecycle profile already pins, signs and checks; the journal is
# only kept while that profile is on.
INIT_IMAGE_COMPOSE = Path("src") / "infra" / "lifecycle" / "docker-compose.yml"
INIT_IMAGE_SERVICE = "papaia-lifecycle-init"
KEY_FILE = Path("security") / "erasure-hmac"
KEY_TARGET = "/run/papaia/erasure/erasure-hmac"
# Where the compose file of the module mounts the folder of the platform halt.
HALT_TARGET = "/run/papaia-halt"


class CoreJournalError(Exception):
    """The override of the core journals cannot be written."""


def module(name: str) -> CoreModule | None:
    return next((m for m in MODULES if m.name == name), None)


def by_restored_volumes(volumes: Iterable[str]) -> list[str]:
    """The modules whose database volume is among `volumes`, as a restore names them
    (`<project>_<volume>`)."""
    names = list(volumes)
    return [m.name for m in MODULES
            if any(v == m.data_volume or v.endswith(f"_{m.data_volume}") for v in names)]


# ── when the journal is kept ─────────────────────────────────────────────────


def _env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(Path(config_dir) / ".env")


def _profiles(env: dict[str, str]) -> set[str]:
    return {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",") if p.strip()}


def _image(repo_root: Path, compose: str | Path, service: str) -> str | None:
    try:
        document = yaml.safe_load((Path(repo_root) / compose).read_text(encoding="utf-8"))
        image = document["services"][service]["image"]
    except (OSError, yaml.YAMLError, KeyError, TypeError):
        return None
    return image if isinstance(image, str) else None


def _tag(image: str | None) -> str:
    """The tag of `image`, "" without one."""
    try:
        return images.parse_ref(image or "").tag or ""
    except images.ImageError:
        return ""


def fits(image: str | None, core: CoreModule) -> bool:
    """Whether the tag of `image` is a version the journal of `core` goes with: `since` or
    newer. A pre-release of `since` comes before it."""
    try:
        return semver.compare(_tag(image), ".".join(map(str, core.since))) >= 0
    except ValueError:
        return False


def pinned_at_least(repo_root: Path, core: CoreModule, version: tuple[int, int, int]) -> bool:
    """Whether the release pins the image of `core` at `version` or newer. A pre-release of
    `version` counts: it has what that version has."""
    try:
        pinned = semver.parse_version(_tag(_image(repo_root, core.compose, core.backend)))
    except ValueError:
        return False
    return pinned.triple >= version


def pinned_version(repo_root: Path, core: CoreModule) -> str:
    """The version of the pinned image as written, `?` without one."""
    return _tag(_image(repo_root, core.compose, core.backend)) or "?"


def supported(repo_root: Path, core: CoreModule) -> bool:
    """Whether the release pins an image the journal of `core` is switched on for. Without
    one, nothing of the journal reaches the service: no setting, no key, no file."""
    return fits(_image(repo_root, core.compose, core.backend), core)


def profile_on(config_dir: Path, core: CoreModule) -> bool:
    return core.profile in _profiles(_env(config_dir))


def _distributed(config_dir: Path) -> bool:
    from . import topology  # topology imports compat, which reaches this module

    return topology.is_distributed(Path(config_dir))


def unkept(config_dir: Path) -> str | None:
    """Why this installation keeps no journal of a core module, whatever the release pins,
    in words for the operator; None when it can."""
    env = _env(config_dir)
    if _distributed(config_dir):
        return "in a distributed installation"
    if "lifecycle" not in _profiles(env):
        return "while the profile lifecycle is off"
    if not env.get("PAPAIA_BACKUP_DIR"):
        return "without PAPAIA_BACKUP_DIR"
    return None


def kept(config_dir: Path, repo_root: Path, core: CoreModule) -> bool:
    """Whether the core keeps the journal of `core` for this installation."""
    return (profile_on(config_dir, core) and unkept(config_dir) is None
            and supported(repo_root, core))  # fmt: skip


def has_entries(config_dir: Path, core: CoreModule) -> bool:
    """Whether the journal of `core` at the backup target holds entries, or may: also with
    the lifecycle profile off, when an earlier time wrote it."""
    backup = _env(config_dir).get("PAPAIA_BACKUP_DIR", "")
    if not backup or not Path(backup).is_absolute():
        return False
    folder = Path(backup) / erasure_journal.JOURNAL_FOLDER
    try:
        if (folder / f"{core.name}.jsonl").stat().st_size > 0:
            return True
    except OSError:
        pass
    if not folder.is_dir():
        return False
    try:
        return erasure_journal.recorded_entries(folder, core.name) > 0
    except erasure_journal.ErasureJournalError:
        return True


def restore_due(config_dir: Path, repo_root: Path, core: CoreModule) -> bool:
    """Whether a restore that brought back data of `core` leaves its replay due."""
    return (profile_on(config_dir, core) and supported(repo_root, core)
            and not _distributed(config_dir)
            and (kept(config_dir, repo_root, core) or has_entries(config_dir, core)))


def problem(config_dir: Path, core: CoreModule) -> str | None:
    """Why the journal of `core` cannot be used, so the module must not start; None when
    it can. Only for an installation that keeps it."""
    config_dir = Path(config_dir)
    try:
        folder = erasure_journal.journal_folder(config_dir)
    except erasure_journal.ErasureJournalError as exc:
        return str(exc)
    if folder is None:
        return "the lifecycle profile is off, so there is no erasure journal"
    if not folder.is_dir():
        return f"{folder} is missing: the backup target is not mounted"
    path = folder / f"{core.name}.jsonl"
    if erasure_journal.missing_journal(folder, core.name) is not None:
        return (
            f"journal_missing: the erasure journal {path} is gone although it had entries. "
            "An empty one would bring erased persons back, so none is created. Restore it "
            "from the mirror or from the module's own copy; when neither has it, "
            f"'papaia-ctl erasure-journal accept-loss --module={core.name} --confirm' "
            "records the loss (docs/lifecycle.md)"
        )
    owner = os.stat(config_dir).st_uid
    found = erasure_journal.file_problem(path, owner)
    if found is not None:
        return f"the erasure journal {path} {found}"
    key = config_dir / KEY_FILE
    found = erasure_journal.file_problem(key, owner)
    if found is not None:
        return f"the installation key {key} {found}"
    if core.host_applied:
        return None  # no container mounts it or writes it
    if journals(config_dir, core.name) and not _mounts_journal(config_dir, core):
        return (
            f"the erasure journal {path} was not there when the configuration was last "
            "rendered, so the configuration does not mount it and the module would write "
            "its journal lines where they are lost; run 'papaia-ctl start'"
        )
    return _foreign_key(config_dir, core, owner)


def _foreign_key(config_dir: Path, core: CoreModule, owner: int) -> str | None:
    """Why the account `core` runs as with its journal cannot read its own keys: a run
    as root handed them to the image's user before. Only root can hand them on."""
    from . import audit, pki, service_files  # they import this module

    keys = (pki.pki_dir(config_dir) / "core" / core.backend / "tls.key",
            audit.audit_dir(config_dir) / "clients" / core.name / "client.key")
    found = service_files.unreadable_keys(keys, owner)
    if not found:
        return None
    return (
        f"{found[0]} belongs to another account than the one the {core.title} runs as with "
        "its erasure journal; run 'sudo tools/papaia-ctl pki renew' once, then "
        "'papaia-ctl start' (after a stopped upgrade 'papaia-ctl upgrade --resume')"
    )


# ── the override ─────────────────────────────────────────────────────────────


def _document(config_dir: Path) -> dict:
    try:
        document = yaml.safe_load((Path(config_dir) / OVERRIDE).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return document if isinstance(document, dict) else {}


def _override(config_dir: Path) -> dict:
    services = _document(config_dir).get("services")
    return services if isinstance(services, dict) else {}


def one_shot_images(config_dir: Path) -> list[str]:
    """The images of the one-shot services of the last render. `config --images` leaves
    them out with their profile, and `start` checks them like every image it runs."""
    services = _override(config_dir)
    return [services[m.init_service]["image"] for m in MODULES
            if not m.host_applied and isinstance(services.get(m.init_service), dict)]


def service_user(config_dir: Path, service: str) -> int | None:
    """The user the override of the last render runs `service` as, None when it leaves the
    service as its compose file has it. What holds keys of the service follows this."""
    body = _override(config_dir).get(service)
    user = body.get("user") if isinstance(body, dict) else None
    if not isinstance(user, str):
        return None
    uid = user.split(":", 1)[0]
    return int(uid) if uid.isdigit() else None


def journals(config_dir: Path, name: str) -> bool:
    """Whether the module `name` runs with its erasure journal, by the last render."""
    core = module(name)
    if core is None:
        return False
    if core.host_applied:
        named = _document(config_dir).get(HOST_JOURNALS)
        return isinstance(named, list) and name in named
    return service_user(config_dir, core.backend) is not None


def _mounts_journal(config_dir: Path, core: CoreModule) -> bool:
    """Whether the last render mounts the journal file of `core` into its backend. A
    render while the file is missing leaves the mount out (`generate_override`)."""
    body = _override(config_dir).get(core.backend)
    volumes = body.get("volumes") if isinstance(body, dict) else None
    target = f"{erasure_journal.CONTAINER_DIR}/{core.name}.jsonl"
    return any(isinstance(volume, dict) and volume.get("target") == target
               for volume in volumes or [])  # fmt: skip


def _hand_over_script(core: CoreModule, user: str) -> str:
    """Hand the module's volume to `user` with CAP_CHOWN alone: root takes the folder
    first, so it can list what is in it. `$$` is one `$` for Compose."""
    return "; ".join((
        "set -eu",
        f"d={core.local_dir}",
        f'[ "$$(stat -c %u:%g "$$d")" != "{user}" ] || exit 0',
        'chown 0:0 "$$d"',
        'chmod 0700 "$$d"',
        'for f in "$$d"/..?* "$$d"/.[!.]* "$$d"/*',
        f'do if [ -e "$$f" ]; then chown -h {user} "$$f"; fi',
        "done",
        f'chown {user} "$$d"',
    ))  # fmt: skip


def _services(config_dir: Path, folder: Path, core: CoreModule, user: str, init_image: str,
              *, bind_journal: bool) -> dict:  # fmt: skip
    from . import halt  # it imports the realm sync, which reaches this module

    def bind(source: Path, target: str, read_only: bool) -> dict:
        return {"type": "bind", "source": str(source), "target": target,
                "read_only": read_only, "bind": {"create_host_path": False}}  # fmt: skip

    target = f"{erasure_journal.CONTAINER_DIR}/{core.name}.jsonl"
    volumes: list = [
        bind(config_dir / KEY_FILE, KEY_TARGET, True),
        # In place of the whole folder state/ (Compose replaces a mount by its target): as
        # the owner of the configuration directory the service would read what else lies
        # there.
        bind(halt.signals_dir(config_dir), HALT_TARGET, True),
    ]
    if bind_journal:
        volumes.append(bind(folder / f"{core.name}.jsonl", target, False))
    volumes.append(f"{core.volume}:{core.local_dir}")
    logging = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}}
    return {
        core.backend: {
            "user": user,
            "environment": {
                f"{core.env_prefix}_ERASURE_KEY_FILE": KEY_TARGET,
                f"{core.env_prefix}_ERASURE_TARGET_DIR": erasure_journal.CONTAINER_DIR,
                f"{core.env_prefix}_ERASURE_LOCAL_DIR": core.local_dir,
            },
            "tmpfs": [erasure_journal.TMPFS],
            "volumes": volumes,
        },
        core.init_service: {
            "logging": logging,
            "image": init_image,
            "restart": "no",
            "user": "0:0",
            "network_mode": "none",
            "read_only": True,
            "cap_drop": ["ALL"],
            "cap_add": ["CHOWN"],
            "security_opt": ["no-new-privileges:true"],
            "command": ["sh", "-c", _hand_over_script(core, user)],
            "volumes": [f"{core.volume}:{core.local_dir}"],
            "labels": {"de.fidonis.module": core.name, "de.fidonis.role": "init"},
            "profiles": [INIT_PROFILE],
        },
    }


def _init_image(config_dir: Path, repo_root: Path) -> str:
    image = _image(repo_root, INIT_IMAGE_COMPOSE, INIT_IMAGE_SERVICE)
    if image is None:
        raise CoreJournalError(f"{INIT_IMAGE_COMPOSE} names no image of {INIT_IMAGE_SERVICE}")
    try:
        mirror = images.validate_mirror(_env(config_dir).get(images.MIRROR_VAR, "").strip())
    except images.ImageError:
        mirror = ""  # the render refuses the setting itself
    return mirror + image


def _journal_file(config_dir: Path, folder: Path, core: CoreModule, owner: int) -> None:
    """The module's empty journal, the configuration owner's also after a run as root. A
    file that cannot be made or trusted is left to `problem`, which holds the module."""
    with contextlib.suppress(erasure_journal.ErasureJournalError, OSError):
        erasure_journal.ensure_journal_file(
            folder, core.name, owner, create=erasure_journal.lifecycle_creator(config_dir),
            hand_over=True)


def generate_override(config_dir: Path, repo_root: Path) -> Path | None:
    """Write OVERRIDE for every module whose journal is kept, and remove it without one.

    A module that gets its journal here although the journal at the target already has
    entries has its replay marked due: its data may be older than the journal (a release
    without the journal ran in between, or the target was used before)."""
    config_dir, repo_root = Path(config_dir), Path(repo_root)
    out = config_dir / OVERRIDE
    wanted = [core for core in MODULES if kept(config_dir, repo_root, core)]
    if not wanted:
        out.unlink(missing_ok=True)
        return None
    try:
        folder = erasure_journal.journal_folder(config_dir)
    except erasure_journal.ErasureJournalError as exc:
        raise CoreJournalError(str(exc)) from None
    st = os.stat(config_dir)
    user = f"{st.st_uid}:{st.st_gid}"
    init_image = _init_image(config_dir, repo_root)
    services: dict = {}
    volumes: dict = {}
    on_host: list[str] = []
    for core in wanted:
        _journal_file(config_dir, folder, core, st.st_uid)
        bind_journal = os.path.lexists(folder / f"{core.name}.jsonl")
        # Before the override says the journal is on: a render cut off here marks again.
        if not journals(config_dir, core.name) and has_entries(config_dir, core):
            try:
                module_actions.mark_module(
                    config_dir, core.name, correlation_id=module_actions.env_correlation())
            except (module_actions.ModuleActionError, images.ImageError, OSError) as exc:
                raise CoreJournalError(
                    f"the erasure journal of {core.name} has entries, but its replay cannot "
                    f"be recorded as due: {exc}") from None  # fmt: skip
        if core.host_applied:
            on_host.append(core.name)
            continue
        services.update(_services(config_dir, folder, core, user, init_image,
                                  bind_journal=bind_journal))  # fmt: skip
        volumes[core.volume] = None
    from . import halt  # it imports the realm sync, which reaches this module

    try:
        halt.publish_signals(config_dir, create=True)
    except OSError as exc:
        raise CoreJournalError(str(exc)) from None
    out.parent.mkdir(parents=True, exist_ok=True)
    document: dict = {"services": services, "volumes": volumes}
    if on_host:
        document[HOST_JOURNALS] = on_host
    common.atomic_write(out, common.generated_override_text(document))
    return out


def mark_before_restore(config_dir: Path, repo_root: Path, volume: str, *, trigger: str,
                        restore_point: str, correlation_id: str) -> None:  # fmt: skip
    """Before a restore writes `volume`: where it is the database of a module whose replay
    the restore leaves due, record that now, so a run cut off from here on leaves it due.
    What is due already stays."""
    names = [name for name in by_restored_volumes([volume])
             if restore_due(config_dir, repo_root, module(name))]
    if not names:
        return
    try:
        module_actions.load(config_dir)
    except module_actions.ModuleActionError:
        return  # holds every such module as it is; a whole restore replaces the file
    module_actions.mark(
        config_dir, repo_root, addons=[], trigger=trigger, restore_point=restore_point,
        correlation_id=correlation_id, core=names)


def restore_services(config_dir: Path, repo_root: Path, volume: str) -> list[str]:
    """The services and the database that run on `volume`, where it is the database of a
    module whose replay the restore leaves due: they are down while it is written."""
    return [service for name in by_restored_volumes([volume])
            for core in (module(name),) if restore_due(config_dir, repo_root, core)
            for service in (core.frontend, core.backend, core.database)]


def upgrade_warning(config_dir: Path, target_root: Path) -> str | None:
    """What an upgrade to the release at `target_root` will stop at, said before anything is
    stopped: with its journal `core` runs as the owner of the configuration directory, while
    its keys still belong to the user of its image. Only root hands them on (a run as root
    does so itself), and only once the new release is checked out. None otherwise."""
    config_dir, core = Path(config_dir), WORKPLACE
    if journals(config_dir, core.name) or not kept(config_dir, target_root, core):
        return None
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return None
    if _foreign_key(config_dir, core, os.stat(config_dir).st_uid) is None:
        return None
    return (
        f"the target release keeps an erasure journal for the {core.title}, which then runs "
        "as the account that owns the configuration directory, while its keys still belong "
        f"to the user of its image. The upgrade will stop at the start of the {core.title} "
        "(exit status 3, the write lock stays, the rest of the core starts). Then run "
        "'sudo tools/papaia-ctl pki renew' and 'papaia-ctl upgrade --resume'. Running 'pki "
        "renew' before the upgrade does not help"
    )


# ── what `start` does ────────────────────────────────────────────────────────


def _one_line(text: str) -> str:
    return " ".join(str(text).split())


def _due(config_dir: Path) -> tuple[dict, str | None]:
    try:
        return module_actions.load(config_dir) or {}, None
    except module_actions.ModuleActionError as exc:
        return {}, f"what a restore left due cannot be read: {exc}"


def blocker(config_dir: Path, repo_root: Path, core: CoreModule) -> tuple[str, str] | None:
    """(code, why) when nothing may be erased or read for one person in `core` now: a step
    is due, or its journal cannot be used."""
    pending, unreadable = _due(config_dir)
    if core.name in pending.get("modules", {}):
        return "replay_due", (
            f"the {core.title} has not applied its erasure journal since the last restore; "
            "run 'papaia-ctl start' first")
    if not supported(repo_root, core):
        return None
    if unreadable:
        return "replay_due", unreadable
    # A journal papaia-ctl applies matters to the module only while a replay is due.
    if not core.host_applied and kept(config_dir, repo_root, core):
        if not journals(config_dir, core.name):
            return "journal_unusable", (
                f"the {core.title} is not configured with its erasure journal yet; "
                "run 'papaia-ctl start' first")
        found = problem(config_dir, core)
        if found is not None:
            return "journal_unusable", found
    return None


def plan(config_dir: Path, repo_root: Path, profiles: Iterable[str] | None = None) -> list[str]:
    """What `start` does for the core modules before the core comes up, as tab-separated
    lines, nothing for a module without a journal and without a due step:

        MODULE <name> <backend> <frontend> <database> <init service or -> <title>
        HOLD <why>                     the module's services are not created
        TRIGGER <trigger> <cid>        a step is due
        ACTION <action>                in the order they run
        END

    `profiles`: those of this start; None or empty for the installation's own."""
    config_dir, repo_root = Path(config_dir), Path(repo_root)
    active = set(profiles or ()) or _profiles(_env(config_dir))
    pending, unreadable = _due(config_dir)
    lines: list[str] = []
    for core in MODULES:
        if core.profile not in active:
            continue
        actions = list(pending.get("modules", {}).get(core.name, []))
        on = kept(config_dir, repo_root, core)
        hold = None
        if unreadable and (on or has_entries(config_dir, core)) and supported(repo_root, core):
            hold = unreadable
        elif on and (actions or not core.host_applied):
            hold = problem(config_dir, core)
            if hold is None and not journals(config_dir, core.name):
                hold = "the configuration was not rendered with its erasure journal"
        elif actions:
            hold = (
                f"a restore left {', '.join(actions)} due, and the erasure journal is not "
                + ("kept: switch the profile lifecycle on"
                   if supported(repo_root, core) else
                   "kept by the pinned version: run a release with "
                   f"{core.product} {'.'.join(map(str, core.since))} or newer"))
        if hold is None and not actions and (core.host_applied or not on):
            continue
        lines.append("\t".join(("MODULE", core.name, core.backend, core.frontend,
                                core.database,
                                "-" if core.host_applied else core.init_service,
                                core.title)))  # fmt: skip
        if hold is not None:
            lines.append(f"HOLD\t{_one_line(hold)}")
        elif actions:
            lines.append(f"TRIGGER\t{pending['trigger']}\t{pending['correlation_id']}")
            lines += [f"ACTION\t{action}" for action in actions]
        lines.append("END")
    return lines


def blocked_services(config_dir: Path, repo_root: Path) -> list[str]:
    """The services of every module nothing but `start` may create or recreate: a step is
    due, or its journal cannot be used (`blocker`). Stopped after a restore, and left as
    they are by the add-on commands."""
    return [service for core in MODULES
            if profile_on(config_dir, core) and blocker(config_dir, repo_root, core)
            for service in (core.backend, core.frontend)]


def rollback_warnings(config_dir: Path, target_compose: str, *, replays: bool) -> list[str]:
    """What a rollback to a release loses of the core journals: `replays` says whether its
    papaia-ctl applies them, `target_compose` is its compose fragment of the workplace."""
    core = WORKPLACE
    if not profile_on(config_dir, core) or not has_entries(config_dir, core):
        return []
    try:
        document = yaml.safe_load(target_compose)
        image = document["services"][core.backend]["image"]
    except (yaml.YAMLError, KeyError, TypeError):
        image = None
    if replays and fits(image if isinstance(image, str) else None, core):
        return []
    return [
        f"the target release does not apply the erasure journal of the {core.title}: what "
        "was deleted or erased there since the restore point comes back and stays. Erase "
        "those persons again after the rollback ('papaia-ctl person erase'), or upgrade "
        "again, which applies the journal"
    ]

"""The erasure journal of each module, isolated at the backup target (PLT-66, RE-06, BE-16).

Every module keeps one journal, `$PAPAIA_BACKUP_DIR/erasure-journal/<module>.jsonl`, and
its `erasure-replay` deletes again what the journal lists. A module that could write the
journal of another module could drop entries of it, or add an `erase` line that deletes
data of that module at the next replay. So a module sees one file there, its own:

* The core creates `<module>.jsonl` (empty, mode 0600, the account that owns the
  configuration directory) when it renders the add-on; the kit's journal writer never
  creates it, and Compose must not either. It never creates one where a journal with
  entries existed: when `epoch` counts entries of the module (its `seq`) and the file is
  gone (a restore without it, a lost file), an empty journal would let `erasure-replay`
  finish with nothing to do and erased persons come back. So the file is not created
  (`journal_missing`): that add-on alone does not start (`addon start` refuses it, and
  its mount has no file), the core and the other add-ons do, and `doctor
  erasure_journal` fails naming the module, until the journal is restored, or until the
  operator accepts the loss (`accept_loss`, `papaia-ctl erasure-journal accept-loss`).
  A symbolic link, a second name (hard link), a file of another account or one other
  accounts may write in its place stops the render.
  The folder itself is made once per target by the lifecycle profile (lib/render_core.py);
  a missing folder is an unmounted target and is never created here.
* A generated override of the add-on's own project
  (`overrides/addons/docker-compose.<name>-erasure-journal.override.yml`) gives each writer
  service an empty folder of its own at `/var/lib/papaia-backup/erasure-journal` (tmpfs)
  and binds the module's file into it read-write. Writer services are the services of the
  reserved actions `erasure-replay` and `person-erase` and the service behind the add-on's
  personal-area entry (`exposes` kind `me`), which deletes on the person's request. No
  other service of the add-on, and no other add-on, gets anything of the target.
* The installation key `security/erasure-hmac`, under which a journal names persons, is
  made by `render` for the lifecycle profile and for every active add-on with writer
  services (`writer_addons`), with or without the profile: such an add-on reads it in any
  case and keeps a local copy of its journal when there is none at the backup target.
* `epoch` and the journals of the core (`identity`, `core-chat`, `model-gateway`) stay with
  the core: papaia-lifecycle alone mounts the folder read-write (it writes `identity` and
  `epoch` and compares every journal); a module checks its own journal at start.
  papaia-manager mounts the backup target read-write for its restore points, and a
  generated override (lib/render_core.py, `render_manager_journal_mount`) mounts the
  journal folder read-only over it; the journal of an add-on installed there is made by
  papaia-lifecycle (`lifecycle_creator`).
* The add-on's own compose file may not mount the backup target or anything in it
  (`compose_problems`, an error of the compatibility gate that `--force` does not pass).
* `doctor erasure_journal` (`inspect_folder`, `inspect_mounts`) reports a shared mount, a
  journal another account or another module can write, and a line of one module planted
  in the journal of another, which the kit refuses to replay.

Root on the host can still write every file; against that the journal relies on the
mirror outside the house, the audit trail and the mail to the operations address
(sicherheit §3.3, named residual risk).
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import yaml

from . import common

JOURNAL_FOLDER = "erasure-journal"
# Where a module finds its journal; the same path papaia-lifecycle uses for the folder.
CONTAINER_DIR = "/var/lib/papaia-backup/erasure-journal"
# The folder a writer service sees: empty but for the bound file, private to the
# container, so the writer finds the writable folder it needs and nothing of anyone else.
TMPFS = f"{CONTAINER_DIR}:size=1m,mode=1777"
EPOCH_FILE = "epoch"
CORE_SOURCES = ("identity", "core-chat", "model-gateway")
LIFECYCLE_SERVICE = "papaia-lifecycle"
# Core services with a journal of their own, written like that of a module: profile ->
# (journal, services that write it). They apply it themselves before they serve, so nothing
# else replays it (lifecycle.py SELF_REPLAYED, lib/host_restore.py).
CORE_MODULES = {"memory": ("papaia-memory", ("papaia-memory", "papaia-memory-schema"))}
WRITER_ACTIONS = ("erasure-replay", "person-erase")
OVERRIDE_TAG = "erasure-journal"

PASS = "pass"
WARN = "warn"
FAIL = "fail"

# The kit's rules for a module name and a journal line.
_MODULE_RE = re.compile(r"\A[a-z][a-z0-9-]{0,39}\Z")
_SERVICE_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}\Z")
MAX_LINE_BYTES = 4096
# What doctor reads of one journal and how many files it looks at; a larger journal or
# folder is reported, never read without bound.
MAX_JOURNAL_BYTES = 256 * 1024 * 1024
MAX_FILES = 4096

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class ErasureJournalError(Exception):
    """A journal file or a declaration the core cannot hand to a module safely."""


@dataclass(frozen=True)
class Finding:
    """One result of `doctor erasure_journal`: a file of the folder or a container."""

    subject: str
    status: str
    text: str


# ── configuration ───────────────────────────────────────────────────────────


def journal_folder(config_dir: Path) -> Path | None:
    """`$PAPAIA_BACKUP_DIR/erasure-journal`, or None while the lifecycle profile is off
    (then no journal exists)."""
    env = common.parse_env_file(Path(config_dir) / ".env")
    profiles = {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",") if p.strip()}
    backup = env.get("PAPAIA_BACKUP_DIR", "")
    if "lifecycle" not in profiles or not backup:
        return None
    if not Path(backup).is_absolute():
        raise ErasureJournalError(f"PAPAIA_BACKUP_DIR must be an absolute path, not {backup!r}")
    return Path(backup) / JOURNAL_FOLDER


def check_module_name(name: object) -> str:
    """An add-on name usable as the name of its journal: the kit's module rule, and none
    of the core's own journals."""
    if not isinstance(name, str) or not _MODULE_RE.match(name):
        raise ErasureJournalError(
            f"add-on '{name}': its name cannot name an erasure journal "
            "(a-z, 0-9 and '-', starting with a letter, at most 40 characters)"
        )
    if name in CORE_SOURCES:
        raise ErasureJournalError(
            f"add-on '{name}': the erasure journal '{name}' belongs to the core"
        )
    return name


def writer_services(manifest: dict) -> list[str]:
    """The services that write the add-on's journal: those of the reserved actions
    `erasure-replay` and `person-erase` and the one behind its personal-area entry."""
    found: list[str] = []
    actions = manifest.get("actions")
    if isinstance(actions, dict):
        for action in WRITER_ACTIONS:
            spec = actions.get(action)
            if isinstance(spec, dict) and isinstance(spec.get("service"), str):
                found.append(spec["service"])
    exposes = manifest.get("exposes")
    if isinstance(exposes, list):
        for entry in exposes:
            if not isinstance(entry, dict) or entry.get("kind") != "me":
                continue
            address = entry.get("address")
            if isinstance(address, dict) and isinstance(address.get("service"), str):
                found.append(address["service"])
    bad = sorted({s for s in found if not _SERVICE_RE.match(s)})
    if bad:
        raise ErasureJournalError(f"not a service name: {', '.join(repr(s) for s in bad)}")
    return sorted(set(found))


def override_path(config_dir: Path, name: str) -> Path:
    return (
        Path(config_dir) / "overrides" / "addons"
        / f"docker-compose.{name}-{OVERRIDE_TAG}.override.yml"
    )


# ── the module's file ───────────────────────────────────────────────────────


def file_problem(path: Path, owner: int) -> str | None:
    """Why `path` is not a file only its own writer can change, or None."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "is missing"
    if stat.S_ISLNK(st.st_mode):
        return "is a symbolic link"
    if not stat.S_ISREG(st.st_mode):
        return "is not a regular file"
    if st.st_nlink != 1:
        return "has a second name (hard link)"
    if st.st_uid != owner:
        return "belongs to another account"
    if stat.S_IMODE(st.st_mode) & 0o022:
        return "can be written by other accounts"
    return None


def _epoch(folder: Path):
    """The target's `epoch` through the kit's reader. ErasureJournalError when it cannot
    be read: then nobody can tell whether a journal existed."""
    # Imported here: lib.node_shell and the steps it runs on a node reach this module, and a
    # node has PyYAML but not papaia-kit, which only papaia-ctl's runtime environment carries.
    try:
        from papaia_kit.erasure import JournalCorruptError, JournalUnavailableError, read_epoch
    except ModuleNotFoundError:
        raise ErasureJournalError(
            f"the erasure epoch in {folder} cannot be read: this Python has no papaia-kit"
        ) from None
    try:
        return read_epoch(Path(folder))
    except (JournalUnavailableError, JournalCorruptError) as exc:
        raise ErasureJournalError(f"the erasure epoch in {folder} cannot be read: {exc}; "
                                  "no journal is created next to it.") from None  # fmt: skip


def recorded_entries(folder: Path, module: str) -> int:
    """How many entries of `module` the target's `epoch` records (its `seq`, written by
    papaia-lifecycle); 0 without an epoch or an entry for the module."""
    epoch = _epoch(folder)
    return 0 if epoch is None else epoch.seq_of(check_module_name(module))


def missing_journal(folder: Path, module: str) -> str | None:
    """`journal_missing` and why, when `<module>.jsonl` is gone although a journal existed
    (the epoch counts entries of the module, or cannot be read); None otherwise, also
    without a folder (an unmounted target is reported elsewhere)."""
    folder = Path(folder)
    if not folder.is_dir():
        return None
    path = folder / f"{check_module_name(module)}.jsonl"
    if os.path.lexists(path):
        return None
    try:
        recorded = recorded_entries(folder, module)
    except ErasureJournalError as exc:
        return f"journal_missing: {path} is missing and {exc}"
    if not recorded:
        return None
    return (
        f"journal_missing: the erasure journal {path} is gone, but the epoch at the backup "
        f"target records {recorded} entr{'y' if recorded == 1 else 'ies'} of '{module}'. An "
        "empty journal would bring erased persons back at the next replay, so none is "
        "created and the add-on does not start. Restore the journal from the mirror or from "
        "the module's local copy; when neither has it, 'papaia-ctl erasure-journal "
        f"accept-loss --module={module} --confirm' records the loss (docs/lifecycle.md)."
    )


def core_modules(config_dir: Path) -> dict[str, tuple[str, ...]]:
    """The journals of the core services whose profile is on: name -> writer services."""
    env = common.parse_env_file(Path(config_dir) / ".env")
    profiles = {p.strip() for p in env.get("COMPOSE_PROFILES", "").split(",")}
    return dict(entry for profile, entry in CORE_MODULES.items() if profile in profiles)


Creator = Callable[[str], "str | None"]


def lifecycle_creator(config_dir: Path, *, run=None) -> Creator:
    """Where the journal folder is read-only (papaia-manager), papaia-lifecycle, the one
    core service that mounts it read-write, creates an add-on's empty journal: `docker
    exec` of the fixed `lifecycle.py journal-create` into the running service of this
    installation, the name as JSON on stdin (`startgate.lifecycle_runner`). The callable
    returns None once papaia-lifecycle made the file or found one, otherwise why not."""
    from . import startgate

    root = common.parse_env_file(Path(config_dir) / ".env")
    call = run or startgate.lifecycle_runner(root.get("COMPOSE_PROJECT_NAME") or "papaia")

    def create(module: str) -> str | None:
        name = check_module_name(module)
        try:
            done = call(["journal-create", f"--module={name}"])
        except (OSError, subprocess.SubprocessError, startgate.StartgateError) as exc:
            return f"papaia-lifecycle could not be asked ({exc.__class__.__name__})"
        if done.returncode == 0:
            return None
        if (done.stderr or "").strip() == "papaia-lifecycle does not run":
            return "papaia-lifecycle does not run"
        if "invalid choice" in (done.stderr or ""):
            return "papaia-lifecycle is older than this papaia-ctl and cannot create it"
        return "papaia-lifecycle refused to create it"

    return create


def ensure_journal_file(folder: Path, module: str, owner: int, *,
                        create: Creator | None = None, hand_over: bool = False) -> None:
    """Create `<folder>/<module>.jsonl` empty with mode 0600, or check the one there. A
    missing folder (an unmounted target) is left alone: the mount then refuses to start
    the module, which is the safe outcome. A missing journal that existed is never
    created again (`missing_journal`): the module's mount then has no file, and Compose
    refuses to start it, while the render goes on for everything else. Where the folder
    is read-only, `create` (lifecycle_creator) has papaia-lifecycle make the file.
    `hand_over`: a run as root gives the file it makes to `owner`, by its descriptor."""
    if not folder.is_dir():
        return
    path = folder / f"{check_module_name(module)}.jsonl"
    if missing_journal(folder, module) is not None:
        return
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                     0o600)
    except FileExistsError:
        problem = file_problem(path, owner)
        if problem is not None:
            raise ErasureJournalError(
                f"the erasure journal {path} {problem}; it is not handed to the module. "
                "Check who changed it, restore it from the mirror or the local copy, and "
                "render again."
            ) from None
        return
    except OSError as exc:
        if exc.errno != errno.EROFS:
            raise
        # papaia-manager mounts the journal folder read-only: papaia-lifecycle makes the
        # file. Without it the journal stays missing, and Compose would refuse the module
        # with a bare "path does not exist".
        reason = "the journal folder is mounted read-only (as in papaia-manager)"
        if create is not None:
            reason = create(module) or ""
            if not reason:
                problem = file_problem(path, owner)
                if problem is None:
                    return
                raise ErasureJournalError(
                    f"the erasure journal {path} {problem} after papaia-lifecycle created "
                    "it; it is not handed to the module. Check who changed it, and render "
                    "again."
                ) from None
        raise ErasureJournalError(
            f"the erasure journal {path} of the new add-on '{module}' cannot be created "
            f"here: {reason}. Start the stack, or run 'papaia-ctl addon start {module}' on "
            "the host once; that creates the empty journal, and the add-on starts from here "
            "afterwards."
        ) from None
    try:
        # By the descriptor of the file just created, never by its path: what stands there
        # a moment later may be another file.
        if hand_over and hasattr(os, "geteuid") and os.geteuid() == 0:
            os.fchown(fd, owner, -1)
    finally:
        os.close(fd)


def addon_journal_problem(config_dir: Path, repo_root: Path, name: str) -> str | None:
    """Why the add-on `name` must not start because of its journal (`journal_missing`), or
    None: also for an add-on without writer services or with the lifecycle profile off."""
    from . import deployment  # deployment imports compat, which imports this module

    folder = journal_folder(Path(config_dir))
    if folder is None:
        return None
    deployed = deployment.load(Path(config_dir)) or {}
    entry = next((a for a in deployed.get("addons") or []
                  if isinstance(a, dict) and a.get("name") == name), None)  # fmt: skip
    if entry is None or not _active_writers(entry, name, repo_root):
        return None
    return missing_journal(folder, name)


def loss_to_accept(config_dir: Path, module: str) -> tuple[Path, int]:
    """The journal folder and the entries the epoch records of `module`, when its journal
    is lost and the loss can be accepted; ErasureJournalError otherwise (no folder, the
    journal exists, the epoch records no entries of the module or cannot be read)."""
    folder = journal_folder(Path(config_dir))
    if folder is None or not folder.is_dir():
        raise ErasureJournalError("the lifecycle profile is off or the backup target is not "
                                  "mounted: there is no journal folder.")  # fmt: skip
    module = check_module_name(module)
    path = folder / f"{module}.jsonl"
    if os.path.lexists(path):
        raise ErasureJournalError(f"{path} exists: there is no loss to accept.")
    recorded = recorded_entries(folder, module)
    if not recorded:
        raise ErasureJournalError(f"the epoch records no entries of '{module}': its journal "
                                  "is created at the next start without a decision.")  # fmt: skip
    return folder, recorded


def accept_loss(config_dir: Path, module: str) -> int:
    """The operator's decision that `module`'s lost journal is not coming back: an empty
    journal is created (0600, the account that owns the configuration directory, as the
    render makes it). `epoch` is left alone: it belongs to papaia-lifecycle, which writes
    it under its own lock. Returns the entries the epoch records of the module."""
    folder, recorded = loss_to_accept(config_dir, module)
    path = folder / f"{module}.jsonl"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, 0o600)
    os.close(fd)
    owner = os.stat(config_dir).st_uid
    if os.lstat(path).st_uid != owner:
        os.chown(path, owner, -1, follow_symlinks=False)
    return recorded


# The core journals in which every person erasure leaves an entry `erase_subject` naming its
# request (lib/person.py); the module journals name the person only by an HMAC.
PERSON_JOURNALS = ("core-chat", "model-gateway", "knowledge-base")
_PERSON_REQUEST_REF = re.compile(
    r"\Aperson_request:([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\Z"
)


def person_erasures(folder: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """The person erasures the core journals at the target name: (day, request id), oldest
    first, one per request; and the core journals that could not be read. `papaia-ctl
    person status <request>` shows the person. An erasure that ran without the chat, the
    gateway and the search server paths is in none of them."""
    found: dict[str, str] = {}
    unreadable: list[str] = []
    for source in PERSON_JOURNALS:
        try:
            fd = os.open(Path(folder) / f"{source}.jsonl", os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC)
        except FileNotFoundError:
            continue
        except OSError:
            unreadable.append(source)
            continue
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(MAX_JOURNAL_BYTES + 1)
        if len(data) > MAX_JOURNAL_BYTES:
            unreadable.append(source)
            continue
        for raw in data[: data.rfind(b"\n") + 1].splitlines():
            try:
                line = json.loads(raw) if len(raw) <= MAX_LINE_BYTES else None
            except (ValueError, RecursionError):
                line = None
            if not isinstance(line, dict) or line.get("kind") != "erase_subject":
                continue
            ref, at = line.get("object_ref"), line.get("at")
            match = _PERSON_REQUEST_REF.match(ref) if isinstance(ref, str) else None
            if match is None or not isinstance(at, str) or len(at) < 10:
                continue
            day = at[:10]
            request = match.group(1)
            if request not in found or day < found[request]:
                found[request] = day
    return sorted((day, request) for request, day in found.items()), unreadable


def module_override(folder: Path, module: str, services: list[str]) -> dict:
    """The compose override that hands `module` its own journal file and nothing else."""
    def bind() -> dict:
        return {
            "type": "bind",
            "source": str(folder / f"{module}.jsonl"),
            "target": f"{CONTAINER_DIR}/{module}.jsonl",
            "read_only": False,
            # An unmounted target must not turn into an empty journal on the host's disk.
            "bind": {"create_host_path": False},
        }
    return {"services": {s: {"tmpfs": [TMPFS], "volumes": [bind()]} for s in services}}


def _compose_services(addon_path: Path) -> set[str]:
    try:
        document = yaml.safe_load((addon_path / "docker-compose.yml").read_text("utf-8"))
    except (OSError, yaml.YAMLError):
        return set()
    services = document.get("services") if isinstance(document, dict) else None
    return {str(s) for s in services} if isinstance(services, dict) else set()


def _active_writers(addon: dict, name: str, repo_root: Path) -> list[str]:
    """The writer services of one deployment entry that its compose file has; none for an
    inactive add-on. ErasureJournalError for a malformed declaration."""
    from . import deployment  # deployment imports compat, which imports this module

    if not addon.get("active") or not addon.get("path"):
        return []
    path = deployment.resolve_addon_path(addon, repo_root)
    manifest, _ = deployment.load_addon_manifest(path)
    if not manifest:
        return []
    try:
        declared = writer_services(manifest)
    except ErasureJournalError as exc:
        raise ErasureJournalError(f"add-on '{name}': {exc}") from None
    present = _compose_services(path)
    return [s for s in declared if s in present]


def writer_addons(config_dir: Path, repo_root: Path) -> list[str]:
    """The active add-ons with at least one writer service. Each of them reads the
    installation key `security/erasure-hmac`, with or without the lifecycle profile: without
    it the module has no journal at the backup target, only its local copy, and names
    persons there under the same key. So the core makes the key for them
    (lib/render_core.py); the journal file and its mount stay with the profile."""
    from . import deployment  # deployment imports compat, which imports this module

    deployed = deployment.load(Path(config_dir)) or {}
    found: list[str] = []
    for addon in deployed.get("addons") or []:
        name = addon.get("name") if isinstance(addon, dict) else None
        if not isinstance(name, str) or not name or "/" in name:
            continue
        if _active_writers(addon, name, repo_root):
            found.append(name)
    return sorted(found)


def generate_overrides(config_dir: Path, repo_root: Path) -> list[Path]:
    """Write the journal override of every active add-on with writer services and create
    its journal file; remove the override of every other add-on, and of all while the
    lifecycle profile is off. Raises ErasureJournalError for a file the core cannot hand
    over safely, so the add-on does not start with it."""
    # deployment imports compat, which imports this module; core_journal imports it too
    from . import core_journal, deployment

    config_dir = Path(config_dir)
    folder = journal_folder(config_dir)
    deployed = deployment.load(config_dir) or {}
    owner = os.stat(config_dir).st_uid
    create = lifecycle_creator(config_dir)
    written: list[Path] = []
    for addon in deployed.get("addons") or []:
        name = addon.get("name") if isinstance(addon, dict) else None
        if not isinstance(name, str) or not name or "/" in name:
            continue
        out = override_path(config_dir, name)
        services: list[str] = []
        if folder is not None:
            services = _active_writers(addon, name, repo_root)
        if not services or folder is None:
            out.unlink(missing_ok=True)
            continue
        check_module_name(name)
        if core_journal.module(name) is not None or any(
                name == journal for journal, _services in CORE_MODULES.values()):
            raise ErasureJournalError(
                f"add-on '{name}': the erasure journal '{name}' belongs to the core"
            )
        ensure_journal_file(folder, name, owner, create=create)
        out.parent.mkdir(parents=True, exist_ok=True)
        override = module_override(folder, name, services)
        common.atomic_write(out, common.generated_override_text(override))
        written.append(out)
    return written


# ── the add-on's own compose file ───────────────────────────────────────────


def _short_source(volume: str) -> str | None:
    """The source of a short-syntax volume `src:dst[:mode]`; a `${VAR:-default}` in it
    may itself hold a colon."""
    depth = 0
    for index, char in enumerate(volume):
        if char == "{" and volume[index - 1:index] == "$":
            depth += 1
        elif char == "}" and depth:
            depth -= 1
        elif char == ":" and not depth:
            return volume[:index]
    return None


def _touches_target(source: str) -> bool:
    if "PAPAIA_BACKUP_DIR" in source:
        return True
    return JOURNAL_FOLDER in PurePosixPath(source).parts


def compose_problems(addon_path: Path) -> list[str]:
    """Mounts of the add-on's compose file that reach the backup target or the journal
    folder: a bind source or a local volume's `device` naming `PAPAIA_BACKUP_DIR` or a
    path through `erasure-journal`. Only the core mounts the journal (its override)."""
    try:
        document = yaml.safe_load((Path(addon_path) / "docker-compose.yml").read_text("utf-8"))
    except (OSError, yaml.YAMLError):
        return []  # a missing or broken file is reported where it is started
    if not isinstance(document, dict):
        return []
    problems: list[str] = []
    services = document.get("services")
    for service, body in (services.items() if isinstance(services, dict) else ()):
        volumes = body.get("volumes") if isinstance(body, dict) else None
        for volume in volumes if isinstance(volumes, list) else ():
            if isinstance(volume, str):
                source = _short_source(volume)
            elif isinstance(volume, dict):
                source = volume.get("source")
            else:
                source = None
            if isinstance(source, str) and _touches_target(source):
                problems.append(f"service '{service}' mounts {source}")
    volumes = document.get("volumes")
    for volume, body in (volumes.items() if isinstance(volumes, dict) else ()):
        options = body.get("driver_opts") if isinstance(body, dict) else None
        device = options.get("device") if isinstance(options, dict) else None
        if isinstance(device, str) and _touches_target(device):
            problems.append(f"volume '{volume}' binds {device}")
    return problems


# ── doctor ──────────────────────────────────────────────────────────────────


def _line_problem(path: Path, module: str) -> str | None:
    """The first line of `path` that is not a journal line of `module`: a line of another
    module (planted; the kit refuses to replay the file) or one that cannot be read."""
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        return f"cannot be read ({exc.strerror})"
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(MAX_JOURNAL_BYTES + 1)
    if len(data) > MAX_JOURNAL_BYTES:
        return f"is larger than {MAX_JOURNAL_BYTES // (1024 * 1024)} MiB"
    # A last line without a line break is a write that never completed; the kit ignores it.
    complete = data[: data.rfind(b"\n") + 1]
    for number, raw in enumerate(complete.splitlines(), start=1):
        if len(raw) > MAX_LINE_BYTES:
            return f"line {number} is too long"
        try:
            record = json.loads(raw)
        except ValueError:
            return f"line {number} cannot be read"
        owner = record.get("module") if isinstance(record, dict) else None
        if not isinstance(owner, str):
            return f"line {number} names no module"
        if owner != module:
            shown = owner if _MODULE_RE.match(owner) else "?"
            return (
                f"line {number} is a line of another module ({shown}): planted, so the "
                "journal is not replayed; find who wrote it before removing the line"
            )
    return None


def inspect_folder(folder: Path, owner: int | None = None) -> list[Finding]:
    """Every file of the journal folder: no link, one name, the installation's account,
    not writable by others; every journal holds lines of its own module only."""
    owner = os.stat(folder).st_uid if owner is None else owner
    findings: list[Finding] = []
    mode = stat.S_IMODE(os.stat(folder).st_mode)
    if mode & 0o022:
        # Another account could add, replace or remove a journal file in it.
        findings.append(Finding(JOURNAL_FOLDER, FAIL, "can be written by other accounts"))
    with os.scandir(folder) as scan:
        names = sorted(entry.name for entry in scan)
    if len(names) > MAX_FILES:
        return [*findings, Finding(JOURNAL_FOLDER, FAIL, f"holds more than {MAX_FILES} files")]
    for name in names:
        path = folder / name
        problem = file_problem(path, owner)
        if problem is None and name.endswith(".jsonl"):
            module = name[: -len(".jsonl")]
            if not _MODULE_RE.match(module):
                problem = "is no journal of a module"
            else:
                problem = _line_problem(path, module)
        findings.append(
            Finding(name, PASS, "ok") if problem is None else Finding(name, FAIL, problem)
        )
    return findings


def _forms(path: Path | str) -> set[PurePosixPath]:
    """A path as given and with its links resolved: Docker reports the bind source as
    Compose named it, which may run through a link (/tmp on macOS)."""
    return {PurePosixPath(os.path.normpath(str(path))),
            PurePosixPath(os.path.realpath(str(path)))}


def _destination(mount: object) -> PurePosixPath | None:
    target = mount.get("Destination") if isinstance(mount, dict) else None
    if not isinstance(target, str) or not target.startswith("/"):
        return None
    return PurePosixPath(os.path.normpath(target))


def _masked(mount: dict, sources: set[PurePosixPath], folders: set[PurePosixPath],
            mounts: list) -> bool:
    """Whether the folder, reached through the parent mount `mount`, is covered in the
    container by a deeper mount: papaia-manager mounts the backup target read-write and the
    journal folder read-only over it (overrides/docker-compose.manager-erasure-journal
    .override.yml), so through the parent it reaches the read-only mount, never the folder.
    The deeper mount is judged on its own."""
    destination = _destination(mount)
    if destination is None:
        return False
    views = {destination / f.relative_to(s) for s in sources for f in folders
             if f != s and f.is_relative_to(s)}
    for other in mounts:
        if other is mount:
            continue
        covering = _destination(other)
        if covering is None or covering == destination:
            continue
        if covering.is_relative_to(destination) and any(
                view.is_relative_to(covering) for view in views):
            return True
    return False


def inspect_mounts(
    container: str, mounts: object, folder: Path, *, role: str, own: str | None = None
) -> list[Finding]:
    """The bind mounts of one container that reach the journal folder.

    `role` is `lifecycle` (papaia-lifecycle, may write the folder), `core` (may read it)
    or `module` (may mount `own`, its journal file, and nothing else there). A mount of a
    parent of the folder does not reach it when a deeper mount of the same container
    covers the folder's place in it (`_masked`)."""
    findings: list[Finding] = []
    folders = _forms(folder)
    every = mounts if isinstance(mounts, list) else []
    for mount in every:
        if not isinstance(mount, dict) or mount.get("Type") != "bind":
            continue
        source = mount.get("Source")
        if not isinstance(source, str) or not source.startswith("/"):
            continue
        writable = mount.get("RW") is not False
        sources = _forms(source)
        whole = any(s == f or f.is_relative_to(s) for s in sources for f in folders)
        inside = not whole and any(s.is_relative_to(f) for s in sources for f in folders)
        if not whole and not inside or role == "lifecycle":
            continue
        if whole and _masked(mount, sources, folders, every):
            continue
        if inside and own is not None and any(s.name == own and s.parent in folders
                                              for s in sources):
            continue
        if whole:
            what = "every erasure journal and epoch"
            if writable:
                findings.append(Finding(container, FAIL, (
                    f"shared read-write mount of {source} ({what}); only papaia-lifecycle "
                    "may write the journal folder: remove the mount")))
            elif role == "module":
                findings.append(Finding(container, WARN, f"reads {what} through {source}"))
            continue
        name = PurePosixPath(source).name
        if writable:
            findings.append(Finding(container, FAIL, (
                f"can write {name} of the erasure journal folder, which is not its own: "
                "remove the mount")))
        elif role == "module":
            findings.append(Finding(container, WARN, f"reads {name}, which is not its own"))
    return findings

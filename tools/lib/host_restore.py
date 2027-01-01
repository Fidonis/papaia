"""Restore after the loss of the host (BE-18a, RE-88).

When only the backup target and the operator's key are left, the operator must find the
release the newest point was taken with before there is a checkout to run `papaia-ctl`
from, and must be able to see that deletions made after that point did not come back.

* Every restore point holds an unencrypted file `<target>/<point>/RELEASE` with the core
  tag, the suite version and the installation id (no person, no key). `<target>/latest/`
  holds a copy of the `RELEASE` of the newest good point of the whole stack and its id in
  `POINT`, so `latest/RELEASE` is readable with any text editor or file browser.
* `restore --from=<target>` reads the point's `RELEASE` and stops before anything is
  touched when the checkout is another release; the message names `git checkout <tag>`.
* The erasure probe, after the modules have started again: every object the journal at
  the target lists as deleted since the point is back in the restored data, so the module
  owning it must have applied its journal (`erasure-replay`) in this restore. The probe
  passes for a module only with that run in the host's audit journal (same correlation id,
  same point, exit 0) and nothing left due; otherwise it fails and names the module. The
  core's own sources (`identity`, `core-chat`, `model-gateway`) are replayed by the core,
  not by an add-on, and are listed without deciding the result.
"""

from __future__ import annotations

import ast
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import (
    backup,
    backup_crypt,
    common,
    compat,
    core_journal,
    deployment,
    envtree,
    erasure_journal,
    erasure_targetless,
    images,
    model_usage,
    module_actions,
    suite,
    topology,
)

RELEASE_NAME = "RELEASE"
LATEST_DIR = "latest"
POINT_NAME = "POINT"
JOURNAL_FOLDER = "erasure-journal"
CORE_SOURCES = ("identity", "core-chat", "model-gateway")
# Core services that apply their own journal before they serve.
SELF_REPLAYED = frozenset(name for name, _ in erasure_journal.CORE_MODULES.values())

MAX_RELEASE_BYTES = 2048
MAX_JOURNAL_BYTES = 64 * 1024 * 1024
MAX_JOURNAL_LINE = 4096
MAX_AUDIT_BYTES = 256 * 1024 * 1024
MAX_MODULES = 200

_RELEASE_FIELDS = {"id", "tag", "suite", "installation_id"}
_REQUIRED = {"id", "tag", "suite"}
_POINT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_TAG_RE = re.compile(r"\Av\d{1,4}\.\d{1,4}\.\d{1,4}(-[0-9A-Za-z.-]{1,32})?\Z")
_SUITE_RE = re.compile(r"\A(\d{1,4}\.\d{1,4}\.\d{1,4}(-[0-9A-Za-z.-]{1,32})?|none)\Z")
_UUID_RE = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_MODULE_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,63}\Z")
_LINE_RE = re.compile(r"\A([a-z_]{1,32}): ([^\s]{1,80})\Z")


class CheckoutMismatchError(backup.BackupError):
    """The checkout is another release than the restore point was taken with."""


# ─────────────────────────────────────────────────────────────────────────
# RELEASE
# ─────────────────────────────────────────────────────────────────────────


def core_tag(repo_root: Path) -> str:
    """The release tag of the checkout: `v` and the VERSION file."""
    return "v" + envtree.resolve_platform_version(Path(repo_root))


def suite_version(repo_root: Path) -> str:
    """The suite of the compatibility matrix whose core range holds the checkout."""
    try:
        matrix = suite.load_matrix(Path(repo_root))
    except suite.SuiteError:
        return "none"
    if matrix is None:
        return "none"
    row, _before = suite.matrix_rows(matrix, envtree.resolve_platform_version(Path(repo_root)))
    return str(row["suite"]) if row else "none"


def release_text(point_id: str, tag: str, suite_name: str, installation_id: str | None) -> str:
    lines = [
        "# papaia restore point. Before restoring it on a new host, check out this tag:",
        f"#   git checkout {tag}",
        f"id: {point_id}",
        f"tag: {tag}",
        f"suite: {suite_name}",
    ]
    if installation_id:
        lines.append(f"installation_id: {installation_id}")
    return "\n".join(lines) + "\n"


def write_release(snapshot: Path, point_id: str, repo_root: Path, config_dir: Path) -> dict:
    """Write `<snapshot>/RELEASE` for the point and return its fields."""
    installation = backup_crypt.installation_id(Path(config_dir))
    text = release_text(point_id, core_tag(repo_root), suite_version(repo_root), installation)
    release = _parse_release(text, "RELEASE")
    common.atomic_write(Path(snapshot) / RELEASE_NAME, text)
    return release


def _parse_release(text: str, where: str) -> dict:
    fields: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _LINE_RE.match(line)
        if match is None or match.group(1) not in _RELEASE_FIELDS or match.group(1) in fields:
            raise backup.BackupError(f"{where} is not a RELEASE file of a restore point")
        fields[match.group(1)] = match.group(2)
    missing = _REQUIRED - set(fields)
    if missing:
        raise backup.BackupError(f"{where} lacks {', '.join(sorted(missing))}")
    checks = (("id", _POINT_RE), ("tag", _TAG_RE), ("suite", _SUITE_RE),
              ("installation_id", _UUID_RE))
    for name, pattern in checks:
        if name in fields and not pattern.match(fields[name]):
            raise backup.BackupError(f"{where}: {name} is not valid")
    return fields


def read_release(path: Path) -> dict:
    """The fields of a RELEASE file; BackupError when it is not one."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise backup.BackupError(f"{path} is missing or not a regular file")
    with open(path, "rb") as fh:
        raw = fh.read(MAX_RELEASE_BYTES + 1)
    if len(raw) > MAX_RELEASE_BYTES:
        raise backup.BackupError(f"{path} is too large to be a RELEASE file")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise backup.BackupError(f"{path} is not text") from None
    return _parse_release(text, str(path))


def point_release(snapshot: Path) -> dict | None:
    """The RELEASE of a point, or None for a point taken before RELEASE files existed."""
    path = Path(snapshot) / RELEASE_NAME
    if not path.exists() and not path.is_symlink():
        return None
    return read_release(path)


def update_latest(backup_dir: Path) -> str | None:
    """Point `<target>/latest/` at the newest good point of the whole stack; remove it when
    there is none. Returns the id it names."""
    backup_dir = Path(backup_dir)
    latest = backup_dir / LATEST_DIR
    if latest.is_symlink() or (latest.exists() and not latest.is_dir()):
        raise backup.BackupError(f"{latest} is not a directory papaia-ctl wrote")
    entry = backup.latest_entry(backup.load_index(backup_dir))
    release = None
    if entry is not None:
        try:
            release = point_release(backup.snapshot_path(backup_dir, entry))
        except backup.BackupError:
            release = None
    if entry is None or release is None:
        for name in (POINT_NAME, RELEASE_NAME):
            (latest / name).unlink(missing_ok=True)
        if latest.is_dir() and not any(latest.iterdir()):
            latest.rmdir()
        return None
    text = release_text(release["id"], release["tag"], release["suite"],
                        release.get("installation_id"))
    common.atomic_write(latest / RELEASE_NAME, text)
    common.atomic_write(latest / POINT_NAME, str(entry["id"]) + "\n")
    return str(entry["id"])


def check_checkout(release: dict, repo_root: Path) -> None:
    """Refuse a checkout of another release than the point's."""
    current = core_tag(repo_root)
    if release["tag"] != current:
        raise CheckoutMismatchError(
            f"Restore point {release['id']} was taken with papaia {release['tag']}; this "
            f"checkout is {current}. Check out the release of the point, then run the "
            f"restore again:\n  git checkout {release['tag']}\nNothing was changed."
        )


def check_point_target(backup_dir: Path, release: dict | None, *, required: bool) -> None:
    """The target is a confirmed backup target (`.papaia-target`, BE-15) and the point
    belongs to its installation. `required` for a fresh host, which has nothing else to
    tell an unmounted share or a wrong directory from the target."""
    target_id = backup_crypt.target_installation(Path(backup_dir))
    if target_id is None:
        if required:
            raise backup.BackupError(
                f"{backup_dir} is not a confirmed backup target (no "
                f"{backup_crypt.TARGET_FILE}). Mount the target and name it with --from."
            )
        return
    point_id = (release or {}).get("installation_id")
    if point_id and point_id != target_id:
        raise backup.BackupError(
            f"Restore point {release['id']} belongs to another installation ({point_id}) "
            f"than the target {backup_dir} ({target_id}). Nothing was changed."
        )


# ─────────────────────────────────────────────────────────────────────────
# erasure probe
# ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ModuleProbe:
    module: str
    journaled: int
    result: str  # pass | fail | core | open (may be back, no reason to stop the restore)
    reason: str


@dataclass
class ProbeResult:
    modules: list[ModuleProbe] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(m.result != "fail" for m in self.modules)


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _since(path: Path, module: str, created: datetime) -> int:
    """How many entries of the journal were written at or after `created`. ValueError
    when the file cannot be read as the journal of `module`."""
    return sum(at >= created for _line, at in _lines(path, module))


def _lines(path: Path, module: str) -> list[tuple[dict, datetime]]:
    """The entries of the journal of `module` with their times; ValueError when the file
    cannot be read as that journal."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise ValueError("unreadable") from None
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(MAX_JOURNAL_BYTES + 1)
    return journal_entries(data, module)


def journal_entries(data: bytes, module: str) -> list[tuple[dict, datetime]]:
    """The entries of the journal of `module` in `data`; ValueError when it cannot be read
    as that journal."""
    if len(data) > MAX_JOURNAL_BYTES:
        raise ValueError("too large")
    entries = []
    # A last line without a line break is a write that never completed.
    for raw in data[: data.rfind(b"\n") + 1].splitlines():
        if len(raw) > MAX_JOURNAL_LINE:
            raise ValueError("line too long")
        try:
            line = json.loads(raw)
        except (ValueError, RecursionError):
            raise ValueError("not json") from None
        if (
            not isinstance(line, dict)
            or line.get("module") != module
            or type(line.get("seq")) is not int
            or not isinstance(line.get("kind"), str)
            or not isinstance(line.get("object_ref"), str)
        ):
            raise ValueError("not an entry of this journal")
        at = _timestamp(line.get("at"))
        if at is None:
            raise ValueError("no valid time")
        entries.append((line, at))
    return entries


# ─────────────────────────────────────────────────────────────────────────
# erased data must not come back
# ─────────────────────────────────────────────────────────────────────────

# The start gate applies the journals `core-chat` and `model-gateway` again only when it is
# set back with Keycloak's database, and it needs the accounts of that database to find the
# people in them. The request log of agentgateway names a person by the pseudonym of the
# chat account id, so its erasures are found only with the chat's accounts of the same
# time as well (lib/model_usage.py).
_USAGE_STORE = model_usage.VOLUME
_CHAT_STORE = "librechat-mongodb"
_ERASED_STORES = {
    _CHAT_STORE: ("core-chat", "chat data"),
    "litellm-postgresql": ("model-gateway", "model gateway data"),
    _USAGE_STORE: ("model-gateway", "the request log of agentgateway"),
}
_IDENTITY_STORE = "keycloak-postgresql"
_STORE_TITLES = {_IDENTITY_STORE: "Keycloak's database", _CHAT_STORE: "the chat's database"}


class ErasedDataError(backup.BackupError):
    """The restore would bring erased data back."""


def point_start(manifest: dict) -> datetime:
    """When the backup of the point began: an erasure after that may be missing in it."""
    started = _timestamp(manifest.get("started_at"))
    if started is not None:
        return started
    # A point of an earlier release: the id is the host's local time at the start and
    # `created_at` the end. The earlier one of the two, so that a doubt refuses.
    found = [_timestamp(manifest.get("created_at"))]
    try:
        found.append(datetime.strptime(str(manifest.get("id")), backup._ID_FORMAT)
                     .astimezone(timezone.utc))
    except ValueError:
        pass
    times = [t for t in found if t is not None]
    if not times:
        raise ErasedDataError(
            "Restore refused: the restore point does not say when it was taken, so it cannot "
            "be ruled out that it brings erased data back. Restore it with Keycloak's database."
        )
    return min(times)


def counted_from(manifest: dict) -> datetime:
    """From when on a journal entry counts as made since the point: when its backup began,
    since what was erased while it ran may be in it. An entry at that very time counts."""
    if _timestamp(manifest.get("created_at")) is None:
        raise backup.BackupError("the restore point has no valid creation time")
    return point_start(manifest)


# papaia-replay applies the journal `model-gateway` to the request log of agentgateway only
# if its image can. A checkout says that the pinned image can by passing this option to the
# service: an image without support for the request log refuses the option and does not
# start, so the option cannot outrun the image.
_REPLAY_SERVICE = "papaia-replay"
_REPLAY_USAGE_OPTION = "--usage-db"


def replay_knows_request_log(repo_root: Path) -> bool:
    """Whether this checkout runs a papaia-replay that applies erasures to the request log.
    Whatever cannot be read counts as not."""
    try:
        for path in compat.compose_files(Path(repo_root) / "src" / "docker-compose.yml"):
            services = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("services")
            body = (services or {}).get(_REPLAY_SERVICE)
            if not isinstance(body, dict):
                continue
            command = body.get("command") or []
            words = command.split() if isinstance(command, str) else [str(w) for w in command]
            return any(w == _REPLAY_USAGE_OPTION or w.startswith(f"{_REPLAY_USAGE_OPTION}=")
                       for w in words)
    except (OSError, ValueError, AttributeError, TypeError, yaml.YAMLError):
        return False
    return False


def check_request_log_can_be_erased(
    config_dir: Path, repo_root: Path, artifacts: list, *, whole: bool = False
) -> None:
    """Refuse to restore the request log of agentgateway while papaia-replay cannot apply
    erasures to it: the erased rows would come back and nothing would say so. It does not
    depend on what the journals hold. Without the profile `lifecycle` no journal is applied
    at all, which check_erased_stay_erased answers; a whole restore brings the point's own
    profiles, so the current ones do not count for it."""
    if not any(a.kind == "volume" and a.source.endswith(f"_{model_usage.VOLUME}")
               for a in artifacts):
        return
    if replay_knows_request_log(repo_root):
        return
    profiles = common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))
    if profiles and not whole and not {"lifecycle", model_usage.PROFILE} <= profiles:
        return
    raise ErasedDataError(
        "Restore refused: the papaia-replay of this release cannot apply erasures to the "
        "request log of agentgateway, so restoring the request log could bring erased data "
        "back unnoticed. Use a release whose papaia-replay handles the request log, or name "
        "the other databases to restore with --only."
    )


def check_erased_stay_erased(
    config_dir: Path, backup_dir: Path, manifest: dict, artifacts: list, *, whole: bool = False
) -> list[str]:
    """Refuse a restore that replaces chat or model gateway data without Keycloak's database
    (for the request log of agentgateway also without the chat's) while a journal records
    an erasure after the restore point, or cannot be read. Revoked model keys do not
    count: they are deleted again after the gateway is back, by the `start` that follows a
    restore on one host and by a distributed restore itself
    (model_gateway.replay_revocations).

    Only the profile `lifecycle` applies those journals again, the request log only while
    the profile `agentgateway` is on: without them the databases in the selection change
    nothing. A selection is refused all the same; a restore of a whole point, which cannot
    leave data out, goes through with the warnings returned."""
    volumes = [a.source for a in artifacts if a.kind == "volume"]
    env = common.parse_env_file(Path(config_dir) / ".env")
    profiles = common.cluster_profiles(env)
    replayed = "lifecycle" in profiles

    def selected(name: str) -> bool:
        return any(v.endswith(f"_{name}") for v in volumes)

    # (journal, what, whether the journal is applied again at all, the databases it needs)
    stores = []
    for name, (source, label) in _ERASED_STORES.items():
        if not selected(name):
            continue
        usage = name == _USAGE_STORE
        possible = replayed and (not usage or model_usage.PROFILE in profiles)
        needed = [_IDENTITY_STORE]
        if usage and "librechat" in profiles:
            needed.append(_CHAT_STORE)
        if not (possible and all(selected(n) for n in needed)):
            stores.append((source, label, possible, needed))
    if not stores:
        return []
    project = manifest.get("core_project") or "papaia"
    held = {a.get("target") for a in manifest.get("artifacts") or [] if isinstance(a, dict)}
    warnings: list[str] = []

    def refuse(reason: str, possible: bool, needed: list[str]) -> None:
        if whole and not possible:
            warnings.append(f"{reason} Erase those persons again after the restore.")
            return
        missing = [n for n in needed if not selected(n)]
        out = ("the chat, model gateway and request log data" if selected(_USAGE_STORE)
               else "the chat and model gateway data")
        if not possible:
            way_out = f"Leave {out} out with --only, or choose a later restore point."
        elif all(f"{project}_{n}" in held for n in missing):
            added = " and ".join(f"'volume:{project}_{n}'" for n in missing)
            way_out = f"Add {added} to --only, or restore the whole point."
        else:
            without = " and ".join(_STORE_TITLES[n] for n in missing
                                   if f"{project}_{n}" not in held)
            way_out = (f"This point holds no copy of {without}: choose a point that does, "
                       f"or leave {out} out with --only.")
        raise ErasedDataError(f"Restore refused: {reason} {way_out}")

    # The installation's own journal knows of later erasures than a copy of the target does;
    # the local copy holds what could not be written to the target yet.
    installed = env.get("PAPAIA_BACKUP_DIR", "")
    folders = [Path(backup_dir) / JOURNAL_FOLDER, Path(config_dir) / "state" / JOURNAL_FOLDER]
    if installed and not common.is_placeholder(installed):
        own = Path(installed) / JOURNAL_FOLDER
        if replayed and not own.is_dir():
            refuse(f"the erasure journal {own} is missing (is the backup target mounted?), so "
                   "it cannot be ruled out that this brings erased data back.",
                   stores[0][2], stores[0][3])
        folders.append(own)

    start = point_start(manifest)
    for source, label, possible, needed in stores:
        erased = set()
        for folder in folders:
            path = folder / f"{source}.jsonl"
            try:
                os.stat(path)
                lines = _lines(path, source)
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                refuse(f"the erasure journal {path} cannot be read, so it cannot be ruled out "
                       "that this brings erased data back.", possible, needed)
                continue
            erased.update(line.get("id") or line["seq"] for line, at in lines
                          if at >= start and line["kind"] != "key_revoke")
        if erased:
            if not replayed:
                why = "and without the profile lifecycle the erasure journal is not applied again"
            elif not possible:
                why = ("and without the profile agentgateway the erasure journal is not "
                       "applied to it")
            else:
                without = " and ".join(_STORE_TITLES[n] for n in needed if not selected(n))
                why = f"without {without}, and the erasure journal is then not applied again"
            refuse(f"{len(erased)} erasure(s) recorded after this restore point would be "
                   f"undone: the selection replaces {label} {why}.", possible, needed)
    return warnings


def _replays(config_dir: Path, restore_point: str, correlation_id: str) -> dict[str, str]:
    """{add-on: allowed|error} of the `erasure-replay` runs of this restore in the host's
    audit journal; the last run of an add-on counts."""
    path = Path(config_dir) / images.AUDIT_LOG
    runs: dict[str, str] = {}
    if not path.is_file():
        return runs
    if path.stat().st_size > MAX_AUDIT_BYTES:
        raise backup.BackupError(f"{path} is too large to search")
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            if correlation_id not in raw:
                continue
            try:
                row = json.loads(raw)
            except ValueError:
                continue
            detail = row.get("detail") if isinstance(row, dict) else None
            if (
                not isinstance(detail, dict)
                or row.get("event") != "module_action_run"
                or row.get("correlation_id") != correlation_id
                or detail.get("action") != "erasure-replay"
                or detail.get("restore_point") != restore_point
                or not isinstance(detail.get("addon"), str)
            ):
                continue
            runs[detail["addon"]] = "allowed" if row.get("result") == "allowed" else "error"
    return runs


def erasure_probe(
    config_dir: Path,
    repo_root: Path,
    backup_dir: Path,
    *,
    restore_point: str,
    manifest: dict,
    correlation_id: str,
    addons: list[str] | None = None,
) -> ProbeResult:
    """Check every journal at the target after a restore of `restore_point`, which
    `manifest` describes. `addons` narrows it to the add-ons of a scoped restore, and to the
    core modules that restore left due (lib/core_journal.py)."""
    if not _POINT_RE.match(restore_point or ""):
        raise backup.BackupError("restore point id is not valid")
    if not _UUID_RE.match(correlation_id or ""):
        raise backup.BackupError("correlation id is not a lowercase UUID")
    since = counted_from(manifest)
    folder = Path(backup_dir) / JOURNAL_FOLDER
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise backup.BackupError(f"{folder} is not a directory")
    journals = sorted(folder.glob("*.jsonl")) if folder.is_dir() else []
    if len(journals) > MAX_MODULES:
        raise backup.BackupError(f"{folder} holds more journals than modules can exist")

    installed: dict[str, dict] = {}
    for entry in deployment.active_addons(deployment.load(Path(config_dir)) or {}):
        name = str(entry.get("name") or "")
        if _MODULE_RE.match(name):
            installed[name] = entry
    wanted = None if addons is None else set(addons)
    modules = set(wanted or ()) | {p.stem for p in journals}
    pending = None
    try:
        pending = module_actions.load(Path(config_dir))
    except module_actions.ModuleActionError:
        pending = {"modules": {name: ["erasure-replay"] for name in modules}}
    replays = _replays(Path(config_dir), restore_point, correlation_id)
    # Add-ons that started without a journal at the target (lib/erasure_targetless.py).
    try:
        unproven = set(erasure_targetless.of_run(Path(config_dir), correlation_id))
    except ValueError as exc:
        raise backup.BackupError(str(exc)) from None
    modules |= {name for name in unproven if wanted is None or name in wanted}

    result = ProbeResult()
    for module in sorted(modules):
        core = core_journal.module(module)
        if wanted is not None and module not in wanted and not (
                core is not None
                and (module in replays or module in (pending or {}).get("modules", {}))):
            continue
        if not _MODULE_RE.match(module):
            result.modules.append(ModuleProbe(module[:64], 0, "fail", "journal_unreadable"))
            continue
        if module in unproven:
            result.modules.append(ModuleProbe(module, 0, "open", "not_applied"))
            continue
        path = folder / f"{module}.jsonl"
        try:
            count = _since(path, module, since) if path.exists() else 0
        except ValueError:
            result.modules.append(ModuleProbe(module, 0, "fail", "journal_unreadable"))
            continue
        if module in CORE_SOURCES or module in SELF_REPLAYED:
            result.modules.append(ModuleProbe(module, count, "core", "core_source"))
            continue
        if count == 0:
            result.modules.append(ModuleProbe(module, 0, "pass", "nothing_journaled"))
            continue
        state = _module_state(module, installed, repo_root, pending, replays) if core is None \
            else _core_state(core, Path(config_dir), Path(repo_root), pending, replays)
        result.modules.append(ModuleProbe(module, count, *state))
    return result


def _module_state(module: str, installed: dict, repo_root: Path, pending: dict | None,
                  replays: dict[str, str]) -> tuple[str, str]:
    entry = installed.get(module)
    if entry is None:
        return "fail", "not_installed"
    manifest, _problem = deployment.load_addon_manifest(
        deployment.resolve_addon_path(entry, Path(repo_root))
    )
    try:
        declared = module_actions.reserved_actions(manifest) if manifest else []
    except module_actions.ModuleActionError:
        declared = []
    if "erasure-replay" not in declared:
        return "fail", "no_replay_action"
    return _replay_state(module, pending, replays)


def _core_state(core: core_journal.CoreModule, config_dir: Path, repo_root: Path,
                pending: dict | None, replays: dict[str, str]) -> tuple[str, str]:
    if not core_journal.profile_on(config_dir, core):
        # Nothing of it runs. The render that brings it back with its journal marks the
        # replay due (core_journal.generate_override).
        return "pass", "applied_when_enabled"
    if not core_journal.supported(repo_root, core) or topology.is_distributed(config_dir):
        return "fail", "no_replay_action"
    return _replay_state(core.name, pending, replays)


def _replay_state(module: str, pending: dict | None,
                  replays: dict[str, str]) -> tuple[str, str]:
    if replays.get(module) == "error":
        return "fail", "replay_failed"
    if replays.get(module) != "allowed":
        return "fail", "replay_missing"
    if pending and "erasure-replay" in (pending.get("modules") or {}).get(module, []):
        return "fail", "replay_pending"
    return "pass", "replayed"


# Where a release names the journals its core applies or lists.
_JOURNAL_NAMES_IN = ("host_restore.py", "erasure_journal.py", "core_journal.py")


def failing_after_rollback(backup_dir: Path, manifest: dict,
                           show: Callable[[str], bytes | None]) -> list[tuple[str, int]]:
    """(module, entries) of the journals the erasure probe of another release will fail
    for once restore point `manifest` is back: entries since the point, of a module that
    is neither an add-on of the point nor named in the core of that release. `show` gives
    a file of that release by its path in the repository, None when there is none."""
    if show("tools/lib/host_restore.py") is None:
        return []  # that release has no probe
    known = {str(name) for name in manifest.get("addons") or []}
    for name in _JOURNAL_NAMES_IN:
        source = show(f"tools/lib/{name}")
        try:
            tree = ast.parse(source or b"")
        except SyntaxError as exc:
            raise backup.BackupError(f"{name} of the release cannot be read: {exc}") from None
        known |= {node.value for node in ast.walk(tree)
                  if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    since = counted_from(manifest)
    found = []
    for path in sorted((Path(backup_dir) / JOURNAL_FOLDER).glob("*.jsonl")):
        if path.stem in known:
            continue
        try:
            count = _since(path, path.stem, since)
        except ValueError as exc:
            raise backup.BackupError(f"{path} cannot be read as a journal: {exc}") from None
        if count:
            found.append((path.stem, count))
    return found


def record_probe(config_dir: Path, restore_point: str, result: ProbeResult,
                 correlation_id: str) -> None:
    """One journal row for the probe, with counts per module and no content."""
    passed = result.passed
    images.append_audit(Path(config_dir), module_actions._row(
        "restore", "erasure_probe", "check",
        "allowed" if passed else "error",
        None if passed else "erasure_probe_failed",
        {"id": restore_point, "result": "pass" if passed else "fail",
         "modules": {m.module: {"journaled": m.journaled, "result": m.result,
                                "reason": m.reason} for m in result.modules}},
        correlation_id,
    ))

"""What the core start gate still has to replay after a restore.

A plain `restore` replaces Keycloak's database and leaves the volume of papaia-lifecycle
alone: its state says that every entry of the journal is applied, so a deletion after the
restore point would stay undone. `plan_rewind` records how far back the gate has to go and
`apply_rewind` writes that into the gate's state (further down).

`restore --restart-clean` (a `rollback` uses it) and a restore after the loss of the host
leave papaia-lifecycle without its volume `papaia-lifecycle-key`. With no state of its own
the start gate (src/infra/lifecycle/lifecycle.py, StartGate) takes the whole journal
`identity` as its backlog, also the entries the restore point already holds. A reset of
credentials, a removed role without a group and a deactivation each deactivate the account,
so everyone who ever changed a password would be locked out by the restore.

papaia-ctl knows what the gate cannot: which point was restored. A backup records at its
begin what the journal holds (`mark`, `sign`; `erasure_journal` in the manifest: the last
`seq` and a digest of the entries up to it), and before the stack starts a restore writes the
gate's state into the empty volume, in the gate's own format (`prepare`):

- every entry after the recorded ones stays due, whatever its kind;
- of the recorded ones, deleted accounts and removed groups stay due: applied again they
  deactivate nobody;
- the generation is the one of `epoch`, the local copy of the journal is the target's, and
  nothing of chat or model gateway is marked as applied: the gate stays closed, replays and
  logs every account out as before;
- an add-on counts as applied only while its own replay is due on the host
  (lib/module_actions.py): it then starts after that replay succeeded, or not at all. The
  service has no way to replay an add-on's journal here and would keep its host closed.

Without a doubt only. In every other case `prepare` raises SeedError, and the caller leaves
the volume empty, which is the strict replay of the whole journal: a point without the
record, a record that is not the one the backup wrote, recorded entries the journal holds
differently now, or a journal or `epoch` that is missing or damaged. The record is
authenticated with the installation key `security/erasure-hmac`, which is at the backup target
only inside the encrypted archive of the configuration, together with the id of the point and
the checksum of Keycloak's database archive: whoever can write to the target can neither move
an entry before the point nor pair the record with an older database.

Over a state in use (`plan_rewind`, `apply_rewind`) only the position goes back: the last
applied entry of `identity` becomes the last one the point holds, or 0 without a record to rely
on, so the whole journal is replayed; chat and model gateway are replayed from their beginning.
Everything else in the state and in the volume stays. The plan is a file in the configuration
directory until it is written, so a restore that stopped on the way makes it up at the next
`start`.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path

from . import (
    backup,
    common,
    erasure_journal,
    erasure_verify,
    images,
    model_gateway,
    module_actions,
    startgate,
)

PROFILE = "lifecycle"
# The service's own volume (src/infra/lifecycle/docker-compose.yml).
VOLUME = "papaia-lifecycle-key"
KEYCLOAK_VOLUME = "keycloak-postgresql"
LOCAL_DIR = "erasure-journal"
FIELD = "erasure_journal"
# Marks a state written here, with the id of its restore point (_restore_seed_startgate).
MARK_FILE = "startgate-seed"
# The name a state taken back is unpacked under, before it replaces the state.
REWIND_SUFFIX = ".rewind"
_CONTEXT = b"papaia.restore-point-journal/1\n"
# The plan of a rewind not yet written into the volume, in the configuration directory.
PLAN_FILE = startgate.REWIND_PLAN_FILE
PLAN_FORMAT = "papaia.startgate-rewind/1"


class SeedError(Exception):
    """The gate's state cannot be prepared; it replays the whole journal."""


class StateUnreadable(SeedError):
    """The gate's own state does not read. The service reads it the same way and keeps the
    edge closed; after any other failure it would open on the state as it is."""


@dataclass
class Seed:
    archive: bytes
    due: int
    contained: int
    generation: int


@dataclass
class Rewind:
    archive: bytes
    due: int
    seq: int
    generation: int  # of the state it was applied to, 0 for one that has none yet


def volume_name(config_dir: Path) -> str | None:
    """The service's volume; None without the `lifecycle` profile."""
    root = common.parse_env_file(Path(config_dir) / ".env")
    if PROFILE not in common.cluster_profiles(root):
        return None
    return f"{root.get('COMPOSE_PROJECT_NAME') or 'papaia'}_{VOLUME}"


def _journal(repo_root: Path, backup_dir: Path):
    """(the service's module, its `epoch`, the journal `identity`) at the target."""
    try:
        lifecycle = model_gateway._lifecycle_module(Path(repo_root))
    except (model_gateway.ModelGatewayError, ImportError, OSError) as exc:
        raise SeedError(str(exc)) from None
    folder = Path(backup_dir) / erasure_journal.JOURNAL_FOLDER
    try:
        epoch = lifecycle.read_epoch(folder)
        place = lifecycle._Place("target", folder, lifecycle.IDENTITY_SOURCE)
    except (lifecycle.LifecycleError, OSError) as exc:
        raise SeedError(str(exc)) from None
    if place.state != "ok":
        raise SeedError(f"the journal {lifecycle.IDENTITY_SOURCE} is {place.state}")
    return lifecycle, epoch, place


def _digest(lifecycle, place, seq: int) -> str:
    """SHA-256 over the entries up to `seq`, in their order."""
    digest = hashlib.sha256()
    for entry in sorted(place.entries.values(), key=lambda e: e["seq"]):
        if entry["seq"] <= seq:
            digest.update(lifecycle._journal_line(entry))
    return digest.hexdigest()


def mark(config_dir: Path, repo_root: Path, backup_dir: Path) -> dict | None:
    """What the journal holds before a volume is read; None when it cannot be read or is
    empty. A backup never fails for it."""
    if volume_name(config_dir) is None:
        return None
    try:
        lifecycle, _epoch, place = _journal(repo_root, backup_dir)
    except SeedError:
        return None
    end = place.end()
    return {"seq": end, "sha256": _digest(lifecycle, place, end)} if end else None


def _mac(config_dir: Path, repo_root: Path, manifest: dict, seq: object, digest: object) -> str:
    database = f"{manifest.get('core_project')}_{KEYCLOAK_VOLUME}"
    sums = [a.get("sha256") for a in manifest.get("artifacts") or []
            if isinstance(a, dict) and a.get("target") == database]
    if len(sums) != 1 or not sums[0]:
        raise SeedError(f"the restore point does not hold {database} with its checksum")
    try:
        key = erasure_verify.read_key(Path(config_dir), Path(repo_root))
    except (erasure_verify.VerifyError, OSError) as exc:
        raise SeedError(str(exc)) from None
    text = "\n".join((str(manifest.get("id")), str(seq), str(digest), str(sums[0])))
    return hmac.new(key, _CONTEXT + text.encode(), hashlib.sha256).hexdigest()


def sign(config_dir: Path, repo_root: Path, manifest: dict, recorded: dict | None) -> dict:
    """The manifest's fields for what `mark` recorded; none when it cannot be signed."""
    if not recorded:
        return {}
    seq, digest = recorded.get("seq"), recorded.get("sha256")
    try:
        mac = _mac(config_dir, repo_root, manifest, seq, digest)
    except SeedError:
        return {}
    return {FIELD: {"seq": seq, "sha256": digest, "hmac": mac}}


def _recorded(config_dir: Path, repo_root: Path, manifest: dict) -> dict:
    record = manifest.get(FIELD)
    if not isinstance(record, dict) or type(record.get("seq")) is not int:
        raise SeedError("the restore point does not say what the erasure journal held")
    mac = _mac(config_dir, repo_root, manifest, record["seq"], record.get("sha256"))
    if not hmac.compare_digest(mac.encode(), str(record.get("hmac")).encode()):
        raise SeedError("the restore point's record of the erasure journal was changed")
    return record


def _tar(files: list[tuple[str, bytes | None, int]], uid: int, gid: int) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data, mode in files:
            info = tarfile.TarInfo(name)
            info.mode, info.uid, info.gid, info.mtime = mode, uid, gid, int(time.time())
            if data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _owner(root: dict[str, str], name: str) -> int:
    value = root.get(name) or "1000"
    if not value.isdecimal():
        raise SeedError(f"{name} in the root .env is not a number")
    return int(value)


def _position(config_dir: Path, repo_root: Path, backup_dir: Path, restore_point: str):
    """(the point, its record, the service's module, `epoch`, the journal `identity`) when the
    journal at the target can be relied on to say what the point holds; SeedError otherwise."""
    try:
        entry, _warnings = backup.resolve_restore_point(Path(backup_dir), restore_point)
        manifest = backup.read_manifest(backup.snapshot_path(Path(backup_dir), entry))
    except backup.BackupError as exc:
        raise SeedError(str(exc)) from None
    if manifest.get("id") != entry.get("id"):
        raise SeedError("the manifest of the restore point names another one")
    last = _recorded(config_dir, repo_root, manifest)
    lifecycle, epoch, place = _journal(repo_root, backup_dir)
    source = lifecycle.IDENTITY_SOURCE
    if epoch is None:
        raise SeedError("the erasure journal has no epoch")
    if epoch["seq"].get(source, 0) > place.end():
        raise SeedError(f"the journal {source} is shorter than the epoch records")
    if _digest(lifecycle, place, last["seq"]) != last["sha256"]:
        raise SeedError(f"the journal {source} holds other entries than at the restore point")
    return entry, last, lifecycle, epoch, place


def _due(lifecycle, place, seq: int) -> list[dict]:
    """The entries to apply after a restore to a point that holds the journal up to `seq`:
    every later one, and of the earlier ones those that deactivate nobody."""
    return [
        e for e in sorted(place.entries.values(), key=lambda e: e["seq"])
        if e["seq"] > seq
        or e["kind"] == "account_delete"
        or (e["kind"] == "role_revoke" and lifecycle._ROLE_GROUP_RE.match(e["object_ref"]))
    ]


def prepare(config_dir: Path, repo_root: Path, backup_dir: Path, restore_point: str) -> Seed:
    """The gate's state for the restored point."""
    entry, last, lifecycle, epoch, place = _position(
        config_dir, repo_root, backup_dir, restore_point)
    source = lifecycle.IDENTITY_SOURCE
    ordered = sorted(place.entries.values(), key=lambda e: e["seq"])
    due = _due(lifecycle, place, last["seq"])
    try:
        host_replays = (module_actions.load(Path(config_dir)) or {}).get("modules", {})
    except module_actions.ModuleActionError as exc:
        raise SeedError(str(exc)) from None
    applied = {name: seq for name, seq in epoch["seq"].items()
               if "erasure-replay" in host_replays.get(name, [])}
    state = lifecycle._new_gate_state()
    state.update(
        generation=epoch["generation"],
        applied={**applied, source: place.end()},
        pending=due,
        pending_core=True,
        chat_built=False,
    )
    root = common.parse_env_file(Path(config_dir) / ".env")
    # The state before the journal: cut off in between, the gate finds the entries missing in
    # its copy and replays all of them.
    archive = _tar(
        [
            (MARK_FILE, f"{entry['id']}\n".encode(), 0o600),
            (lifecycle.GATE_STATE_FILE,
             lifecycle.canonical(lifecycle._check_gate_state(state)), 0o600),
            (LOCAL_DIR, None, 0o700),
            (f"{LOCAL_DIR}/{source}.jsonl",
             b"".join(lifecycle._journal_line(e) for e in place.lines), 0o640),
        ],
        _owner(root, "UID"), _owner(root, "GID"),
    )
    return Seed(archive, len(due), sum(e["seq"] <= last["seq"] for e in ordered),
                epoch["generation"])


def record(config_dir: Path, restore_point: str, seed: Seed, correlation_id: str) -> None:
    """One row in the host's audit journal, counts only."""
    images.append_audit(Path(config_dir), module_actions._row(
        "restore", "startgate_seed", "write", "allowed", None,
        {"id": restore_point, "due": seed.due, "contained": seed.contained}, correlation_id,
    ))


def _private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def write(seed: Seed | Rewind, path: Path) -> None:
    """The archive, readable by this user alone: it names references, no person."""
    _private(path, seed.archive)


def _plan(restore_point: str, seq: int, entries: list[dict]) -> dict:
    return {"format": PLAN_FORMAT, "restore_point": restore_point, "seq": seq,
            "entries": entries}


def strict_plan(repo_root: Path, backup_dir: Path, restore_point: str) -> dict:
    """The rewind to the beginning of the journal: everything it holds is applied again."""
    try:
        _lifecycle, _epoch, place = _journal(repo_root, backup_dir)
    except SeedError:
        return _plan(restore_point, 0, [])
    return _plan(restore_point, 0, sorted(place.entries.values(), key=lambda e: e["seq"]))


def plan_rewind(config_dir: Path, repo_root: Path, backup_dir: Path,
                restore_point: str) -> tuple[dict, str | None]:
    """The plan for a restore that replaced Keycloak's database under a state in use, and
    why it goes back to the beginning of the journal when it does."""
    try:
        _entry, last, lifecycle, _epoch, place = _position(
            config_dir, repo_root, backup_dir, restore_point)
    except SeedError as exc:
        return strict_plan(repo_root, backup_dir, restore_point), str(exc)
    return _plan(restore_point, last["seq"], _due(lifecycle, place, last["seq"])), None


def write_plan(config_dir: Path, plan: dict) -> None:
    path = Path(config_dir) / PLAN_FILE
    staged = path.with_name(path.name + ".tmp")
    _private(staged, json.dumps(plan, sort_keys=True).encode())
    os.replace(staged, path)


def read_plan(config_dir: Path) -> dict | None:
    """The pending plan; None when there is none. A file that does not read as one goes back
    to the beginning of the journal: a damaged plan is never no plan."""
    path = Path(config_dir) / PLAN_FILE
    if not path.is_file():
        return None
    try:
        plan = json.loads(path.read_bytes())
        if (plan["format"] == PLAN_FORMAT and type(plan["seq"]) is int and plan["seq"] >= 0
                and isinstance(plan["entries"], list)):
            return _plan(str(plan["restore_point"]), plan["seq"], plan["entries"])
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    return _plan("unknown", 0, [])


def apply_rewind(config_dir: Path, repo_root: Path, plan: dict, state: bytes) -> Rewind:
    """The gate's state `state` taken back by `plan`, as an archive holding that file under a
    name of its own (the caller renames it over the state)."""
    try:
        lifecycle = model_gateway._lifecycle_module(Path(repo_root))
    except (model_gateway.ModelGatewayError, ImportError, OSError) as exc:
        raise SeedError(str(exc)) from None
    try:
        doc = lifecycle._check_gate_state(lifecycle._strict_json(state))
    except (lifecycle.LifecycleError, ValueError, RecursionError) as exc:
        raise StateUnreadable(f"the state of the start gate cannot be read: {exc}") from None
    source = lifecycle.IDENTITY_SOURCE
    try:
        for entry in plan["entries"]:
            lifecycle._check_entry(entry, source)
    except (ValueError, TypeError):
        # A damaged plan is never no plan: from the beginning, the journal holds the entries.
        plan = _plan(plan["restore_point"], 0, [])
    applied = dict(doc["applied"])
    applied[source] = min(applied.get(source, 0), plan["seq"])
    for name in lifecycle.CORE_SOURCES[1:]:
        applied.pop(name, None)
    try:
        pending = {e["id"]: e for e in [*plan["entries"], *doc["pending"]]}
        doc.update(
            applied=applied,
            pending=sorted(pending.values(), key=lambda e: e["seq"]),
            pending_core=True,
            chat_built=False,
            status="checking",
        )
        data = lifecycle.canonical(lifecycle._check_gate_state(doc))
    except (lifecycle.LifecycleError, KeyError, TypeError, ValueError) as exc:
        raise SeedError(f"the plan does not fit the state of the start gate: {exc}") from None
    root = common.parse_env_file(Path(config_dir) / ".env")
    archive = _tar(
        [(lifecycle.GATE_STATE_FILE + REWIND_SUFFIX, data, 0o600)],
        _owner(root, "UID"), _owner(root, "GID"),
    )
    return Rewind(archive, len(doc["pending"]), applied[source], doc["generation"] or 0)


def record_rewind(config_dir: Path, plan: dict, rewind: Rewind, correlation_id: str) -> None:
    """One row in the host's audit journal, counts only."""
    images.append_audit(Path(config_dir), module_actions._row(
        "restore", "startgate_rewind", "write", "allowed", None,
        {"id": plan["restore_point"], "due": rewind.due, "seq": rewind.seq}, correlation_id,
    ))

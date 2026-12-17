"""What the core start gate still has to replay after a restore into an empty volume.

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
"""

from __future__ import annotations

import hashlib
import hmac
import io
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
)

PROFILE = "lifecycle"
# The service's own volume (src/infra/lifecycle/docker-compose.yml).
VOLUME = "papaia-lifecycle-key"
KEYCLOAK_VOLUME = "keycloak-postgresql"
LOCAL_DIR = "erasure-journal"
FIELD = "erasure_journal"
# Marks a state written here, with the id of its restore point (_restore_seed_startgate).
MARK_FILE = "startgate-seed"
_CONTEXT = b"papaia.restore-point-journal/1\n"


class SeedError(Exception):
    """The gate's state cannot be prepared; it replays the whole journal."""


@dataclass
class Seed:
    archive: bytes
    due: int
    contained: int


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


def prepare(config_dir: Path, repo_root: Path, backup_dir: Path, restore_point: str) -> Seed:
    """The gate's state for the restored point."""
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
    ordered = sorted(place.entries.values(), key=lambda e: e["seq"])
    due = [
        e for e in ordered
        if e["seq"] > last["seq"]
        or e["kind"] == "account_delete"
        or (e["kind"] == "role_revoke" and lifecycle._ROLE_GROUP_RE.match(e["object_ref"]))
    ]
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
    return Seed(archive, len(due), sum(e["seq"] <= last["seq"] for e in ordered))


def record(config_dir: Path, restore_point: str, seed: Seed, correlation_id: str) -> None:
    """One row in the host's audit journal, counts only."""
    images.append_audit(Path(config_dir), module_actions._row(
        "restore", "startgate_seed", "write", "allowed", None,
        {"id": restore_point, "due": seed.due, "contained": seed.contained}, correlation_id,
    ))


def write(seed: Seed, path: Path) -> None:
    """The archive, readable by this user alone: it names references, no person."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(seed.archive)

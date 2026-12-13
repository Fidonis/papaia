"""A restore point that lacks an archive is named for what it is.

- a write that fails at the backup target (a full file system) is reported as that, with the
  path and the room left, not as a stream that is no tar.gz (the archive was read fine);
- `--exclude-volume=NAME` leaves a named volume out on purpose: unknown names are refused, the
  manifest records the volume with its reason, and the restore says it before it replaces
  anything;
- the volume sizes set against the room at the target are a warning before the first byte;
- `backup` hands `upgrade` what it needs to stop on an incomplete R0 (lib/sh/backup.sh).
"""

from __future__ import annotations

import errno
import io
import json
import random
from pathlib import Path

import pytest

from lib import age, backup, backup_crypt
from tests.test_backup_encrypted import _config, _core, _keys, _tar_gz
from tests.test_backup_encrypted_cli import _run, _stack

# ─────────────────────────────────────────────────────────────────────────
# sealing: a write that fails is not a bad stream
# ─────────────────────────────────────────────────────────────────────────


class _FullDisk:
    """A file that takes `room` bytes and then refuses, as a full file system does."""

    def __init__(self, path, room: int, code: int = errno.ENOSPC) -> None:
        self.path, self.room, self.code, self.written = path, room, code, 0
        self.handle = open(path, "wb")  # noqa: SIM115 - closed in __exit__

    def write(self, data: bytes) -> int:
        if self.written + len(data) > self.room:
            raise OSError(self.code, "No space left on device")
        self.written += len(data)
        return self.handle.write(data)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.handle.close()


def _stream() -> io.BytesIO:
    # Random bytes do not compress, like model files: the sealed file is as big as they are.
    noise = random.Random(7).randbytes(300_000)
    return io.BytesIO(_tar_gz({"./models/big.bin": noise, "./b": b"x" * 50_000}))


def test_a_full_target_is_named_as_such_and_leaves_nothing_behind(tmp_path, monkeypatch):
    ((_, key),) = _keys(1)
    target = tmp_path / "volumes" / "papaia_localai-models.tar.gz.age"
    monkeypatch.setattr(backup_crypt, "open", lambda path, mode: _FullDisk(path, 70_000),
                        raising=False)
    with pytest.raises(backup.BackupError) as raised:
        backup_crypt.seal(_stream(), target, [key])
    message = str(raised.value)
    assert "papaia_localai-models.tar.gz.age" in message
    assert "cannot write" in message and ".part" in message
    assert "No space left on device" in message
    assert "MB free" in message
    assert "backup target" in message
    assert "broken pipe" in message
    assert "not a tar.gz stream" not in message
    assert list(target.parent.iterdir()) == []


def test_a_full_target_at_the_last_chunk_is_named_as_well(tmp_path, monkeypatch):
    """The encryptor writes its final chunk when the stream ends: that write fails too."""
    ((_, key),) = _keys(1)
    target = tmp_path / "a.tar.gz.age"
    small = io.BytesIO(_tar_gz({"./f": b"y" * 1000}))
    # Room for the header only: the first (and last) chunk is what does not fit.
    monkeypatch.setattr(backup_crypt, "open", lambda path, mode: _FullDisk(path, 230),
                        raising=False)
    with pytest.raises(backup.BackupError, match="cannot write"):
        backup_crypt.seal(small, target, [key])
    assert list(tmp_path.iterdir()) == []


def test_a_quota_is_named_like_a_full_disk(tmp_path, monkeypatch):
    ((_, key),) = _keys(1)
    monkeypatch.setattr(
        backup_crypt, "open", lambda path, mode: _FullDisk(path, 70_000, errno.EDQUOT),
        raising=False,
    )
    with pytest.raises(backup.BackupError, match="quota of the backup target"):
        backup_crypt.seal(_stream(), tmp_path / "a.age", [key])


def test_a_target_that_cannot_be_opened_is_named_as_well(tmp_path, monkeypatch):
    ((_, key),) = _keys(1)

    def refuse(_path, _mode):
        raise OSError(errno.EROFS, "Read-only file system")

    monkeypatch.setattr(backup_crypt, "open", refuse, raising=False)
    with pytest.raises(backup.BackupError, match="Read-only file system"):
        backup_crypt.seal(_stream(), tmp_path / "a.age", [key])


def test_a_stream_that_is_no_tar_gz_still_says_so(tmp_path):
    ((_, key),) = _keys(1)
    with pytest.raises(backup.BackupError, match="not a tar.gz stream"):
        backup_crypt.seal(io.BytesIO(b"not gzip"), tmp_path / "x.age", [key])


# ─────────────────────────────────────────────────────────────────────────
# leaving a volume out on purpose
# ─────────────────────────────────────────────────────────────────────────


def _plan(tmp_path: Path) -> backup.BackupPlan:
    config = _config(tmp_path)
    repo = _core(tmp_path)
    return backup.build_plan(config, repo, tmp_path / "target")


def _volume_names(plan: backup.BackupPlan) -> list[str]:
    return [a.source for a in plan.artifacts if a.kind == "volume"]


def test_the_names_are_parsed_and_checked():
    assert backup.parse_exclusions("a_b, c-d ,a_b,,") == ["a_b", "c-d"]
    assert backup.parse_exclusions(None) == []
    with pytest.raises(backup.SelectionError, match="not a volume name"):
        backup.parse_exclusions("good,../etc")
    with pytest.raises(backup.SelectionError, match="at most"):
        backup.parse_exclusions(",".join(f"v{i}" for i in range(40)))


def test_a_known_volume_is_left_out_and_recorded_with_its_reason(tmp_path):
    plan = _plan(tmp_path)
    name = _volume_names(plan)[0]
    keep = [n for n in _volume_names(plan) if n != name]
    backup.exclude_volumes(plan, [name])
    assert _volume_names(plan) == keep
    assert {"volume": name, "reason": backup.OPERATOR_EXCLUSION} in plan.excluded
    # The configuration directory stays whatever is excluded.
    assert any(a.kind == "configdir" for a in plan.artifacts)


def test_an_unknown_volume_is_refused_and_nothing_changes(tmp_path):
    plan = _plan(tmp_path)
    before = list(plan.artifacts)
    with pytest.raises(backup.SelectionError) as raised:
        backup.exclude_volumes(plan, ["papaia_localai-modles"])
    assert "papaia_localai-modles" in str(raised.value)
    assert "Volumes of this backup" in str(raised.value)
    assert plan.artifacts == before


def test_the_name_of_a_data_directory_is_no_volume(tmp_path):
    plan = _plan(tmp_path)
    config_dir = next(a.source for a in plan.artifacts if a.kind == "configdir")
    with pytest.raises(backup.SelectionError):
        backup.exclude_volumes(plan, [config_dir])


def test_a_key_volume_needs_no_word(tmp_path):
    plan = _plan(tmp_path)
    before = [e for e in plan.excluded if e["volume"] == "papaia_papaia-erasure"]
    assert len(before) == 1
    backup.exclude_volumes(plan, ["papaia_papaia-erasure"])
    assert [e for e in plan.excluded if e["volume"] == "papaia_papaia-erasure"] == before


def test_the_restore_names_the_volumes_the_operator_left_out():
    manifest = {"excluded": [
        {"volume": "papaia_localai-models", "reason": backup.OPERATOR_EXCLUSION},
        {"volume": "papaia_papaia-erasure", "reason": "key volume"},
    ]}
    notes = backup.operator_exclusion_notes(manifest, "R0")
    assert len(notes) == 1
    assert "papaia_localai-models" in notes[0]
    assert "does not bring its data back" in notes[0]
    assert "--restart-clean" in notes[0]
    assert backup.operator_exclusion_notes({}, "R0") == []


# ─────────────────────────────────────────────────────────────────────────
# volume sizes against the room at the target
# ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("text", "size"),
    [("0B", 0), ("458MB", 458_000_000), ("19.2GB", 19_200_000_000), ("269.8kB", 269_800),
     ("1.5GiB", 1_610_612_736), ("N/A", None), ("", None), ("12 parsecs", None)],
)
def test_sizes_are_read_as_docker_prints_them(text, size):
    assert backup.parse_size(text) == size


def test_sizes_come_from_the_df_listing(tmp_path):
    listing = tmp_path / "sizes.json"
    listing.write_text(json.dumps({"Volumes": [
        {"Name": "papaia_localai-models", "Size": "19.2GB"},
        {"Name": "papaia_x", "Size": "N/A"},
        "junk",
    ]}), encoding="utf-8")
    assert backup.read_volume_sizes(listing) == {"papaia_localai-models": 19_200_000_000}
    for bad in (None, tmp_path / "missing"):
        assert backup.read_volume_sizes(bad) == {}
    listing.write_text("", encoding="utf-8")
    assert backup.read_volume_sizes(listing) == {}


def test_the_warning_names_the_largest_volumes(tmp_path):
    plan = _plan(tmp_path)
    first, *_rest = _volume_names(plan)
    gb = 1024**3
    warnings = backup.space_warnings(plan, {first: 19 * gb}, 5 * gb)
    assert len(warnings) == 1
    assert first in warnings[0]
    assert "5120 MB free" in warnings[0]
    assert "--exclude-volume=NAME" in warnings[0]
    assert backup.space_warnings(plan, {first: 19 * gb}, 87 * gb) == []
    assert backup.space_warnings(plan, {}, 0) == []


# ─────────────────────────────────────────────────────────────────────────
# backup.sh end to end (docker replaced, see test_backup_encrypted_cli.py)
# ─────────────────────────────────────────────────────────────────────────


def _ready(tmp_path: Path) -> dict:
    stack = _stack(tmp_path)
    _identity, recipient = age.generate_identity()
    backup_crypt.add_recipient(stack["config"], "betrieb", recipient)
    backup_crypt.init_target(stack["config"], stack["target"])
    return stack


def test_an_excluded_volume_is_not_archived_and_the_manifest_says_so(tmp_path):
    stack = _ready(tmp_path)
    done, calls = _run(
        tmp_path, stack,
        f'cmd_backup --backup-dir="{stack["target"]}" --exclude-volume=papaia_keycloak-postgresql'
        f'\necho "RESULT=$LAST_BACKUP_RESULT FAILED=$LAST_BACKUP_FAILED"',
    )
    assert done.returncode == 0, done.stderr + done.stdout
    assert "RESULT=ok FAILED=0" in done.stdout
    assert "papaia_keycloak-postgresql is left out at the operator's request" in done.stderr
    assert "does not bring its data back" in done.stderr
    assert "keycloak-postgresql" not in calls.replace("volume ls", "")
    entry = backup.load_index(stack["target"])["backups"][0]
    manifest = backup.read_manifest(stack["target"] / entry["id"])
    assert {"volume": "papaia_keycloak-postgresql", "reason": backup.OPERATOR_EXCLUSION} in (
        manifest["excluded"]
    )
    assert "papaia_keycloak-postgresql" not in {a["target"] for a in manifest["artifacts"]}
    assert "flow_flow-db" in {a["target"] for a in manifest["artifacts"]}


def test_an_unknown_volume_stops_the_backup_before_anything_is_written(tmp_path):
    stack = _ready(tmp_path)
    done, calls = _run(
        tmp_path, stack,
        f'cmd_backup --backup-dir="{stack["target"]}" --exclude-volume=papaia_localai-modles',
    )
    assert done.returncode == 2, done.stderr
    assert "papaia_localai-modles" in done.stderr
    assert "docker run" not in calls
    assert [p.name for p in stack["target"].iterdir()] == [backup_crypt.TARGET_FILE]


def test_a_failed_archive_is_named_to_the_caller(tmp_path):
    stack = _ready(tmp_path)
    (stack["config"] / "copied-key.txt").write_text(
        "AGE-SECRET-KEY-1" + "Q" * 58 + "\n", encoding="utf-8"
    )
    done, _calls = _run(
        tmp_path, stack,
        f'cmd_backup --backup-dir="{stack["target"]}"'
        f'\necho "RESULT=$LAST_BACKUP_RESULT FAILED=$LAST_BACKUP_FAILED"'
        f'\necho "LIST=$LAST_BACKUP_FAILED_LIST"',
    )
    assert done.returncode == 0, done.stderr
    assert "RESULT=partial FAILED=1" in done.stdout
    assert f"LIST={backup.CONFIG_ARCHIVE}" in done.stdout
    assert f"this restore point lacks: {backup.CONFIG_ARCHIVE}" in done.stderr


def test_a_distributed_installation_takes_no_exclusion(tmp_path):
    stack = _ready(tmp_path)
    done, _calls = _run(
        tmp_path, stack,
        '_topology_mode() { echo distributed; }'
        f'\ncmd_backup --backup-dir="{stack["target"]}" --exclude-volume=x',
    )
    assert done.returncode == 2
    assert "not available for a distributed installation" in done.stderr

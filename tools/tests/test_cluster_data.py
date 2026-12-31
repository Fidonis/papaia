"""Backup, restore, upgrade and add-ons of a distributed installation."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from install_helpers import Installation, run_cli
from test_topology import FULL, dmz_split, two_nodes, write_topology

from lib import (
    age,
    backup,
    backup_crypt,
    cli,
    cluster,
    cluster_data,
    common,
    deployment,
    erasure_mirror,
    executor,
    host_restore,
    migrations,
    node_shell,
    nodes,
    replay_access,
    startgate_seed,
    topology,
)
from lib.executor import Result
from tests.test_startgate import lc

FIXTURES = Path(__file__).parent / "fixtures"


def _tar(text: str) -> bytes:
    buf = io.BytesIO()
    data = text.encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("./data")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _untar(archive: bytes) -> str:
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        return tar.extractfile("./data").read().decode()


def _opened(path: Path, identity: str) -> str:
    plain = io.BytesIO()
    with open(path, "rb") as handle:
        age.decrypt(handle, plain, [identity])
    return _untar(plain.getvalue())


def _key_file(directory: Path, identity: str) -> Path:
    path = directory / "betrieb.key"
    path.write_text(identity + "\n", encoding="utf-8")
    return path


def _files(*roots: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for root in roots for p in root.rglob("*") if p.is_file()}


class FakeNode:
    """A node's executor. Writes a small archive for `backup-stream`, records uploads."""

    def __init__(self, name: str, log: list, *, missing=(), fail=()):
        self.name = name
        self.node = topology.Node(name)
        self.log = log
        self.missing = set(missing)
        self.fail = set(fail)
        self.uploads: dict[str, bytes] = {}
        # The state of the start gate in this node's volume; None without the volume.
        self.gate_state: bytes | None = None
        # The erasure journal `identity` at this node's backup target; None without it.
        self.journal: bytes | None = None
        self.gate_running = False
        # Whether every upload came on a pipe: the clear stream of a sealed archive.
        self.piped: list[bool] = []

    def run(self, command, *, stdin=None, capture=False, stdout=None, timeout=None):
        self.log.append((self.name, list(command)))
        key = " ".join(command)
        if any(item in key for item in self.fail):
            return Result(5, "", "boom")
        if command[0] == "backup-stream":
            if command[-1] in self.missing:
                return Result(node_shell.EXIT_MISSING, "", "no volume")
            stdout.write(_tar(f"archive of {key} on {self.name}"))
        if command[0] == "restore-put":
            self.piped.append(stat.S_ISFIFO(os.fstat(stdin.fileno()).st_mode))
            self.uploads[key] = stdin.read()
        if command[0] == "startgate-state":
            if command[1] == "journal":
                if self.journal is None:
                    return Result(node_shell.EXIT_MISSING, "", "")
                return Result(0, self.journal.decode(), "")
            if command[1] == "get":
                if self.gate_state is None:
                    return Result(node_shell.EXIT_MISSING, "", "")
                return Result(0, self.gate_state.decode(), "")
            if self.gate_running:
                return Result(node_shell.EXIT_BUSY, "", "")
            self.uploads[key] = stdin
        return Result(0, "", "")


@pytest.fixture
def distributed(tmp_path: Path) -> Installation:
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    write_topology(inst.config, dmz_split())
    run_cli(inst.repo, inst.config, "render")
    return inst


@pytest.fixture
def fake(distributed, monkeypatch):
    log: list = []
    fakes = {name: FakeNode(name, log) for name in ("internal", "edge")}
    monkeypatch.setattr(executor, "for_node", lambda topo, name, **kw: fakes[name])
    monkeypatch.setattr(cluster, "push", lambda c, names: log.append(("push", list(names))))
    monkeypatch.setattr(cluster, "_model_keys", lambda *a, **k: None)
    # No chat database on this host: the role of papaia-replay has its own tests.
    monkeypatch.setattr(
        replay_access, "_run", lambda cmd, stdin, timeout: Result(1, "", "no docker here")
    )

    identity, recipient = age.generate_identity()

    def archive(found, snapshot, archive_name):
        def produce(writer) -> bool:
            writer.write(_tar("config directory"))
            return True

        _produced, digest, error = backup_crypt.seal_output(
            produce, snapshot / archive_name, [recipient])
        assert error is None
        backup_crypt.record_checksum(snapshot, archive_name, digest)
        return True

    monkeypatch.setattr(cluster_data, "_archive_config_dir", archive)
    monkeypatch.setattr(cluster_data, "_restore_config_dir", lambda *a: True)
    backup_crypt.add_recipient(distributed.config, "betrieb", recipient)
    return {"log": log, "nodes": fakes, "inst": distributed, "identity": identity}


def load(inst: Installation) -> cluster.Cluster:
    return cluster.load(inst.config, inst.repo)


def _backup(inst: Installation, backup_dir: Path, **kwargs) -> tuple[str, str]:
    """run_backup into a confirmed target (RE-33)."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_crypt.init_target(inst.config, backup_dir)
    return cluster_data.run_backup(load(inst), backup_dir, **kwargs)


# ─────────────────────────────────────────────────────────────────────────
# plan
# ─────────────────────────────────────────────────────────────────────────


def test_every_volume_belongs_to_the_node_of_its_service(distributed, tmp_path):
    plan = cluster_data.build_plan(load(distributed), tmp_path / "backups")
    by_source = {a.source: a.node for a in plan.artifacts if a.kind == "volume"}
    assert by_source["papaia_keycloak-postgresql"] == "edge"
    assert by_source["papaia_litellm-postgresql"] == "edge"
    assert by_source["papaia_librechat-mongodb"] == "internal"
    assert by_source["papaia_qdrant-storage"] == "internal"
    configdir = [a for a in plan.artifacts if a.kind == "configdir"]
    assert len(configdir) == 1 and configdir[0].node == "internal"


@pytest.mark.parametrize("node", ["edge", "internal"])
def test_the_audit_store_is_archived_after_the_sources_of_every_node(
    distributed, tmp_path, monkeypatch, node
):
    """Also where its node is not the last one, the data of the other node comes first."""
    store = "papaia_keycloak-postgresql" if node == "edge" else "papaia_librechat-mongodb"
    monkeypatch.setattr(backup, "AUDIT_STORE_VOLUME", store.removeprefix("papaia_"))
    plan = cluster_data.build_plan(load(distributed), tmp_path / "backups")
    last = plan.artifacts[-1]
    assert (last.source, last.node) == (store, node)
    assert plan.artifacts[0].kind == "configdir"
    assert {a.node for a in plan.artifacts[:-1]} == {"internal", "edge"}

    monkeypatch.setattr(backup, "audit_store_last", lambda artifacts, _project: artifacts)
    unordered = cluster_data.build_plan(load(distributed), tmp_path / "backups").artifacts
    assert unordered[-1].source != store
    assert sorted(a.archive for a in unordered) == sorted(a.archive for a in plan.artifacts)


def test_the_state_of_a_remote_node_is_backed_up(distributed, tmp_path):
    plan = cluster_data.build_plan(load(distributed), tmp_path / "backups")
    states = [a for a in plan.artifacts if a.kind == cluster_data.NODESTATE]
    assert {a.node for a in states} == {"edge"}
    assert {a.module for a in states} == {"nginx"}
    assert len(states) == 2  # the proxy's database and its certificates


def test_the_halt_folder_of_a_remote_node_is_created_there_but_never_backed_up(
    distributed, tmp_path
):
    cluster = load(distributed)
    # The model gateway on the edge node mounts the folder, so the node creates it.
    assert "state" in cluster_data._node_manifest(cluster, "edge")["state_dirs"]
    plan = cluster_data.build_plan(cluster, tmp_path / "backups")
    states = [a for a in plan.artifacts if a.kind == cluster_data.NODESTATE]
    assert all("litellm" not in a.services for a in states)


def test_the_node_of_papaia_replay_gets_a_file_for_each_of_its_backends(gated):
    # dmz-split: papaia-replay runs with papaia-lifecycle on the edge node.
    config = gated["inst"].config
    folder = topology.bundle_dir(config, "edge") / replay_access.SECRET_DIR
    assert sorted(p.name for p in folder.iterdir()) == ["chat-password", "gateway-key"]
    assert {p.read_text() for p in folder.iterdir()} == {replay_access.UNREACHABLE + "\n"}
    # The folder keeps its place among the node's state folders, and no restore point
    # takes what every bundle brings.
    cluster = load(gated["inst"])
    assert "security/replay" in cluster_data._node_manifest(cluster, "edge")["state_dirs"]
    plan = cluster_data.build_plan(cluster, gated["backup_dir"])
    states = [a for a in plan.artifacts if a.kind == cluster_data.NODESTATE]
    assert states and all("papaia-replay" not in a.services for a in states)


def test_a_restore_leaves_the_login_files_of_a_node_to_its_bundle(gated):
    # A restore point of an earlier release holds the folder as state of the node.
    cluster = load(gated["inst"])
    index = cluster_data._node_manifest(cluster, "edge")["state_dirs"].index("security/replay")
    path = gated["backup_dir"] / gated["id"] / backup.MANIFEST_NAME
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    manifest["artifacts"].append({
        "kind": cluster_data.NODESTATE, "archive": f"nodes/edge/state-{index}.tar.gz",
        "target": str(index), "owner": "core", "project": "papaia",
        "services": ["papaia-replay"], "profiles": ["lifecycle"], "node": "edge"})
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    for only in (None, "node:edge"):
        artifacts = cluster_data.resolve(cluster, gated["backup_dir"], gated["id"], only)[3]
        states = [a for a in artifacts if a.kind == cluster_data.NODESTATE]
        assert states and all("papaia-replay" not in a.services for a in states)


@pytest.mark.parametrize("gated", ["dmz-edge"], indirect=True)
def test_papaia_replay_on_the_controller_reads_the_controllers_logins(gated):
    folder = gated["inst"].config / replay_access.SECRET_DIR
    assert (folder / "gateway-key").read_text().strip() != replay_access.UNREACHABLE
    assert not (topology.bundle_dir(gated["inst"].config, "edge")
                / replay_access.SECRET_DIR).exists()


def test_a_node_selector_takes_that_node_alone(distributed, tmp_path):
    plan = cluster_data.build_plan(load(distributed), tmp_path / "b", only="node:edge")
    assert plan.artifacts and {a.node for a in plan.artifacts} == {"edge"}
    assert not any(a.kind == "configdir" for a in plan.artifacts)
    assert plan.scope == ["node:edge"]


def test_a_selection_that_matches_nothing_is_refused(distributed, tmp_path):
    with pytest.raises(backup.SelectionError):
        cluster_data.build_plan(load(distributed), tmp_path / "b", only="node:dmz")


# ─────────────────────────────────────────────────────────────────────────
# backup
# ─────────────────────────────────────────────────────────────────────────


def test_a_backup_streams_every_node_into_one_restore_point(fake, tmp_path):
    inst = fake["inst"]
    backup_dir = tmp_path / "backups"
    backup_id, outcome = _backup(inst, backup_dir)
    assert outcome == "ok"
    snapshot = backup_dir / backup_id
    manifest = yaml.safe_load((snapshot / "manifest.yaml").read_text())
    assert manifest["nodes"] == ["internal", "edge"]
    assert manifest["topology"]["controller"] == "internal"
    assert all(a.get("node") for a in manifest["artifacts"])
    keycloak = next(a for a in manifest["artifacts"] if a["target"] == "papaia_keycloak-postgresql")
    assert _opened(snapshot / keycloak["archive"], fake["identity"]).endswith("on edge")
    assert manifest["encryption"]["recipients"][0]["name"] == "betrieb"
    assert all(len(a["sha256"]) == 64 for a in manifest["artifacts"] if a["kind"] != "configdir")
    entry = backup.load_index(backup_dir)["backups"][0]
    assert entry["nodes"] == ["internal", "edge"] and entry["result"] == "ok"
    streamed = {node for node, cmd in fake["log"] if cmd[0] == "backup-stream"}
    assert streamed == {"internal", "edge"}


def test_a_volume_that_does_not_exist_is_skipped_not_failed(fake, tmp_path):
    fake["nodes"]["internal"].missing = {"papaia_localai-models"}
    backup_id, outcome = _backup(fake["inst"], tmp_path / "b")
    assert outcome == "ok"
    manifest = yaml.safe_load((tmp_path / "b" / backup_id / "manifest.yaml").read_text())
    assert "papaia_localai-models" not in {a["target"] for a in manifest["artifacts"]}


def test_a_node_that_fails_makes_the_point_partial(fake, tmp_path):
    fake["nodes"]["edge"].fail = {"backup-stream volume"}
    _backup_id, outcome = _backup(fake["inst"], tmp_path / "b")
    assert outcome == "partial"


def test_a_distributed_backup_refuses_without_a_recipient(fake, tmp_path):
    (fake["inst"].config / ".env").write_text("COMPOSE_PROJECT_NAME=papaia\n")
    with pytest.raises(backup.BackupError, match="never written unencrypted"):
        _backup(fake["inst"], tmp_path / "b")
    assert [p.name for p in (tmp_path / "b").iterdir()] == [backup_crypt.TARGET_FILE]


def _audit_rows(inst: Installation) -> list[dict]:
    path = inst.config / "audit" / "papaia-ctl.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _old_point(backup_dir: Path, backup_id: str) -> None:
    """A catalogued restore point older than anything a run of today writes."""
    (backup_dir / backup_id).mkdir(parents=True)
    index = backup.load_index(backup_dir)
    index["backups"].append(
        {"id": backup_id, "path": str(backup_dir / backup_id),
         "created_at": "2020-01-01T00:00:00Z", "result": "ok"}
    )
    backup.save_index(backup_dir, index)


def test_a_distributed_backup_writes_one_audit_row_per_write_and_delete(
    fake, tmp_path, monkeypatch
):
    monkeypatch.setenv("PAPAIA_CORRELATION_ID", "c0ffee00-1234-4abc-8def-0123456789ab")
    backup_dir = tmp_path / "b"
    backup_dir.mkdir()
    _old_point(backup_dir, "2020-01-01_00-00-00")
    _old_point(backup_dir, "2020-01-02_00-00-00")
    backup_id, outcome = _backup(fake["inst"], backup_dir, keep=1)
    assert outcome == "ok"
    rows = [r for r in _audit_rows(fake["inst"]) if r["operation"] == "backup"]
    written = [r for r in rows if r["event"] == "backup_written"]
    assert len(written) == 1
    assert written[0]["format"] == "papaia.host-journal/1"
    assert written[0]["correlation_id"] == "c0ffee00-1234-4abc-8def-0123456789ab"
    assert written[0]["effect"] == "write" and written[0]["result"] == "allowed"
    assert written[0]["detail"]["id"] == backup_id
    assert written[0]["detail"]["recipients"] == ["betrieb"]
    assert written[0]["detail"]["nodes"] == ["internal", "edge"]
    deleted = [r for r in rows if r["event"] == "backup_deleted"]
    assert sorted(r["detail"]["id"] for r in deleted) == [
        "2020-01-01_00-00-00", "2020-01-02_00-00-00"
    ]
    assert all(r["effect"] == "delete" and r["detail"]["reason"] == "retention" for r in deleted)
    assert all(r["correlation_id"] == written[0]["correlation_id"] for r in deleted)
    log = (fake["inst"].config / "audit" / "papaia-ctl.jsonl").read_text()
    assert "AGE-SECRET-KEY" not in log.upper()


def test_a_distributed_backup_removed_by_age_is_audited(fake, tmp_path, monkeypatch):
    monkeypatch.delenv("PAPAIA_CORRELATION_ID", raising=False)
    monkeypatch.setattr(backup_crypt, "_RUN_CORRELATION", None)
    backup_dir = tmp_path / "b"
    backup_dir.mkdir()
    _old_point(backup_dir, "2020-01-01_00-00-00")
    _backup(fake["inst"], backup_dir, retention_days=30)
    rows = [r for r in _audit_rows(fake["inst"]) if r["operation"] == "backup"]
    deleted = [r for r in rows if r["event"] == "backup_deleted"]
    assert [r["detail"]["id"] for r in deleted] == ["2020-01-01_00-00-00"]
    assert deleted[0]["detail"]["retention_days"] == 30
    # Without a correlation id from the caller, one run still shares one.
    assert len({r["correlation_id"] for r in rows}) == 1


def test_a_failed_distributed_backup_is_audited_as_an_error(fake, tmp_path, monkeypatch):
    for node in fake["nodes"].values():
        node.fail = {"backup-stream"}
    monkeypatch.setattr(cluster_data, "_archive_config_dir", lambda *a: False)
    _backup_id, outcome = _backup(fake["inst"], tmp_path / "b")
    assert outcome == "failed"
    written = [r for r in _audit_rows(fake["inst"]) if r["event"] == "backup_written"]
    assert len(written) == 1 and written[0]["result"] == "error"
    assert written[0]["detail"]["result"] == "failed"


def test_an_encrypted_distributed_point_is_not_restored_without_its_key(fake, tmp_path):
    backup_id, _ = _backup(fake["inst"], tmp_path / "b")
    with pytest.raises(backup.EncryptedRestorePointError, match=backup_id):
        cluster_data.run_restore(load(fake["inst"]), tmp_path / "b", restore_point=backup_id)


def test_a_single_host_manifest_is_unchanged_by_the_node_field(tmp_path):
    plan = backup.BackupPlan(
        snapshot=tmp_path, backup_id="x", core_project="p", config_dir=tmp_path
    )
    plan.artifacts.append(backup.Artifact("volume", "volumes/a.tar.gz", "a", "core"))
    manifest = backup.write_manifest(
        tmp_path, plan, {"volumes/a.tar.gz": "ok"}, papaia_version="1.0.0"
    )
    assert "node" not in manifest["artifacts"][0]
    assert "nodes" not in manifest


# ─────────────────────────────────────────────────────────────────────────
# restore
# ─────────────────────────────────────────────────────────────────────────


def test_restoring_one_node_leaves_the_others_untouched(fake, tmp_path):
    inst = fake["inst"]
    backup_dir = tmp_path / "backups"
    backup_id, _ = _backup(inst, backup_dir)
    fake["log"].clear()
    restore_id, outcome = cluster_data.run_restore(
        load(inst), backup_dir, restore_point=backup_id, only="node:edge",
        identities=[fake["identity"]]
    )
    assert (restore_id, outcome) == (backup_id, "ok")
    assert {node for node, _cmd in fake["log"]} == {"edge"}
    commands = [cmd for _node, cmd in fake["log"]]
    first_put = next(i for i, c in enumerate(commands) if c[0] == "restore-put")
    assert commands[0][0] == "compose-down" and first_put > 0
    assert commands[-1][0] == "compose-up"
    upload = fake["nodes"]["edge"].uploads["restore-put volume papaia_keycloak-postgresql"]
    assert _untar(upload).endswith("on edge")
    assert fake["nodes"]["edge"].piped and all(fake["nodes"]["edge"].piped)


def test_a_whole_restore_stops_everything_puts_the_config_back_and_starts(fake, tmp_path):
    inst = fake["inst"]
    backup_dir = tmp_path / "backups"
    backup_id, _ = _backup(inst, backup_dir)
    fake["log"].clear()
    before = _files(backup_dir)
    _id, outcome = cluster_data.run_restore(
        load(inst), backup_dir, restore_point=backup_id, identities=[fake["identity"]])
    assert outcome == "ok"
    # Nothing decrypted is written: the point gains no file, only its log line.
    after = _files(backup_dir)
    assert {p for p in after if after[p] != before.get(p)} == {backup_dir / backup.LOG_NAME}
    kinds = [cmd[0] if node != "push" else "push" for node, cmd in fake["log"]]
    assert kinds.index("compose-down") < kinds.index("push") < kinds.index("restore-put")
    assert kinds[-1] in ("compose-up", "hook")


def _not_started(cluster_, **kwargs) -> int:
    print("ERROR: start did not complete", file=sys.stderr)
    return 3


def _refused(cluster_, **kwargs) -> int:
    raise cluster.ClusterError("node 'edge' does not answer")


@pytest.mark.parametrize(("start", "reason"), [
    (_not_started, "ERROR: start did not complete"),
    (_refused, "ERROR: node 'edge' does not answer"),
])
def test_a_whole_restore_whose_start_fails_is_no_success(
    fake, tmp_path, monkeypatch, capsys, start, reason
):
    inst = fake["inst"]
    backup_dir = tmp_path / "backups"
    backup_id, _ = _backup(inst, backup_dir)
    monkeypatch.setattr(cluster, "start", start)
    capsys.readouterr()

    code = cli.main(["--config-dir", str(inst.config), "--repo-root", str(inst.repo),
                     "cluster-restore", f"--backup-dir={backup_dir}",
                     f"--restore-point={backup_id}",
                     f"--identity={_key_file(tmp_path, fake['identity'])}"])

    said = capsys.readouterr()
    assert code == 3
    # The archives are all back: that stays apart from the start.
    assert f"ID\t{backup_id}\nRESULT\tok\n" in said.out
    assert reason in said.err and "run 'papaia-ctl start'" in said.err
    assert "Traceback" not in said.err
    last = (backup_dir / backup.LOG_NAME).read_text(encoding="utf-8").splitlines()[-1]
    assert " restore " in last and "result=partial" in last and last.endswith(" start=failed")


def test_a_whole_restore_with_no_restart_starts_nothing(fake, tmp_path, monkeypatch):
    inst = fake["inst"]
    backup_dir = tmp_path / "backups"
    backup_id, _ = _backup(inst, backup_dir)
    monkeypatch.setattr(cluster, "start", lambda *a, **k: pytest.fail("not started"))

    assert cluster_data.run_restore(
        load(inst), backup_dir, restore_point=backup_id, no_restart=True,
        identities=[fake["identity"]]) == (backup_id, "ok")


@pytest.mark.parametrize(("printed", "code", "ends", "said", "not_said"), [
    ("ok", 0, 0, "[ok] restore complete: p1", "not in order"),
    ("partial", 0, 0, "restore completed with errors: p1", "not in order"),
    ("ok", 3, 3, "The data of p1 is restored, but the platform is not in order", "complete: p1"),
    ("partial", 3, 3, "restore completed with errors: p1", "restore failed"),
    ("failed", 3, 3, "restore failed: p1", "is restored"),
    ("", 3, 3, "restore failed: p1", "is restored"),
])
def test_the_command_ends_as_the_distributed_restore_did(
    tmp_path, printed, code, ends, said, not_said
):
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("needs bash")
    backup_sh = (Path(__file__).resolve().parents[1] / "lib" / "sh" / "backup.sh").as_posix()
    result = f"printf 'RESULT\\t{printed}\\n'; " if printed else ""
    script = "\n".join((
        "set -euo pipefail",
        'success() { echo "[ok] $*"; }', 'info() { echo "$*"; }',
        'warn() { echo "$*"; }', 'error() { echo "$*"; }',
        f"CONFIG_DIR='{tmp_path.as_posix()}'",
        "py_cli() {",
        "    case \" $* \" in *' --plan '*) printf 'ID\\tp1\\n'; return 0 ;; esac",
        f"    {result}return {code}",
        "}",
        f'source "{backup_sh}"',
        '_restore_distributed "" "" "" 0 0 1',
    ))
    done = subprocess.run([bash, "-c", script], capture_output=True, text=True, check=False)

    assert done.returncode == ends, done.stderr
    assert said in done.stdout and not_said not in done.stdout
    # What holds for the restored data is said whenever something was restored.
    assert ("person verify-erasures" in done.stdout) is (printed in ("ok", "partial"))


def test_a_single_host_restore_point_is_refused(fake, tmp_path):
    inst = fake["inst"]
    backup_dir = tmp_path / "backups"
    snapshot = backup_dir / "2026-01-01_00-00-00"
    snapshot.mkdir(parents=True)
    (snapshot / "manifest.yaml").write_text(
        yaml.safe_dump({"version": 2, "id": snapshot.name, "artifacts": []})
    )
    backup.save_index(
        backup_dir,
        {
            "version": 1,
            "backups": [
                {"id": snapshot.name, "created_at": "2026-01-01T00:00:00Z", "result": "ok"}
            ],
        },
    )
    with pytest.raises(backup.ScopedRestorePointError, match="single host"):
        cluster_data.run_restore(load(inst), backup_dir, restore_point=snapshot.name)


def test_the_manager_is_never_restored_over_itself(fake, tmp_path):
    inst = fake["inst"]
    backup_id, _ = _backup(inst, tmp_path / "b")
    with pytest.raises(backup.SelectionError):
        cluster_data.run_restore(
            load(inst), tmp_path / "b", restore_point=backup_id, only="module:manager",
            identities=[fake["identity"]]
        )


@pytest.mark.parametrize("key", ["none", "another"])
@pytest.mark.parametrize("plan", [True, False])
def test_a_missing_or_wrong_key_ends_before_the_first_change(fake, tmp_path, capsys, key, plan):
    inst = fake["inst"]
    backup_id, _ = _backup(inst, tmp_path / "b")
    fake["log"].clear()
    argv = ["--config-dir", str(inst.config), "--repo-root", str(inst.repo), "cluster-restore",
            f"--backup-dir={tmp_path / 'b'}", f"--restore-point={backup_id}"]
    if key == "another":
        other, _recipient = age.generate_identity()
        argv.append(f"--identity={_key_file(tmp_path, other)}")
    if plan:
        argv.append("--plan")
    capsys.readouterr()

    assert cli.main(argv) == 2

    said = capsys.readouterr()
    assert "is missing" in said.err and "nothing was changed" in said.err
    assert "WILL" not in said.out
    assert fake["log"] == []


def test_a_changed_archive_is_refused_before_anything_changes(fake, tmp_path):
    inst = fake["inst"]
    backup_id, _ = _backup(inst, tmp_path / "b")
    archive = tmp_path / "b" / backup_id / "volumes" / "papaia_keycloak-postgresql.tar.gz.age"
    data = bytearray(archive.read_bytes())
    data[-1] ^= 1
    archive.write_bytes(bytes(data))
    fake["log"].clear()

    with pytest.raises(backup.BackupError, match="checksum"):
        cluster_data.run_restore(
            load(inst), tmp_path / "b", restore_point=backup_id,
            identities=[fake["identity"]])

    assert fake["log"] == []


def test_a_node_that_fails_an_upload_makes_the_restore_partial(fake, tmp_path):
    inst = fake["inst"]
    backup_id, _ = _backup(inst, tmp_path / "b")
    fake["nodes"]["edge"].fail = {"restore-put volume papaia_keycloak-postgresql"}

    assert cluster_data.run_restore(
        load(inst), tmp_path / "b", restore_point=backup_id, only="node:edge",
        identities=[fake["identity"]]) == (backup_id, "partial")


def _sealed(directory: Path, payload: bytes) -> tuple[dict, str, str, bytes]:
    """A restore point with one archive holding `payload`: (manifest, archive, identity,
    the clear tar.gz stream)."""
    identity, recipient = age.generate_identity()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("./data")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    clear = buf.getvalue()
    archive = "data.tar.gz.age"
    digest = backup_crypt.seal(io.BytesIO(clear), directory / archive, [recipient])
    manifest = {"id": "p1", "artifacts": [{"archive": archive, "sha256": digest}],
                "encryption": {"recipients": []}}
    return manifest, archive, identity, clear


def test_a_sealed_archive_is_opened_into_a_pipe(tmp_path):
    # Far more than a pipe holds, so writer and reader have to run side by side.
    manifest, archive, identity, clear = _sealed(tmp_path, os.urandom(2 * 1024 * 1024))
    seen = {}

    def consume(reader) -> bool:
        seen["pipe"] = stat.S_ISFIFO(os.fstat(reader.fileno()).st_mode)
        seen["data"] = reader.read()
        return True

    assert backup_crypt.open_input(tmp_path, manifest, archive, [identity], consume) == (True, None)
    assert seen == {"pipe": True, "data": clear}
    assert [p.name for p in tmp_path.iterdir()] == [archive]


def test_an_upload_that_stops_early_does_not_leave_the_decryption_waiting(tmp_path):
    manifest, archive, identity, _clear = _sealed(tmp_path, os.urandom(2 * 1024 * 1024))

    consumed, error = backup_crypt.open_input(
        tmp_path, manifest, archive, [identity], lambda reader: False)
    assert consumed is False and error is not None

    def abort(reader) -> bool:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        backup_crypt.open_input(tmp_path, manifest, archive, [identity], abort)
    assert [p.name for p in tmp_path.iterdir()] == [archive]


def test_an_archive_that_differs_from_the_manifest_fails_at_its_end(tmp_path):
    manifest, archive, identity, clear = _sealed(tmp_path, b"data")
    manifest["artifacts"][0]["sha256"] = "0" * 64

    consumed, error = backup_crypt.open_input(
        tmp_path, manifest, archive, [identity], lambda reader: reader.read() == clear)

    assert consumed is True
    assert error is not None and "checksum" in str(error)


def test_the_controller_unpacks_its_sealed_configuration_from_a_pipe(tmp_path, monkeypatch):
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    manifest, archive, identity, clear = _sealed(snapshot, b"config")
    seen = {}

    def run(argv, *, stdin, check):
        seen.update(argv=argv, data=stdin.read())
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(cluster_data.subprocess, "run", run)
    found = types.SimpleNamespace(config_dir=tmp_path / "config")

    assert cluster_data._restore_config_dir(found, snapshot, manifest, archive, [identity])

    assert seen["data"] == clear
    assert "-i" in seen["argv"] and "--log-driver=none" in seen["argv"]
    # The point is not mounted: the container gets nothing but the stream.
    assert not any(str(snapshot) in word for word in seen["argv"])
    assert [p.name for p in snapshot.iterdir()] == [archive]


@pytest.mark.parametrize("key", ["", "/path/to/betrieb.key"])
def test_the_shell_hands_the_key_to_both_steps_on_standard_input(tmp_path, key):
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("needs bash")
    backup_sh = (Path(__file__).resolve().parents[1] / "lib" / "sh" / "backup.sh").as_posix()
    calls = (tmp_path / "calls").as_posix()
    script = "\n".join((
        "set -euo pipefail",
        'success() { :; }', 'info() { :; }', 'warn() { :; }', 'error() { echo "$*"; }',
        f"CONFIG_DIR='{tmp_path.as_posix()}'",
        "py_cli() {",
        "    if [ \"$1\" = backup-identities ]; then echo THE-KEY; return 0; fi",
        "    local given='' seen=''",
        "    case \" $* \" in *' --identity=- '*) given=\"$(cat)\" ;; esac",
        "    seen=\"$(env | grep -c THE-KEY || true)\"",
        f"    echo \"args=$* stdin=$given env=$seen\" >> '{calls}'",
        "    case \" $* \" in *' --plan '*) printf 'ID\\tp1\\n' ;;",
        "        *) printf 'RESULT\\tok\\n' ;; esac",
        "}",
        f'source "{backup_sh}"',
        f'_restore_distributed "" "" "" 0 0 1 "{key}"',
        'echo "left=$_RESTORE_IDENTITIES"',
    ))
    done = subprocess.run([bash, "-c", script], capture_output=True, text=True, check=False)

    assert done.returncode == 0, done.stderr
    assert done.stdout.strip().endswith("left=")
    lines = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2 and "--plan" in lines[0]
    for line in lines:
        if key:
            assert "--identity=- " in line and line.endswith("stdin=THE-KEY env=0")
            assert "THE-KEY" not in line.split(" stdin=")[0]
        else:
            assert "--identity" not in line and line.endswith("stdin= env=0")


def test_the_restore_plan_names_what_it_overwrites(fake, tmp_path, capsys):
    inst = fake["inst"]
    backup_id, _ = _backup(inst, tmp_path / "b")
    capsys.readouterr()
    code = cli.main(
        [
            "--repo-root",
            str(inst.repo),
            "--config-dir",
            str(inst.config),
            "cluster-restore",
            "--plan",
            f"--backup-dir={tmp_path / 'b'}",
            f"--restore-point={backup_id}",
            "--only=node:edge",
            f"--identity={_key_file(tmp_path, fake['identity'])}",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert f"ID\t{backup_id}" in out
    assert "WILL\tnode edge:" in out and "node internal" not in out


# ─────────────────────────────────────────────────────────────────────────
# restore: the core start gate
# ─────────────────────────────────────────────────────────────────────────


def _identity_journal(tmp_path: Path) -> bytes:
    """A month before the restore point: a changed password (1) and a deleted account (2);
    after it: a changed password (3)."""
    target, local = tmp_path / "journal-target", tmp_path / "journal-local"
    target.mkdir()
    local.mkdir()
    clock = [time.time() - 30 * 86_400]
    journal = lc.ErasureJournal(
        "identity", key=b"k" * 32, target_dir=target, local_dir=local, clock=lambda: clock[0])
    person = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
    journal.record("credential_reset", object_ref="password", sub=person,
                   reason="credential_changed")
    journal.record("account_delete", object_ref="account", sub=person, reason="account_deleted")
    clock[0] = time.time() + 60
    journal.record("credential_reset", object_ref="password", sub=person,
                   reason="credential_changed")
    return (target / "identity.jsonl").read_bytes()


@pytest.fixture
def gated(fake, tmp_path, request):
    """The installation with the profile `lifecycle`: its state lies on the node of
    Keycloak, as the gate left it. Indirectly, the preset that decides that node."""
    preset = getattr(request, "param", "dmz-split")
    node = "edge" if preset == "dmz-split" else "internal"
    env = fake["inst"].config / ".env"
    text = env.read_text(encoding="utf-8")
    changed = re.sub(r"(?m)^(COMPOSE_PROFILES=.+)$", r"\1,lifecycle", text)
    assert changed != text
    env.write_text(changed, encoding="utf-8")
    # The presets do not name it; it has to run on the node of Keycloak.
    placement = topology.preset_placement(preset, "edge")
    write_topology(fake["inst"].config, two_nodes(**placement, lifecycle=node))
    # The bundles say which node holds which volume. The journal of the lifecycle profile
    # needs its target to exist.
    target = Path(common.parse_env_file(env)["PAPAIA_BACKUP_DIR"])
    target.mkdir(parents=True, exist_ok=True)
    run_cli(fake["inst"].repo, fake["inst"].config, "render")
    state = lc._new_gate_state()
    state.update(generation=4, applied={"identity": 3, "core-chat": 2}, status="open")
    fake["nodes"][node].gate_state = lc.canonical(lc._check_gate_state(state))
    fake["nodes"][node].journal = _identity_journal(tmp_path)
    backup_dir = tmp_path / "backups"
    backup_id, _ = _backup(fake["inst"], backup_dir)
    fake["log"].clear()
    return {**fake, "backup_dir": backup_dir, "id": backup_id, "gate": node}


def _restore(gated: dict, **kwargs) -> tuple[str, str]:
    return cluster_data.run_restore(
        load(gated["inst"]), gated["backup_dir"], restore_point=gated["id"],
        identities=[gated["identity"]], **kwargs
    )


def _marker(gated: dict) -> Path:
    return gated["inst"].config / startgate_seed.PLAN_FILE


def _rewound(gated: dict) -> dict:
    archive = gated["nodes"][gated["gate"]].uploads["startgate-state put"]
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        return json.loads(tar.extractfile(lc.GATE_STATE_FILE + ".rewind").read())


def _lines(gated: dict) -> list[str]:
    return [" ".join(cmd) for _node, cmd in gated["log"]]


def _position(lines: list[str], start: str) -> int:
    return next(i for i, line in enumerate(lines) if line.startswith(start))


@pytest.mark.parametrize(
    ("gated", "only"),
    [("dmz-split", None), ("dmz-split", "node:edge"),
     ("dmz-edge", None), ("dmz-edge", "node:internal")],
    indirect=["gated"],
)
def test_a_restore_of_keycloaks_database_sets_the_start_gate_back_on_its_node(gated, only):
    assert _restore(gated, only=only) == (gated["id"], "ok")
    assert {node for node, cmd in gated["log"] if cmd[0] == "startgate-state"} == {gated["gate"]}

    state = _rewound(gated)
    # The position in `identity` stays; chat and gateway are replayed from their beginning.
    assert state["applied"] == {"identity": 3} and state["chat_built"] is False
    # Of the entries before the point only the deleted account, which locks nobody out.
    assert [e["seq"] for e in state["pending"]] == [2, 3]
    assert state["pending_core"] is True and state["generation"] == 4
    lines = _lines(gated)
    # Asked for before anything is touched; written after the database, before any start.
    assert lines[:2] == ["startgate-state get", "startgate-state journal"]
    database = _position(lines, "restore-put volume papaia_keycloak-postgresql")
    put = _position(lines, "startgate-state put")
    first_up = next(
        (i for i, line in enumerate(lines) if i > database and line.startswith("compose-up")),
        len(lines))
    assert database < put < first_up
    assert not _marker(gated).exists()
    assert erasure_mirror.confirmed_generation(gated["inst"].config) == 5
    if only:
        down = next(line for line in lines if line.startswith("compose-down"))
        assert "lifecycle" in down.split()
        assert any("lifecycle" in line.split() for line in lines[put:]
                   if line.startswith("compose-up"))


@pytest.mark.parametrize("volume", ["qdrant-storage", "librechat-mongodb"])
def test_a_restore_without_keycloaks_database_leaves_the_start_gate_alone(gated, volume):
    assert _restore(gated, only=f"volume:papaia_{volume}") == (gated["id"], "ok")
    assert not any(line.startswith("startgate-state") for line in _lines(gated))
    assert not _marker(gated).exists()


def test_a_node_that_cannot_set_the_start_gate_back_is_refused_before_anything_changes(gated):
    gated["nodes"]["edge"].fail = {"startgate-state get"}
    with pytest.raises(cluster.ClusterError, match="nothing was changed"):
        _restore(gated)
    assert _lines(gated) == ["startgate-state get"]


@pytest.mark.parametrize("damage", ["gone", "not the journal", "no folder"])
def test_a_journal_that_does_not_say_what_is_due_is_refused_before_anything_changes(
    gated, damage
):
    edge = gated["nodes"]["edge"]
    if damage == "gone":
        edge.journal = None
    elif damage == "not the journal":
        edge.journal = b"{broken\n"
    else:
        edge.fail = {"startgate-state journal"}
    with pytest.raises(cluster.ClusterError, match="nothing was changed"):
        _restore(gated)
    assert _lines(gated) == ["startgate-state get", "startgate-state journal"]


def test_the_operator_reads_what_follows_before_confirming(gated, capsys):
    assert cli.main(
        ["--config-dir", str(gated["inst"].config), "--repo-root", str(gated["inst"].repo),
         "cluster-restore", "--plan", f"--backup-dir={gated['backup_dir']}",
         f"--restore-point={gated['id']}",
         f"--identity={_key_file(gated['backup_dir'].parent, gated['identity'])}"]
    ) == 0
    notes = [line for line in capsys.readouterr().out.splitlines() if line.startswith("NOTE\t")]
    assert any("administrators included" in n and "node 'edge'" in n for n in notes)
    assert not any(line.startswith(("compose", "startgate", "restore-put"))
                   for line in _lines(gated))
    # Keycloak's node is not the controller: papaia-replay has no login there.
    closed = [n for n in notes if "startgate open --unreplayed" in n]
    assert len(closed) == 1
    assert "stays closed after this restore: " in closed[0]
    assert "the chat database" in closed[0]


@pytest.mark.parametrize("gated", ["dmz-edge"], indirect=True)
def test_the_restore_plan_says_when_only_the_gateway_is_out_of_reach(gated):
    notes = cluster_data._closed_gate_note(load(gated["inst"]))
    assert notes is not None
    assert "if erasures or key revocations are recorded for it" in notes
    assert "LiteLLM" in notes and "the chat database" not in notes


@pytest.mark.parametrize("gated", ["dmz-edge"], indirect=True)
def test_the_restore_plan_says_nothing_of_a_closed_gate_where_every_job_runs(gated):
    write_topology(gated["inst"].config, two_nodes(nginx="edge", lifecycle="internal"))
    assert cluster_data._closed_gate_note(load(gated["inst"])) is None


def test_a_state_that_cannot_be_written_keeps_the_platform_closed_until_a_start_does_it(gated):
    edge = gated["nodes"]["edge"]
    edge.fail = {"startgate-state put"}
    with pytest.raises(cluster.ClusterError, match="must not run on its old state"):
        _restore(gated)
    lines = _lines(gated)
    database = _position(lines, "restore-put volume papaia_keycloak-postgresql")
    assert not any(line.startswith("compose-up") for line in lines[database:])
    assert _marker(gated).is_file()

    gated["log"].clear()
    assert cluster.start(load(gated["inst"])) == 3
    assert not any(line.startswith("compose-up") for line in _lines(gated))

    edge.fail = set()
    gated["log"].clear()
    assert cluster.start(load(gated["inst"])) == 0
    lines = _lines(gated)
    assert _position(lines, "startgate-state put") < _position(lines, "compose-up")
    assert [e["seq"] for e in _rewound(gated)["pending"]] == [2, 3]
    assert not _marker(gated).exists()


def test_a_pending_set_back_outlives_the_configuration_directory_of_a_second_restore(
    gated, monkeypatch, capsys
):
    """The first set-back is still due when the next restore replaces the directory that
    records it: its earlier time counts, also after a run that failed half-way."""
    config = gated["inst"].config
    earlier = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    startgate_seed.write_plan(
        config, {**startgate_seed._plan("first", 0, []), "since": earlier})

    assert cli.main(
        ["--config-dir", str(config), "--repo-root", str(gated["inst"].repo),
         "cluster-restore", "--plan", f"--backup-dir={gated['backup_dir']}",
         f"--restore-point={gated['id']}",
         f"--identity={_key_file(gated['backup_dir'].parent, gated['identity'])}"]
    ) == 0
    assert "for an earlier restore yet" in capsys.readouterr().out

    replaced = [False, True]

    def replace(*args) -> bool:
        _marker(gated).unlink(missing_ok=True)
        return replaced.pop(0)

    monkeypatch.setattr(cluster_data, "_restore_config_dir", replace)
    with pytest.raises(cluster.ClusterError, match="could not be restored"):
        _restore(gated)
    assert startgate_seed.read_plan(config)["since"] == earlier

    assert _restore(gated) == (gated["id"], "ok")
    # Also the password changed a month before the second restore point.
    assert [e["seq"] for e in _rewound(gated)["pending"]] == [1, 2, 3]
    assert not _marker(gated).exists()


def test_no_restart_leaves_a_running_start_gate_for_the_next_start(gated):
    gated["nodes"]["edge"].gate_running = True
    assert _restore(gated, no_restart=True) == (gated["id"], "ok")
    assert _marker(gated).is_file()
    assert not any(line.startswith(("compose-stop", "compose-down")) for line in _lines(gated))


@pytest.mark.parametrize("left", [None, "the gateway does not answer"])
def test_a_distributed_restore_of_the_gateway_alone_deletes_revoked_keys_again(
    gated, monkeypatch, left
):
    calls = []

    def model_keys(cluster_, names, *, addons):
        calls.append((sorted(names), len(_lines(gated))))
        return left

    monkeypatch.setattr(cluster, "_model_keys", model_keys)
    only = "volume:papaia_litellm-postgresql"
    if left:
        with pytest.raises(cluster.ClusterError, match=left):
            _restore(gated, only=only)
    else:
        assert _restore(gated, only=only) == (gated["id"], "ok")

    lines = _lines(gated)
    # Asked once, after the gateway is up again.
    ((names, after),) = calls
    assert names == ["edge", "internal"]
    up = _position(lines, "compose-up litellm")
    assert up < after


def test_a_restore_without_the_gateway_leaves_the_model_keys_alone(gated, monkeypatch):
    monkeypatch.setattr(cluster, "_model_keys", lambda *a, **k: pytest.fail("not asked"))

    assert _restore(gated, only="volume:papaia_qdrant-storage") == (gated["id"], "ok")


@pytest.mark.parametrize("gated", ["dmz-edge"], indirect=True)
@pytest.mark.parametrize("done", [True, False])
def test_a_distributed_restore_of_chat_data_alone_sets_up_the_chat_role_again(
    gated, monkeypatch, done
):
    calls = []

    def chat_role(cluster_, names):
        calls.append(len(_lines(gated)))
        return done

    monkeypatch.setattr(cluster, "_replay_chat_role", chat_role)
    only = "volume:papaia_librechat-mongodb"
    if done:
        assert _restore(gated, only=only) == (gated["id"], "ok")
    else:
        with pytest.raises(cluster.ClusterError, match="chat role"):
            _restore(gated, only=only)

    # Once, after the chat database is up again.
    (after,) = calls
    assert _position(_lines(gated), "compose-up librechat") < after


def test_a_distributed_restore_of_chat_data_alone_is_refused_after_an_erasure(gated):
    journal = gated["inst"].config / "state" / "erasure-journal"
    journal.mkdir(parents=True)
    at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.999Z")
    (journal / "core-chat.jsonl").write_text(json.dumps({
        "id": "0199a000-0000-4000-8000-000000000001", "module": "core-chat", "seq": 1,
        "kind": "erase_subject", "object_ref": "person_request:1", "subject_ref": "ab" * 32,
        "at": at, "reason": "person_erase",
    }) + "\n", encoding="utf-8")
    with pytest.raises(host_restore.ErasedDataError, match="1 erasure"):
        _restore(gated, only="volume:papaia_librechat-mongodb")
    assert gated["log"] == []


# ─────────────────────────────────────────────────────────────────────────
# upgrade
# ─────────────────────────────────────────────────────────────────────────


def write_migration(inst: Installation, name: str, body: str) -> None:
    directory = inst.repo / "tools" / "migrations"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(body, encoding="utf-8")


def test_a_migration_names_the_service_whose_data_it_reshapes(tmp_path):
    path = tmp_path / "1.9.0__x.sh"
    path.write_text("#!/usr/bin/env bash\n# papaia-migration: runs-with=keycloak\n")
    assert migrations._parse_name(path).runs_with == "keycloak"
    shipped = Path(__file__).resolve().parents[1] / "migrations"
    found = {m.id: m for m in migrations.discover(shipped.parents[1])}
    assert found["1.5.0__librechat-tenant-indexes"].runs_with == "librechat"


@pytest.mark.parametrize(
    "marker, fragment",
    [
        ("# papaia-migration: runs-with=libre-chat", "unknown service 'libre-chat'"),
        ("# papaia-migration: runs_with=keycloak", "Malformed migration marker"),
        ("# papaia-migration: runs-with = keycloak", "Malformed migration marker"),
    ],
)
def test_a_migration_marker_with_a_typo_is_named_and_a_single_host_ignores_it(
    tmp_path, marker: str, fragment: str
):
    path = tmp_path / "1.9.0__x.sh"
    path.write_text(f"#!/usr/bin/env bash\n{marker}\n")
    parsed = migrations._parse_name(path)
    assert parsed.runs_with == "" and fragment in parsed.marker_problem


def test_the_shipped_migrations_have_usable_markers():
    shipped = Path(__file__).resolve().parents[1] / "migrations"
    assert [m.id for m in migrations.discover(shipped.parents[1]) if m.marker_problem] == []


def test_a_distributed_upgrade_refuses_a_bad_marker_in_its_preview(tmp_path, capsys):
    repo = tmp_path / "repo"
    (repo / "tools" / "migrations").mkdir(parents=True)
    (repo / "tools" / "migrations" / "9.9.0__x.sh").write_text(
        "#!/usr/bin/env bash\n# papaia-migration: runs-with=libre-chat\n"
    )
    config = tmp_path / "config"
    config.mkdir()
    base = ["--repo-root", str(repo), "--config-dir", str(config), "upgrade-plan"]
    flags = ["--from=1.0.0", "--to=9.9.0"]
    assert cli.main([*base, *flags]) == 0
    assert cli.main([*base, *flags, "--check-markers"]) == 3
    assert "unknown service 'libre-chat'" in capsys.readouterr().err


def test_migrations_run_where_their_data_lives_and_the_ledger_says_where(fake, monkeypatch):
    inst = fake["inst"]
    write_migration(
        inst,
        "9.9.0__keycloak-thing.sh",
        "#!/usr/bin/env bash\n# papaia-migration: runs-with=keycloak\nexit 0\n",
    )
    write_migration(inst, "9.9.0__config-thing.sh", "#!/usr/bin/env bash\nexit 0\n")
    local_runs: list[str] = []
    monkeypatch.setattr(cluster_data, "_run_local", lambda c, m, f, t: local_runs.append(m.id) or 0)
    assert cluster_data.run_migrations(load(inst), "9.8.0", "9.9.0") == 0
    remote = [cmd for node, cmd in fake["log"] if node == "edge"]
    assert remote == [["upgrade-step", "migrate", "9.9.0__keycloak-thing", "9.8.0", "9.9.0"]]
    assert local_runs == ["9.9.0__config-thing"]
    ledger = {e["id"]: e for e in migrations.load_state(inst.config)["applied"]}
    assert ledger["9.9.0__keycloak-thing"]["node"] == "edge"
    assert ledger["9.9.0__config-thing"]["node"] == "internal"


def test_a_failing_node_migration_stops_the_run(fake, monkeypatch, capsys):
    inst = fake["inst"]
    fake["nodes"]["edge"].fail = {"upgrade-step"}
    write_migration(inst, "9.9.0__keycloak-thing.sh", "# papaia-migration: runs-with=keycloak\n")
    assert cluster_data.run_migrations(load(inst), "9.8.0", "9.9.0") == 3
    assert "failed on node 'edge'" in capsys.readouterr().err
    assert migrations.load_state(inst.config)["applied"] == []


def test_the_upgrade_lock_blocks_until_cleared(distributed, capsys):
    found = load(distributed)
    assert cluster.skew(found) is None
    cluster.set_lock(found, from_version="1.8.0", to_version="1.9.0", restore_point="X")
    reason = cluster.skew(found)
    assert "has not finished" in reason and "--restore-point=X" in reason
    argv = ["--repo-root", str(distributed.repo), "--config-dir", str(distributed.config)]
    assert cli.main([*argv, "cluster-lock"]) == 2
    cluster.clear_lock(found)
    assert cli.main([*argv, "cluster-lock"]) == 0


def test_a_node_on_another_release_locks_the_installation(distributed):
    found = load(distributed)
    nodes.record_state(distributed.config, "edge", release="0.1.0")
    assert "edge runs 0.1.0" in cluster.skew(found)


BASH = shutil.which("bash")


@pytest.mark.skipif(BASH is None, reason="bash is not available")
@pytest.mark.parametrize("in_upgrade, expected", [("0", 2), ("1", 0)])
def test_the_lock_check_steps_aside_for_the_upgrade(tmp_path, in_upgrade, expected):
    lifecycle = Path(__file__).resolve().parents[1] / "lib" / "sh" / "lifecycle.sh"
    script = (
        "set -euo pipefail\n"
        "py_cli() { return 2; }\n"
        f'source "{lifecycle}"\n'
        f"UPGRADE_IN_PROGRESS={in_upgrade}\n"
        "_cluster_require_unlocked\n"
    )
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
    assert done.returncode == expected


# ─────────────────────────────────────────────────────────────────────────
# add-ons
# ─────────────────────────────────────────────────────────────────────────


def make_addon(tmp_path: Path, name: str, attach: list[str]) -> Path:
    path = tmp_path / "addons" / name
    path.mkdir(parents=True)
    (path / "papaia-app.yaml").write_text(
        yaml.safe_dump(
            {
                "name": name,
                "version": "1.0.0",
                "papaia_compat": ">=0.1.0",
                "networks": {"app_network": f"papaia-{name}-net", "attach": attach},
            }
        )
    )
    (path / ".env.example").write_text("SETTING=1\n")
    (path / "docker-compose.yml").write_text(
        yaml.safe_dump(
            {
                "services": {name: {"image": "example/x:1", "volumes": [f"{name}-data:/data"]}},
                "volumes": {f"{name}-data": {}},
            }
        )
    )
    return path


def install(inst: Installation, name: str, path: Path, *extra: str) -> int:
    return cli.main(
        [
            "--repo-root",
            str(inst.repo),
            "--config-dir",
            str(inst.config),
            "addon-install",
            f"--name={name}",
            f"--path={path}",
            *extra,
        ]
    )


def test_an_addon_that_spans_two_nodes_is_not_placeable(distributed, tmp_path, capsys):
    path = shutil.copytree(FIXTURES / "addon-paperless", tmp_path / "paperless")
    assert install(distributed, "paperless", path) == 2
    err = capsys.readouterr().err
    assert "not placeable" in err and "nginx (edge)" in err and "librechat (internal)" not in err
    assert not deployment.load(distributed.config).get("addons")
    # --force is a policy override; no policy makes a network span two daemons.
    assert install(distributed, "paperless", path, "--force") == 2


def test_an_addon_goes_to_the_node_of_the_services_it_attaches_to(distributed, tmp_path):
    path = make_addon(tmp_path, "docs", ["librechat"])
    assert install(distributed, "docs", path) == 0
    entry = deployment.load(distributed.config)["addons"][0]
    assert entry["node"] == "internal"


def test_an_addon_placed_on_a_remote_node_travels_in_its_bundle(distributed, tmp_path):
    path = make_addon(tmp_path, "edgecache", ["litellm"])
    assert install(distributed, "edgecache", path, "--node=edge") == 0
    run_cli(distributed.repo, distributed.config, "render")
    bundle = topology.bundle_dir(distributed.config, "edge")
    assert (bundle / "addons/edgecache/edgecache/docker-compose.yml").is_file()
    assert (bundle / "addons/edgecache/.env").is_file()
    assert (bundle / "overrides/docker-compose.edgecache.override.yml").is_file()
    node_manifest = yaml.safe_load((bundle / "deployment.yaml").read_text())
    assert (
        node_manifest["addons"][0]["path"] == "/srv/papaia-node/config/addons/edgecache/edgecache"
    )
    internal = topology.bundle_dir(distributed.config, "internal")
    assert not (internal / "addons").exists()
    plan = cluster_data.build_plan(load(distributed), tmp_path / "b", only="addon:edgecache")
    assert [(a.source, a.node) for a in plan.artifacts] == [("edgecache_edgecache-data", "edge")]


def test_node_is_refused_on_a_single_host(tmp_path, capsys):
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    path = make_addon(tmp_path, "docs", ["librechat"])
    assert install(inst, "docs", path, "--node=edge") == 2
    assert "one host" in capsys.readouterr().err


def test_addon_check_reports_the_placement(distributed, tmp_path, capsys):
    path = make_addon(tmp_path, "docs", ["librechat"])
    install(distributed, "docs", path)
    manifest = deployment.load(distributed.config)
    manifest["addons"][0]["node"] = "edge"
    deployment.save(distributed.config, manifest)
    capsys.readouterr()
    code = cli.main(
        [
            "--repo-root",
            str(distributed.repo),
            "--config-dir",
            str(distributed.config),
            "addon-check",
            "--json",
        ]
    )
    rows = json.loads(capsys.readouterr().out)
    assert code == 2
    assert rows[0]["axis"] == "placement" and "not placeable on 'edge'" in rows[0]["reason"]


def test_force_does_not_let_an_unplaceable_addon_through_the_check(distributed, tmp_path, capsys):
    path = make_addon(tmp_path, "docs", ["librechat"])
    install(distributed, "docs", path)
    manifest = deployment.load(distributed.config)
    manifest["addons"][0]["node"] = "edge"
    manifest["mode"] = "dev"
    deployment.save(distributed.config, manifest)
    code = cli.main(
        [
            "--repo-root",
            str(distributed.repo),
            "--config-dir",
            str(distributed.config),
            "addon-check",
            "--force",
        ]
    )
    assert code == 2


def test_two_remote_addons_keep_their_own_projects_and_volumes(fake, tmp_path):
    inst = fake["inst"]
    for name in ("cache", "index"):
        install(inst, name, make_addon(tmp_path, name, ["litellm"]), "--node=edge")
    run_cli(inst.repo, inst.config, "render")
    ctx = node_shell.context_from_args(
        ["--repo-root", str(inst.repo), f"--controller-config={inst.config}", "--node=edge"]
    )
    # The node sees the add-ons under the paths its bundle names; make them exist here.
    bundle = topology.bundle_dir(inst.config, "edge")
    node_manifest = yaml.safe_load((bundle / "deployment.yaml").read_text())
    for entry in node_manifest["addons"]:
        entry["path"] = str(bundle / "addons" / entry["name"] / Path(entry["path"]).name)
    (bundle / "deployment.yaml").write_text(yaml.safe_dump(node_manifest))
    volumes = set(node_shell.node_volumes(ctx))
    assert {"cache_cache-data", "index_index-data"} <= volumes
    planned = {
        a.source
        for a in cluster_data.build_plan(load(inst), tmp_path / "b").artifacts
        if a.owner.startswith("addon:")
    }
    assert planned == {"cache_cache-data", "index_index-data"}
    argv = node_shell.addon_compose_argv(
        ctx, "cache", *node_shell._addon(ctx, "addon:cache")[1:], "up"
    )
    assert argv[argv.index("-p") + 1] == "cache"


def test_addons_start_on_their_node_before_the_core(fake, tmp_path):
    inst = fake["inst"]
    path = make_addon(tmp_path, "edgecache", ["litellm"])
    install(inst, "edgecache", path, "--node=edge")
    assert cluster.start(load(inst), addons=True) == 0
    commands = [(n, c) for n, c in fake["log"] if n != "push"]
    addon_up = commands.index(("edge", ["compose-up", "addon:edgecache"]))
    first_core = next(
        i
        for i, (_n, c) in enumerate(commands)
        if c[0] == "compose-up" and c[1] not in ("link-gateway",) and not c[1].startswith("addon:")
    )
    assert addon_up < first_core


# ─────────────────────────────────────────────────────────────────────────
# the shim's side
# ─────────────────────────────────────────────────────────────────────────


def edge_shell(inst: Installation) -> node_shell.Context:
    ctx = node_shell.context_from_args(
        ["--repo-root", str(inst.repo), f"--controller-config={inst.config}", "--node=edge"]
    )
    ctx.run = lambda argv, **kw: 0
    return ctx


def test_the_shim_only_streams_its_own_node(distributed, capsys):
    ctx = edge_shell(distributed)
    assert node_shell.execute(ctx, "backup-stream volume papaia_librechat-mongodb") == 2
    assert "does not belong to node 'edge'" in capsys.readouterr().err
    assert node_shell.execute(ctx, "backup-stream state 7") == 2
    assert node_shell.execute(ctx, "backup-stream binddir nothing 0") == 2
    assert node_shell.execute(ctx, "restore-put volume ../../etc") == 2
    assert node_shell.execute(ctx, "backup-stream volume") == 2


def test_the_shim_streams_without_a_container_log(distributed, monkeypatch):
    ctx = edge_shell(distributed)
    seen: list[list[str]] = []
    ctx.run = lambda argv, **kw: seen.append(argv) or 0
    monkeypatch.setattr(
        node_shell.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="", stderr=""),
    )
    assert node_shell.execute(ctx, "backup-stream volume papaia_keycloak-postgresql") == 0
    (argv,) = seen
    assert argv[:3] == ["docker", "run", "--rm"] and "--log-driver=none" in argv
    assert argv[argv.index("tar") : argv.index("tar") + 3] == ["tar", "czf", "-"]


def test_the_config_archive_streams_without_a_container_log(distributed, monkeypatch, tmp_path):
    seen: list[list[str]] = []

    def run(argv, **kw):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 1)

    monkeypatch.setattr(cluster_data.subprocess, "run", run)
    plan = type("Plan", (), {"recipients": []})()
    monkeypatch.setattr(cluster_data.backup, "read_plan", lambda snapshot: plan)
    monkeypatch.setattr(
        cluster_data.backup_crypt,
        "seal_output",
        lambda produce, path, recipients: (produce(None), None, None),
    )
    archived = cluster_data._archive_config_dir(load(distributed), tmp_path, "config.tar.gz.age")
    assert not archived
    (argv,) = seen
    assert argv[:2] == ["docker", "run"] and "--log-driver=none" in argv


def test_the_shim_only_runs_migrations_of_its_own_services(distributed, capsys):
    write_migration(distributed, "9.9.0__chat.sh", "# papaia-migration: runs-with=librechat\n")
    ctx = edge_shell(distributed)
    assert node_shell.execute(ctx, "upgrade-step migrate 9.9.0__chat 9.8.0 9.9.0") == 2
    assert "does not run on 'edge'" in capsys.readouterr().err
    assert node_shell.execute(ctx, "upgrade-step migrate 9.9.0__none 9.8.0 9.9.0") == 2
    assert node_shell.execute(ctx, "upgrade-step migrate 9.9.0__chat x y") == 2


def test_an_addon_target_must_be_placed_on_the_node(distributed, capsys):
    ctx = edge_shell(distributed)
    assert node_shell.execute(ctx, "compose-up addon:paperless") == 2
    assert "does not run on node 'edge'" in capsys.readouterr().err
    assert node_shell.execute(ctx, "compose-up addon:x keycloak") == 2


class Sink:
    def __init__(self):
        self.data = b""
        self.closed = False

    def write(self, chunk: bytes) -> None:
        self.data += chunk

    def close(self) -> None:
        self.closed = True


def test_restore_put_streams_into_docker(distributed, monkeypatch):
    ctx = edge_shell(distributed)
    started = {}

    class Proc:
        def __init__(self, argv, stdin):
            started["argv"] = argv
            self.stdin = Sink()
            started["stdin"] = self.stdin

        def wait(self):
            return 0

        def kill(self):
            started["killed"] = True

    monkeypatch.setattr(node_shell.subprocess, "Popen", Proc)
    monkeypatch.setattr(
        node_shell.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="", stderr=""),
    )
    ctx.stdin = io.BytesIO(b"archive bytes")
    assert node_shell.verb_restore_put(ctx, ["volume", "papaia_keycloak-postgresql"]) == 0
    assert started["argv"][:4] == ["docker", "run", "--rm", "-i"]
    assert "papaia_keycloak-postgresql:/target" in started["argv"]
    assert started["stdin"].data == b"archive bytes"

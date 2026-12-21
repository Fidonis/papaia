"""The audit rows of another node reach papaia-audit through the controller
(lib/audit_nodes.py, docs/audit.md "Rows of other nodes").

The node side runs the real verbs of the forced command (lib/node_shell.py) over a
loopback; papaia-audit is its own ingest logic over the in-memory store of test_audit.py
(test_audit_delivery.Ingest), which checks every row against the schema.
"""

from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_audit_delivery import Ingest, _legacy_pki_rows
from test_node_shell import remote_node

from lib import (
    audit_delivery,
    audit_nodes,
    audit_outbox,
    cli,
    executor,
    node_shell,
    realm_sync,
)


class Loopback:
    """The executor of a node: its `audit-outbox-*` verbs, run in this process."""

    def __init__(self, ctx: node_shell.Context) -> None:
        self.ctx = ctx
        self.commands: list[list[str]] = []
        self.down: str | None = None

    def run(self, command, *, stdin=None, capture=False, stdout=None, timeout=None):
        self.commands.append(list(command))
        if self.down == "exit":
            return executor.Result(255, "", "ssh: connect to host edge port 22: timed out")
        if self.down == "error":
            raise executor.ExecutorError("the node's key is missing")
        out, err = io.StringIO(), io.StringIO()
        self.ctx.stdin = io.BytesIO(b"")
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = node_shell.execute(self.ctx, " ".join(command))
        return executor.Result(code, out.getvalue(), err.getvalue())


class World:
    """A controller (`internal`) and one other node (`edge`)."""

    def __init__(self, tmp_path: Path) -> None:
        self.config = tmp_path / "controller"
        self.config.mkdir()
        self.edge = remote_node(tmp_path / "edge", "edge")
        self.loop = Loopback(self.edge)
        self.ingest = Ingest()
        self.cluster = SimpleNamespace(
            config_dir=self.config,
            topology=SimpleNamespace(
                controller="internal", nodes={"internal": object(), "edge": object()}
            ),
            executor=lambda name: self.loop,
        )

    def deliver(self):
        return audit_nodes.deliver_all(self.cluster, send=self.ingest)

    @property
    def node_outbox(self) -> Path:
        return realm_sync.audit_path(self.edge.config_dir)

    @property
    def state(self) -> dict:
        return json.loads(audit_nodes.state_file(self.config, "edge").read_text())


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def _write(config: Path, count: int = 1, *, writer: str = "papaia-ctl/realm-sync") -> None:
    with realm_sync.AuditLog(realm_sync.audit_path(config), "corr-1", writer=writer) as log:
        for i in range(count):
            log.write(
                realm_sync.Change("client", f"c{i}", "created", "create"), "allowed", host=True
            )


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def _without_seq(row: dict) -> dict:
    return {key: value for key, value in row.items() if key != "source_seq"}


def _operations(world: World) -> list[str]:
    return [row["operation"] for row in world.ingest.stored()]


# ── the rows of a node reach papaia-audit ───────────────────────────────────


def test_the_rows_of_a_node_reach_papaia_audit_and_leave_its_outbox(world):
    _write(world.config, 1, writer="papaia-ctl/settings")
    _write(world.edge.config_dir, 3)
    sent = _rows(world.node_outbox)

    result, reports = world.deliver()

    assert result.error is None and result.acknowledged == 5
    stored = world.ingest.stored()
    assert [row["source_seq"] for row in stored] == [1, 2, 3, 4, 5]
    assert [row["writer"] for row in stored] == [
        "papaia-ctl/settings",
        *["papaia-ctl/realm-sync"] * 3,
        "papaia-ctl/audit-delivery",
    ]
    # The node's rows are the node's rows: only source_seq is the controller's.
    assert [_without_seq(row) for row in stored[1:4]] == [_without_seq(row) for row in sent]
    # One row of the controller says whose rows the three before it are.
    assert stored[4]["operation"] == "audit_delivery.node_rows"
    assert stored[4]["object_ref"] == {"type": "audit_node", "id": "edge"}
    assert stored[4]["detail"] == {"count": 3}
    assert [(r.node, r.taken, r.released, r.error) for r in reports] == [("edge", 3, 3, None)]
    assert world.node_outbox.read_bytes() == b""
    assert realm_sync.seq_path(world.node_outbox).read_text().strip() == "3"
    assert realm_sync.audit_path(world.config).read_bytes() == b""
    assert world.state == {"format": audit_nodes.STATE_FORMAT, "last_node_seq": 3, "taken": []}


def test_a_node_without_rows_changes_nothing(world):
    _write(world.config, 1)
    result, reports = world.deliver()
    assert result.acknowledged == 1
    assert [(r.taken, r.released, r.error) for r in reports] == [(0, 0, None)]
    assert world.loop.commands == [["audit-outbox-read"]]


def test_the_controllers_own_node_is_not_asked(world):
    world.cluster.topology.nodes = {"internal": object()}
    _write(world.config, 2)
    result, reports = world.deliver()
    assert (result.acknowledged, reports, world.loop.commands) == (2, [], [])


# ── a row leaves the node only once papaia-audit has it ─────────────────────


def test_an_unreachable_store_keeps_the_rows_on_the_node_and_takes_them_once(world):
    _write(world.edge.config_dir, 3)
    on_node = world.node_outbox.read_bytes()
    world.ingest.fail = audit_delivery.DeliveryError("unreachable", "timed out")

    result, reports = world.deliver()

    assert result.error is not None and result.error.startswith("unreachable")
    assert world.node_outbox.read_bytes() == on_node
    assert [(r.taken, r.released) for r in reports] == [(3, 0)]
    assert len(_rows(realm_sync.audit_path(world.config))) == 4  # three rows and the note

    world.ingest.fail = None
    result, reports = world.deliver()

    assert result.error is None
    assert [(r.taken, r.released) for r in reports] == [(0, 3)]
    assert world.node_outbox.read_bytes() == b""
    assert _operations(world).count("audit_delivery.node_rows") == 1
    assert len(world.ingest.stored()) == 4


def test_rows_papaia_audit_has_not_acknowledged_yet_stay_on_the_node(world, monkeypatch):
    _write(world.edge.config_dir, 3)
    on_node = world.node_outbox.read_bytes()
    monkeypatch.setattr(audit_delivery, "MAX_BATCHES", 1)
    world.ingest.limit = 2

    result, reports = world.deliver()

    assert result.acknowledged == 2
    assert world.node_outbox.read_bytes() == on_node
    assert reports[0].released == 0

    world.ingest.limit = None
    monkeypatch.setattr(audit_delivery, "MAX_BATCHES", 50)
    _result, reports = world.deliver()
    assert reports[0].released == 3 and world.node_outbox.read_bytes() == b""


@pytest.mark.parametrize("how", ["exit", "error"])
def test_an_unreachable_node_keeps_its_rows_and_does_not_hold_the_controller(world, how):
    _write(world.config, 1)
    _write(world.edge.config_dir, 2)
    world.loop.down = how

    result, reports = world.deliver()

    assert result.acknowledged == 1 and result.error is None
    assert reports[0].error and "edge" in reports[0].text()
    assert len(_rows(world.node_outbox)) == 2


def test_a_row_the_node_wrote_during_the_run_stays(world):
    _write(world.edge.config_dir, 3)
    world.ingest.during = lambda: _write(world.edge.config_dir, 1)

    _result, reports = world.deliver()

    assert reports[0].released == 3
    (left,) = _rows(world.node_outbox)
    assert left["source_seq"] == 4
    world.ingest.during = None
    _result, reports = world.deliver()
    assert (reports[0].taken, reports[0].released) == (1, 1)
    assert [row["source_seq"] for row in world.ingest.stored()] == [1, 2, 3, 4, 5, 6]


def test_a_run_that_stops_after_the_rows_were_appended_never_loses_one(world, monkeypatch):
    _write(world.edge.config_dir, 2)
    real = audit_nodes._save_state

    def broken(path, state):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(audit_nodes, "_save_state", broken)
    _result, reports = world.deliver()
    assert reports[0].error and reports[0].released == 0
    assert len(_rows(world.node_outbox)) == 2

    monkeypatch.setattr(audit_nodes, "_save_state", real)
    _result, reports = world.deliver()

    # What was appended before the stop reaches papaia-audit again: twice, never not at all.
    assert reports[0].released == 2 and world.node_outbox.read_bytes() == b""
    seqs = [row["source_seq"] for row in world.ingest.stored()]
    assert seqs == sorted(set(seqs)) and len(seqs) == 6


# ── gaps, restarts and rows that are not the node's own ─────────────────────


def test_a_node_that_begins_counting_again_is_named(world):
    _write(world.edge.config_dir, 3)
    world.deliver()
    # The node is set up again under the same name.
    world.node_outbox.unlink()
    realm_sync.seq_path(world.node_outbox).unlink()
    _write(world.edge.config_dir, 2)

    _result, reports = world.deliver()

    stored = world.ingest.stored()
    assert [row["source_seq"] for row in stored] == list(range(1, 9))
    operations = _operations(world)
    assert operations[4] == "audit_delivery.node_gap"
    assert operations[-1] == "audit_delivery.node_rows"
    marker = stored[4]
    assert (marker["result"], marker["error_code"]) == ("error", "node_seq_reset")
    assert marker["object_ref"] == {"type": "audit_node", "id": "edge"}
    assert "node_seq_reset" in reports[0].text()
    assert (reports[0].taken, reports[0].released) == (2, 2)


def test_rows_missing_from_the_node_are_named(world):
    _write(world.edge.config_dir, 2)
    world.deliver()
    realm_sync.seq_path(world.node_outbox).write_text("9\n")
    _write(world.edge.config_dir, 1)

    _result, reports = world.deliver()

    marker = next(row for row in world.ingest.stored() if row["operation"].endswith("node_gap"))
    assert marker["error_code"] == "node_seq_gap"
    assert "node_seq_gap" in reports[0].text()


def test_only_rows_of_papaia_ctl_are_taken(world):
    _write(world.edge.config_dir, 2)
    lines = world.node_outbox.read_bytes().splitlines()
    foreign = json.loads(lines[0])
    foreign.update(source_seq=3, writer="litellm/class-guard")
    after = json.loads(lines[0])
    after["source_seq"] = 4
    with world.node_outbox.open("ab") as fh:
        for row in (foreign, after):
            fh.write(json.dumps(row, sort_keys=True).encode() + b"\n")

    _result, reports = world.deliver()

    assert (reports[0].taken, reports[0].released) == (2, 2)
    assert "no valid audit row of papaia-ctl" in reports[0].text()
    assert [row["source_seq"] for row in _rows(world.node_outbox)] == [3, 4]


def test_a_node_cannot_write_the_rows_that_name_a_node(world):
    """The row after a batch and the gap row are the controller's: a copy from a node
    would say that rows came from another node."""
    _write(world.edge.config_dir, 1)
    line = world.node_outbox.read_bytes().splitlines()[0]
    forged = json.loads(line)
    forged.update(
        source_seq=2,
        writer=audit_delivery.DELIVERY_WRITER,
        operation="audit_delivery.node_rows",
        object_ref={"type": "audit_node", "id": "internal"},
        detail={"count": 9},
    )
    other = json.loads(line)
    other.update(source_seq=3, operation="audit_delivery.node_gap")
    with world.node_outbox.open("ab") as fh:
        for row in (forged, other):
            fh.write(json.dumps(row, sort_keys=True).encode() + b"\n")

    _result, reports = world.deliver()

    assert (reports[0].taken, reports[0].released) == (1, 1)
    assert "no valid audit row of papaia-ctl" in reports[0].text()
    assert [row["source_seq"] for row in _rows(world.node_outbox)] == [2, 3]
    operations = _operations(world)
    assert operations.count("audit_delivery.node_rows") == 1
    assert "audit_delivery.node_gap" not in operations


@pytest.mark.refused_audit_rows
def test_rows_an_earlier_core_wrote_do_not_hold_a_node(world):
    """Nothing delivered a node's outbox before: legacy rows head it on an upgraded
    installation. They are taken, quarantined unchanged as on one host, and release the rest."""
    legacy = _legacy_pki_rows(world.edge.config_dir, audit_outbox.QUARANTINE_LIMIT + 1)
    _write(world.edge.config_dir, 2)

    result, reports = world.deliver()

    assert result.error is None and result.quarantined == len(legacy)
    assert (reports[0].taken, reports[0].released) == (len(legacy) + 2, len(legacy) + 2)
    assert world.node_outbox.read_bytes() == b""
    found = audit_outbox.quarantined(world.config, "papaia-ctl")
    assert [entry["line"].encode() for entry in found] == [
        json.dumps({**json.loads(line), "source_seq": entry["source_seq"]}, sort_keys=True).encode()
        for line, entry in zip(legacy, found, strict=True)
    ]
    assert all(entry["legacy"] is True for entry in found)
    assert audit_outbox.hold_reason(world.config, "papaia-ctl") is None
    assert [row["writer"] for row in world.ingest.stored()][-3:] == [
        "papaia-ctl/realm-sync",
        "papaia-ctl/realm-sync",
        "papaia-ctl/audit-delivery",
    ]


def test_what_a_root_run_creates_is_handed_back(world, monkeypatch):
    seen = []
    monkeypatch.setattr(
        audit_nodes.config_owner, "give_back", lambda config, places: seen.append((config, places))
    )
    _write(world.edge.config_dir, 1)
    world.deliver()
    assert seen == [(world.config, audit_nodes._HAND_BACK)]
    assert str(audit_nodes.STATE_DIR) in audit_nodes._HAND_BACK


@pytest.mark.refused_audit_rows
def test_a_row_papaia_audit_would_refuse_is_not_taken(world):
    """It would be quarantined, and three of them hold the controller's own delivery."""
    _write(world.edge.config_dir, 1)
    broken = json.loads(world.node_outbox.read_bytes().splitlines()[0])
    broken.update(source_seq=2, event="no_such_event")
    with world.node_outbox.open("ab") as fh:
        fh.write(json.dumps(broken, sort_keys=True).encode() + b"\n")
    realm_sync.seq_path(world.node_outbox).write_text("2\n")

    result, reports = world.deliver()

    assert result.error is None
    assert (reports[0].taken, reports[0].released) == (1, 1)
    assert "no valid audit row" in reports[0].text()
    assert [row["source_seq"] for row in _rows(world.node_outbox)] == [2]
    assert audit_outbox.quarantined(world.config, "papaia-ctl") == []


def test_a_line_that_is_no_row_holds_the_rows_after_it(world):
    _write(world.edge.config_dir, 2)
    with world.node_outbox.open("ab") as fh:
        fh.write(b"this is not a row\n")

    _result, reports = world.deliver()

    assert (reports[0].taken, reports[0].released) == (2, 2)
    assert "is no audit row" in reports[0].text()
    assert world.node_outbox.read_bytes() == b"this is not a row\n"


# ── what is kept, and who may run ───────────────────────────────────────────


def test_a_damaged_record_takes_nothing(world):
    _write(world.edge.config_dir, 2)
    path = audit_nodes.state_file(world.config, "edge")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{")

    _result, reports = world.deliver()

    assert "is damaged" in (reports[0].error or "")
    assert not realm_sync.audit_path(world.config).exists()
    assert len(_rows(world.node_outbox)) == 2


def test_the_record_is_private(world):
    _write(world.edge.config_dir, 1)
    world.ingest.fail = audit_delivery.DeliveryError("unreachable", "x")
    world.deliver()
    path = audit_nodes.state_file(world.config, "edge")
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_one_run_takes_over_the_rows_at_a_time(world):
    _write(world.config, 1)
    _write(world.edge.config_dir, 2)
    folder = world.config / audit_nodes.STATE_DIR
    folder.mkdir(parents=True)
    fd = os.open(folder / ".lock", os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        result, reports = world.deliver()
    finally:
        os.close(fd)

    assert result.acknowledged == 1  # the controller's own row goes as before
    assert "another run takes over" in reports[0].text()
    assert len(_rows(world.node_outbox)) == 2 and world.loop.commands == []


def test_what_is_gone_from_the_node_is_forgotten(world):
    _write(world.edge.config_dir, 3)
    world.ingest.fail = audit_delivery.DeliveryError("unreachable", "x")
    world.deliver()
    assert len(world.state["taken"]) == 3
    # Somebody emptied the node's outbox (a restore, the operator).
    world.node_outbox.write_bytes(b"")
    world.ingest.fail = None
    world.deliver()
    assert world.state["taken"] == []


def test_the_acknowledged_part_of_the_outbox(tmp_path):
    assert audit_nodes.acked_through(tmp_path) == 0
    _write(tmp_path, 3)
    assert audit_nodes.acked_through(tmp_path) == 0  # the first row waits: nothing is held
    audit_delivery.Delivery(tmp_path, Ingest()).run()
    assert audit_nodes.acked_through(tmp_path) == 3  # emptied: the counter
    _write(tmp_path, 2)
    assert audit_nodes.acked_through(tmp_path) == 3  # the first row waiting is number 4
    realm_sync.audit_path(tmp_path).write_bytes(b'{"source_seq": 6')
    assert audit_nodes.acked_through(tmp_path) is None  # the first row is still written


# ── the commands ─────────────────────────────────────────────────────────────


def _command(tmp_path, *extra):
    return ["--repo-root", str(tmp_path), "--config-dir", str(tmp_path), "audit-deliver", *extra]


def test_audit_deliver_takes_the_rows_of_the_nodes_in_a_distributed_installation(
    tmp_path, monkeypatch, capsys
):
    seen = {}

    def deliver_all(found, *, wait=0.0, send=None, budget=None):
        seen["wait"] = wait
        return audit_delivery.Result(sent=5, acknowledged=5), [
            audit_nodes.NodeReport("edge", taken=3, released=3),
            audit_nodes.NodeReport("mail", error="did not answer"),
        ]

    monkeypatch.setattr(audit_delivery, "enabled", lambda config: True)
    monkeypatch.setattr(cli.cluster, "load", lambda config, repo: SimpleNamespace())
    monkeypatch.setattr(audit_nodes, "deliver_all", deliver_all)

    assert cli.main(_command(tmp_path, "--wait=7")) == 1
    out = capsys.readouterr()
    assert seen == {"wait": 7.0}
    assert "5 audit rows delivered" in out.out
    assert "node edge: 3 rows taken over, 3 released" in out.out
    assert "node mail: 0 rows taken over, 0 released; ERROR: did not answer" in out.err

    assert cli.main(_command(tmp_path, "--quiet")) == 0
    assert capsys.readouterr() == ("", "")


def test_audit_deliver_on_one_host_asks_no_node(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(audit_delivery, "enabled", lambda config: True)
    monkeypatch.setattr(
        audit_delivery,
        "deliver",
        lambda config, wait=0.0: audit_delivery.Result(sent=1, acknowledged=1),
    )
    monkeypatch.setattr(
        audit_nodes, "deliver_all", lambda *a, **k: pytest.fail("a single host has no nodes")
    )
    assert cli.main(_command(tmp_path)) == 0
    assert "1 audit rows delivered" in capsys.readouterr().out

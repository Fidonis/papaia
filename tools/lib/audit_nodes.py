"""The audit rows that wait in the outbox of another node reach papaia-audit through the
controller (docs/audit.md, "Rows of other nodes"; docs/distributed.md).

The steps `start` runs on a node other than the controller's (the role sync on Keycloak's
node, the proxy hosts on the node of Nginx Proxy Manager) write their rows into that node's
outbox, `audit/outbox/papaia-ctl.jsonl`. papaia-audit runs on the controller, and only the
controller holds the certificate of the source `papaia-ctl`. One run of `deliver_all`:

  1. reads the first rows of the outbox of each other node over the node channel
     (`audit-outbox-read`, lib/node_audit_outbox.py), without changing anything there;
  2. appends the rows it has not taken yet to the controller's own outbox, each with the
     next source_seq of that outbox and nothing else changed (the time, the correlation id
     and the writer stay), followed by one row of the controller that names the node and
     the count. A node has no source_seq of its own at papaia-audit: two hosts that write
     as `papaia-ctl` would otherwise collide, and a node that is set up again under the
     same name starts counting at 1, which papaia-audit would take for a repeat and
     acknowledge without storing. Rows that follow on a node's last one only by a gap, or
     by a restart of its counter, are preceded by one row that says so;
  3. delivers the controller's outbox (lib/audit_delivery.py);
  4. releases the rows of each node that papaia-audit has acknowledged: `audit-outbox-drop`
     removes exactly those lines, named by their count and SHA-256, from the node.

A row leaves a node only after papaia-audit acknowledged its copy. What the controller took
over is recorded per node in `audit/outbox/nodes/<node>.json` (the SHA-256 of each line, the
source_seq it got, the last source_seq of the node seen), so a run that stops between two
steps takes no row twice; a run that stops between appending a row and saving that record
may take the rows of that batch again, never lose one. An unreachable node or store keeps
its rows.

One run at a time: the lock `audit/outbox/nodes/.lock`.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from papaia_kit.audit import AuditEventError, validate_event

from . import (
    audit_delivery,
    audit_outbox,
    common,
    config_owner,
    executor,
    node_audit_outbox,
    realm_sync,
)

if TYPE_CHECKING:
    from .cluster import Cluster

STATE_DIR = Path("audit") / "outbox" / "nodes"
STATE_FORMAT = "papaia.audit-node-rows/1"
# The writer of the rows that name a node: operation `audit_delivery.node_rows` and
# `audit_delivery.node_gap`, object `audit_node`.
WRITER = audit_delivery.DELIVERY_WRITER
READ_TIMEOUT_SECONDS = 60.0
DROP_TIMEOUT_SECONDS = 60.0
SOURCE_WRITER_PREFIX = "papaia-ctl"
ROW_FORMAT = "papaia.audit/1"
# The operations only the controller writes about what it took from a node.
_DELIVERY_OPS = ("audit_delivery.",)


class AuditNodesError(Exception):
    """A node's rows could not be taken over or released."""


@dataclass
class NodeReport:
    """What one run did for one node: rows taken over, rows released from the node, and
    `error` (None: nothing went wrong). `notes` hold what an operator should know."""

    node: str
    taken: int = 0
    released: int = 0
    error: str | None = None
    notes: list[str] = field(default_factory=list)

    def text(self) -> str:
        parts = [f"{self.taken} rows taken over", f"{self.released} released"]
        text = f"node {self.node}: " + ", ".join(parts)
        text += "".join(f"; {note}" for note in self.notes)
        return text + (f"; ERROR: {self.error}" if self.error else "")


# ── what was taken from a node ────────────────────────────────────────────────


def state_file(config_dir: Path, node: str) -> Path:
    return Path(config_dir) / STATE_DIR / f"{node}.json"


def _empty_state() -> dict:
    return {"format": STATE_FORMAT, "last_node_seq": None, "taken": []}


def _load_state(path: Path) -> dict:
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _empty_state()
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditNodesError(f"{path} cannot be read ({type(exc).__name__})") from None
    try:
        state = json.loads(raw)
        last = state["last_node_seq"]
        ok = (
            state["format"] == STATE_FORMAT
            and (last is None or isinstance(last, int))
            and all(
                isinstance(e["node_seq"], int)
                and isinstance(e["seq"], int)
                and isinstance(e["sha256"], str)
                for e in state["taken"]
            )
        )
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        raise AuditNodesError(
            f"{path} is damaged; the rows of the node are not taken until it is removed "
            "(rows that were taken before then reach papaia-audit twice)"
        )
    return state


def _save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    common.atomic_write_private(path, json.dumps(state, sort_keys=True) + "\n")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _refuse_constant(name: str) -> object:
    raise ValueError(name)


def _parse(line: str) -> dict | None:
    """The row of one outbox line of a node, None when it is not one this log takes: a row
    papaia-audit accepts (the schema is checked here, as a refused row would be
    quarantined and three of them in an hour hold the delivery of the controller's own
    rows; a legacy row of an earlier core excepted) of the source papaia-ctl (the writer's
    prefix is the source papaia-audit expects of this certificate)."""
    try:
        row = json.loads(line, parse_constant=_refuse_constant)
    except ValueError:
        return None
    if not isinstance(row, dict) or row.get("format") != ROW_FORMAT:
        return None
    writer = row.get("writer")
    if not isinstance(writer, str) or writer.partition("/")[0] != SOURCE_WRITER_PREFIX:
        return None
    operation = row.get("operation")
    if writer == WRITER or (isinstance(operation, str) and operation.startswith(_DELIVERY_OPS)):
        # The rows that name a node and the gaps of its counter are the controller's own:
        # a node's copy would make a false statement about which rows came from where.
        return None
    if node_audit_outbox.row_seq(line.encode("utf-8")) is None:
        return None
    try:
        validate_event(row)
    except AuditEventError:
        # Rows an earlier core wrote outside the schema: nothing delivered a node's outbox
        # before, so such a row may head it. The delivery quarantines it unchanged, marked
        # legacy and not counted by the circuit breaker, as on one host.
        if not audit_outbox.legacy_row(audit_delivery.SOURCE, line.encode("utf-8")):
            return None
    return row


# ── the steps ─────────────────────────────────────────────────────────────────


def _fetch(cluster: Cluster, node: str) -> dict:
    try:
        result = cluster.executor(node).run(
            ["audit-outbox-read"], capture=True, timeout=READ_TIMEOUT_SECONDS
        )
    except executor.ExecutorError as exc:
        raise AuditNodesError(str(exc)) from None
    if not result.ok:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise AuditNodesError(lines[-1] if lines else f"exit {result.returncode}")
    try:
        answer = json.loads(result.stdout)
        rows = answer["rows"]
        valid = isinstance(rows, list) and all(isinstance(line, str) for line in rows)
    except (ValueError, KeyError, TypeError):
        valid = False
    if not valid:
        raise AuditNodesError("the node's answer is not a list of audit rows")
    return answer


def _take_over(config_dir: Path, node: str, answer: dict, report: NodeReport) -> None:
    """Append the rows of `answer` that were not taken before to the controller's outbox."""
    path = state_file(config_dir, node)
    state = _load_state(path)
    rows = answer["rows"]
    if answer.get("corrupt"):
        report.notes.append(
            "a line of its outbox is no audit row: the rows after it wait on the node"
        )
    first = node_audit_outbox.row_seq(rows[0].encode("utf-8")) if rows else None
    # What lies before the first row still on the node is gone from it.
    kept = [e for e in state["taken"] if first is not None and e["node_seq"] >= first]
    pruned = len(kept) != len(state["taken"])
    state["taken"] = kept
    known = {e["sha256"] for e in state["taken"]}
    fresh: list[tuple[int, dict, str]] = []
    for line in rows:
        sha = _sha(line.encode("utf-8"))
        if sha in known:
            continue
        row = _parse(line)
        if row is None:
            report.notes.append(
                "a row of its outbox is no valid audit row of papaia-ctl: it and the rows "
                "after it wait on the node"
            )
            break
        fresh.append((row["source_seq"], row, sha))
    if fresh:
        log = realm_sync.AuditLog(
            realm_sync.audit_path(config_dir), realm_sync.new_correlation_id(), writer=WRITER
        )
        with log:
            added = []
            previous = state["last_node_seq"]
            for node_seq, row, sha in fresh:
                if previous is not None and node_seq != previous + 1:
                    code = "node_seq_reset" if node_seq <= previous else "node_seq_gap"
                    log.write(
                        realm_sync.Change(
                            "audit_node", node, f"{code}: the rows do not follow on", "node_gap"
                        ),
                        "error",
                        code,
                        host=True,
                    )
                    report.notes.append(
                        f"{code}: rows of the node are missing or its counter began again"
                    )
                added.append({"node_seq": node_seq, "seq": log.append_row(row), "sha256": sha})
                previous = node_seq
            log.write(
                realm_sync.Change(
                    "audit_node", node, f"{len(fresh)} rows taken over", "node_rows"
                ),
                "allowed",
                host=True,
                detail={"count": len(fresh)},
            )
        state["taken"] += added
        state["last_node_seq"] = previous
        report.taken = len(fresh)
    if fresh or pruned:
        _save_state(path, state)


def acked_through(config_dir: Path) -> int | None:
    """The source_seq up to which papaia-audit holds every row of the controller's
    outbox: the one before its first row, or the counter when it is empty. None when that
    cannot be told (the first row is still being written)."""
    outbox = realm_sync.audit_path(Path(config_dir))
    try:
        data = node_audit_outbox.read_head(outbox, node_audit_outbox.ROW_MAX_BYTES + 2) or b""
    except node_audit_outbox.OutboxError:
        return None
    if data:
        line, newline, _ = data.partition(b"\n")
        seq = node_audit_outbox.row_seq(line) if newline else None
        return None if seq is None else seq - 1
    try:
        raw = realm_sync.seq_path(outbox).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return 0
    except (OSError, UnicodeDecodeError):
        return None
    return int(raw) if raw.isdigit() else None


def _release(
    cluster: Cluster, node: str, answer: dict, acked: int, report: NodeReport
) -> None:
    """Remove from the node the leading rows whose copy papaia-audit holds."""
    path = state_file(cluster.config_dir, node)
    state = _load_state(path)
    taken = {e["sha256"]: e for e in state["taken"]}
    lines = answer["rows"]
    count = 0
    for line in lines:
        entry = taken.get(_sha(line.encode("utf-8")))
        if entry is None or entry["seq"] > acked:
            break
        count += 1
    if not count:
        return
    head = b"".join(line.encode("utf-8") + b"\n" for line in lines[:count])
    try:
        result = cluster.executor(node).run(
            ["audit-outbox-drop", str(count), _sha(head)],
            capture=True,
            timeout=DROP_TIMEOUT_SECONDS,
        )
    except executor.ExecutorError as exc:
        raise AuditNodesError(str(exc)) from None
    if not result.ok:
        text = (result.stderr or result.stdout).strip().splitlines()
        raise AuditNodesError(text[-1] if text else f"exit {result.returncode}")
    gone = {_sha(line.encode("utf-8")) for line in lines[:count]}
    state["taken"] = [e for e in state["taken"] if e["sha256"] not in gone]
    _save_state(path, state)
    report.released = count


# A root run in the configuration directory of another account hands back what it created.
_HAND_BACK = (
    str(STATE_DIR),
    "audit/outbox/papaia-ctl.jsonl",
    "audit/outbox/papaia-ctl.seq",
)


def _hand_back(config_dir: Path) -> None:
    try:
        config_owner.give_back(Path(config_dir), _HAND_BACK)
    except (OSError, config_owner.OwnerError):
        pass  # the next run as the owner reports what it cannot open


def _lock(config_dir: Path) -> int | None:
    folder = Path(config_dir) / STATE_DIR
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(folder / ".lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def deliver_all(
    cluster: Cluster,
    *,
    wait: float = 0.0,
    send: audit_delivery.Send | None = None,
    budget: float | None = None,
) -> tuple[audit_delivery.Result, list[NodeReport]]:
    """Take over the rows of every other node, deliver the controller's outbox and release
    what papaia-audit acknowledged (the module's text). `send` and `budget` are those of
    audit_delivery.deliver."""
    config_dir = Path(cluster.config_dir)
    controller = cluster.topology.controller
    reports = [NodeReport(name) for name in cluster.topology.nodes if name != controller]
    try:
        lock = _lock(config_dir)
    except OSError as exc:
        for report in reports:
            report.error = f"{STATE_DIR} cannot be used ({type(exc).__name__})"
        lock = None
    else:
        if lock is None:
            for report in reports:
                report.notes.append("another run takes over the rows of the nodes")
    fetched: dict[str, dict] = {}
    try:
        if lock is not None:
            for report in reports:
                try:
                    answer = _fetch(cluster, report.node)
                    _take_over(config_dir, report.node, answer, report)
                    fetched[report.node] = answer
                except (AuditNodesError, realm_sync.RealmSyncError, OSError) as exc:
                    report.error = str(exc)
        result = audit_delivery.deliver(config_dir, wait=wait, send=send, budget=budget)
        acked = acked_through(config_dir) if fetched else None
        for report in reports:
            if acked is None or report.node not in fetched or report.error:
                continue
            try:
                _release(cluster, report.node, fetched[report.node], acked, report)
            except (AuditNodesError, OSError) as exc:
                report.error = str(exc)
        return result, reports
    finally:
        _hand_back(config_dir)
        if lock is not None:
            os.close(lock)

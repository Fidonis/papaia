"""The model gateway as the audit source `litellm` (ADR 0031, docs/audit.md).

The class guard writes one `papaia.audit/1` row per refusal into the gateway's outbox. A
thread of `papaia_hooks` delivers the outbox to papaia-audit, `POST /v1/ingest` over mutual
TLS with the client certificate of the source `litellm`: in `source_seq` order, at most 500
rows per call, and a row leaves the outbox only after papaia-audit acknowledged it.

The hook is loaded from the source tree with the stand-ins of
test_model_gateway_class_guard.py. papaia-audit is its own ingest logic
(src/infra/audit/papaia_audit/core.py) over the in-memory store of test_audit.py: called
directly, and behind a loopback TLS server that checks the client certificate as
papaia-audit does, with the ingest CA and the certificates `papaia-ctl` makes
(lib/audit.py). The pinned gateway image with papaia-audit and PostgreSQL is
test_model_gateway_audit_docker.py.
"""

from __future__ import annotations

import calendar
import hashlib
import http.server
import json
import shutil
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest
import yaml
from test_audit import CHECK, FakeStore, core
from test_model_gateway_class_guard import MARKER, ROUTES, TOKEN, Gateway, Key, load_hooks

from lib import audit, audit_outbox

REPO = Path(__file__).resolve().parents[2]
SOURCE = "litellm"


@pytest.fixture
def hooks(monkeypatch):
    return load_hooks(monkeypatch)


class Ingest:
    """papaia-audit's ingest for one source, called in place of the HTTPS request: the
    lines of the body go through its checks into its store, and the answer is the one
    papaia-audit gives."""

    def __init__(self, hooks, source: str = SOURCE) -> None:
        self.hooks = hooks
        self.source = source
        self.store = FakeStore()
        self.batches: list[list[int]] = []
        self.fail = None
        self.limit: int | None = None
        self.during = None

    def __call__(self, body: bytes) -> bytes:
        lines = core.split_batch(body)
        self.batches.append([json.loads(line)["source_seq"] for line in lines])
        if self.during is not None:
            self.during()
        if self.fail is not None:
            raise self.fail
        result = core.ingest(self.store, CHECK, self.source, lines)
        acknowledged = result.acknowledged
        if self.limit is not None:
            acknowledged = acknowledged[: self.limit]
        if result.refused is not None and not acknowledged:
            raise self.hooks.DeliveryError(
                "rejected", f"status {result.refused.status} {result.refused.code}",
                status=result.refused.status, code=result.refused.code,
            )
        return json.dumps({"acknowledged": acknowledged}).encode("utf-8")

    def stored(self) -> list[dict]:
        return [row.body for row in self.store.rows.get(self.source, [])]


@pytest.fixture
def gw(hooks, tmp_path):
    return Gateway(hooks, tmp_path, ROUTES)


def _delivery(hooks, gw: Gateway, send, **kwargs):
    # The write lock of an upgrade as the gateway sees it, here in the test's folder.
    kwargs.setdefault("write_lock", str(gw.dir / "write-lock.json"))
    delivery = hooks._Delivery(str(gw.outbox), send, **kwargs)
    assert delivery.claim()
    return delivery


def _refuse(gw: Gateway, count: int = 1) -> None:
    for _ in range(count):
        gw.refused(Key(metadata={}))


def _counter(gw: Gateway) -> str:
    return gw.outbox.with_name("litellm.seq").read_text(encoding="ascii").strip()


# ── delivery ───────────────────────────────────────────────────────────────


def test_refusals_reach_papaia_audit_as_the_source_litellm(hooks, gw):
    _refuse(gw, 3)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (3, 3, None)

    stored = ingest.stored()
    assert [row["source_seq"] for row in stored] == [1, 2, 3]
    # papaia-audit takes a row of the source only with a writer that names it.
    assert {row["writer"] for row in stored} == {"litellm/class-guard"}
    assert {row["error_code"] for row in stored} == {"class_exceeded"}
    # Acknowledged rows leave the outbox; the counter keeps the numbering.
    assert gw.outbox.read_bytes() == b""
    assert _counter(gw) == "3"
    _refuse(gw)
    assert [row["source_seq"] for row in gw.rows()] == [4]
    assert delivery.deliver_once() == (1, 1, None)
    assert [row.seq for row in ingest.store.rows[SOURCE]] == [1, 2, 3, 4]
    assert gw.outbox.read_bytes() == b""


def test_a_writer_of_another_source_is_refused_by_papaia_audit(hooks, gw):
    # The source comes from the certificate: rows of the gateway delivered with the
    # certificate of another source are refused and stay.
    _refuse(gw)
    delivery = _delivery(hooks, gw, Ingest(hooks, source="papaia-flow"))

    sent, acknowledged, error = delivery.deliver_once()

    assert (sent, acknowledged) == (1, 0)
    assert error == f"rejected (status 422 {core.INVALID})"
    assert len(gw.rows()) == 1


def test_an_empty_outbox_sends_nothing(hooks, gw):
    ingest = Ingest(hooks)
    assert _delivery(hooks, gw, ingest).deliver_once() == (0, 0, None)
    assert ingest.batches == []


@pytest.mark.parametrize(
    "error",
    [("unreachable", "ConnectionRefusedError"), ("tls", "SSLCertVerificationError"),
     ("certificate", "FileNotFoundError"), ("rejected", "status 503 audit.storage_unavailable")],
)  # fmt: skip
def test_rows_stay_in_the_outbox_while_papaia_audit_does_not_take_them(hooks, gw, error):
    _refuse(gw, 2)
    before = gw.outbox.read_bytes()
    ingest = Ingest(hooks)
    ingest.fail = hooks.DeliveryError(*error)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (2, 0, f"{error[0]} ({error[1]})")
    assert gw.outbox.read_bytes() == before
    assert ingest.stored() == []

    ingest.fail = None
    assert delivery.deliver_once() == (2, 2, None)
    assert [row["source_seq"] for row in ingest.stored()] == [1, 2]
    assert gw.outbox.read_bytes() == b""


def test_a_partly_acknowledged_batch_keeps_the_rest_and_sends_it_next(hooks, gw):
    _refuse(gw, 3)
    ingest = Ingest(hooks)
    ingest.limit = 2
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (3, 2, None)
    # Not every row is acknowledged: the file stays as it is.
    assert len(gw.rows()) == 3
    ingest.limit = None
    assert delivery.deliver_once() == (1, 1, None)
    assert ingest.batches == [[1, 2, 3], [3]]
    assert gw.outbox.read_bytes() == b""


@pytest.mark.parametrize(
    "answer",
    [
        {"acknowledged": [{"source_seq": 2, "seq": 2}]},  # not the leading row
        {"acknowledged": [{"source_seq": 1, "seq": 5}, {"source_seq": 2, "seq": 5}]},
        {"acknowledged": [{"source_seq": 1, "seq": 1, "hash": "x"}]},
        {"acknowledged": [{"source_seq": True, "seq": 1}]},
        {"acknowledged": [{"source_seq": 1, "seq": 1}] * 3},  # longer than the batch
        {"acknowledged": [], "extra": 1},
        [1],
        "not json",
    ],
)
def test_an_answer_that_is_no_acknowledgement_removes_nothing(hooks, gw, answer):
    _refuse(gw, 2)
    before = gw.outbox.read_bytes()
    raw = answer.encode() if isinstance(answer, str) else json.dumps(answer).encode()
    delivery = _delivery(hooks, gw, lambda body: raw)

    assert delivery.deliver_once() == (2, 0, "bad_ack")
    assert gw.outbox.read_bytes() == before


def test_an_empty_acknowledgement_removes_nothing(hooks, gw):
    _refuse(gw)
    delivery = _delivery(hooks, gw, lambda body: b'{"acknowledged": []}')
    assert delivery.deliver_once() == (1, 0, "not_acknowledged")
    assert len(gw.rows()) == 1


def test_at_most_500_rows_go_in_one_call(hooks, gw):
    _refuse(gw, 501)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (500, 500, None)
    assert delivery.deliver_once() == (1, 1, None)
    assert [len(batch) for batch in ingest.batches] == [500, 1]
    assert [row["source_seq"] for row in ingest.stored()] == list(range(1, 502))


def test_a_restart_sends_acknowledged_rows_again_and_papaia_audit_keeps_them_once(hooks, gw):
    _refuse(gw, 3)
    ingest = Ingest(hooks)
    ingest.limit = 2
    first = _delivery(hooks, gw, ingest)
    first.deliver_once()
    first.close()  # the gateway restarts before the last row was acknowledged
    ingest.limit = None

    again = _delivery(hooks, gw, ingest)
    assert again.deliver_once() == (3, 3, None)

    assert ingest.batches[-1] == [1, 2, 3]
    assert [row.seq for row in ingest.store.rows[SOURCE]] == [1, 2, 3]
    assert gw.outbox.read_bytes() == b""


def test_a_row_written_while_a_batch_is_underway_stays_for_the_next(hooks, gw):
    _refuse(gw, 2)
    ingest = Ingest(hooks)
    ingest.during = lambda: _refuse(gw)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (2, 2, None)
    assert [row["source_seq"] for row in gw.rows()] == [1, 2, 3]
    ingest.during = None
    assert delivery.deliver_once() == (1, 1, None)
    assert [row["source_seq"] for row in ingest.stored()] == [1, 2, 3]
    assert gw.outbox.read_bytes() == b""


def test_the_numbering_never_falls_back_below_a_delivered_row(hooks, gw):
    # A counter that lags behind the outbox (a write stopped between row and counter):
    # emptying the outbox must not let the writer reuse a number papaia-audit holds, which
    # it would take for a repeat and never store.
    _refuse(gw, 3)
    gw.outbox.with_name("litellm.seq").write_text("1\n", encoding="ascii")
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (3, 3, None)
    assert _counter(gw) == "3"
    _refuse(gw)
    assert delivery.deliver_once() == (1, 1, None)
    assert [row["source_seq"] for row in ingest.stored()] == [1, 2, 3, 4]


@pytest.mark.parametrize(
    "line",
    [b"not json", b"[1]", b'{"source_seq": 0}', b'{"source_seq": "2"}', b"   ",
     b'{"source_seq": 1}'],  # the last: not above the row before it
)  # fmt: skip
def test_a_line_that_is_no_row_holds_the_delivery_there(hooks, gw, line):
    _refuse(gw)
    with gw.outbox.open("ab") as fh:
        fh.write(line + b"\n")
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    # The row before it is delivered; the line itself is never sent or removed.
    assert delivery.deliver_once() == (1, 1, "corrupt_row")
    assert delivery.deliver_once() == (0, 0, "corrupt_row")
    assert ingest.batches == [[1]]
    assert gw.outbox.read_bytes().endswith(line + b"\n")


# ── rows papaia-audit refuses: quarantine and marker ─────────────────────────


def _quarantine(gw: Gateway) -> Path:
    return gw.outbox.with_name("litellm.quarantine.jsonl")


def _entries(gw: Gateway) -> list[dict]:
    text = _quarantine(gw).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line]


def _invalid_row(hooks, gw: Gateway) -> bytes:
    """A refusal row papaia-audit refuses (audit.invalid_submission): `sub` null alone.
    It is no row of an earlier gateway (_legacy_row), so it counts for the circuit
    breaker as a refused row of this version would."""
    row = gw.guard._row(Key(metadata={}), "papaia-chat", "internal", "class_exceeded",
                        "corr-1")  # fmt: skip
    row.update(sub=None)
    hooks._Outbox(str(gw.outbox)).append(row)
    return gw.outbox.read_bytes().splitlines()[-1]


def _legacy_row(hooks, gw: Gateway) -> bytes:
    """A refusal row as the class guard of 1.10.0 to 1.11.1 wrote it for a key without a
    usable alias: the row of today with sub, azp and service_account null."""
    row = gw.guard._row(Key(metadata={}), "papaia-chat", "internal", "class_exceeded",
                        "corr-1")  # fmt: skip
    row.update(sub=None, azp=None, service_account=None)
    hooks._Outbox(str(gw.outbox)).append(row)
    return gw.outbox.read_bytes().splitlines()[-1]


def test_a_refused_row_is_quarantined_and_its_marker_keeps_the_chain_gapless(hooks, gw, capsys):
    line = _invalid_row(hooks, gw)
    _refuse(gw, 2)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (1, 1, None)
    assert delivery.deliver_once() == (2, 2, None)

    stored = ingest.stored()
    assert [row["source_seq"] for row in stored] == [1, 2, 3]
    marker = stored[0]
    assert marker["writer"] == "litellm/audit-delivery"
    assert marker["event"] == "operation" and marker["result"] == "error"
    assert marker["operation"] == "audit_outbox.quarantine"
    assert marker["error_code"] == core.INVALID
    assert marker["correlation_id"] == "corr-1"
    assert marker["object_ref"] == {"type": "audit_row", "id": "1"}
    assert marker["detail"] == {
        "statement_hash": "sha256:" + hashlib.sha256(line).hexdigest(), "bytes": len(line),
    }
    (entry,) = _entries(gw)
    assert entry["source_seq"] == 1 and entry["reason"] == core.INVALID
    assert entry["line"].encode("utf-8") == line
    assert entry["sha256"] == hashlib.sha256(line).hexdigest()
    # The outbox is emptied as usual, never rewritten line by line.
    assert gw.outbox.read_bytes() == b""
    err = capsys.readouterr().err
    assert "quarantined source_seq 1 (audit.invalid_submission)" in err
    assert "corr-1" not in err


def test_after_a_restart_the_marker_is_sent_in_place_of_the_refused_row(hooks, gw):
    _invalid_row(hooks, gw)
    _refuse(gw)
    ingest = Ingest(hooks)
    ingest.fail = None
    first = _delivery(hooks, gw, ingest)
    assert first.deliver_once() == (1, 1, None)
    first.close()  # restarted before row 2 went: the outbox still holds row 1

    again = _delivery(hooks, gw, ingest)
    assert again.deliver_once() == (2, 2, None)

    assert ingest.batches[-1] == [1, 2]
    assert [row["source_seq"] for row in ingest.stored()] == [1, 2]
    assert len(_entries(gw)) == 1
    assert gw.outbox.read_bytes() == b""


def test_a_row_refused_inside_a_batch_is_quarantined_when_its_turn_comes(hooks, gw):
    _refuse(gw)
    _invalid_row(hooks, gw)
    _refuse(gw)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    # papaia-audit takes the rows before the refused one and answers 200.
    assert delivery.deliver_once() == (3, 1, None)
    assert delivery.deliver_once() == (1, 1, None)
    assert delivery.deliver_once() == (1, 1, None)

    stored = ingest.stored()
    assert [row["source_seq"] for row in stored] == [1, 2, 3]
    assert stored[1]["operation"] == "audit_outbox.quarantine"
    assert [entry["source_seq"] for entry in _entries(gw)] == [2]


def test_rows_of_another_source_are_never_quarantined(hooks, gw):
    # Every row is refused, the marker too: the fault is the certificate, not the row.
    _refuse(gw)
    delivery = _delivery(hooks, gw, Ingest(hooks, source="papaia-flow"))

    assert delivery.deliver_once() == (1, 0, f"rejected (status 422 {core.INVALID})")
    assert _quarantine(gw).read_bytes() == b""
    assert len(gw.rows()) == 1


@pytest.mark.parametrize("status", [409, 503])
def test_other_refusals_hold_the_rows_without_quarantine(hooks, gw, status):
    _refuse(gw)
    ingest = Ingest(hooks)
    ingest.fail = hooks.DeliveryError("rejected", f"status {status} {core.GAP}",
                                      status=status, code=core.GAP)  # fmt: skip
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (1, 0, f"rejected (status {status} {core.GAP})")
    assert _quarantine(gw).read_bytes() == b""


def test_a_gap_is_never_quarantined(hooks, gw):
    # Row 1 is missing: papaia-audit refuses row 2 as a gap, and so the delivery holds.
    row = gw.guard._row(Key(metadata={}), "papaia-chat", "internal", "class_exceeded", "c")
    gw.outbox.write_text(json.dumps({**row, "source_seq": 2}) + "\n", encoding="utf-8")
    delivery = _delivery(hooks, gw, Ingest(hooks))

    sent, acknowledged, error = delivery.deliver_once()

    assert (sent, acknowledged) == (1, 0) and core.GAP in error
    assert _quarantine(gw).read_bytes() == b""


def test_rows_under_numbers_that_are_taken_are_held_and_never_quarantined(hooks, gw):
    # papaia-audit holds the rows of an earlier installation of this source: the numbers of
    # the new outbox start over.
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)
    _refuse(gw, 2)
    delivery.deliver_once()
    delivery.close()
    gw.outbox.with_name("litellm.seq").write_text("", encoding="ascii")  # as set up anew
    _refuse(gw, 2)
    held = gw.outbox.read_bytes()
    assert [row["source_seq"] for row in gw.rows()] == [1, 2]
    delivery = _delivery(hooks, gw, ingest)  # a restarted gateway

    assert delivery.deliver_once() == (2, 0, f"rejected (status 422 {core.CONFLICT})")
    assert gw.outbox.read_bytes() == held
    assert _quarantine(gw).read_bytes() == b""
    assert len(ingest.stored()) == 2


def test_a_format_papaia_audit_does_not_know_holds_the_rows_and_quarantines_nothing(
    hooks, gw
):
    # A papaia-audit older than the row (version skew during an upgrade): its fault.
    _refuse(gw, 2)
    ingest = Ingest(hooks)
    ingest.fail = hooks.DeliveryError("rejected", f"status 422 {core.UNSUPPORTED}",
                                      status=422, code=core.UNSUPPORTED)  # fmt: skip
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (2, 0, f"rejected (status 422 {core.UNSUPPORTED})")
    assert _quarantine(gw).read_bytes() == b""
    assert len(gw.rows()) == 2
    assert core.UNSUPPORTED not in hooks.QUARANTINE_CODES


@pytest.mark.parametrize("lock", [
    b'{"schema": "papaia.write-lock/1", "active": true}', b"not json", b"",
])
def test_while_an_upgrade_runs_a_refused_row_is_held_not_quarantined(hooks, gw, lock):
    _refuse(gw)
    _invalid_row(hooks, gw)
    _refuse(gw)
    (gw.dir / "write-lock.json").write_bytes(lock)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    # The row before the refused one is delivered, the rest waits there.
    assert delivery.deliver_once() == (3, 1, None)
    assert delivery.deliver_once() == (1, 0, f"upgrade_underway ({core.INVALID})")
    assert _quarantine(gw).read_bytes() == b""

    # The upgrade has finished (or the lock says it is off): the row goes as before.
    (gw.dir / "write-lock.json").write_bytes(b'{"active": false}')
    assert delivery.deliver_once() == (1, 1, None)
    (gw.dir / "write-lock.json").unlink()
    assert delivery.deliver_once() == (1, 1, None)
    assert [row["source_seq"] for row in ingest.stored()] == [1, 2, 3]


def _old_entries(gw: Gateway, count: int, stamp: str) -> None:
    entry = {"format": "papaia.audit-quarantine/1", "time": stamp, "source_seq": 999,
             "reason": core.INVALID, "sha256": "0" * 64, "line": "x",
             "marker": {"source_seq": 999}}  # fmt: skip
    _quarantine(gw).write_text("".join(json.dumps(entry) + "\n" for _ in range(count)),
                               encoding="utf-8")  # fmt: skip


def test_the_circuit_breaker_holds_from_the_third_quarantine_within_the_hour(hooks, gw, capsys):
    now = calendar.timegm((2026, 12, 10, 12, 0, 0, 0, 0, 0))
    _old_entries(gw, hooks.QUARANTINE_LIMIT, "2026-12-10T11:30:00.000Z")
    _invalid_row(hooks, gw)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest, clock=lambda: now)

    assert delivery.deliver_once() == (1, 0, f"quarantine_limit ({core.INVALID})")
    assert len(_entries(gw)) == hooks.QUARANTINE_LIMIT and ingest.stored() == []

    # An hour later the entries no longer count, and also not after a restart.
    delivery.close()
    later = _delivery(hooks, gw, ingest, clock=lambda: now + 1800 + 1)
    assert later.deliver_once() == (1, 1, None)
    assert len(_entries(gw)) == hooks.QUARANTINE_LIMIT + 1


def test_rows_of_the_class_guard_up_to_1_11_1_are_quarantined_and_never_count(hooks, gw):
    """An upgraded gateway's outbox holds more rows with a null actor than the breaker's
    limit: they are quarantined unchanged, marked legacy, and the rows behind them are
    delivered at once."""
    lines = [_legacy_row(hooks, gw) for _ in range(hooks.QUARANTINE_LIMIT + 4)]
    _refuse(gw)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    for _ in range(len(lines) + 1):
        assert delivery.deliver_once() == (1, 1, None)

    entries = _entries(gw)
    assert [entry["line"].encode("utf-8") for entry in entries] == lines
    assert all(entry["legacy"] is True for entry in entries)
    stored = ingest.stored()
    assert [row["source_seq"] for row in stored] == list(range(1, len(lines) + 2))
    assert {row["operation"] for row in stored[:-1]} == {"audit_outbox.quarantine"}
    assert stored[-1]["operation"] == "model.request"
    assert gw.outbox.read_bytes() == b""
    # papaia-ctl reads the quarantine alike: the breaker is not held (doctor audit_outbox).
    assert not audit_outbox.breaker_open(_quarantine(gw).read_bytes(), time.time())


@pytest.mark.refused_audit_rows
def test_a_refused_row_of_this_version_still_counts_after_rows_up_to_1_11_1(hooks, gw):
    for _ in range(2):
        _legacy_row(hooks, gw)
    for _ in range(hooks.QUARANTINE_LIMIT + 1):
        _invalid_row(hooks, gw)
    delivery = _delivery(hooks, gw, Ingest(hooks))

    for _ in range(2 + hooks.QUARANTINE_LIMIT):
        assert delivery.deliver_once() == (1, 1, None)
    assert delivery.deliver_once() == (1, 0, f"quarantine_limit ({core.INVALID})")
    assert [entry.get("legacy") for entry in _entries(gw)] == [True, True, None, None, None]


@pytest.mark.parametrize(("change", "legacy"), [
    ({"sub": None, "azp": None, "service_account": None}, True),
    # The row of this version: its actor is never null.
    ({}, False),
    ({"sub": None}, False),
    ({"sub": None, "azp": None}, False),
    ({"sub": None, "azp": None, "service_account": None, "result": "allowed"}, False),
    ({"sub": None, "azp": None, "service_account": None, "writer": "litellm/other"}, False),
    ({"sub": None, "azp": None, "service_account": None, "operation": "model.list"}, False),
    ({"sub": None, "azp": None, "service_account": None, "identity_kind": None}, False),
])  # fmt: skip
def test_the_gateway_and_papaia_ctl_know_the_same_rows_up_to_1_11_1(hooks, gw, change, legacy):
    row = gw.guard._row(Key(metadata={}), "papaia-chat", "internal", "class_exceeded", "c")
    line = json.dumps({**row, **change, "source_seq": 1}).encode("utf-8")
    assert hooks.legacy_row(line) is legacy
    assert audit_outbox.legacy_row(SOURCE, line) is legacy


def test_a_line_that_is_no_row_of_the_class_guard_is_not_legacy(hooks):
    for line in (b"not json", b"[1]", b'{"writer": "litellm/class-guard"}', b"x" * 70000):
        assert hooks.legacy_row(line) is False
        assert audit_outbox.legacy_row(SOURCE, line) is False


@pytest.mark.parametrize(("stamp", "held"), [
    ("2026-12-10T12:04:00.000Z", True),   # within the skew: counts
    ("2026-12-10T12:06:00.000Z", False),  # further ahead: a clock set back, never counts
    ("2027-12-10T12:00:00.000Z", False),
])
@pytest.mark.refused_audit_rows
def test_entries_dated_ahead_count_only_within_the_skew(hooks, gw, stamp, held):
    now = calendar.timegm((2026, 12, 10, 12, 0, 0, 0, 0, 0))
    _old_entries(gw, hooks.QUARANTINE_LIMIT, stamp)
    _invalid_row(hooks, gw)
    delivery = _delivery(hooks, gw, Ingest(hooks), clock=lambda: now)

    expected = (1, 0, f"quarantine_limit ({core.INVALID})") if held else (1, 1, None)
    assert delivery.deliver_once() == expected


@pytest.mark.refused_audit_rows
def test_a_resume_line_resets_the_breaker_and_it_counts_again_from_there(hooks, gw):
    # Real time: the new entries carry the time they are made.
    now = time.time()

    def stamp(at: float) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(at))

    _old_entries(gw, hooks.QUARANTINE_LIMIT, stamp(now - 1800))
    with _quarantine(gw).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"format": "papaia.audit-quarantine-resume/1",
                             "time": stamp(now - 900)}) + "\n")  # fmt: skip
    for _ in range(hooks.QUARANTINE_LIMIT + 1):
        _invalid_row(hooks, gw)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    # The three before the resume no longer count: three more go, then it holds again.
    for _ in range(hooks.QUARANTINE_LIMIT):
        assert delivery.deliver_once() == (1, 1, None)
    assert delivery.deliver_once() == (1, 0, f"quarantine_limit ({core.INVALID})")
    entries = [e for e in _entries(gw) if e["format"] == hooks.QUARANTINE_FORMAT]
    assert len(entries) == 2 * hooks.QUARANTINE_LIMIT


@pytest.mark.refused_audit_rows
def test_a_full_quarantine_holds_at_the_refused_row_and_delivers_the_rows_before(
    hooks, gw, monkeypatch
):
    monkeypatch.setattr(hooks, "_QUARANTINE_MAX_BYTES", hooks._ENTRY_RESERVE + 10)
    _quarantine(gw).write_bytes(b"x" * 20 + b"\n")
    _refuse(gw)
    _invalid_row(hooks, gw)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (2, 1, None)
    assert delivery.deliver_once() == (1, 0, f"quarantine_full ({core.INVALID})")
    assert _quarantine(gw).read_bytes() == b"x" * 20 + b"\n"
    assert [row["source_seq"] for row in ingest.stored()] == [1]


@pytest.mark.refused_audit_rows
def test_an_entry_taken_back_is_found_by_its_content_after_an_archive(hooks, gw, tmp_path):
    # The quarantine as papaia-ctl sees it: config/audit/outbox, archive next to it.
    config = tmp_path / "host"
    outbox = config / "audit" / "outbox" / "litellm.jsonl"
    outbox.parent.mkdir(parents=True)
    outbox.touch()
    outbox.with_name("litellm.seq").touch()
    quarantine = outbox.with_name("litellm.quarantine.jsonl")
    # An earlier entry whose marker papaia-audit took: archive() moves it.
    _old_entries(gw, 1, "2026-12-01T00:00:00.000Z")
    earlier = _quarantine(gw).read_bytes()
    quarantine.write_bytes(earlier)
    row = gw.guard._row(Key(metadata={}), "papaia-chat", "internal", "class_exceeded", "c")
    hooks._Outbox(str(outbox)).append({**row, "sub": None})
    ingest = Ingest(hooks, source="papaia-flow")  # refuses the marker as well

    def archive_meanwhile():
        if len(ingest.batches) == 2:  # the marker is underway
            assert audit_outbox.archive(config, "litellm")[1:] == (1, 1)

    ingest.during = archive_meanwhile
    delivery = hooks._Delivery(str(outbox), ingest, write_lock=str(tmp_path / "none"))
    assert delivery.claim()
    ingest.fail = None
    sent, acknowledged, error = delivery.deliver_once()

    assert (sent, acknowledged) == (1, 0) and core.INVALID in error
    # The new entry is gone, the archived one stays filed, nothing is cut.
    assert quarantine.read_bytes() == b""
    (filed,) = (config / "audit" / "quarantine").iterdir()
    assert filed.read_bytes() == earlier


@pytest.mark.refused_audit_rows
def test_a_marker_papaia_audit_refuses_holds_the_delivery(hooks, gw, capsys):
    _invalid_row(hooks, gw)
    _refuse(gw)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)
    assert delivery.deliver_once() == (1, 1, None)
    # A marker papaia-audit no longer takes (here: tampered with in the quarantine).
    entry = _entries(gw)[0]
    entry["marker"]["writer"] = "papaia-flow/x"
    _quarantine(gw).write_text(json.dumps(entry) + "\n", encoding="utf-8")
    delivery.close()
    ingest.store = FakeStore()  # a store that has not seen row 1 yet
    again = _delivery(hooks, gw, ingest)

    sent, acknowledged, error = again.deliver_once()

    assert (acknowledged, error) == (0, f"marker_refused ({core.INVALID})")
    assert len(_entries(gw)) == 1  # nothing is quarantined twice


def test_a_quarantine_line_cut_short_is_passed_over(hooks, gw):
    _quarantine(gw).write_bytes(b'{"format": "papaia.audit-quarantine/1", "source_')
    _invalid_row(hooks, gw)
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (1, 1, None)

    # The new entry starts on a line of its own and is the one that counts.
    lines = _quarantine(gw).read_bytes().splitlines()
    assert len(lines) == 2 and json.loads(lines[1])["source_seq"] == 1
    assert set(delivery.quarantined()) == {1}


# ── reading the quarantine: only what was appended since the last round ─────


def _entry_line(seq: int, stamp: str, *, legacy: bool = False) -> bytes:
    entry = {"format": "papaia.audit-quarantine/1", "time": stamp, "source_seq": seq,
             "reason": core.INVALID, "sha256": f"{seq:064x}", "line": "x",
             "marker": {"source_seq": seq, "time": stamp}}  # fmt: skip
    if legacy:
        entry["legacy"] = True
    return json.dumps(entry, sort_keys=True).encode("utf-8") + b"\n"


def _reads(delivery, monkeypatch) -> list[int]:
    """The bytes each round hands to the parser (_take_lines)."""
    seen: list[int] = []
    take = delivery._take_lines

    def counted(data):
        seen.append(len(data))
        return take(data)

    monkeypatch.setattr(delivery, "_take_lines", counted)
    return seen


NOON = calendar.timegm((2026, 12, 10, 12, 0, 0, 0, 0, 0))


def test_a_round_reads_only_the_lines_appended_since_the_last(hooks, gw, monkeypatch):
    """papaia/650: the quarantine is not parsed whole at every delivery round."""
    old = b"".join(_entry_line(seq, "2026-12-10T08:00:00.000Z") for seq in range(1, 201))
    _quarantine(gw).write_bytes(old)
    delivery = _delivery(hooks, gw, Ingest(hooks), clock=lambda: NOON)
    reads = _reads(delivery, monkeypatch)

    assert set(delivery.quarantined()) == set(range(1, 201))
    assert delivery.quarantined().keys() == set(range(1, 201))
    new = _entry_line(201, "2026-12-10T11:59:00.000Z")
    with _quarantine(gw).open("ab") as fh:
        fh.write(new)
    markers = delivery.quarantined()

    assert reads == [len(old), 0, len(new)]
    assert set(markers) == set(range(1, 202))
    assert json.loads(markers[201]) == {"source_seq": 201, "time": "2026-12-10T11:59:00.000Z"}
    assert delivery._recent == 1
    assert delivery._quarantine_size == len(old) + len(new)


def test_a_line_still_being_written_is_read_once_it_is_complete(hooks, gw, monkeypatch):
    first = _entry_line(1, "2026-12-10T11:59:00.000Z")
    second = _entry_line(2, "2026-12-10T11:59:30.000Z")
    _quarantine(gw).write_bytes(first + second[:40])
    delivery = _delivery(hooks, gw, Ingest(hooks), clock=lambda: NOON)

    assert set(delivery.quarantined()) == {1}
    assert delivery._quarantine_size == len(first) + 40
    with _quarantine(gw).open("ab") as fh:
        fh.write(second[40:])

    assert set(delivery.quarantined()) == {1, 2}
    assert delivery._recent == 2


@pytest.mark.parametrize("same_size", [False, True])
def test_a_quarantine_rewritten_in_place_is_read_again_whole(hooks, gw, monkeypatch, same_size):
    """`papaia-ctl audit quarantine --archive` and an entry taken back rewrite the file
    in place: what an earlier round read no longer counts."""
    lines = [_entry_line(seq, "2026-12-10T11:50:00.000Z") for seq in (1, 2, 3)]
    _quarantine(gw).write_bytes(b"".join(lines))
    delivery = _delivery(hooks, gw, Ingest(hooks), clock=lambda: NOON)
    assert set(delivery.quarantined()) == {1, 2, 3}
    assert delivery.hold() == "quarantine_limit"
    inode = _quarantine(gw).stat().st_ino

    if same_size:
        # Other entries of exactly the same length: only the bytes tell them apart.
        rewritten = b"".join(_entry_line(seq, "2026-12-10T08:00:00.000Z") for seq in (4, 5, 6))
        assert len(rewritten) == len(b"".join(lines))
    else:
        rewritten = lines[2]
    with _quarantine(gw).open("r+b") as fh:
        fh.truncate(0)
        fh.write(rewritten)
    assert _quarantine(gw).stat().st_ino == inode

    expected = {4, 5, 6} if same_size else {3}
    assert set(delivery.quarantined()) == expected
    assert delivery._recent == (0 if same_size else 1)
    assert delivery.hold() is None


def test_a_quarantine_replaced_or_removed_is_read_again(hooks, gw):
    _quarantine(gw).write_bytes(_entry_line(1, "2026-12-10T11:50:00.000Z"))
    delivery = _delivery(hooks, gw, Ingest(hooks), clock=lambda: NOON)
    assert set(delivery.quarantined()) == {1}

    _quarantine(gw).unlink()
    assert delivery.quarantined() == {} and delivery._recent == 0
    replacement = gw.dir / "replacement"
    replacement.write_bytes(_entry_line(7, "2026-12-10T11:50:00.000Z"))
    replacement.replace(_quarantine(gw))
    assert set(delivery.quarantined()) == {7}


def test_the_breaker_window_moves_with_the_clock_without_a_new_read(hooks, gw, monkeypatch):
    now = [NOON]
    lines = [_entry_line(seq, "2026-12-10T11:30:00.000Z") for seq in (1, 2, 3)]
    lines.append(_entry_line(4, "2026-12-10T11:31:00.000Z", legacy=True))
    _quarantine(gw).write_bytes(b"".join(lines))
    delivery = _delivery(hooks, gw, Ingest(hooks), clock=lambda: now[0])
    reads = _reads(delivery, monkeypatch)

    delivery.quarantined()
    assert (delivery._recent, delivery.hold()) == (3, "quarantine_limit")
    now[0] = NOON + 1800 + 1  # 11:30 has left the hour
    delivery.quarantined()
    assert (delivery._recent, delivery.hold()) == (0, None)
    # A resume line written meanwhile: only the entries after it count from then on.
    now[0] = NOON
    resume = json.dumps({"format": "papaia.audit-quarantine-resume/1",
                         "time": "2026-12-10T11:45:00.000Z"}).encode("utf-8") + b"\n"  # fmt: skip
    fifth = _entry_line(5, "2026-12-10T11:50:00.000Z")
    with _quarantine(gw).open("ab") as fh:
        fh.write(resume + fifth)
    delivery.quarantined()
    assert delivery._recent == 1
    assert reads[1:] == [0, len(resume) + len(fifth)]


def test_a_last_line_without_its_newline_waits(hooks, gw):
    _refuse(gw)
    with gw.outbox.open("ab") as fh:
        fh.write(b'{"source_seq": 2')
    ingest = Ingest(hooks)
    delivery = _delivery(hooks, gw, ingest)

    assert delivery.deliver_once() == (1, 1, None)
    assert delivery.deliver_once() == (0, 0, None)
    assert ingest.batches == [[1]]
    # Not every byte is acknowledged, so the file is not emptied under the writer.
    assert gw.outbox.read_bytes().endswith(b'\n{"source_seq": 2')


def test_one_delivery_per_outbox(hooks, gw):
    first = hooks._Delivery(str(gw.outbox), Ingest(hooks))
    second = hooks._Delivery(str(gw.outbox), Ingest(hooks))

    assert first.claim()
    assert not second.claim()
    first.close()
    assert second.claim()
    second.close()


def test_the_loop_retries_with_backoff_and_logs_reason_codes_only(hooks, gw, capsys):
    _refuse(gw, 2)
    ingest = Ingest(hooks)
    ingest.fail = hooks.DeliveryError("unreachable", "ConnectionRefusedError")
    stop = threading.Event()
    waits: list[float] = []

    class Stop:
        def is_set(self):
            return stop.is_set()

        def wait(self, seconds):
            waits.append(seconds)
            if len(waits) == 3:
                ingest.fail = None
            if len(waits) == 5:
                stop.set()

    delivery = hooks._Delivery(str(gw.outbox), ingest, idle=1.0, base=1.0, cap=60.0)
    delivery.run(Stop())

    assert [row["source_seq"] for row in ingest.stored()] == [1, 2]
    assert gw.outbox.read_bytes() == b""
    # Three failures with a growing ceiling (equal jitter: half of it at least), then the
    # idle interval.
    assert 0.5 <= waits[0] <= 1 and 1 <= waits[1] <= 2 and 2 <= waits[2] <= 4
    assert waits[3:] == [1.0, 1.0]
    err = capsys.readouterr().err
    assert err.count("papaia_audit_delivery: failed unreachable (ConnectionRefusedError)") == 3
    for secret in (MARKER, TOKEN, "module-flow", "papaia-chat"):
        assert secret not in err


def test_the_loop_outlives_a_missing_outbox(hooks, tmp_path, capsys):
    calls = []

    class Stop:
        def is_set(self):
            return len(calls) >= 2

        def wait(self, seconds):
            calls.append(seconds)

    delivery = hooks._Delivery(str(tmp_path / "missing" / "litellm.jsonl"), Ingest(hooks))
    delivery.run(Stop())

    assert len(calls) == 2
    assert "failed outbox_unavailable (FileNotFoundError)" in capsys.readouterr().err


# ── starting the delivery ──────────────────────────────────────────────────


def test_the_delivery_starts_only_where_the_ingest_is_named_and_once(hooks, gw):
    assert hooks.start_delivery({}, outbox=str(gw.outbox)) is None
    _refuse(gw)
    stop = threading.Event()
    environ = {"PAPAIA_AUDIT_URL": "https://papaia-audit:8443/v1/ingest"}
    thread = hooks.start_delivery(environ, outbox=str(gw.outbox), stop=stop)
    try:
        assert thread is not None and thread.daemon and thread.name == "papaia-audit-delivery"
        # LiteLLM executes the module once per registered callback: one thread only.
        assert hooks.start_delivery(environ, outbox=str(gw.outbox), stop=stop) is None
    finally:
        stop.set()
        thread.join(timeout=10)
    assert not thread.is_alive()


@pytest.mark.parametrize(
    "url",
    ["http://papaia-audit:8443/v1/ingest", "https://user@papaia-audit:8443/v1/ingest",
     "https://papaia-audit:8443/v1/ingest?x=1", "https:///v1/ingest"],
)  # fmt: skip
def test_the_ingest_url_is_https_without_user_or_query(hooks, gw, url, capsys):
    with pytest.raises(ValueError):
        hooks.HttpsIngest(url)
    assert hooks.start_delivery({"PAPAIA_AUDIT_URL": url}, outbox=str(gw.outbox)) is None
    assert "not started" in capsys.readouterr().err


def test_the_module_reads_the_mounted_client_folder(hooks):
    ingest = hooks.HttpsIngest("https://papaia-audit:8443/v1/ingest")
    assert ingest.client_dir == "/run/papaia/audit"
    assert (ingest.host, ingest.port, ingest.path) == ("papaia-audit", 8443, "/v1/ingest")


# ── mutual TLS ─────────────────────────────────────────────────────────────


class _Handler(http.server.BaseHTTPRequestHandler):
    """papaia-audit's ingest route: the source is the client certificate's common name,
    and the certificate counts only while its fingerprint is listed for that source."""

    def log_message(self, *args) -> None:
        return

    def _reply(self, status: int, document: dict) -> None:
        body = json.dumps(document).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        der = self.request.getpeercert(binary_form=True)
        subject = dict(item[0] for item in self.request.getpeercert()["subject"])
        source = subject.get("commonName", "")
        listed = audit.load_sources(self.server.config).get(source, [])
        if "sha256:" + hashlib.sha256(der).hexdigest() not in listed:
            return self._reply(403, {"error_code": core.UNKNOWN_SOURCE})
        self.server.requests.append((self.path, self.headers["Content-Type"]))
        body = self.rfile.read(int(self.headers["Content-Length"]))
        result = core.ingest(self.server.store, CHECK, source, core.split_batch(body))
        if result.refused is not None and not result.acknowledged:
            return self._reply(result.refused.status, {"error_code": result.refused.code})
        self._reply(200, {"acknowledged": result.acknowledged})


@pytest.fixture
def ingest_server(tmp_path, monkeypatch):
    """papaia-audit on loopback, reached as papaia-audit:<port>, with the ingest CA and
    the server certificate `papaia-ctl` makes."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is needed")
    config = tmp_path / "ingest-config"
    config.mkdir()
    audit.prepare(config)
    service = config / "infra" / "audit" / "service"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(service / "server.crt", service / "server.key")
    context.load_verify_locations(service / "ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.config, server.store, server.requests = config, FakeStore(), []
    port = server.server_address[1]
    real = socket.create_connection

    def connect(address, *args, **kwargs):
        host, target = address
        return real(("127.0.0.1" if host == "papaia-audit" else host, target), *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", connect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, config, f"https://papaia-audit:{port}/v1/ingest"
    finally:
        server.shutdown()
        server.server_close()


def test_the_rows_go_over_mutual_tls_with_the_certificate_of_the_source(
    hooks, gw, ingest_server
):
    server, config, url = ingest_server
    folder = audit.issue_source_certificate(config, SOURCE)
    _refuse(gw, 2)
    delivery = _delivery(hooks, gw, hooks.HttpsIngest(url, client_dir=str(folder)))

    assert delivery.deliver_once() == (2, 2, None)

    assert server.requests == [("/v1/ingest", "application/x-ndjson")]
    assert [row.body["source_seq"] for row in server.store.rows[SOURCE]] == [1, 2]
    assert gw.outbox.read_bytes() == b""


def test_a_certificate_no_longer_listed_is_refused_and_the_rows_stay(hooks, gw, ingest_server):
    server, config, url = ingest_server
    folder = audit.issue_source_certificate(config, SOURCE)
    listed = config / "infra" / "audit" / "service" / "sources.json"
    document = json.loads(listed.read_text(encoding="utf-8"))
    del document["sources"][SOURCE]
    listed.write_text(json.dumps(document), encoding="utf-8")
    _refuse(gw)
    delivery = _delivery(hooks, gw, hooks.HttpsIngest(url, client_dir=str(folder)))

    assert delivery.deliver_once() == (1, 0, f"rejected (status 403 {core.UNKNOWN_SOURCE})")
    assert len(gw.rows()) == 1 and server.store.rows == {}


def test_a_server_of_another_ingest_ca_is_never_sent_to(hooks, gw, ingest_server, tmp_path):
    server, _, url = ingest_server
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    folder = audit.issue_source_certificate(foreign, SOURCE)
    _refuse(gw)
    delivery = _delivery(hooks, gw, hooks.HttpsIngest(url, client_dir=str(folder)))

    sent, acknowledged, error = delivery.deliver_once()

    assert (sent, acknowledged) == (1, 0) and error.startswith("tls (")
    assert server.requests == [] and len(gw.rows()) == 1


def test_without_a_certificate_the_rows_wait(hooks, gw, ingest_server, tmp_path):
    _, _, url = ingest_server
    _refuse(gw)
    delivery = _delivery(hooks, gw, hooks.HttpsIngest(url, client_dir=str(tmp_path / "none")))

    assert delivery.deliver_once() == (1, 0, "certificate (FileNotFoundError)")
    assert len(gw.rows()) == 1


# ── wiring ─────────────────────────────────────────────────────────────────


def test_the_gateway_is_wired_as_the_audit_source_litellm():
    compose = yaml.safe_load((REPO / "src/ai/litellm/docker-compose.yml").read_text("utf-8"))
    service = compose["services"]["litellm"]
    assert service["environment"]["PAPAIA_AUDIT_URL"] == "https://papaia-audit:8443/v1/ingest"
    # The folder `start` issues the certificate into, read-only, at the path the hook reads.
    assert "${PAPAIA_CONFIG_DIR}/infra/audit/clients/litellm:/run/papaia/audit:ro" in (
        service["volumes"]
    )
    assert "papaia-audit-ingest-net" in service["networks"]
    assert SOURCE in audit.SOURCES
    assert audit.PROFILE_SOURCES["litellm"] == (SOURCE,)
    # papaia-audit takes the source from the certificate and the writer must name it.
    assert core.SOURCE_RE.match(SOURCE)

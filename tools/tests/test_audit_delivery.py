"""papaia-ctl as the audit source `papaia-ctl` (lib/audit_delivery.py, docs/audit.md).

papaia-ctl writes its rows with lib/realm_sync.AuditLog into its outbox; here they reach
papaia-audit with the contract of the gateway's delivery and the kit's writer: in
source_seq order, at most 500 per request, out of the outbox only once acknowledged,
emptied in place under the writer's lock, a row papaia-audit refuses as invalid
quarantined and replaced by a marker. papaia-audit is its own ingest logic
(src/infra/audit/papaia_audit/core.py) over the in-memory store of test_audit.py, called in
place of the request; the request itself (SENDER, run in the papaia-audit container) goes
to the loopback TLS server of test_model_gateway_audit.py.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sys
import time

import pytest
from papaia_kit.audit import validate_event
from test_audit import CHECK, FakeStore, core
from test_model_gateway_audit import ingest_server  # noqa: F401  (fixture)
from test_model_gateway_class_guard import load_hooks

from lib import audit, audit_delivery, audit_outbox, cli, librechat_history, realm_sync, status

SOURCE = "papaia-ctl"


class Ingest:
    """papaia-audit's ingest for one source, called in place of the request."""

    def __init__(self, source: str = SOURCE) -> None:
        self.source = source
        self.store = FakeStore()
        self.batches: list[list[int]] = []
        self.fail: audit_delivery.DeliveryError | None = None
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
        acknowledged = result.acknowledged[: self.limit] if self.limit else result.acknowledged
        if result.refused is not None and not acknowledged:
            raise audit_delivery.DeliveryError(
                "rejected", f"status {result.refused.status} {result.refused.code}",
                status=result.refused.status, code=result.refused.code,
            )
        return json.dumps({"acknowledged": acknowledged}).encode("utf-8")

    def stored(self) -> list[dict]:
        return [row.body for row in self.store.rows.get(self.source, [])]


def _write(config, count: int = 1) -> None:
    with realm_sync.AuditLog(realm_sync.audit_path(config), "corr-1",
                             writer="papaia-ctl/settings") as log:  # fmt: skip
        for i in range(count):
            log.write(realm_sync.Change("file", f"overlay/x{i}.yaml", "written", "write"),
                      "allowed", host=True)  # fmt: skip


def _outbox(config) -> bytes:
    return realm_sync.audit_path(config).read_bytes()


def _counter(config) -> str:
    return realm_sync.seq_path(realm_sync.audit_path(config)).read_text().strip()


def _deliver(config, ingest) -> audit_delivery.Result:
    return audit_delivery.Delivery(config, ingest).run()


def _invalid_row(config) -> bytes:
    """A row papaia-audit refuses (an operation without its actor)."""
    with realm_sync.AuditLog(realm_sync.audit_path(config), "corr-2") as log:
        log.append({"role": "caller", "sub": None, "identity_kind": None, "azp": None,
                    "operation": "x.y", "effect": "write", "result": "allowed",
                    "event": "operation"})  # fmt: skip
    return _outbox(config).splitlines()[-1]


# ── delivery ───────────────────────────────────────────────────────────────


def test_the_rows_of_papaia_ctl_reach_papaia_audit_and_leave_the_outbox(tmp_path):
    _write(tmp_path, 3)
    ingest = Ingest()

    result = _deliver(tmp_path, ingest)

    assert (result.sent, result.acknowledged, result.error) == (3, 3, None)
    assert [row["source_seq"] for row in ingest.stored()] == [1, 2, 3]
    assert {row["writer"] for row in ingest.stored()} == {"papaia-ctl/settings"}
    assert _outbox(tmp_path) == b"" and _counter(tmp_path) == "3"
    # The numbering goes on after the emptied outbox.
    _write(tmp_path)
    assert _deliver(tmp_path, ingest).acknowledged == 1
    assert [row.seq for row in ingest.store.rows[SOURCE]] == [1, 2, 3, 4]


def test_an_empty_or_missing_outbox_sends_nothing(tmp_path):
    ingest = Ingest()
    assert _deliver(tmp_path, ingest) == audit_delivery.Result()
    realm_sync.audit_path(tmp_path).parent.mkdir(parents=True)
    realm_sync.audit_path(tmp_path).touch()
    assert _deliver(tmp_path, ingest) == audit_delivery.Result()
    assert ingest.batches == []


@pytest.mark.parametrize("error", [
    ("unreachable", "papaia-audit is not running"),
    ("tls", "SSLCertVerificationError"),
    ("rejected", "status 503 audit.storage_unavailable"),
])
def test_rows_stay_while_papaia_audit_does_not_take_them(tmp_path, error):
    _write(tmp_path, 2)
    before = _outbox(tmp_path)
    ingest = Ingest()
    ingest.fail = audit_delivery.DeliveryError(*error)

    assert _deliver(tmp_path, ingest).error == f"{error[0]} ({error[1]})"
    assert _outbox(tmp_path) == before

    ingest.fail = None
    assert _deliver(tmp_path, ingest).acknowledged == 2
    assert _outbox(tmp_path) == b""


def test_a_partly_acknowledged_batch_sends_the_rest_next(tmp_path):
    _write(tmp_path, 3)
    ingest = Ingest()
    ingest.limit = 2

    result = _deliver(tmp_path, ingest)

    # The rest goes in the next batch of the same run, and papaia-audit keeps them once.
    assert result.acknowledged == 3 and result.error is None
    assert ingest.batches == [[1, 2, 3], [3]]
    assert [row["source_seq"] for row in ingest.stored()] == [1, 2, 3]


def test_at_most_500_rows_go_in_one_request(tmp_path):
    _write(tmp_path, 501)
    ingest = Ingest()

    assert _deliver(tmp_path, ingest).acknowledged == 501
    assert [len(batch) for batch in ingest.batches] == [500, 1]


def test_a_line_that_is_no_row_holds_the_delivery_there(tmp_path):
    _write(tmp_path)
    with realm_sync.audit_path(tmp_path).open("ab") as fh:
        fh.write(b"not json\n")
    ingest = Ingest()

    result = _deliver(tmp_path, ingest)

    assert (result.acknowledged, result.error) == (1, "corrupt_row")
    assert _outbox(tmp_path).endswith(b"not json\n")


def test_one_delivery_per_outbox(tmp_path):
    import fcntl

    _write(tmp_path)
    fd = os.open(realm_sync.audit_path(tmp_path), os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        ingest = Ingest()
        assert _deliver(tmp_path, ingest) == audit_delivery.Result()
        assert ingest.batches == []
    finally:
        os.close(fd)


def test_the_outbox_is_not_emptied_while_a_writer_holds_its_lock(tmp_path):
    _write(tmp_path, 2)
    ingest = Ingest()
    with realm_sync.AuditLog(realm_sync.audit_path(tmp_path), "corr-3") as log:
        assert _deliver(tmp_path, ingest).acknowledged == 2
        # Acknowledged, but kept until the writer is done: nothing it appends is lost.
        assert len(_outbox(tmp_path).splitlines()) == 2
        log.write(realm_sync.Change("file", "x", "written", "write"), "allowed", host=True)
    result = _deliver(tmp_path, ingest)
    assert [row["source_seq"] for row in ingest.stored()] == [1, 2, 3]
    assert result.error is None and _outbox(tmp_path) == b""


# ── refused rows ──────────────────────────────────────────────────────────────


def test_a_refused_row_is_quarantined_and_its_marker_keeps_the_chain_gapless(tmp_path):
    _write(tmp_path)
    line = _invalid_row(tmp_path)
    _write(tmp_path)
    ingest = Ingest()

    result = _deliver(tmp_path, ingest)

    assert (result.acknowledged, result.quarantined, result.error) == (3, 1, None)
    stored = ingest.stored()
    assert [row["source_seq"] for row in stored] == [1, 2, 3]
    marker = stored[1]
    assert marker["writer"] == "papaia-ctl/audit-delivery"
    assert marker["sub"] == marker["azp"] == marker["service_account"] == SOURCE
    assert marker["error_code"] == core.INVALID and marker["correlation_id"] == "corr-2"
    (entry,) = audit_outbox.quarantined(tmp_path, SOURCE)
    assert entry["line"].encode() == line and entry["source_seq"] == 2
    assert oct(audit_outbox.quarantine_path(tmp_path, SOURCE).stat().st_mode)[-3:] == "600"
    assert _outbox(tmp_path) == b""


def test_rows_of_another_source_are_never_quarantined(tmp_path):
    _write(tmp_path)

    result = _deliver(tmp_path, Ingest(source="papaia-flow"))

    assert result.error == f"rejected (status 422 {core.INVALID})"
    assert audit_outbox.quarantined(tmp_path, SOURCE) == []
    assert len(_outbox(tmp_path).splitlines()) == 1


def test_the_marker_is_the_one_the_gateway_sends(monkeypatch):
    hooks = load_hooks(monkeypatch)
    line = b'{"correlation_id": "c-1", "source_seq": 7}'

    ours = audit_outbox.marker("litellm", "litellm/audit-delivery", 7, line, core.INVALID)
    theirs = hooks.quarantine_marker("litellm", "litellm/audit-delivery", 7, line,
                                     core.INVALID)  # fmt: skip

    assert {k: v for k, v in ours.items() if k != "time"} == {
        k: v for k, v in theirs.items() if k != "time"
    }
    for row in (ours, theirs):
        validate_event(row)


def test_the_holds_are_the_ones_of_the_gateway(monkeypatch):
    hooks = load_hooks(monkeypatch)

    assert audit_outbox.QUARANTINE_CODES == hooks.QUARANTINE_CODES == (core.INVALID,)
    assert audit_outbox.QUARANTINE_LIMIT == hooks.QUARANTINE_LIMIT
    assert audit_outbox.QUARANTINE_WINDOW == hooks.QUARANTINE_WINDOW
    assert audit_outbox.QUARANTINE_SKEW == hooks.QUARANTINE_SKEW
    assert audit_outbox.ENTRY_RESERVE == hooks._ENTRY_RESERVE
    assert audit_outbox._MAX_BYTES == hooks._QUARANTINE_MAX_BYTES


def test_rows_under_numbers_that_are_taken_are_held_and_never_quarantined(tmp_path):
    # papaia-audit holds the rows of an earlier installation of this source: the numbers of
    # the new outbox start over.
    ingest = Ingest()
    _write(tmp_path, 2)
    _deliver(tmp_path, ingest)
    realm_sync.seq_path(realm_sync.audit_path(tmp_path)).unlink()
    _write(tmp_path, 2)
    held = _outbox(tmp_path)

    result = _deliver(tmp_path, ingest)

    assert result.error == f"rejected (status 422 {core.CONFLICT})"
    assert result.acknowledged == 0
    assert _outbox(tmp_path) == held
    assert audit_outbox.quarantined(tmp_path, SOURCE) == []
    assert len(ingest.stored()) == 2


def test_a_format_papaia_audit_does_not_know_holds_the_rows(tmp_path):
    _write(tmp_path, 2)
    ingest = Ingest()
    ingest.fail = audit_delivery.DeliveryError(
        "rejected", f"status 422 {core.UNSUPPORTED}", status=422, code=core.UNSUPPORTED)

    result = _deliver(tmp_path, ingest)

    assert result.error == f"rejected (status 422 {core.UNSUPPORTED})"
    assert audit_outbox.quarantined(tmp_path, SOURCE) == []
    assert len(_outbox(tmp_path).splitlines()) == 2


def _staged_lock(config) -> None:
    (config / "state").mkdir(exist_ok=True)
    (config / "state" / "write-lock.json").write_text("{}", encoding="utf-8")


def _cluster_lock(config) -> None:
    (config / "upgrade.lock").write_text('{"from": "1.11.0", "to": "1.12.0"}', encoding="utf-8")


@pytest.mark.refused_audit_rows
@pytest.mark.parametrize("lock", [_staged_lock, _cluster_lock])
def test_while_an_upgrade_runs_a_refused_row_is_held(tmp_path, lock):
    _write(tmp_path)
    _invalid_row(tmp_path)
    lock(tmp_path)
    ingest = Ingest()

    result = _deliver(tmp_path, ingest)

    assert (result.acknowledged, result.quarantined) == (1, 0)
    assert result.error == f"upgrade_underway ({core.INVALID})"
    assert audit_outbox.quarantined(tmp_path, SOURCE) == []


@pytest.mark.refused_audit_rows
def test_the_circuit_breaker_holds_from_the_third_quarantine_within_the_hour(tmp_path):
    for _ in range(audit_outbox.QUARANTINE_LIMIT + 1):
        _invalid_row(tmp_path)
    ingest = Ingest()

    result = _deliver(tmp_path, ingest)

    assert result.quarantined == audit_outbox.QUARANTINE_LIMIT
    assert result.error == f"quarantine_limit ({core.INVALID})"
    assert len(audit_outbox.quarantined(tmp_path, SOURCE)) == audit_outbox.QUARANTINE_LIMIT
    # doctor names it.
    problems, _ = audit_outbox.findings(tmp_path)
    assert any("within the hour" in text for text in problems)


def _legacy_pki_rows(config, count: int) -> list[bytes]:
    """Rows as the PKI of a core before 1.12.0 wrote them: `result: "success"`."""
    with realm_sync.AuditLog(realm_sync.audit_path(config), "corr-pki",
                             writer="papaia-ctl/pki") as log:  # fmt: skip
        for i in range(count):
            log.write(realm_sync.Change("certificate", f"core/svc{i}", "issued", "issue"),
                      "success", host=True)  # fmt: skip
    return _outbox(config).splitlines()[-count:]


@pytest.mark.refused_audit_rows
def test_rows_an_earlier_core_wrote_are_quarantined_unchanged_and_hold_nothing(tmp_path):
    """An upgraded host holds more legacy rows than the breaker's limit; they are
    quarantined as they are, marked legacy, and the rows behind them are delivered."""
    lines = _legacy_pki_rows(tmp_path, audit_outbox.QUARANTINE_LIMIT + 2)
    _write(tmp_path)
    ingest = Ingest()

    result = _deliver(tmp_path, ingest)

    assert (result.quarantined, result.error) == (len(lines), None)
    assert result.acknowledged == len(lines) + 1
    found = audit_outbox.quarantined(tmp_path, SOURCE)
    assert [entry["line"].encode() for entry in found] == lines
    assert all(entry["legacy"] is True for entry in found)
    assert audit_outbox.hold_reason(tmp_path, SOURCE) is None
    assert ingest.stored()[-1]["writer"] == "papaia-ctl/settings"
    assert _outbox(tmp_path) == b""
    # doctor still lists them until they are archived.
    problems, _ = audit_outbox.findings(tmp_path)
    assert problems and not any("within the hour" in text for text in problems)


@pytest.mark.refused_audit_rows
def test_a_refused_row_of_this_core_still_counts_after_legacy_rows(tmp_path):
    _legacy_pki_rows(tmp_path, 2)
    for _ in range(audit_outbox.QUARANTINE_LIMIT + 1):
        _invalid_row(tmp_path)

    result = _deliver(tmp_path, Ingest())

    assert result.quarantined == 2 + audit_outbox.QUARANTINE_LIMIT
    assert result.error == f"quarantine_limit ({core.INVALID})"


@pytest.mark.parametrize(("row", "legacy"), [
    ({"writer": "papaia-ctl/pki", "result": "success"}, True),
    ({"writer": "papaia-ctl/pki", "result": "allowed"}, False),
    ({"writer": "papaia-ctl/settings", "result": "success"}, False),
    ({"writer": "papaia-ctl/npm-provision", "object_ref": {"type": "certificate",
                                                          "id": "certificate 2"}}, True),
    ({"writer": "papaia-ctl/npm-provision", "object_ref": {"type": "certificate",
                                                          "id": "certificate-2"}}, False),
    # Another object or another id with a space is no row of 1.11.1: it counts.
    ({"writer": "papaia-ctl/npm-provision", "object_ref": {"type": "proxy_host",
                                                          "id": "host 7"}}, False),
    ({"writer": "papaia-ctl/npm-provision", "object_ref": {"type": "certificate",
                                                          "id": "certificate x"}}, False),
    ({"writer": "papaia-ctl/support-bundle", "event": "operation", "identity_kind": None,
      "azp": None, "catalog_id": None, "object_ref": {"type": "support_bundle", "id": "b"}},
     True),
    ({"writer": "papaia-ctl/support-bundle", "event": "operation", "identity_kind": None,
      "azp": None, "catalog_id": None, "object_ref": {"type": "other", "id": "b"}}, False),
    ({"writer": "papaia-ctl/support-bundle", "event": "operation",
      "identity_kind": "service", "azp": "papaia-ctl", "catalog_id": "papaia-ctl.x",
      "object_ref": {"type": "support_bundle", "id": "b"}}, False),
    ({"writer": "papaia-ctl/post-restore", "event": "sessions_revoked",
      "operation": "post_restore.not_before", "object_ref": {"type": "realm", "id": "papaia"}},
     True),
    ({"writer": "papaia-ctl/post-restore", "event": "post_restore_applied",
      "operation": "post_restore.not_before", "object_ref": {"type": "realm", "id": "papaia"}},
     False),
    ({"writer": "papaia-ctl/post-restore", "event": "sessions_revoked",
      "operation": "post_restore.consent_delete",
      "object_ref": {"type": "consent", "id": "a/b"}}, False),
])  # fmt: skip
def test_only_the_known_shapes_of_legacy_rows_are_legacy(row, legacy):
    assert audit_outbox.legacy_row(SOURCE, json.dumps(row).encode()) is legacy
    assert not audit_outbox.legacy_row("litellm", json.dumps(row).encode())


def test_a_line_that_is_no_row_is_not_legacy():
    assert not audit_outbox.legacy_row(SOURCE, b"not json")
    assert not audit_outbox.legacy_row(SOURCE, b"[1]")


@pytest.mark.refused_audit_rows
def test_an_entry_taken_back_is_found_by_its_content_after_an_archive(tmp_path):
    # An earlier entry whose marker papaia-audit took; archive() moves it meanwhile.
    _invalid_row(tmp_path)
    assert _deliver(tmp_path, Ingest()).quarantined == 1
    earlier = audit_outbox.quarantine_path(tmp_path, SOURCE).read_bytes()
    _invalid_row(tmp_path)
    ingest = Ingest(source="papaia-flow")  # refuses the marker as well

    def archive_meanwhile():
        if len(ingest.batches) == 2:  # the marker is underway
            assert audit_outbox.archive(tmp_path, SOURCE)[1:] == (1, 1)

    ingest.during = archive_meanwhile
    result = _deliver(tmp_path, ingest)

    assert result.quarantined == 0 and core.INVALID in result.error
    assert audit_outbox.quarantine_path(tmp_path, SOURCE).read_bytes() == b""
    (filed,) = (tmp_path / "audit" / "quarantine").iterdir()
    assert filed.read_bytes() == earlier


# ── the request inside papaia-audit ──────────────────────────────────────────


def _material(config):
    return audit.issue_source_certificate(config, SOURCE)


def test_the_transport_hands_everything_over_on_stdin(tmp_path, monkeypatch):
    audit.prepare(tmp_path)
    _material(tmp_path)
    calls = []

    def run(cmd, stdin, timeout):
        calls.append((cmd, json.loads(stdin)))
        ack = json.dumps({"acknowledged": [{"source_seq": 1, "seq": 9}]}).encode()
        return status.CommandResult(0, json.dumps(
            {"status": 200, "body": base64.b64encode(ack).decode()}) + "\n", "")

    monkeypatch.setattr(audit, "find_container",
                        lambda config, timeout=None: "papaia-papaia-audit-1")
    monkeypatch.setattr(librechat_history, "run_with_input", run)
    send = audit_delivery.docker_transport(tmp_path)

    assert json.loads(send(b'{"source_seq": 1}\n')) == {
        "acknowledged": [{"source_seq": 1, "seq": 9}]
    }
    ((cmd, request),) = calls
    assert cmd == ["docker", "exec", "-i", "papaia-papaia-audit-1", "python3", "-I", "-c",
                   audit_delivery.SENDER]  # fmt: skip
    # The key travels on stdin only, never in the command line.
    assert "PRIVATE KEY" in request["key"] and "PRIVATE KEY" not in " ".join(cmd)
    assert base64.b64decode(request["body"]) == b'{"source_seq": 1}\n'
    assert (request["host"], request["port"], request["path"]) == (
        "papaia-audit", 8443, "/v1/ingest"
    )


@pytest.mark.parametrize(("answer", "reason", "status_", "code"), [
    ({"status": 422, "body": base64.b64encode(b'{"error_code": "audit.invalid_submission"}')
      .decode()}, "rejected (status 422 audit.invalid_submission)", 422,
     "audit.invalid_submission"),
    ({"status": 403, "body": base64.b64encode(b"<html>").decode()}, "rejected (status 403)",
     403, None),
    ({"error": "unreachable", "name": "ConnectionRefusedError"},
     "unreachable (ConnectionRefusedError)", None, None),
])  # fmt: skip
def test_a_refusal_is_told_by_status_and_code(tmp_path, monkeypatch, answer, reason,
                                              status_, code):  # fmt: skip
    audit.prepare(tmp_path)
    _material(tmp_path)
    monkeypatch.setattr(audit, "find_container", lambda config, timeout=None: "c")
    monkeypatch.setattr(librechat_history, "run_with_input",
                        lambda cmd, stdin, timeout: status.CommandResult(
                            0, json.dumps(answer), ""))  # fmt: skip

    with pytest.raises(audit_delivery.DeliveryError) as caught:
        audit_delivery.docker_transport(tmp_path)(b"x\n")

    assert caught.value.text() == reason
    assert (caught.value.status, caught.value.code) == (status_, code)


def test_without_papaia_audit_or_certificate_nothing_is_sent(tmp_path, monkeypatch):
    audit.prepare(tmp_path)
    with pytest.raises(audit_delivery.DeliveryError, match="certificate"):
        audit_delivery.docker_transport(tmp_path)
    _material(tmp_path)

    def down(config, timeout=None):
        raise audit.AuditError("papaia-audit is not running.")

    monkeypatch.setattr(audit, "find_container", down)
    _write(tmp_path)
    result = audit_delivery.deliver(tmp_path)
    assert result.error == "unreachable (papaia-audit is not running)"
    assert len(_outbox(tmp_path).splitlines()) == 1


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="memfd_create is Linux only")
def test_the_sender_delivers_over_mutual_tls_with_the_certificate_of_papaia_ctl(
    tmp_path, ingest_server, monkeypatch, capsys  # noqa: F811
):
    server, config, url = ingest_server
    folder = audit.issue_source_certificate(config, SOURCE)
    port = int(url.rsplit(":", 1)[1].split("/")[0])
    row = {"format": "papaia.audit/1", "time": "2026-12-10T12:00:00.000Z", "source_seq": 1,
           "correlation_id": "c-1", "writer": "papaia-ctl/settings", "result": "allowed",
           "event": "config_changed"}  # fmt: skip
    request = {
        "cert": (folder / "client.crt").read_text(), "key": (folder / "client.key").read_text(),
        "ca": (folder / "ca.crt").read_text(), "host": "papaia-audit", "port": port,
        "path": "/v1/ingest", "timeout": 10, "max": audit_delivery.MAX_ACK_BYTES,
        "body": base64.b64encode(json.dumps(row).encode() + b"\n").decode(),
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(request)))

    with contextlib.suppress(SystemExit):
        exec(compile(audit_delivery.SENDER, "SENDER", "exec"), {"__name__": "__main__"})

    answer = json.loads(capsys.readouterr().out)
    assert answer["status"] == 200, answer
    assert json.loads(base64.b64decode(answer["body"])) == {
        "acknowledged": [{"source_seq": 1, "seq": 1}]
    }
    assert [r.body["source_seq"] for r in server.store.rows[SOURCE]] == [1]


# ── when papaia-ctl delivers ─────────────────────────────────────────────────


def test_a_command_that_wrote_rows_delivers_at_its_end(tmp_path, monkeypatch):
    monkeypatch.delenv(audit_delivery.NO_DELIVERY_ENV)
    calls = []
    monkeypatch.setattr(audit_delivery, "enabled", lambda config: True)
    monkeypatch.setattr(audit_delivery, "deliver", lambda config, **kw: calls.append(config))
    base = ["--repo-root", str(tmp_path), "--config-dir", str(tmp_path), "audit-quarantine"]
    outbox = audit_outbox.outbox_path(tmp_path, "litellm")
    outbox.parent.mkdir(parents=True)
    outbox.touch()
    entry = {"format": audit_outbox.QUARANTINE_FORMAT, "source_seq": 1,
             "marker": {"source_seq": 1}}  # fmt: skip
    audit_outbox.quarantine_path(tmp_path, "litellm").write_text(json.dumps(entry) + "\n")

    # Listing writes no row: nothing is delivered.
    assert cli.main(base) == 0
    assert calls == []
    # Archiving writes one: papaia-ctl's outbox is delivered at the end.
    assert cli.main([*base, "--archive"]) == 0
    assert calls == [tmp_path]

    # Switched off (as for the rest of the test suite): never.
    monkeypatch.setenv(audit_delivery.NO_DELIVERY_ENV, "1")
    audit_outbox.quarantine_path(tmp_path, "litellm").write_text(json.dumps(entry) + "\n")
    assert cli.main([*base, "--archive"]) == 0
    assert calls == [tmp_path]


def test_an_admin_step_in_the_one_shot_container_delivers_at_its_end(tmp_path, monkeypatch):
    # On a host with the bundled Keycloak, `realm sync` (like `service-account rotate`)
    # runs in the one-shot container, which appends its rows to the mounted outbox; this
    # process wrote none itself, and still delivers them.
    monkeypatch.delenv(audit_delivery.NO_DELIVERY_ENV)
    calls, steps = [], []
    monkeypatch.setattr(audit_delivery, "enabled", lambda config: True)
    monkeypatch.setattr(audit_delivery, "deliver", lambda config, **kw: calls.append(config))
    monkeypatch.setattr(cli.keycloak_admin_path, "needs_oneshot", lambda root: True)
    monkeypatch.setattr(cli.keycloak_admin_path, "run",
                        lambda root, config, repo, command: steps.append(command) or 1)
    base = ["--repo-root", str(tmp_path), "--config-dir", str(tmp_path)]

    # The step's exit status stays the command's.
    assert cli.main([*base, "realm-sync"]) == 1
    assert steps == [["realm-sync"]]
    assert calls == [tmp_path]

    # Run in place (no one-shot container), a step that wrote no row delivers nothing.
    monkeypatch.setattr(cli.keycloak_admin_path, "needs_oneshot", lambda root: False)
    monkeypatch.setattr(cli, "cmd_realm_sync", lambda args: 0)
    assert cli.main([*base, "realm-sync"]) == 0
    assert calls == [tmp_path]


def test_a_failing_delivery_never_fails_the_command(tmp_path, monkeypatch):
    monkeypatch.delenv(audit_delivery.NO_DELIVERY_ENV)
    monkeypatch.setattr(audit_delivery, "enabled", lambda config: True)

    def broken(config, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(audit_delivery, "deliver", broken)
    args = cli.build_parser().parse_args(
        ["--repo-root", str(tmp_path), "--config-dir", str(tmp_path), "audit-quarantine"]
    )
    cli._deliver_quietly(args)  # no exception


def _audited_command(config) -> list[str]:
    """`audit quarantine --archive` over a quarantine entry of the gateway whose row has
    left: a command that writes one row of papaia-ctl (audit_quarantine.archive)."""
    outbox = audit_outbox.outbox_path(config, "litellm")
    outbox.parent.mkdir(parents=True, exist_ok=True)
    outbox.touch()
    entry = {"format": audit_outbox.QUARANTINE_FORMAT, "source_seq": 1,
             "marker": {"source_seq": 1}}  # fmt: skip
    audit_outbox.quarantine_path(config, "litellm").write_text(json.dumps(entry) + "\n")
    return ["--repo-root", str(config), "--config-dir", str(config), "audit-quarantine",
            "--archive"]  # fmt: skip


def test_the_end_of_command_delivery_never_takes_longer_than_its_budget(
    tmp_path, monkeypatch
):
    monkeypatch.delenv(audit_delivery.NO_DELIVERY_ENV)
    monkeypatch.setattr(audit_delivery, "END_OF_COMMAND_SECONDS", 0.5)
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,audit\n", encoding="utf-8")
    audit.prepare(tmp_path)
    _material(tmp_path)
    timeouts = []

    def hanging(cmd, stdin, timeout):  # papaia-audit takes the request and never answers
        timeouts.append(timeout)
        time.sleep(timeout)
        return status.CommandResult(124, "", "timed out")

    monkeypatch.setattr(audit, "find_container",
                        lambda config, timeout=None: timeouts.append(timeout) or "c")
    monkeypatch.setattr(librechat_history, "run_with_input", hanging)
    started = time.monotonic()

    assert cli.main(_audited_command(tmp_path)) == 0

    assert time.monotonic() - started < 3
    assert timeouts and all(t <= 0.5 for t in timeouts)
    # The row waits for the next run.
    assert len(_outbox(tmp_path).splitlines()) == 1


def test_an_interrupt_during_the_end_of_command_delivery_keeps_the_exit_code(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.delenv(audit_delivery.NO_DELIVERY_ENV)
    monkeypatch.setattr(audit_delivery, "enabled", lambda config: True)

    def interrupted(config, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(audit_delivery, "deliver", interrupted)

    assert cli.main(_audited_command(tmp_path)) == 0
    assert "Traceback" not in capsys.readouterr().err


def test_an_audited_command_delivers_its_row_to_papaia_audit_at_its_end(
    ingest_server, monkeypatch  # noqa: F811
):
    # Nothing of papaia-ctl is replaced: the command, its audit row, the hook at its end,
    # the delivery and the request script. Only `docker exec` runs the script here, in
    # this process, against papaia-audit's ingest on loopback (test_model_gateway_audit).
    server, config, url = ingest_server
    port = int(url.rsplit(":", 1)[1].split("/")[0])
    monkeypatch.delenv(audit_delivery.NO_DELIVERY_ENV)
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak,audit\n", encoding="utf-8")
    audit.issue_source_certificate(config, SOURCE)
    execs = []

    def docker_exec(cmd, stdin, timeout):
        assert cmd[:4] == ["docker", "exec", "-i", "papaia-audit-1"]
        request = json.loads(stdin)
        execs.append(request["host"])
        request["port"] = port
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
            monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(request)))
            exec(compile(cmd[-1], "SENDER", "exec"), {"__name__": "__main__"})
        return status.CommandResult(0, out.getvalue(), "")

    monkeypatch.setattr(audit, "find_container", lambda config, timeout=None: "papaia-audit-1")
    monkeypatch.setattr(librechat_history, "run_with_input", docker_exec)

    assert cli.main(_audited_command(config)) == 0

    assert execs == ["papaia-audit"]
    stored = [row.body for row in server.store.rows[SOURCE]]
    assert [row["operation"] for row in stored] == ["audit_quarantine.archive"]
    assert stored[0]["writer"].startswith("papaia-ctl/")
    assert _outbox(config) == b""


def test_nothing_is_delivered_without_the_audit_profile_or_a_readable_key(tmp_path):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak\n", encoding="utf-8")
    assert not audit_delivery.enabled(tmp_path)
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=keycloak,audit\n", encoding="utf-8")
    assert not audit_delivery.enabled(tmp_path)
    audit.prepare(tmp_path)
    audit.issue_source_certificate(tmp_path, SOURCE)
    assert audit_delivery.enabled(tmp_path)


def test_the_command_says_when_rows_wait(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(audit_delivery, "enabled", lambda config: True)
    monkeypatch.setattr(audit_delivery, "deliver", lambda config, wait=0.0: (
        audit_delivery.Result(sent=2, acknowledged=1, error="unreachable (x)")))
    base = ["--repo-root", str(tmp_path), "--config-dir", str(tmp_path), "audit-deliver"]

    assert cli.main(base) == 1
    out = capsys.readouterr()
    assert "1 audit rows delivered" in out.out and "unreachable (x)" in out.err
    assert cli.main([*base, "--quiet"]) == 0
    assert capsys.readouterr() == ("", "")


def test_start_delivers_after_up():
    from pathlib import Path

    text = (Path(__file__).parents[1] / "lib" / "sh" / "lifecycle.sh").read_text("utf-8")
    start = text[text.index("cmd_start() {"):]
    start = start[: start.index('success "start complete."')]
    assert start.index("py_cli audit-deliver --wait=60 --quiet") > start.index("up -d")

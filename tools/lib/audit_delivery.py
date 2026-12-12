"""Delivery of papaia-ctl's audit outbox to papaia-audit (docs/audit.md, "papaia-ctl as a
source").

papaia-ctl writes its `papaia.audit/1` rows into `$PAPAIA_CONFIG_DIR/audit/outbox/
papaia-ctl.jsonl` (lib/realm_sync.AuditLog: source_seq counted in `papaia-ctl.seq` next to
it, under an flock on that counter). Here they reach papaia-audit as the source
`papaia-ctl`, with the client certificate `start` issues for it while the `audit` profile is
on (`infra/audit/clients/papaia-ctl`). The contract is the one of the model gateway's
delivery (src/ai/litellm/papaia_hooks.py) and of the platform kit's writer:

  * rows go in source_seq order, at most 500 per request, and leave the outbox only once
    papaia-audit acknowledged them (the kit's parse_ack); once every row is acknowledged
    the outbox is emptied in place under the writer's lock, the counter raised to the last
    acknowledged row first;
  * a delivery holds an flock on the outbox, so two runs never send the same rows;
  * a row papaia-audit refuses as invalid goes to the quarantine
    `papaia-ctl.quarantine.jsonl` and a marker row takes its source_seq
    (lib/audit_outbox.py), unless the marker is refused too, an upgrade is underway, the
    circuit breaker holds or the quarantine is full (audit_outbox.hold_reason); a format
    papaia-audit does not know yet holds the rows;
  * a line that is no row holds the delivery there (`corrupt_row`).

papaia-audit listens on its internal networks only; the host does not reach it. The
request is therefore made inside the running papaia-audit container (`docker exec -i ...
python3 -I -c SENDER`), which already holds the `audit_ingest` role of the database and
reaches its own port: the body, the certificate, the key and the CA go on stdin, the key
into an anonymous in-memory file of that one process and never onto a disk of the
container; the answer is the status and the body. No new capability arises: whoever can
run `docker exec` in papaia-audit could write rows as papaia-audit already.

`start` delivers after `up`; every command that wrote rows delivers at its end
(lib.cli.main, best effort and silent, within END_OF_COMMAND_SECONDS: what does not go by
then waits for the next run, so a slow or hanging papaia-audit never stalls a command);
`papaia-ctl audit deliver` delivers on demand (from a timer, say). Nothing is delivered
while the `audit` profile is off or the certificate is missing: the rows wait.
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import re
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from papaia_kit.audit.outbox import MAX_BATCH, AckError, parse_ack

from . import audit, audit_outbox, common, librechat_history, realm_sync, status

SOURCE = "papaia-ctl"
DELIVERY_WRITER = "papaia-ctl/audit-delivery"
INGEST_HOST = "papaia-audit"
INGEST_PORT = 8443
INGEST_PATH = "/v1/ingest"
SEND_TIMEOUT_SECONDS = 30.0
MAX_ACK_BYTES = 256 * 1024
_ROW_MAX_BYTES = 64 * 1024
# The batches of one run: a long backlog goes over several runs.
MAX_BATCHES = 50
# The whole delivery at the end of a command, container lookup and requests included.
END_OF_COMMAND_SECONDS = 5.0
QUARANTINE_STATUS = audit_outbox.QUARANTINE_STATUS
QUARANTINE_CODES = audit_outbox.QUARANTINE_CODES
_INGEST_CODE_RE = re.compile(r"audit\.[a-z_]{1,40}")
# Set (to anything but empty) by the test suite: no command delivers at its end.
NO_DELIVERY_ENV = "PAPAIA_CTL_NO_AUDIT_DELIVERY"

# Runs in the papaia-audit container (python3 -I -c). Reads one JSON object from stdin,
# sends one batch over mutual TLS and prints {"status", "body"} or {"error"}: the name of
# an exception, never a message. The key goes into a memfd of this process only.
SENDER = r"""
import base64, http.client, json, os, ssl, sys
req = json.load(sys.stdin)
try:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cadata=req["ca"])
    fd = os.memfd_create("papaia-ctl-client", 0)
    try:
        os.write(fd, (req["cert"] + "\n" + req["key"]).encode("ascii"))
        ctx.load_cert_chain("/proc/self/fd/%d" % fd)
    finally:
        os.close(fd)
except (OSError, ValueError, ssl.SSLError) as error:
    print(json.dumps({"error": "certificate", "name": type(error).__name__}))
    sys.exit(0)
conn = http.client.HTTPSConnection(req["host"], req["port"], context=ctx,
                                   timeout=req["timeout"])
try:
    conn.request("POST", req["path"], body=base64.b64decode(req["body"]),
                 headers={"Content-Type": "application/x-ndjson", "Accept": "application/json"})
    resp = conn.getresponse()
    body = resp.read(req["max"] + 1)
    print(json.dumps({"status": resp.status, "body": base64.b64encode(body).decode("ascii")}))
except ssl.SSLError as error:
    print(json.dumps({"error": "tls", "name": type(error).__name__}))
except (OSError, http.client.HTTPException) as error:
    print(json.dumps({"error": "unreachable", "name": type(error).__name__}))
finally:
    conn.close()
"""


class DeliveryError(Exception):
    """A batch was not acknowledged. `reason` is a code, `detail` a status or the name of
    an exception, never a body; `status` and `code` of a refusal of papaia-audit."""

    def __init__(self, reason: str, detail: str = "", *, status: int | None = None,
                 code: str | None = None) -> None:  # fmt: skip
        super().__init__(reason)
        self.reason, self.detail, self.status, self.code = reason, detail, status, code

    def text(self) -> str:
        return f"{self.reason} ({self.detail})" if self.detail else self.reason


@dataclass
class Result:
    """What one run did: rows sent, rows acknowledged, rows quarantined, and the error
    that stopped it (None: the outbox is delivered)."""

    sent: int = 0
    acknowledged: int = 0
    quarantined: int = 0
    error: str | None = None


Send = Callable[[bytes], bytes]


def client_folder(config_dir: Path) -> Path:
    return audit.audit_dir(config_dir) / "clients" / SOURCE


def _ingest_code(payload: bytes) -> str | None:
    try:
        found = json.loads(payload.decode("utf-8")).get("error_code")
    except (UnicodeDecodeError, ValueError, AttributeError):
        return None
    return found if isinstance(found, str) and _INGEST_CODE_RE.fullmatch(found) else None


def _left(deadline: float | None, default: float) -> float:
    """The seconds a step may take: `default`, or what is left before `deadline`
    (time.monotonic). DeliveryError `deadline` when nothing is left."""
    if deadline is None:
        return default
    left = deadline - time.monotonic()
    if left <= 0:
        raise DeliveryError("deadline")
    return min(default, left)


def docker_transport(config_dir: Path, deadline: float | None = None) -> Send:
    """The request, made inside the running papaia-audit container. Raises DeliveryError
    when papaia-audit does not run or the client certificate cannot be read. With
    `deadline` (time.monotonic), no step outlasts it: the request inside and the
    `docker exec` around it are cut at that time, and the rows stay."""
    folder = client_folder(config_dir)
    try:
        material = {key: (folder / file).read_text(encoding="ascii")
                    for key, file in (("cert", "client.crt"), ("key", "client.key"),
                                      ("ca", "ca.crt"))}  # fmt: skip
    except (OSError, UnicodeDecodeError) as exc:
        raise DeliveryError("certificate", type(exc).__name__) from None
    try:
        container = audit.find_container(
            config_dir, _left(deadline, status.DOCKER_TIMEOUT_SECONDS))
    except audit.AuditError:
        raise DeliveryError("unreachable", "papaia-audit is not running") from None

    def send(body: bytes) -> bytes:
        outer = _left(deadline, SEND_TIMEOUT_SECONDS + 15)
        request = {
            **material,
            "host": INGEST_HOST, "port": INGEST_PORT, "path": INGEST_PATH,
            "timeout": min(SEND_TIMEOUT_SECONDS, outer), "max": MAX_ACK_BYTES,
            "body": base64.b64encode(body).decode("ascii"),
        }
        done = librechat_history.run_with_input(
            ["docker", "exec", "-i", container, "python3", "-I", "-c", SENDER],
            json.dumps(request), outer,
        )
        if done.returncode == 124:
            # Cut at the deadline: papaia-audit may have stored the rows, but they leave
            # the outbox only with an acknowledgement; it acknowledges a repeat later.
            raise DeliveryError("unreachable", "timed out")
        if done.returncode != 0:
            raise DeliveryError("unreachable", f"docker exec exit {done.returncode}")
        try:
            answer = json.loads(done.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise DeliveryError("unreachable", "no answer") from None
        if not isinstance(answer, dict):
            raise DeliveryError("unreachable", "no answer")
        if "error" in answer:
            raise DeliveryError(str(answer["error"]), str(answer.get("name", "")))
        try:
            status, payload = int(answer["status"]), base64.b64decode(answer["body"])
        except (KeyError, TypeError, ValueError):
            raise DeliveryError("unreachable", "no answer") from None
        if status != 200:
            code = _ingest_code(payload)
            detail = f"status {status}" + (f" {code}" if code else "")
            raise DeliveryError("rejected", detail, status=status, code=code)
        return payload

    return send


def _row_seq(line: bytes) -> int | None:
    if len(line) > _ROW_MAX_BYTES:
        return None
    try:
        row = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    seq = row.get("source_seq") if isinstance(row, dict) else None
    return seq if isinstance(seq, int) and not isinstance(seq, bool) and seq >= 1 else None


class Delivery:
    """One delivery run over papaia-ctl's outbox (see the module's text)."""

    def __init__(self, config_dir: Path, send: Send, deadline: float | None = None) -> None:
        self.config_dir = Path(config_dir)
        self.deadline = deadline
        self.outbox = realm_sync.audit_path(self.config_dir)
        self.seq_path = realm_sync.seq_path(self.outbox)
        self.quarantine_path = audit_outbox.quarantine_path(self.config_dir, SOURCE)
        self._send = send
        self._fd: int | None = None
        self.offset = 0
        self.acknowledged = 0

    # ── the outbox ────────────────────────────────────────────────────────────

    def claim(self) -> bool:
        """Open and lock the outbox: False when there is none or another run holds it."""
        try:
            fd = os.open(self.outbox, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return False
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("the outbox is not a file")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return True

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def _pending(
        self, markers: dict[int, bytes]
    ) -> tuple[list[tuple[int, bytes, int]], str | None]:
        """Up to MAX_BATCH complete rows after the acknowledged ones, as (source_seq,
        line or its marker, offset after it), and `corrupt_row` when a line that is no row
        stops them. A last line without its newline is still being written and waits."""
        assert self._fd is not None
        size = os.fstat(self._fd).st_size
        data = os.pread(self._fd, size - self.offset, self.offset) if size > self.offset else b""
        rows: list[tuple[int, bytes, int]] = []
        last, end = self.acknowledged, self.offset
        for line in data.split(b"\n")[:-1]:  # a last line without newline is still written
            end += len(line) + 1
            seq = _row_seq(line)
            if seq is None or seq <= last:
                return rows, "corrupt_row"
            rows.append((seq, markers.get(seq, line), end))
            last = seq
            if len(rows) == MAX_BATCH:
                break
        return rows, None

    def _compact(self) -> None:
        """Empty the outbox in place once every row is acknowledged, under the writer's
        lock (lib/realm_sync.AuditLog), the counter raised to the last acknowledged row
        first. A writer that holds the lock now keeps the rows for the next run."""
        assert self._fd is not None
        fd = os.open(self.seq_path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            if os.fstat(self._fd).st_size != self.offset:
                return
            raw = os.pread(fd, 32, 0).decode("ascii", "replace").strip()
            if raw and not raw.isdigit():
                raise OSError("the counter is not a number")
            if int(raw or 0) < self.acknowledged:
                os.ftruncate(fd, 0)
                os.pwrite(fd, f"{self.acknowledged}\n".encode("ascii"), 0)
                os.fsync(fd)
            os.ftruncate(self._fd, 0)
            os.fsync(self._fd)
            self.offset = 0
        finally:
            os.close(fd)

    # ── the quarantine ────────────────────────────────────────────────────────

    def _markers(self) -> dict[int, bytes]:
        markers: dict[int, bytes] = {}
        for entry in audit_outbox.quarantined(self.config_dir, SOURCE):
            seq, marker = entry.get("source_seq"), entry.get("marker")
            if isinstance(seq, int) and isinstance(marker, dict) \
                    and marker.get("source_seq") == seq:
                markers.setdefault(seq, json.dumps(marker, sort_keys=True).encode("utf-8"))
        return markers

    def _replace_refused(self, row: tuple[int, bytes, int], error: DeliveryError,
                         result: Result) -> str | None:  # fmt: skip
        seq, line, end = row
        held = audit_outbox.hold_reason(self.config_dir, SOURCE)
        if held:
            return f"{held} ({error.code})"
        text, marker = audit_outbox.quarantine(
            self.config_dir, SOURCE, DELIVERY_WRITER, seq, line, str(error.code)
        )
        try:
            acknowledged = parse_ack(self._send(marker + b"\n"), [seq])
        except DeliveryError as again:
            if again.status == QUARANTINE_STATUS and again.code in QUARANTINE_CODES:
                audit_outbox.unquarantine(self.config_dir, SOURCE, text)
                return error.text()
            return again.text()
        except AckError:
            return "bad_ack"
        if not acknowledged:
            return "not_acknowledged"
        result.sent += 1
        result.acknowledged += 1
        result.quarantined += 1
        self.offset, self.acknowledged = end, max(self.acknowledged, seq)
        return None

    # ── one run ───────────────────────────────────────────────────────────────

    def run(self) -> Result:
        result = Result()
        if not self.claim():
            return result
        try:
            for _ in range(MAX_BATCHES):
                if self.deadline is not None and time.monotonic() >= self.deadline:
                    result.error = "deadline"
                    return result
                markers = self._markers()
                rows, problem = self._pending(markers)
                if not rows:
                    if problem is None and self.offset:
                        self._compact()
                    result.error = problem
                    return result
                seqs = [seq for seq, _, _ in rows]
                body = b"".join(line + b"\n" for _, line, _ in rows)
                try:
                    acknowledged = parse_ack(self._send(body), seqs)
                except AckError:
                    result.error = "bad_ack"
                    return result
                except DeliveryError as error:
                    if error.status == QUARANTINE_STATUS and error.code in QUARANTINE_CODES:
                        if rows[0][0] in markers:
                            result.error = f"marker_refused ({error.code})"
                            return result
                        result.error = self._replace_refused(rows[0], error, result)
                        if result.error:
                            return result
                        self._compact()
                        continue
                    result.error = error.text()
                    return result
                result.sent += len(rows)
                if not acknowledged:
                    result.error = "not_acknowledged"
                    return result
                count = len(acknowledged)
                result.acknowledged += count
                self.offset = rows[count - 1][2]
                self.acknowledged = max(self.acknowledged, seqs[count - 1])
                self._compact()
            return result
        finally:
            self.close()


def enabled(config_dir: Path) -> bool:
    """Whether papaia-ctl delivers here: the `audit` profile is on and the client folder
    holds a certificate this account can read."""
    profiles = common.cluster_profiles(common.parse_env_file(Path(config_dir) / ".env"))
    if audit.PROFILE not in profiles:
        return False
    return os.access(client_folder(config_dir) / "client.key", os.R_OK)


def deliver(config_dir: Path, *, wait: float = 0.0, send: Send | None = None,
            budget: float | None = None) -> Result:  # fmt: skip
    """Deliver papaia-ctl's outbox. With `wait`, a papaia-audit that does not run or does
    not answer yet is asked again every two seconds for up to that many seconds. With
    `budget`, the whole run ends after that many seconds (no batch starts later, and the
    request underway is cut), and the rows not delivered wait."""
    deadline = time.monotonic() + wait
    cutoff = None if budget is None else time.monotonic() + budget
    while True:
        try:
            transport = send or docker_transport(config_dir, cutoff)
            result = Delivery(config_dir, transport, cutoff).run()
        except DeliveryError as error:
            result = Result(error=error.text())
        except (OSError, audit_outbox.OutboxError) as exc:
            result = Result(error=f"outbox_unavailable ({type(exc).__name__})")
        retry = result.error is not None and result.error.startswith("unreachable")
        if not retry or time.monotonic() >= deadline:
            return result
        time.sleep(2.0)

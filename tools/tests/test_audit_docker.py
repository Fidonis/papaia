"""papaia-audit with real containers: ingest over mutual TLS into PostgreSQL, refusal of
unknown sources, chain continuity, and a tampered row found by the verification job.

The material is the one `papaia-ctl` produces (lib/audit.py): the ingest CA, the server
certificate, the passwords and the signing key, and client certificates for two sources.
The core compose file of the service is started on its own, with the own image
`ghcr.io/fidonis/papaia-audit` built from the checkout's declared inputs (the path through
a registry, signing and the pinned digest is test_own_images_registry.py); a client
container on papaia-audit-ingest-net delivers batches as a module's audit writer does.

Needs Docker; skipped without it. The Compose project and the address range can be set
with PAPAIA_AUDIT_TEST_PROJECT and PAPAIA_AUDIT_TEST_SUBNET (a /24) so the test does not
collide with other stacks on the same host.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import live_names
import pytest
import yaml

from lib import audit, own_images, service_account_keys

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "src" / "infra" / "audit" / "docker-compose.yml"
PROJECT = live_names.project("audit-test", "PAPAIA_AUDIT_TEST_PROJECT")
SUBNET = live_names.subnet("PAPAIA_AUDIT_TEST_SUBNET")
IMAGE = f"{PROJECT}-audit:test"


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")

# Runs in a container on papaia-audit-ingest-net. argv: a JSON list of calls
# [cert_dir or null, body]; prints one JSON result per call.
_CLIENT = r"""
import http.client, json, ssl, sys
results = []
for cert_dir, body in json.loads(sys.argv[1]):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations("/certs/server-ca.crt")
    if cert_dir:
        context.load_cert_chain(f"/certs/{cert_dir}/client.crt", f"/certs/{cert_dir}/client.key")
    try:
        conn = http.client.HTTPSConnection("papaia-audit", 8443, context=context, timeout=20)
        conn.request("POST", "/v1/ingest", body=body.encode(),
                     headers={"Content-Type": "application/x-ndjson"})
        response = conn.getresponse()
        results.append({"status": response.status, "body": json.loads(response.read() or b"null")})
    except (ssl.SSLError, OSError) as error:
        results.append({"status": None, "error": type(error).__name__})
print(json.dumps(results))
"""


def _run(
    *args: str,
    env: dict | None = None,
    check: bool = True,
    stdin: str | None = None,
    timeout: int = 600,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        env=env,
        input=stdin,
        timeout=timeout,
        check=check,
    )


def _event(source_seq: int, writer: str = "papaia-flow/flow-worker", **changes: Any) -> str:
    event = {
        "format": "papaia.audit/1",
        "time": "2026-11-21T08:00:00.000Z",
        "source_seq": source_seq,
        "correlation_id": f"corr-{source_seq}",
        "writer": writer,
        "role": "server",
        "sub": "4c0a9e1d-2b7f-4f53-9d0e-6a1c2b3d4e5f",
        "identity_kind": "person",
        "service_account": None,
        "azp": "flow-engine",
        "catalog_id": "paperless.documents",
        "operation": "add_note",
        "effect": "write",
        "result": "allowed",
        "event": "operation",
    }
    event.update(changes)
    return json.dumps(event, separators=(",", ":"))


def _batch(*events: str) -> str:
    return "\n".join(events) + "\n"


class Stack:
    def __init__(self, root: Path) -> None:
        self.config = root / "config"
        self.foreign = root / "foreign"
        self.certs = root / "certs"
        self.backup = root / "backup"
        self.override = root / "networks.override.yml"
        self.env = {
            **os.environ,
            "PAPAIA_CONFIG_DIR": str(self.config),
            "PAPAIA_BACKUP_DIR": str(self.backup),
            "UID": str(os.getuid()),
            "GID": str(os.getgid()),
        }

    def compose(self, *args: str, check: bool = True, stdin: str | None = None):
        return _run(
            "docker",
            "compose",
            "-p",
            PROJECT,
            "-f",
            str(COMPOSE),
            "-f",
            str(self.override),
            *args,
            env=self.env,
            check=check,
            stdin=stdin,
        )

    def deliver(self, *calls: tuple[str | None, str]) -> list[dict[str, Any]]:
        result = _run(
            "docker",
            "run",
            "--rm",
            "--network",
            f"{PROJECT}_papaia-audit-ingest-net",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "-v",
            f"{self.certs}:/certs:ro",
            "--entrypoint",
            "python3",
            IMAGE,
            "-I",
            "-c",
            _CLIENT,
            json.dumps(list(calls)),
        )
        return json.loads(result.stdout)

    def service(self, *args: str, check: bool = False, stdin: str | None = None):
        return self.compose(
            "exec",
            "-T",
            "papaia-audit",
            "python3",
            "-I",
            "-m",
            "papaia_audit",
            *args,
            check=check,
            stdin=stdin,
        )

    def psql(self, role: str, sql: str) -> subprocess.CompletedProcess:
        secret = self.config / "infra" / "audit" / "secrets" / f"db-{role}-password"
        return self.compose(
            "exec",
            "-T",
            "-e",
            f"PGPASSWORD={secret.read_text()}",
            "papaia-audit-db",
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            f"audit_{role}",
            "-d",
            "audit",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
            check=False,
        )


@pytest.fixture(scope="module")
def stack(tmp_path_factory) -> Iterator[Stack]:
    root = tmp_path_factory.mktemp("audit")
    st = Stack(root)
    audit.prepare(st.config)
    # The signed chain heads go to the backup target, whose folder papaia-ctl creates
    # before the start; Compose itself must not create it.
    st.backup.mkdir()
    (st.config / ".env").write_text(f"PAPAIA_BACKUP_DIR={st.backup}\n", encoding="utf-8")
    audit.ensure_heads_folder(st.config)
    clients = st.config / "infra" / "audit" / "clients"
    for source in ("papaia-flow", "papaia-data", "papaia-me", "papaia-studio", "papaia-assist",
                   "papaia-connect", "papaia-lifecycle", "papaia-memory"):  # fmt: skip
        audit.issue_source_certificate(st.config, source)
    # papaia-me's certificate is from the right CA but no longer listed (a revoked or
    # replaced certificate); the foreign one is from another installation's CA.
    listed = st.config / "infra" / "audit" / "service" / "sources.json"
    document = json.loads(listed.read_text(encoding="utf-8"))
    del document["sources"]["papaia-me"]
    listed.write_text(json.dumps(document), encoding="utf-8")
    audit.issue_source_certificate(st.foreign, "papaia-flow")
    st.certs.mkdir()
    for name, directory in (
        ("flow", clients / "papaia-flow"),
        ("data", clients / "papaia-data"),
        ("studio", clients / "papaia-studio"),
        ("assist", clients / "papaia-assist"),
        ("me", clients / "papaia-me"),
        ("connect", clients / "papaia-connect"),
        ("lifecycle", clients / "papaia-lifecycle"),
        ("memory", clients / "papaia-memory"),
        ("foreign", st.foreign / "infra" / "audit" / "clients" / "papaia-flow"),
    ):
        shutil.copytree(directory, st.certs / name)
    shutil.copyfile(
        st.config / "infra" / "audit" / "service" / "ca.crt", st.certs / "server-ca.crt"
    )
    # The report account's key folder exists before the start, as `papaia-ctl render`
    # makes it; Compose must not create it.
    service_account_keys.KeyStore(st.config / "security" / "service-accounts").generate(
        "svc-papaia-audit-report"
    )
    (own,) = [i for i in own_images.load(REPO) if "papaia-audit" in i.services]
    context = own_images.stage_context(REPO, own, root / "build")
    built = _run("docker", "buildx", "build", "--load", "--provenance=false", "-t", IMAGE,
                 "-f", str(context / own.dockerfile), str(context), check=False)
    assert built.returncode == 0, built.stderr
    quarters = list(SUBNET.subnets(new_prefix=SUBNET.prefixlen + 2))
    st.override.write_text(
        yaml.safe_dump(
            {
                "services": {name: {"image": IMAGE} for name in own.services},
                "networks": {
                    "papaia-audit-net": {"ipam": {"config": [{"subnet": str(quarters[0])}]}},
                    "papaia-audit-ingest-net": {
                        "ipam": {"config": [{"subnet": str(quarters[1])}]}
                    },
                    "papaia-audit-idp-net": {"ipam": {"config": [{"subnet": str(quarters[2])}]}},
                }
            }
        ),
        encoding="utf-8",
    )
    try:
        st.compose("--profile", "audit", "up", "-d", "--wait")
        yield st
    finally:
        st.compose("--profile", "audit", "down", "-v", "--remove-orphans", check=False)
        _run("docker", "image", "rm", IMAGE, check=False)


def test_valid_rows_are_stored_and_a_repeat_keeps_its_seq(stack: Stack):
    first, repeat = stack.deliver(
        ("flow", _batch(_event(1), _event(2), _event(3))),
        ("flow", _batch(_event(3), _event(4))),
    )

    assert first == {
        "status": 200,
        "body": {
            "acknowledged": [
                {"source_seq": 1, "seq": 1},
                {"source_seq": 2, "seq": 2},
                {"source_seq": 3, "seq": 3},
            ]
        },
    }
    assert repeat["body"]["acknowledged"] == [
        {"source_seq": 3, "seq": 3},
        {"source_seq": 4, "seq": 4},
    ]


def test_invalid_rows_are_refused_and_only_the_valid_prefix_is_stored(stack: Stack):
    data = "papaia-data/api"
    refused_first, prefix, gap, foreign_writer = stack.deliver(
        ("data", _batch(_event(1, writer=data, payload="text"))),
        ("data", _batch(_event(1, writer=data), _event(2, writer=data, source="papaia-flow"))),
        ("data", _batch(_event(5, writer=data))),
        ("data", _batch(_event(2, writer="papaia-flow/flow-worker"))),
    )

    assert refused_first == {"status": 422, "body": {"error_code": "audit.invalid_submission"}}
    assert prefix["body"] == {"acknowledged": [{"source_seq": 1, "seq": 1}]}
    assert gap == {"status": 422, "body": {"error_code": "audit.source_seq_gap"}}
    assert foreign_writer["status"] == 422
    assert _refused(stack, "papaia-data") == [("papaia-data", 5)]


# Runs in the service's container: every page of a person's own operations, two rows each,
# with the page token the route would hand out. argv: the `sub`.
_OWN_OPERATIONS = r"""
import json, sys
from papaia_audit import read
from papaia_audit.__main__ import PgReadStore
store, seen, before = PgReadStore(), [], None
while rows := store.operations_of(sys.argv[1], before, 2):
    seen += [[row.source, row.seq] for row in rows]
    token = read._page_token(rows[-1])
    before = read.parse_search({"page_token": token}, read.PAGE_FIELDS).after
print(json.dumps(seen))
"""


def test_the_store_pages_a_persons_own_changes_newest_first(stack: Stack):
    """The statement behind `/v1/me/operations`, against the real table: the server's rows
    of the person's own changes over every source, also across rows of the same time."""
    sub = json.loads(_event(1))["sub"]
    (delivered,) = stack.deliver(
        ("flow", _batch(
            _event(5, effect="read"),
            _event(6, role="caller"),
            _event(7, sub="7d1e2f3a-4b5c-4d6e-8f70-112233445566"),
            _event(8, effect="send", time="2026-11-22T08:00:00.000Z"),
        )),
    )  # fmt: skip
    assert delivered["status"] == 200

    result = stack.compose(
        "exec", "-T", "papaia-audit", "python3", "-I", "-c", _OWN_OPERATIONS, sub, check=False
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [
        ["papaia-flow", 8],
        *(["papaia-flow", seq] for seq in (4, 3, 2, 1)),
        ["papaia-data", 1],
    ]


def test_an_unknown_source_is_refused(stack: Stack):
    unlisted, foreign_ca, without_certificate = stack.deliver(
        ("me", _batch(_event(1, writer="papaia-me"))),
        ("foreign", _batch(_event(1))),
        (None, _batch(_event(1))),
    )

    assert unlisted == {"status": 403, "body": {"error_code": "audit.unknown_source"}}
    assert foreign_ca["status"] is None and without_certificate["status"] is None
    count = stack.psql("read", "SELECT count(*) FROM audit.event WHERE source = 'papaia-me'")
    assert count.stdout.split()[2] == "0"


def test_the_schema_step_runs_again_without_touching_the_store(stack: Stack):
    before = stack.psql("read", "SELECT count(*) FROM audit.event").stdout.split()[2]

    again = stack.compose("--profile", "audit", "run", "--rm", "--no-deps",
                          "papaia-audit-schema", check=False)

    assert again.returncode == 0, again.stderr
    assert "store created" not in again.stderr
    assert stack.psql("read", "SELECT count(*) FROM audit.event").stdout.split()[2] == before
    # The service holds the role passwords (deletion lock, ingest, read, retention), the
    # signing key and the pseudonym key, never the owner's password.
    secrets = stack.compose("exec", "-T", "papaia-audit", "ls", "/run/secrets").stdout.split()
    assert sorted(secrets) == [
        "audit_db_hold_password", "audit_db_ingest_password", "audit_db_read_password",
        "audit_db_retention_password", "audit_heads_key", "audit_pseudonym_key",
    ]
    tables = stack.psql("read", "SELECT count(*) FROM audit.person_query")
    assert tables.returncode == 0, tables.stderr


def test_the_store_takes_one_person_alone_only_as_a_named_self_approval(stack: Stack):
    # ADR 0047: papaia-audit names a self-approval; the database refuses an unnamed one.
    query = "a7d0c5e2-1b3f-4c8e-9d2a-6f5e4d3c2b1a"
    added = stack.psql("ingest", (
        f"SELECT audit.person_query_add('{query}', 'dana', 'anna', now() - interval '1 day',"
        " now(), 'Prüfung eines Hinweises auf Missbrauch', now())"
    ))
    assert added.returncode == 0, added.stderr
    unnamed = stack.psql("ingest", (
        f"SELECT audit.person_query_decide('{query}', 'confirmed', 'dana', now(), false)"
    ))
    assert unnamed.returncode != 0 and "person_query_two_persons" in unnamed.stderr
    other = stack.psql("ingest", (
        f"SELECT audit.person_query_decide('{query}', 'confirmed', 'emil', now(), true)"
    ))
    assert other.returncode != 0 and "only the requester confirms alone" in other.stderr
    named = stack.psql("ingest", (
        f"SELECT audit.person_query_decide('{query}', 'confirmed', 'dana', now(), true)"
    ))
    assert named.returncode == 0, named.stderr
    row = stack.psql("read", f"SELECT self_approved FROM audit.person_query WHERE id = '{query}'")
    assert row.stdout.split()[2] == "t"

    digest = "sha256:" + "0" * 64
    own = stack.psql("ingest", (
        f"SELECT audit.access_confirmation_add('person:dana', '{digest}', 'dana', now(), false)"
    ))
    assert own.returncode != 0 and "access_confirmation_two_persons" in own.stderr
    alone = stack.psql("ingest", (
        f"SELECT audit.access_confirmation_add('person:dana', '{digest}', 'dana', now(), true)"
    ))
    assert alone.returncode == 0, alone.stderr
    # The checks without names that said "two persons" are gone, the named ones stand.
    checks = stack.psql("read", (
        "SELECT count(*) FROM pg_constraint WHERE contype = 'c' AND conname LIKE"
        " '%two_persons'"
    ))
    assert checks.stdout.split()[2] == "6"
    left = stack.psql("read", (
        "SELECT count(*) FROM pg_constraint WHERE contype = 'c' AND connamespace ="
        " 'audit'::regnamespace AND conname NOT LIKE '%two_persons' AND"
        " (pg_get_constraintdef(oid) LIKE '%requested_by <> %'"
        "  OR pg_get_constraintdef(oid) LIKE '%<> requested_by%'"
        "  OR pg_get_constraintdef(oid) LIKE '%set_confirmed_by <> set_by%'"
        "  OR pg_get_constraintdef(oid) LIKE '%lift_confirmed_by <> lifted_by%'"
        "  OR pg_get_constraintdef(oid) LIKE '%''person:''::text || confirmed_by%')"
    ))
    assert left.stdout.split()[2] == "0"


def test_service_credentials_cannot_change_or_remove_rows(stack: Stack):
    for role in ("ingest", "read", "hold"):
        for sql in (
            "UPDATE audit.event SET result = 'denied'",
            "DELETE FROM audit.event",
            "TRUNCATE audit.event",
            "INSERT INTO audit.event SELECT * FROM audit.event LIMIT 1",
        ):
            result = stack.psql(role, sql)
            assert result.returncode != 0, (role, sql)
            assert "permission denied" in result.stderr
    # Even the owner cannot change a row while the triggers are in place.
    owner = stack.psql("owner", "UPDATE audit.event SET result = 'denied'")
    assert "cannot be changed or removed" in owner.stderr


def _studio(source_seq: int, correlation_id: str | None = None) -> str:
    return _event(source_seq, writer="papaia-studio/api",
                  correlation_id=correlation_id or f"studio-{source_seq}")


def _continue(stack: Stack, source: str, at: int, *,
              accept_gap: bool = False) -> subprocess.CompletedProcess:
    request = {"source": source, "source_seq": at,
               "reason": "Add-on installed again with an empty database",
               "accept_gap": accept_gap, "account": "host:anna"}  # fmt: skip
    return stack.service("source-continue", stdin=json.dumps(request))


def _refused(stack: Stack, source: str) -> list[tuple[str, int]]:
    """What the store holds as refused for `source`; the other tests leave refusals of theirs."""
    report = json.loads(stack.service("siem-status", check=True).stdout)
    return [(s["source"], s["source_seq"]) for s in report.get("refused_sources", [])
            if s["source"] == source]


CONFLICT = {"status": 422, "body": {"error_code": "audit.source_seq_conflict"}}


def _seqs(result: dict[str, Any]) -> list[tuple[int, int]]:
    assert result["status"] == 200, result
    return [(row["source_seq"], row["seq"]) for row in result["body"]["acknowledged"]]


def test_a_source_that_started_over_is_refused_until_an_operator_continues_it(stack: Stack):
    (first,) = stack.deliver(("studio", _batch(_studio(1), _studio(2), _studio(3))))
    assert _seqs(first) == [(1, 1), (2, 2), (3, 3)]
    early = _continue(stack, "papaia-studio", 1)
    assert early.returncode == 2 and "no refused row" in early.stderr

    # Installed again: the same numbers, other events. The stored event is still a repeat.
    refused, repeat = stack.deliver(
        ("studio", _batch(_studio(1, "new-1"), _studio(2, "new-2"))),
        ("studio", _batch(_studio(2))),
    )
    assert refused == CONFLICT
    assert _seqs(repeat) == [(2, 2)]
    assert _refused(stack, "papaia-studio") == [("papaia-studio", 1)]
    direct = stack.psql("ingest", (
        "SELECT * FROM audit.source_continue('papaia-studio', 1, 'a reason of enough"
        " characters', 'c-1', 7, true, 'host:anna')"
    ))
    assert direct.returncode != 0 and "permission denied" in direct.stderr
    # Only the number doctor names.
    assert _continue(stack, "papaia-studio", 2).returncode == 2

    done = _continue(stack, "papaia-studio", 1)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["continued_at_source_seq"] == 1
    assert _refused(stack, "papaia-studio") == []
    again = _continue(stack, "papaia-studio", 1)
    assert again.returncode == 2 and "no refused row" in again.stderr

    retried, old, gap = stack.deliver(
        ("studio", _batch(_studio(1, "new-1"), _studio(2, "new-2"))),
        ("studio", _batch(_studio(2))),
        ("studio", _batch(_studio(9))),
    )
    assert _seqs(retried) == [(1, 4), (2, 5)]
    assert _seqs(old) == [(2, 2)]
    assert gap["body"] == {"error_code": "audit.source_seq_gap"}
    # A gap is not continued by the plain command.
    assert _continue(stack, "papaia-studio", 9).returncode == 2

    # Installed a third time: below the numbering that started again, so no gap either.
    (third,) = stack.deliver(("studio", _batch(_studio(1, "third-1"))))
    assert third == CONFLICT
    assert _continue(stack, "papaia-studio", 1).returncode == 0
    (stored,) = stack.deliver(("studio", _batch(_studio(1, "third-1"))))
    assert _seqs(stored) == [(1, 6)]

    # The first installation is back with what follows its own numbering: no gap, so that
    # it can be continued as well.
    (back,) = stack.deliver(("studio", _batch(_studio(4))))
    assert back == CONFLICT
    assert _continue(stack, "papaia-studio", 4).returncode == 0
    (stored,) = stack.deliver(("studio", _batch(_studio(4))))
    assert _seqs(stored) == [(4, 7)]

    verified = stack.service("verify", "--source", "papaia-studio")
    assert verified.returncode == 0, verified.stdout + verified.stderr
    recorded = stack.psql("read", (
        "SELECT count(*) FROM audit.event WHERE source = 'papaia-audit' AND body ->>"
        " 'operation' = 'audit_source.continue' AND body -> 'object_ref' ->> 'id' ="
        " 'papaia-studio@1'"
    ))
    assert recorded.stdout.split()[2] == "2"
    kept = stack.psql("owner", "UPDATE audit.numbering SET reason = repeat('x', 30)")
    assert "cannot be changed or removed" in kept.stderr


def test_a_source_with_missing_rows_is_continued_only_when_the_gap_is_accepted(stack: Stack):
    """The store lacks rows a source delivered and no longer holds (3 to 8 here)."""

    def row(source_seq: int, tag: str = "gap") -> str:
        return _event(source_seq, writer="papaia-lifecycle/api",
                      correlation_id=f"{tag}-{source_seq}")

    def send(*events: str) -> dict[str, Any]:
        (result,) = stack.deliver(("lifecycle", _batch(*events)))
        return result

    source = "papaia-lifecycle"
    numberings = f"SELECT count(*) FROM audit.numbering WHERE source = '{source}'"
    assert _seqs(send(row(1), row(2))) == [(1, 1), (2, 2)]
    # Never refused: no gap to accept, whatever the operator says.
    early = _continue(stack, source, 9, accept_gap=True)
    assert early.returncode == 2 and "no refused row" in early.stderr

    assert send(row(9))["body"] == {"error_code": "audit.source_seq_gap"}
    report = json.loads(stack.service("siem-status", check=True).stdout)
    (entry,) = [s for s in report["refused_sources"] if s["source"] == source]
    assert (entry["source_seq"], entry["expected_source_seq"], entry["last_source_seq"]) == (
        9, 3, 2)

    # Without the switch: the range, and nothing changed.
    named = _continue(stack, source, 9)
    assert named.returncode == 2
    assert "6 rows of papaia-lifecycle are missing (source_seq 3 to 8)" in named.stderr
    assert "--accept-gap" in named.stderr and "Nothing was changed" in named.stderr
    assert stack.psql("read", numberings).stdout.split()[2] == "0"
    assert send(row(9))["body"] == {"error_code": "audit.source_seq_gap"}
    # Only the refused number.
    assert _continue(stack, source, 8, accept_gap=True).returncode == 2

    done = _continue(stack, source, 9, accept_gap=True)
    assert done.returncode == 0, done.stderr
    answer = json.loads(done.stdout)
    assert (answer["continued_at_source_seq"], answer["missing_from"],
            answer["missing_until"]) == (9, 3, 8)
    assert _refused(stack, source) == []
    assert _seqs(send(row(9), row(10))) == [(9, 3), (10, 4)]

    kept = stack.psql("read", (
        "SELECT after_source_seq || '/' || first_source_seq || '/' || missing_from || '/' ||"
        f" missing_until || '/' || continued_by FROM audit.numbering WHERE source = '{source}'"
    ))
    assert kept.stdout.split()[2] == "2/9/3/8/host:anna", kept.stdout + kept.stderr
    recorded = stack.psql("read", (
        "SELECT (body -> 'object_ref' ->> 'id') || '/' || (body -> 'detail' ->> 'count') || '/'"
        " || sub FROM audit.event WHERE source = 'papaia-audit' AND body ->> 'operation' ="
        " 'audit_source.accept_gap'"
    ))
    assert recorded.stdout.split()[2] == f"{source}@9:missing:3-8/6/host:anna"

    # The switch belongs to a gap only: a taken number is continued without it.
    assert send(row(1, "new")) == CONFLICT
    needless = _continue(stack, source, 1, accept_gap=True)
    assert needless.returncode == 2 and "without --accept-gap" in needless.stderr
    assert _continue(stack, source, 1).returncode == 0
    assert _seqs(send(row(1, "new"))) == [(1, 5)]
    verified = stack.service("verify", "--source", source)
    assert verified.returncode == 0, verified.stdout + verified.stderr


def test_a_source_the_store_holds_nothing_of_is_refused_from_its_first_number(stack: Stack):
    source = "papaia-memory"
    event = _event(5, writer="papaia-memory/api")
    (refused,) = stack.deliver(("memory", _batch(event)))
    assert refused["body"] == {"error_code": "audit.source_seq_gap"}
    named = _continue(stack, source, 5)
    assert named.returncode == 2 and "(source_seq 1 to 4)" in named.stderr
    assert _continue(stack, source, 5, accept_gap=True).returncode == 0
    (stored,) = stack.deliver(("memory", _batch(event)))
    assert _seqs(stored) == [(5, 1)]
    verified = stack.service("verify", "--source", source)
    assert verified.returncode == 0, verified.stdout + verified.stderr


def test_a_removed_number_is_a_repeat_only_for_an_event_old_enough(stack: Stack):
    def assist(source_seq: int, time: str = "2025-01-10T08:00:00.000Z") -> str:
        return _event(source_seq, writer="papaia-assist/api", time=time)

    (first,) = stack.deliver(("assist", _batch(assist(1), assist(2))))
    assert _seqs(first) == [(1, 1), (2, 2)]
    run = stack.service("retention")
    assert run.returncode == 0, run.stderr
    left = stack.psql("read", "SELECT count(*) FROM audit.event WHERE source = 'papaia-assist'")
    assert left.stdout.split()[2] == "0"

    repeat, fresh = stack.deliver(
        ("assist", _batch(assist(2))),
        ("assist", _batch(assist(1, time="2026-11-21T08:00:00.000Z"))),
    )
    assert _seqs(repeat) == [(2, 2)]
    assert fresh == CONFLICT

    assert _continue(stack, "papaia-assist", 1).returncode == 0
    (stored,) = stack.deliver(
        ("assist", _batch(assist(1, time="2026-11-21T08:00:00.000Z"),
                          assist(2, time="2026-11-21T08:00:00.000Z"))),
    )  # fmt: skip
    assert _seqs(stored) == [(1, 3), (2, 4)]
    verified = stack.service("verify", "--source", "papaia-assist")
    assert verified.returncode == 0, verified.stdout + verified.stderr


def test_the_verification_job_finds_a_tampered_row_and_a_cut_chain(stack: Stack):
    clean = stack.service("verify", "--json")
    assert clean.returncode == 0, clean.stderr
    reports = {r["source"]: r for r in json.loads(clean.stdout)["sources"]}
    assert reports["papaia-flow"] == {
        "source": "papaia-flow",
        "valid": True,
        "count": 8,
        "head_seq": 8,
        "broken_at": None,
        "reason": None,
        "anchor_seq": 0,
    }
    heads = stack.service("heads", check=True).stdout
    assert stack.service("verify", "--against", "-", stdin=heads).returncode == 0

    # A test intervention with the owner's rights, past the update and delete triggers:
    # change event 2 of papaia-flow and remove the only event of papaia-data.
    tamper = stack.psql(
        "owner",
        (
            "ALTER TABLE audit.event DISABLE TRIGGER event_no_update;"
            "ALTER TABLE audit.event DISABLE TRIGGER event_delete_only_by_prune;"
            "UPDATE audit.event SET body = jsonb_set(body, '{result}', '\"denied\"'),"
            " result = 'denied' WHERE source = 'papaia-flow' AND seq = 2;"
            "DELETE FROM audit.event WHERE source = 'papaia-data' AND seq = 1;"
            "ALTER TABLE audit.event ENABLE TRIGGER event_delete_only_by_prune;"
            "ALTER TABLE audit.event ENABLE TRIGGER event_no_update;"
        ),
    )
    assert tamper.returncode == 0, tamper.stderr

    broken = stack.service("verify")
    assert broken.returncode == 1
    assert "papaia-flow: broken at seq 2 (event changed)" in broken.stdout
    # papaia-data's only event is gone: alone the chain looks empty and valid; the signed
    # head shows that it is not.
    assert (
        "papaia-data: valid"
        not in stack.service(
            "verify", "--source", "papaia-data", "--against", "-", stdin=heads
        ).stdout
    )

    forged = heads.replace('"seq":8', '"seq":9')
    rejected = stack.service("verify", "--against", "-", stdin=forged)
    assert rejected.returncode != 0
    assert "not signed by this installation" in rejected.stderr


def test_a_restored_source_behind_its_last_number_can_be_continued_back(stack: Stack):
    """The first installation stored 1 to 17, a second one took over, then the database of
    the first one is restored with its counter at 11."""

    def connect(source_seq: int, tag: str = "a") -> str:
        return _event(source_seq, writer="papaia-connect/api",
                      correlation_id=f"{tag}-{source_seq}")  # fmt: skip

    def send(*events: str) -> dict[str, Any]:
        (result,) = stack.deliver(("connect", _batch(*events)))
        return result

    assert _seqs(send(*(connect(n) for n in range(1, 18))))[-1] == (17, 17)
    assert send(connect(1, "b")) == CONFLICT
    assert _continue(stack, "papaia-connect", 1).returncode == 0
    assert _seqs(send(*(connect(n, "b") for n in range(1, 8))))[-1] == (7, 24)

    assert _seqs(send(connect(11))) == [(11, 11)]
    # One more than any numbering held is a gap; the number after its own last one is not.
    assert send(connect(19, "restored"))["body"] == {"error_code": "audit.source_seq_gap"}
    assert send(connect(12, "restored")) == CONFLICT
    assert _refused(stack, "papaia-connect") == [("papaia-connect", 12)]
    assert _continue(stack, "papaia-connect", 12).returncode == 0
    assert _seqs(send(connect(12, "restored"))) == [(12, 25)]

    # A second sender under the same name, while the first one goes on: the refusal stays
    # in the store, and it is reported again as soon as the held sender tries again.
    assert send(connect(12, "other")) == CONFLICT
    assert _seqs(send(connect(13, "restored"))) == [(13, 26)]
    assert _refused(stack, "papaia-connect") == []
    assert _continue(stack, "papaia-connect", 12).returncode == 2
    assert send(connect(12, "other")) == CONFLICT
    assert _seqs(send(connect(14, "restored"))) == [(14, 27)]
    assert _refused(stack, "papaia-connect") == [("papaia-connect", 12)]
    removed = stack.psql("owner", "DELETE FROM audit.source_refusal")
    assert "cannot be changed or removed" in removed.stderr
    denied = stack.psql("ingest", "UPDATE audit.source_refusal SET cleared_at = now()")
    assert "permission denied" in denied.stderr

    # An old refusal is neither reported nor continued.
    aged = stack.psql("owner", (
        "UPDATE audit.source_refusal SET refused_at = refused_at - interval '8 days',"
        " cleared_at = cleared_at - interval '8 days' WHERE source = 'papaia-connect'"
    ))
    assert aged.returncode == 0, aged.stderr
    assert _refused(stack, "papaia-connect") == []
    assert _continue(stack, "papaia-connect", 12).returncode == 2

    verified = stack.service("verify", "--source", "papaia-connect")
    assert verified.returncode == 0, verified.stdout + verified.stderr


# Runs next to an empty database: first the store of release 1.15.0 (every schema file of
# this image but the numbering and the gap one, which that release did not have) with rows
# in it, then the step of 1.16.0 (the numbering) with a refusal recorded its way, then the
# whole schema step twice. argv: the events before and after.
_UPGRADE = r"""
import json, sys
from pathlib import Path
from papaia_audit import __main__ as m, core

check = core.SubmissionCheck()


def send(events):
    answers = []
    with m.connect("ingest", autocommit=True) as conn:
        for event in events:
            line = check.check(event.encode(), "papaia-flow")[1].decode()
            try:
                answers.append(m.PgStore(conn).append("papaia-flow", line))
            except core.Refused as refused:
                answers.append(refused.code)
    return answers


before, after = json.loads(sys.argv[1])
nothing = Path("/tmp/nothing.sql")
nothing.write_text("SELECT 1")
numbering, m.SCHEMA_NUMBERING_SQL = m.SCHEMA_NUMBERING_SQL, nothing
gap, m.SCHEMA_GAP_SQL = m.SCHEMA_GAP_SQL, nothing
m.SCHEMA_BY_HAND_SQL, by_hand = nothing, m.SCHEMA_BY_HAND_SQL
assert m.schema() == 0
stored = send(before)
m.SCHEMA_NUMBERING_SQL = numbering
assert m.schema() == 0
with m.connect("ingest", autocommit=True) as conn:
    conn.execute("SELECT audit.source_refusal_record('papaia-flow', 2)")
m.SCHEMA_GAP_SQL = gap
assert m.schema() == 0
m.SCHEMA_BY_HAND_SQL = by_hand
assert m.schema() == 0
assert m.schema() == 0
answers = send(after)
with m.connect("read") as conn:
    rows = conn.execute("SELECT source_seq, reason, expected_source_seq, last_source_seq"
                        " FROM audit.source_refusal ORDER BY source_seq").fetchall()
print("RESULT " + json.dumps([stored, answers, rows]))
sys.exit(m.main(["verify"]))
"""


def test_the_schema_step_adds_the_numbering_to_a_store_with_rows(stack: Stack, tmp_path):
    database = f"{PROJECT}-upgrade-db"
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    for role in ("owner", "ingest", "read", "retention", "hold"):
        (secrets / f"audit_db_{role}_password").write_text(f"test-{role}", encoding="utf-8")
    image = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["papaia-audit-db"]
    _run("docker", "run", "-d", "--name", database, "--network", "none",
         "-e", "POSTGRES_DB=audit", "-e", "POSTGRES_USER=audit_owner",
         "-e", "POSTGRES_PASSWORD=test-owner", image["image"])  # fmt: skip
    try:
        for _ in range(60):
            ready = _run("docker", "exec", database, "pg_isready", "-h", "127.0.0.1",
                         "-U", "audit_owner", "-d", "audit", check=False)  # fmt: skip
            if ready.returncode == 0:
                break
            time.sleep(1)
        assert ready.returncode == 0, ready.stdout + ready.stderr
        before = [_event(1), _event(2), _event(3)]
        after = [_event(2), _event(2, correlation_id="other"), _event(4), _event(8)]
        result = _run("docker", "run", "--rm", "--network", f"container:{database}",
                      "--user", f"{os.getuid()}:{os.getgid()}",
                      "-e", "PAPAIA_AUDIT_DB_HOST=127.0.0.1",
                      "-v", f"{secrets}:/run/secrets:ro", "--entrypoint", "python3", IMAGE,
                      "-I", "-c", _UPGRADE, json.dumps([before, after]), check=False)  # fmt: skip
        assert result.returncode == 0, result.stdout + result.stderr
        (line,) = [x for x in result.stdout.splitlines() if x.startswith("RESULT ")]
        assert json.loads(line.removeprefix("RESULT ")) == [
            [1, 2, 3],
            [2, "audit.source_seq_conflict", 4, "audit.source_seq_gap"],
            [[2, "taken", None, None], [8, "gap", 5, 4]],
        ]
    finally:
        _run("docker", "rm", "-f", "-v", database, check=False)


# Runs next to an empty database: the store of an earlier release with one request in every
# state, then the schema step that adds the statement "erased by hand", twice; then what the
# database itself takes and refuses. Prints RESULT and one JSON list.
_BY_HAND = r"""
import json, sys
from datetime import datetime, timezone
from pathlib import Path
import psycopg
from papaia_audit import __main__ as m, core, person_requests as pr

check = core.SubmissionCheck()
nothing = Path("/tmp/nothing.sql")
nothing.write_text("SELECT 1")
now = lambda: datetime.now(timezone.utc)


def event(kind, sub, rid, operation="person_request.erase.x"):
    def build(seq):
        body = {"format": core.FORMAT, "time": now().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "source_seq": seq, "correlation_id": rid, "writer": pr.WRITER, "role": "server",
                "sub": sub, "identity_kind": "person", "service_account": None,
                "azp": "papaia-ctl", "aud": "papaia-audit", "operation": operation,
                "effect": "write", "object_ref": {"type": "person_request", "id": rid},
                "result": "allowed", "error_code": None, "detail": None, "event": kind,
                "catalog_id": pr.CATALOG_ID if kind == "operation" else None}
        return check.check(json.dumps(body).encode(), "papaia-audit")[1].decode()
    return build


def rid(n):
    return f"0b5c4a1e-1111-4aaa-8bbb-{n:012d}"


def refused(step):
    try:
        step()
    except psycopg.Error as exc:
        return exc.sqlstate
    except m.read.StoreError as exc:  # what the store makes of it
        return exc.__context__.sqlstate
    return "taken"


by_hand, m.SCHEMA_BY_HAND_SQL = m.SCHEMA_BY_HAND_SQL, nothing
assert m.schema() == 0
old = [(1, "open"), (2, "confirmed"), (3, "rejected"), (4, "running"), (5, "done"), (6, "partial")]
with m.connect("hold") as conn:
    for n, state in old:
        seq = lambda: conn.execute("SELECT audit.next_source_seq('papaia-audit')").fetchone()[0]
        conn.execute("SELECT audit.person_request_add(%s,'erase','anna',NULL,'dana','emil',%s,%s)",
                     (rid(n), now(), event("person_request_created", "dana", rid(n))(seq())))
        if state == "open":
            continue
        verdict = "rejected" if state == "rejected" else "confirmed"
        conn.execute("SELECT audit.person_request_decide(%s,%s,'emil',%s,NULL,%s)", (rid(n),
                     verdict, now(), event("person_request_" + verdict, "emil", rid(n))(seq())))
        steps = {"running": ["running"], "done": ["running", "done"],
                 "partial": ["running", "partial"]}.get(state, [])
        for a, b in zip(["confirmed", "running"], steps):
            conn.execute("SELECT audit.person_request_advance(%s,%s,%s,%s,%s)",
                         (rid(n), a, b, now(), event("operation", "dana", rid(n))(seq())))
m.SCHEMA_BY_HAND_SQL = by_hand
assert m.schema() == 0
assert m.schema() == 0

store = m.PgReadStore()
kept = [[store.get_person_request(rid(n)).state, list(store.get_person_request(rid(n))
         .erased_by_hand)] for n, _ in old]


def request(n, names=(), operation="erase"):
    return pr.PersonRequest(rid(n), operation, "anna", None, "dana", "emil", now(),
                            erased_by_hand=tuple(names))


def decide(n, names=(), by="emil", state="confirmed"):
    return store.decide_person_request(rid(n), state, by, now(), None,
                                       event("person_request_" + state, by, rid(n)), names)


add = lambda item: store.add_person_request(
    item, event("person_request_created", "dana", item.id))
flow = ("papaia-data", "papaia-flow")
# An open request of the earlier release still gets its confirmation.
assert decide(1) is True
add(request(10, flow))
answers = {
    "shape": [refused(lambda n=n, x=x: add(request(n, x))) for n, x in (
        (20, ("b", "a")), (21, ("a", "a")), (22, ("A",)), (23, ("a b",)),
        (24, tuple(f"a{i:02d}" for i in range(17))))],
    "export": refused(lambda: add(request(25, flow, "export"))),
    "named": [refused(lambda x=x: decide(10, x)) for x in ((), flow[:1], (*flow, "x"))],
    "requester": refused(lambda: decide(10, flow, by="dana")),
}
with psycopg.connect(host=m.DB_HOST, dbname=m.DB_NAME, user="audit_hold",
                     password=m._password("hold"), autocommit=True) as conn:
    answers["update"] = refused(lambda: conn.execute(
        "UPDATE audit.person_request SET erased_by_hand = '{x}'"))
    answers["checked"] = refused(lambda: conn.execute(
        "SELECT audit.person_request_decide_checked(%s,'confirmed','emil',now(),NULL,'{}')",
        (rid(10),)))
    answers["old add"] = refused(lambda: conn.execute(
        "SELECT audit.person_request_add(%s,'erase','anna',NULL,'dana','emil',now(),'{}')",
        (rid(26),)))
answers["still"] = store.get_person_request(rid(10)).state
answers["right"] = decide(10, flow)
found = store.get_person_request(rid(10))
answers["then"] = [found.state, list(found.erased_by_hand)]
answers["listed"] = [list(i.erased_by_hand) for i in store.person_requests_of(
    "emil", datetime(2026, 1, 1, tzinfo=timezone.utc)) if i.id == rid(10)]
add(request(11, flow))
answers["reject"] = decide(11, (), by="dana", state="rejected")
print("RESULT " + json.dumps([kept, answers]))
sys.exit(m.main(["verify"]))
"""

_BY_HAND_RESULT = [
    [["open", []], ["confirmed", []], ["rejected", []], ["running", []], ["done", []],
     ["partial", []]],
    {
        "shape": ["23514"] * 5, "export": "23514", "named": ["42501"] * 3, "requester": "42501",
        "update": "42501", "checked": "42501", "old add": "42883", "still": "open",
        "right": True, "then": ["confirmed", ["papaia-data", "papaia-flow"]],
        "listed": [["papaia-data", "papaia-flow"]], "reject": True,
    },
]


def test_the_schema_step_adds_the_statement_to_a_store_with_requests(stack: Stack, tmp_path):
    database = f"{PROJECT}-by-hand-db"
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    for role in ("owner", "ingest", "read", "retention", "hold"):
        (secrets / f"audit_db_{role}_password").write_text(f"test-{role}", encoding="utf-8")
    image = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["papaia-audit-db"]
    _run("docker", "run", "-d", "--name", database, "--network", "none",
         "-e", "POSTGRES_DB=audit", "-e", "POSTGRES_USER=audit_owner",
         "-e", "POSTGRES_PASSWORD=test-owner", image["image"])  # fmt: skip
    try:
        for _ in range(60):
            ready = _run("docker", "exec", database, "pg_isready", "-h", "127.0.0.1",
                         "-U", "audit_owner", "-d", "audit", check=False)  # fmt: skip
            if ready.returncode == 0:
                break
            time.sleep(1)
        assert ready.returncode == 0, ready.stdout + ready.stderr
        result = _run("docker", "run", "--rm", "--network", f"container:{database}",
                      "--user", f"{os.getuid()}:{os.getgid()}",
                      "-e", "PAPAIA_AUDIT_DB_HOST=127.0.0.1",
                      "-v", f"{secrets}:/run/secrets:ro", "--entrypoint", "python3", IMAGE,
                      "-I", "-c", _BY_HAND, check=False)  # fmt: skip
        assert result.returncode == 0, result.stdout + result.stderr
        (line,) = [x for x in result.stdout.splitlines() if x.startswith("RESULT ")]
        assert json.loads(line.removeprefix("RESULT ")) == _BY_HAND_RESULT
    finally:
        _run("docker", "rm", "-f", "-v", database, check=False)

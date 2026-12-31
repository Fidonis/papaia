"""The schema job on a filled database of 1.16.0 (src/infra/memory,
papaia_memory/migrations.py): nothing of it changes, what a migration adds arrives, and an
older program leaves a newer database alone.

Needs Docker; skipped without it. Builds the image and runs it against the database image on
a network of its own without a published port.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import live_names
import pytest

REPO = Path(__file__).resolve().parents[2]
SOURCE = REPO / "src" / "infra" / "memory"
PACKAGE = SOURCE / "papaia_memory"
# The store of 1.16.0: schema.sql is the one it shipped (test_memory_migrations.py), and
# journal.sql as it was then.
BASELINE = PACKAGE / "schema.sql"
JOURNAL_SQL_1_16 = REPO / "tools" / "tests" / "fixtures" / "memory" / "journal-1.16.0.sql"
# Where the image keeps the program: a test puts a further migration beside it.
INSTALLED = "/usr/local/lib/python3.12/site-packages/papaia_memory"
DB_IMAGE = re.search(
    r"image: (postgres:\S+)",
    (REPO / "src" / "infra" / "me" / "docker-compose.yml").read_text(encoding="utf-8"),
).group(1)
PROJECT = live_names.project("memory-upgrade", "PAPAIA_MEMORY_UPGRADE_TEST_PROJECT")
NEWEST = 1 + len(list(PACKAGE.glob("migration_*.sql")))
ROLES = ("owner", "person", "editor", "gather", "lifecycle", "audit")
KEY = b"\x07" * 32
ANNA, BEN, DORA = "anna-0001", "ben-0002", "dora-0004"
ENTRY = "00000000-0000-4000-8000-00000000000{}"

# Entries, proposals, what waits and what is on its way to the journal, as 1.16.0 keeps them.
FILL = f"""
INSERT INTO memory.entry (id, sub, kind, text, origin) VALUES
  ('{ENTRY.format(1)}', '{ANNA}', 'fact', 'Arbeitet im Einkauf', 'manual'),
  ('{ENTRY.format(2)}', '{BEN}', 'rule', 'Antworte kurz', 'said'),
  ('{ENTRY.format(3)}', '{DORA}', 'fact', 'Von Dora', 'manual');
INSERT INTO memory.entry (sub, kind, text, origin, valid_until) VALUES
  ('{ANNA}', 'fact', 'Zieht nach Linz', 'learned', now() + interval '30 days');
INSERT INTO memory.entry (sub, kind, text, origin, state, replaces, ends) VALUES
  ('{ANNA}', 'fact', 'Arbeitet im Vertrieb', 'learned', 'proposed', '{ENTRY.format(1)}', false),
  ('{BEN}', 'rule', 'Antworte kurz', 'learned', 'proposed', '{ENTRY.format(2)}', true);
INSERT INTO memory.person_setting (sub, learning, contribute) VALUES
  ('{ANNA}', 'silent', true), ('{DORA}', 'ask', NULL);
INSERT INTO memory.shared_version (version, kind, text) VALUES (1, 'rule', 'Angebote sind netto');
INSERT INTO memory.suggestion (source, sub, kind, text) VALUES
  ('member', '{BEN}', 'fact', 'Wir nutzen DATEV');
INSERT INTO memory.team_editor (team, sub) VALUES ('sales', '{ANNA}');
INSERT INTO memory.candidate (id) VALUES ('{ENTRY.format(9)}');
INSERT INTO memory.observation
  (candidate, sub, level, kind, text, teams, words, marks, long_marks) VALUES
  ('{ENTRY.format(9)}', '{ANNA}', 'company', 'fact', 'Rechnungen gehen als PDF', '{{sales}}',
   '{{1,2}}', '{{3}}', '{{}}'),
  ('{ENTRY.format(9)}', '{BEN}', 'team', 'fact', 'Rechnungen nur als PDF', '{{sales}}',
   '{{1,4}}', '{{5}}', '{{}}');
INSERT INTO memory.gather_night (day) VALUES ('2026-12-01');
INSERT INTO memory.request (sub, key, route, body_hash, operation_id) VALUES
  ('{ANNA}', gen_random_uuid(), 'POST /api/me/memory/items', sha256('x'), gen_random_uuid());
INSERT INTO memory.erasure (person, at) VALUES (sha256('somebody'), now() - interval '1 hour');
INSERT INTO memory.journal_outbox (ref, kind, object_ref, reason) VALUES
  (repeat('a', 64), 'erase', 'entry:{ENTRY.format(8)}', 'user_deleted');
INSERT INTO memory.audit_outbox (row) VALUES ('{{"format": "papaia.audit/1"}}');
"""


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")


def _docker(*args: str, stdin: str | None = None) -> str:
    result = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True,
                            timeout=600)
    assert result.returncode == 0, result.stderr
    return result.stdout


class Installation:
    """One database with what 1.16.0 left in it, and the image of this tree."""

    def __init__(self, folder: Path, image: str, network: str) -> None:
        self.folder, self.image, self.network = folder, image, network
        self.db = f"{PROJECT}-db-{uuid.uuid4().hex[:8]}"
        self.secrets = folder / "secrets"
        self.secrets.mkdir()
        for role in ROLES:
            (self.secrets / f"memory_{role}_password").write_text(uuid.uuid4().hex)
        (self.secrets / "memory_gateway_key").write_text("k" * 43)
        self.journal = folder / "papaia-memory.jsonl"
        self.journal.write_bytes(b"")
        self.journal.chmod(0o600)
        (folder / "erasure-hmac").write_text(KEY.hex() + "\n")

    def start(self) -> None:
        _docker("run", "-d", "--network", self.network, "--name", self.db,
                "-e", "POSTGRES_DB=memory", "-e", "POSTGRES_USER=memory_owner",
                "-v", f"{self.secrets}:/run/secrets:ro",
                "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/memory_owner_password", DB_IMAGE)
        for _ in range(120):
            if subprocess.run(["docker", "exec", self.db, "pg_isready", "-h", self.db],
                              capture_output=True).returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("PostgreSQL did not start")
        self.sql(BASELINE.read_text(encoding="utf-8"))
        self.sql(JOURNAL_SQL_1_16.read_text(encoding="utf-8"))
        self.sql(FILL)

    def sql(self, statement: str) -> list[str]:
        return _docker("exec", "-i", self.db, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1",
                       "-U", "memory_owner", "-d", "memory", stdin=statement).splitlines()

    def run(self, command: str, *more: str,
            migration: Path | None = None) -> subprocess.CompletedProcess[str]:
        """One container of the image as the compose file runs it, with the erasure journal
        of the profile lifecycle; with `migration` it is a release that has one more."""
        added = [] if migration is None else [
            "-v", f"{migration}:{INSTALLED}/{migration.name}:ro"]
        return subprocess.run(
            ["docker", "run", "--rm", "--network", self.network, "--read-only",
             "--cap-drop=ALL", "--security-opt=no-new-privileges",
             "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{self.secrets}:/run/secrets:ro",
             "-v", f"{self.journal}:/journal/papaia-memory.jsonl",
             "-v", f"{self.folder}/erasure-hmac:/journal/key:ro",
             "-e", "MEMORY_JOURNAL=/journal/papaia-memory.jsonl",
             "-e", "MEMORY_JOURNAL_KEY=/journal/key", "-e", f"MEMORY_DB_HOST={self.db}",
             *more, *added, self.image, command], capture_output=True, text=True, timeout=120)

    def snapshot(self) -> dict[str, list[dict]]:
        """Every row of every table, comparable."""
        tables = self.sql("SELECT tablename FROM pg_tables WHERE schemaname = 'memory'")
        return {table: sorted((json.loads(row) for row in self.sql(
            f"SELECT to_jsonb(t)::text FROM memory.{table} t")), key=lambda r: json.dumps(
                r, sort_keys=True)) for table in sorted(tables)}

    def version(self) -> str:
        return self.sql("SELECT coalesce(obj_description('memory'::regnamespace, "
                        "'pg_namespace'), '')")[0]

    def erase_in_journal(self, sub: str) -> None:
        """A line as papaia-ctl's erasure of a person writes it, newer than her rows."""
        at = datetime.now(timezone.utc) + timedelta(hours=1)
        line = {"id": str(uuid.uuid4()), "module": "papaia-memory", "seq": 1,
                "kind": "erase_subject", "object_ref": "person",
                "subject_ref": hmac.new(KEY, sub.encode(), hashlib.sha256).hexdigest(),
                "at": at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "reason": "person_erase"}
        self.journal.write_text(json.dumps(line, separators=(",", ":")) + "\n")


@pytest.fixture(scope="module")
def built() -> Iterator[tuple[str, str]]:
    image, network = f"{PROJECT}:test", f"{PROJECT}-net"
    subnet = live_names.subnet("PAPAIA_MEMORY_UPGRADE_TEST_SUBNET")
    try:
        _docker("build", "-q", "-t", image, "-f", str(SOURCE / "Dockerfile"), str(REPO))
        _docker("network", "create", "--internal", "--subnet", str(subnet), network)
        yield image, network
    finally:
        subprocess.run(["docker", "network", "rm", network], capture_output=True)
        subprocess.run(["docker", "rmi", "-f", image], capture_output=True)


@pytest.fixture
def installed(built, tmp_path) -> Iterator[Installation]:
    installation = Installation(tmp_path, *built)
    try:
        installation.start()
        yield installation
    finally:
        subprocess.run(["docker", "rm", "-fv", installation.db], capture_output=True)


def _release_with(installed: Installation, statements: str) -> Path:
    migration = installed.folder / f"migration_{NEWEST + 1:04}_probe.sql"
    migration.write_text(statements)
    return migration


def test_an_upgrade_keeps_what_the_database_holds_and_applies_the_journal(installed):
    # Dora was erased, and a restore brought her rows back: the journal has her.
    installed.erase_in_journal(DORA)
    journal = installed.journal.read_bytes()
    before = installed.snapshot()
    assert installed.version() == ""
    assert {t for t, rows in before.items() if not rows} == set(), "an empty table proves nothing"

    for _ in range(2):  # a second run changes nothing and is no error
        job = installed.run("schema")
        assert job.returncode == 0, job.stderr

    expected = {table: [row for row in rows if DORA not in json.dumps(row)]
                for table, rows in before.items()}
    after = installed.snapshot()
    # The journal's replay leaves its own audit row, once.
    written = [row for row in after["audit_outbox"] if row not in expected["audit_outbox"]]
    assert [row["row"]["event"] for row in written] == ["erasure_replayed"]
    after["audit_outbox"] = [row for row in after["audit_outbox"] if row not in written]
    assert after == expected != before
    assert installed.journal.read_bytes() == journal
    assert installed.version() == f"papaia-memory schema {NEWEST}"
    assert installed.sql(
        "SELECT p.proname FROM pg_proc p WHERE p.pronamespace = 'memory'::regnamespace "
        "AND has_function_privilege('public', p.oid, 'EXECUTE')") == []


def test_a_newer_database_is_upgraded_once_and_left_alone_by_an_older_program(installed):
    before = installed.snapshot()
    migration = _release_with(installed, "ALTER TABLE memory.entry ADD COLUMN probe text "
                                         "NOT NULL DEFAULT 'old';\n")
    for _ in range(2):  # it is applied once: ADD COLUMN would fail a second time
        job = installed.run("schema", migration=migration)
        assert job.returncode == 0, job.stderr
    upgraded = installed.snapshot()
    assert [row.pop("probe") for row in upgraded["entry"]] == ["old"] * len(before["entry"])
    assert upgraded == before
    newer = f"papaia-memory schema {NEWEST + 1}"
    assert installed.version() == newer

    sub = ("-e", f"PAPAIA_PERSON_SUB={ANNA}")
    for command, more in (("schema", ()), ("serve", ()), ("hand-on", ()),
                          ("person-export", sub), ("person-erase", sub)):
        refused = installed.run(command, *more)
        assert refused.returncode != 0, command
        assert f"schema version {NEWEST + 1}" in refused.stderr, command
    assert installed.version() == newer
    assert len(installed.snapshot()["entry"]) == len(before["entry"])
    assert installed.journal.read_bytes() == b""


def test_a_migration_that_fails_leaves_the_database_as_it_was(installed):
    before = installed.snapshot()
    broken = _release_with(installed, "ALTER TABLE memory.entry ADD COLUMN probe text;\n"
                                      "SELECT 1 / 0;\n")
    job = installed.run("schema", migration=broken)
    assert job.returncode != 0
    assert installed.snapshot() == before and installed.version() == ""

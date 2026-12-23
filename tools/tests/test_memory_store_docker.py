"""The store of papaia-memory on a real PostgreSQL (src/infra/memory, docs/adr/0050):
what each service role can and cannot do, tried as the role itself.

Needs Docker; skipped without it. The container has no network and no published port.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
import unicodedata
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import live_names
import pytest

REPO = Path(__file__).resolve().parents[2]
SCHEMA = REPO / "src" / "infra" / "memory" / "papaia_memory" / "schema.sql"
# The database image of the preference store, which the memory store shares.
IMAGE = re.search(
    r"image: (postgres:\S+)",
    (REPO / "src" / "infra" / "me" / "docker-compose.yml").read_text(encoding="utf-8"),
).group(1)
PROJECT = live_names.project("memory-store", "PAPAIA_MEMORY_TEST_PROJECT")
ANNA, BEN = "anna-0001", "ben-0002"


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")


class Refused(Exception):
    """The database refused; `code` is the SQLSTATE."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        match = re.search(r"ERROR:\s+(\w{5}):", text)
        self.code = match.group(1) if match else None


class Database:
    def sql(self, role: str, statement: str, sub: str | None = None) -> list[str]:
        """Runs in one transaction as the role, signed in as it (no SET ROLE to undo)."""
        head = "" if sub is None else f"SET LOCAL memory.sub = '{sub}';"
        result = subprocess.run(
            ["docker", "exec", "-i", PROJECT, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1",
             "-v", "VERBOSITY=verbose", "-U", role, "-d", "memory"],
            input=f"BEGIN;{head}\n{statement};\nCOMMIT;", capture_output=True, text=True,
            timeout=60,
        )
        if result.returncode != 0:
            raise Refused(result.stderr)
        return result.stdout.splitlines()

    def refused(self, role: str, statement: str, code: str, sub: str | None = None) -> None:
        with pytest.raises(Refused) as caught:
            self.sql(role, statement, sub)
        assert caught.value.code == code, caught.value

    def add(self, sub: str, text: str = "Prefers short answers", **values: str) -> str:
        fields = {"sub": f"'{sub}'", "kind": "'fact'", "text": f"'{text}'", "origin": "'manual'",
                  **values}
        return self.sql(
            "memory_person",
            f"INSERT INTO memory.entry ({', '.join(fields)}) VALUES ({', '.join(fields.values())})"
            " RETURNING id",
            sub,
        )[0]


@pytest.fixture(scope="module")
def container() -> Iterator[Database]:
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", PROJECT, "--network", "none",
         "-e", "POSTGRES_DB=memory", "-e", "POSTGRES_USER=memory_owner",
         "-e", "POSTGRES_HOST_AUTH_METHOD=trust", IMAGE],
        check=True, capture_output=True, timeout=600,
    )
    database = Database()
    try:
        for _ in range(120):
            log = subprocess.run(["docker", "logs", PROJECT], capture_output=True, text=True)
            # The image starts PostgreSQL twice; only the second one stays.
            if (log.stdout + log.stderr).count("ready to accept connections") >= 2:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("PostgreSQL did not start")
        database.sql("memory_owner", SCHEMA.read_text(encoding="utf-8"))
        yield database
    finally:
        subprocess.run(["docker", "rm", "-f", PROJECT], capture_output=True)


@pytest.fixture
def db(container) -> Database:
    container.sql("memory_owner",
                  "TRUNCATE memory.entry, memory.person_setting, memory.company_version")
    return container


# ── One person never reaches another ───────────────────────────────────────


def test_a_person_sees_only_her_own_entries(db):
    db.add(ANNA, "Entry of Anna")
    db.add(BEN, "Entry of Ben")
    assert db.sql("memory_person", "SELECT text FROM memory.entry", ANNA) == ["Entry of Anna"]
    assert db.sql("memory_person", f"SELECT text FROM memory.entry WHERE sub = '{BEN}'", ANNA) == []


@pytest.mark.parametrize("sub", [None, "", " ", "%", "ANNA-0001", "anna-0001 "])
def test_without_the_exact_person_no_row_is_visible(db, sub):
    db.add(ANNA)
    db.sql("memory_person", f"INSERT INTO memory.person_setting (sub) VALUES ('{ANNA}')", ANNA)
    for table in ("entry", "person_setting"):
        assert db.sql("memory_person", f"SELECT count(*) FROM memory.{table}", sub) == ["0"]


def test_the_person_does_not_outlive_the_transaction(db):
    db.add(ANNA)
    rows = db.sql(
        "memory_person",
        "SELECT count(*) FROM memory.entry; COMMIT; BEGIN; SELECT count(*) FROM memory.entry",
        ANNA,
    )
    assert rows == ["1", "0"]


def test_nobody_writes_into_the_memory_of_another(db):
    foreign = db.add(BEN, "Entry of Ben")
    db.refused(
        "memory_person",
        "INSERT INTO memory.entry (sub, kind, text, origin) "
        f"VALUES ('{BEN}', 'fact', 'planted', 'manual')", "42501", ANNA,
    )
    db.refused("memory_person", f"INSERT INTO memory.person_setting (sub) VALUES ('{BEN}')",
               "42501", ANNA)
    for statement in (
        f"UPDATE memory.entry SET text = 'changed' WHERE id = '{foreign}' RETURNING id",
        f"DELETE FROM memory.entry WHERE id = '{foreign}' RETURNING id",
    ):
        assert db.sql("memory_person", statement, ANNA) == []
    assert db.sql("memory_person", "SELECT text FROM memory.entry", BEN) == ["Entry of Ben"]


def test_a_reference_does_not_tell_whether_a_foreign_entry_exists(db):
    foreign = db.add(BEN)
    unknown = "00000000-0000-4000-8000-000000000000"
    messages = []
    for target in (foreign, unknown):
        with pytest.raises(Refused) as caught:
            db.add(ANNA, origin="'learned'", state="'proposed'", replaces=f"'{target}'")
        assert caught.value.code == "23503"
        messages.append(str(caught.value).replace(target, "ID"))
    assert messages[0] == messages[1]


@pytest.mark.parametrize("change", ["sub = 'ben-0002'", "origin = 'manual'", "version = 1",
                                    "created_at = now()", "source_ref = 'x'"])
def test_person_origin_and_times_never_change(db, change):
    db.add(ANNA)
    db.refused("memory_person", f"UPDATE memory.entry SET {change}", "42501", ANNA)


# ── No role sees the entries of several persons ────────────────────────────


@pytest.mark.parametrize("role", ["memory_company", "memory_lifecycle"])
@pytest.mark.parametrize("table", ["entry", "person_setting"])
def test_the_other_roles_have_no_way_to_personal_tables(db, role, table):
    db.add(ANNA)
    for statement in (f"SELECT * FROM memory.{table}", f"DELETE FROM memory.{table}",
                      f"UPDATE memory.{table} SET changed_at = now()",
                      f"COPY memory.{table} TO STDOUT"):
        db.refused(role, statement, "42501", ANNA)


@pytest.mark.parametrize("role", ["memory_person", "memory_company", "memory_lifecycle"])
def test_no_role_can_lift_its_limits(db, role):
    for statement in (
        "ALTER TABLE memory.entry DISABLE ROW LEVEL SECURITY",
        "DROP POLICY own_entries ON memory.entry",
        "TRUNCATE memory.entry",
        "SET ROLE memory_owner",
        f"ALTER ROLE {role} BYPASSRLS",
        "CREATE TABLE memory.copy (x text)",
        "CREATE TABLE public.copy (x text)",
        "CREATE TEMP TABLE copy (x text)",
        "COPY (SELECT 1) TO PROGRAM 'true'",
        "SELECT pg_read_file('/etc/passwd')",
    ):
        db.refused(role, statement, "42501")
    flags = db.sql("memory_owner", "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                   f"rolreplication FROM pg_roles WHERE rolname = '{role}'")
    assert flags == ["f|f|f|f|f"]
    db.refused(role, "SET LOCAL row_security = off; SELECT * FROM memory.entry", "42501")


def test_export_and_erasure_belong_to_the_lifecycle_role_alone(db):
    for role in ("memory_person", "memory_company"):
        db.refused(role, f"SELECT memory.person_export('{ANNA}')", "42501", ANNA)
        db.refused(role, f"SELECT memory.person_erase('{ANNA}')", "42501", ANNA)


def test_erasure_removes_everything_of_one_person_and_nothing_else(db):
    old = db.add(ANNA, "Works in purchasing")
    new = db.add(ANNA, "Works in sales")
    db.sql("memory_person", f"UPDATE memory.entry SET state = 'replaced', replaced_by = '{new}' "
           f"WHERE id = '{old}'", ANNA)
    db.sql("memory_person", f"INSERT INTO memory.person_setting (sub) VALUES ('{ANNA}')", ANNA)
    db.add(BEN, "Entry of Ben")
    export = json.loads(db.sql("memory_lifecycle", f"SELECT memory.person_export('{ANNA}')")[0])
    assert [e["text"] for e in export["entries"]] == ["Works in purchasing", "Works in sales"]
    assert export["settings"]["learning"] == "ask" and ANNA not in json.dumps(export)
    assert db.sql("memory_lifecycle", f"SELECT memory.person_erase('{ANNA}')") == ["2"]
    left = db.sql("memory_owner", "SELECT text FROM memory.entry; "
                  "SELECT sub FROM memory.person_setting")
    assert left == ["Entry of Ben"]


# ── Content ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("bad", [
    "''", "' x'", "'x '", "repeat('x', 501)", r"E'a\nb'", r"E'a\rb'", r"E'a\tb'",
    "U&'a\\200Bb'", "U&'a\\202Eb'", "U&'a\\2066b'", "U&'a\\2028b'", "U&'a\\FEFFb'",
    "U&'a\\+0E0041b'", "U&'a\\00ADb'",
])
def test_hidden_or_malformed_text_is_refused(db, bad):
    db.refused("memory_person", "INSERT INTO memory.entry (sub, kind, text, origin) "
               f"VALUES ('{ANNA}', 'fact', {bad}, 'manual')", "23514", ANNA)


def test_the_schema_file_holds_no_hidden_character_itself():
    text = SCHEMA.read_text(encoding="utf-8")
    assert [c for c in text if c != "\n" and unicodedata.category(c)[0] in "CZ" and c != " "] == []


@pytest.mark.parametrize("good", [
    "Möchte „knappe“ Antworten – per Du", "日本語で", "Łódź \U0001f469\u200d\U0001f4bb",
    "a [b] <c>",
])
def test_ordinary_text_of_any_language_is_kept(db, good):
    db.add(ANNA, good)
    assert db.sql("memory_person", "SELECT text FROM memory.entry", ANNA) == [good]


def test_a_learned_entry_needs_a_confirmation_or_an_end(db):
    with pytest.raises(Refused):
        db.add(ANNA, origin="'learned'")
    db.add(ANNA, origin="'learned'", valid_until="now() + interval '30 days'")
    proposal = db.add(ANNA, "Works in sales", origin="'learned'", state="'proposed'")
    db.refused("memory_person", f"UPDATE memory.entry SET state = 'active' WHERE id = '{proposal}'",
               "23514", ANNA)
    db.sql("memory_person", "UPDATE memory.entry SET state = 'active', confirmed = true "
           f"WHERE id = '{proposal}'", ANNA)


def test_the_limit_holds_under_parallel_writes(db):
    db.sql("memory_person", "INSERT INTO memory.entry (sub, kind, text, origin) "
           f"SELECT '{ANNA}', 'fact', 'Entry ' || i, 'manual' FROM generate_series(1, 95) i", ANNA)

    def write(i: int) -> str | None:
        try:
            db.add(ANNA, f"Late {i}")
        except Refused as error:
            return error.code
        return None

    with ThreadPoolExecutor(12) as pool:
        codes = list(pool.map(write, range(24)))
    assert codes.count(None) == 5 and set(codes) == {None, "PM001"}
    db.add(BEN)  # the limit is one person's own


def test_the_characters_are_limited_too(db):
    db.sql("memory_person", "INSERT INTO memory.entry (sub, kind, text, origin) SELECT "
           f"'{ANNA}', 'fact', repeat('x', 500), 'manual' FROM generate_series(1, 12)", ANNA)
    db.refused("memory_person", "INSERT INTO memory.entry (sub, kind, text, origin) "
               f"VALUES ('{ANNA}', 'fact', 'y', 'manual')", "PM001", ANNA)


# ── Company ────────────────────────────────────────────────────────────────

COMPANY = "11111111-1111-4111-8111-111111111111"


def _company(version: int, text: str, extra: str = "", values: str = "") -> str:
    return ("INSERT INTO memory.company_version (entry_id, version, kind, text, author"
            f"{extra}) VALUES ('{COMPANY}', {version}, 'rule', '{text}', 'carla'{values})")


def test_company_entries_are_versions_that_nobody_changes(db):
    db.sql("memory_company", _company(1, "Quotes are gross"))
    db.sql("memory_company", _company(2, "Quotes are net"))
    # Two editors of the same version: the second one is told.
    db.refused("memory_company", _company(2, "Quotes are free"), "PM003")
    assert db.sql("memory_person", "SELECT text FROM memory.company_entry", ANNA) == [
        "Quotes are net"]
    for statement in ("UPDATE memory.company_version SET text = 'x'",
                      "DELETE FROM memory.company_version"):
        db.refused("memory_company", statement, "42501")


def test_a_person_reads_company_entries_but_neither_writes_nor_sees_the_author(db):
    db.sql("memory_company", _company(1, "Quotes are net"))
    db.refused("memory_person", _company(2, "Quotes are free"), "42501", ANNA)
    db.refused("memory_person", "SELECT * FROM memory.company_version", "42501", ANNA)
    db.refused("memory_person", "SELECT author FROM memory.company_entry", "42703", ANNA)
    db.refused("memory_person", "INSERT INTO memory.company_entry (text) VALUES ('x')", "55000",
               ANNA)


@pytest.mark.parametrize("data_class", ["personal", "employee", "special", "professional_secret"])
def test_company_entries_never_carry_a_class_of_persons(db, data_class):
    db.refused("memory_company", _company(1, "X", ", data_class", f", '{data_class}'"), "23514")

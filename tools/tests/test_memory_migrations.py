"""The versions of the memory database (src/infra/memory/papaia_memory/migrations.py) and the
files its image gets. test_memory_upgrade_docker.py runs them on a database."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

from lib import own_images

REPO = Path(__file__).resolve().parents[2]
SERVICE = REPO / "src" / "infra" / "memory"
PACKAGE = SERVICE / "papaia_memory"
sys.path.insert(0, str(SERVICE))

from papaia_memory import migrations  # noqa: E402

# schema.sql as 1.16.0 shipped it.
BASELINE = "ce81d73275a2f5937cffc2606be6e54ad378832cc98294b8108650610fc2af7b"


class Database:
    """Stands for a connection: keeps the statements and answers the question for the version."""

    def __init__(self, exists: bool, comment: str | None = None) -> None:
        self.answer, self.statements = (exists, comment), []
        self.parameters = []

    def execute(self, statement, parameters=None):
        self.statements.append(statement)
        self.parameters += parameters or ()
        return self

    def fetchone(self):
        return self.answer


def _folder(tmp_path: Path, *names: str) -> Path:
    (tmp_path / "schema.sql").write_text("-- baseline\n")
    for name in names:
        (tmp_path / name).write_text(f"-- {name}\n")
    return tmp_path


def _ran(database: Database) -> list[str]:
    """The files run on the database, by their first line."""
    return [s.decode().strip() for s in database.statements if isinstance(s, bytes)]


def _written(database: Database) -> str:
    """The version the database was told to name in its comment."""
    assert database.statements[-1] == migrations._NAME_VERSION
    [version] = database.parameters
    return version


def test_schema_sql_is_the_one_of_1_16_0_and_a_change_is_a_migration():
    content = (PACKAGE / "schema.sql").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(content).hexdigest() == BASELINE, (
        "schema.sql is not run on an existing database: put the change into a new "
        "migration_NNNN_<name>.sql beside it (papaia_memory/migrations.py)")


def test_the_migrations_in_the_repository_are_in_order():
    assert migrations.steps() == sorted(PACKAGE.glob("migration_*.sql"))


def test_the_image_gets_every_file_of_the_package():
    """A migration that is missing in the image would be skipped without a word."""
    image = next(i for i in own_images.load(REPO) if i.name.endswith("/papaia-memory"))
    dockerfile = (SERVICE / "Dockerfile").read_text(encoding="utf-8")
    copied = next(line for line in dockerfile.splitlines()
                  if line.startswith("COPY ") and "papaia_memory/__main__.py" in line).split()
    for path in sorted(PACKAGE.iterdir()):
        if path.suffix in (".py", ".sql"):
            relative = path.relative_to(REPO).as_posix()
            assert relative in image.inputs, f"{relative}: not in compat/own-images.yaml"
            assert relative in copied, f"{relative}: not copied by the Dockerfile"


@pytest.mark.parametrize("names", [
    ["migration_0003_later.sql"],
    ["migration_0002_one.sql", "migration_0004_three.sql"],
    ["migration_0002_one.sql", "migration_0002_other.sql"],
    ["migration_2_short.sql"],
    ["migration_0002_Capital.sql"],
])
def test_a_misnamed_file_or_a_gap_is_refused(tmp_path, names):
    with pytest.raises(migrations.SchemaError):
        migrations.steps(_folder(tmp_path, *names))


@pytest.mark.parametrize(("exists", "comment", "version"), [
    (False, None, None),
    (True, None, 1),
    (True, "papaia-memory schema 1", 1),
    (True, "papaia-memory schema 2", 2),
])
def test_the_version_of_a_database(tmp_path, exists, comment, version):
    folder = _folder(tmp_path, "migration_0002_one.sql")
    assert migrations.check(Database(exists, comment), folder) == version


@pytest.mark.parametrize("comment", ["papaia-memory schema 3", "papaia-memory schema 9999",
                                     "something else", "", "papaia-memory schema 0"])
def test_a_newer_or_unreadable_version_is_refused(tmp_path, comment):
    folder = _folder(tmp_path, "migration_0002_one.sql")
    database = Database(True, comment)
    with pytest.raises(migrations.SchemaError):
        migrations.upgrade(database, folder)
    assert _ran(database) == [] and not any("COMMENT" in str(s) for s in database.statements)


@pytest.mark.parametrize(("exists", "comment", "ran", "said"), [
    (False, None, ["-- baseline", "-- migration_0002_one.sql", "-- migration_0003_two.sql"],
     ["store created", "schema version 2", "schema version 3"]),
    (True, None, ["-- migration_0002_one.sql", "-- migration_0003_two.sql"],
     ["schema version 2", "schema version 3"]),
    (True, "papaia-memory schema 2", ["-- migration_0003_two.sql"], ["schema version 3"]),
    (True, "papaia-memory schema 3", [], []),
])
def test_a_database_gets_what_it_lacks_in_order(tmp_path, exists, comment, ran, said):
    folder = _folder(tmp_path, "migration_0003_two.sql", "migration_0002_one.sql")
    database = Database(exists, comment)
    assert migrations.upgrade(database, folder) == said
    assert _ran(database) == ran
    assert _written(database) == "3"

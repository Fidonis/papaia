"""`papaia-ctl person erase` through to the store of papaia-memory: the compose file, the
journal mounts `render` writes, a real PostgreSQL and the one-shot service as `_person_run`
(lib/sh/lifecycle.sh) starts it; then the state of before comes back and starts again.

Needs Docker; skipped without it."""

from __future__ import annotations

import json
import os
import subprocess

import live_names
import pytest
import yaml
from papaia_kit.erasure import read_journal

from lib import memory_profile, person, render_core
from tests.test_audit_read import signer as signer  # noqa: F401 - the shared fixture
from tests.test_memory_service_docker import _docker_available
from tests.test_person import (
    ANNA,
    CORE_PROFILES,
    REPO,
    Modules,
    _erase,
    _rows,
    make_desk,
    make_install,
)

pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")
PROJECT = live_names.project("memory-person", "PAPAIA_MEMORY_PERSON_TEST_PROJECT")


def test_an_erased_person_stays_erased_after_a_restore(tmp_path, signer):  # noqa: F811
    install = make_install(tmp_path, f"{CORE_PROFILES},memory")
    config = install["config"]
    with open(config / ".env", "a", encoding="utf-8") as env:
        env.write(f"UID={os.getuid()}\nGID={os.getgid()}\nPAPAIA_CONFIG_DIR={config}\n")
    memory_profile.ensure_files(config, {"memory"})
    render_core.render_memory_journal(config)
    image = f"{PROJECT}:test"
    subnet = live_names.subnet("PAPAIA_MEMORY_PERSON_TEST_SUBNET")
    own = tmp_path / "test.yml"
    own.write_text(yaml.safe_dump({
        "services": {name: {"image": image} for name in ("papaia-memory", "papaia-memory-schema")},
        "networks": {"papaia-net": {}, "papaia-audit-ingest-net": {}, "papaia-memory-db-net": {
            "ipam": {"config": [{"subnet": str(subnet)}]}}}}))
    compose = ["docker", "compose", "-p", PROJECT, "--env-file", str(config / ".env"),
               "--profile", "memory", "-f", str(REPO / "src/infra/memory/docker-compose.yml"),
               "-f", str(config / render_core.MEMORY_JOURNAL_OVERRIDE), "-f", str(own)]

    def run(*args: str, stdin: str | None = None) -> str:
        done = subprocess.run([*compose, *args], capture_output=True, text=True, timeout=300,
                              **({"stdin": subprocess.DEVNULL} if stdin is None
                                 else {"input": stdin}))
        assert done.returncode == 0, done.stderr[-3000:]
        return done.stdout

    def sql(statement: str) -> list[str]:
        return run("exec", "-T", "papaia-memory-db", "psql", "-XqAt", "-v", "ON_ERROR_STOP=1",
                   "-U", "memory_owner", "-d", "memory", stdin=statement).splitlines()

    class Runner(Modules):
        def __call__(self, step: person.Step) -> person.Outcome:
            if step.addon != "core:memory":
                return super().__call__(step)
            line = person.step_line(step).split("\t")
            assert line[0] == "core:memory"
            done = subprocess.run([*compose, "run", "--rm", "-T", "--no-deps", *line[1:]],
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
            return person.Outcome(done.returncode, done.stdout)

    try:
        subprocess.run(["docker", "build", "-q", "-t", image, "-f",
                        str(REPO / "src/infra/memory/Dockerfile"), str(REPO)], check=True,
                       capture_output=True, timeout=600)
        run("up", "-d", "--wait", "papaia-memory-db")
        run("run", "--rm", "-T", "papaia-memory-schema")
        sql("INSERT INTO memory.entry (sub, kind, text, origin) VALUES "
            f"('{ANNA}', 'fact', 'Von Anna', 'manual'), ('ben', 'fact', 'Von Ben', 'manual')")
        run("exec", "-T", "papaia-memory-db", "pg_dump", "-U", "memory_owner", "-d", "memory",
            "-Fc", "-f", "/tmp/point")

        report = _erase(install, make_desk(install, signer), Runner(install))
        assert report.modules["papaia-memory"] == "done"
        [proof] = [p for p in report.proof if p["module"] == "papaia-memory"]
        assert (proof["deleted"], proof["journal"]) == (1, "at_target")
        assert not [n for n in report.notes if "core:memory" in n]
        assert "not journaled" not in [line for line in person.render(report).splitlines()
                                       if "papaia-memory" in line][0]
        [entry] = read_journal("papaia-memory", [install["backup"] / "erasure-journal"])
        assert (entry.kind, entry.object_ref) == ("erase_subject", "person")
        row = next(r for r in _rows(config) if r["catalog_id"] == "memory.me")
        assert row["detail"] == {"count": 1, "kind": "erase_subject", "seq": 1}
        assert sql("SELECT text FROM memory.entry") == ["Von Ben"]

        run("exec", "-T", "papaia-memory-db", "pg_restore", "-U", "memory_owner", "-d", "memory",
            "--clean", "--if-exists", "--exit-on-error", "/tmp/point")
        assert sql("SELECT text FROM memory.entry ORDER BY text") == ["Von Anna", "Von Ben"]
        run("run", "--rm", "-T", "papaia-memory-schema")  # every start runs it first
        assert sql("SELECT text FROM memory.entry") == ["Von Ben"]
        assert ANNA not in json.dumps(sql("SELECT row FROM memory.audit_outbox"))
    finally:
        subprocess.run([*compose, "down", "-v", "--remove-orphans"], capture_output=True)
        subprocess.run(["docker", "rmi", "-f", image], capture_output=True)

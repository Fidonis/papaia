"""Isolation of the modules' erasure journals at the backup target (PLT-66, RE-06, BE-16).

Each add-on writes `$PAPAIA_BACKUP_DIR/erasure-journal/<module>.jsonl` and nothing else
there: the core creates that one file, and a generated override mounts it read-write into
the add-on's writer services under an empty folder of their own. The add-on's compose file
may not mount the backup target or anything in it, and `doctor erasure_journal` reports a
shared mount, a file another module could write and a line planted in another journal.
"""

from __future__ import annotations

import errno
import json
import os
import stat
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from papaia_kit.erasure import (
    EPOCH_FILE,
    ErasureJournal,
    ErasureKey,
    JournalCorruptError,
    Kind,
    read_journal,
)
from stack_helpers import FakeDocker, build_stack, healthy_addon, healthy_core, ps_line
from test_doctor import probes

from lib import compat, doctor, erasure_journal, gen_override, startgate
from lib.status import CommandResult

REPO = Path(__file__).resolve().parents[2]
CONTAINER_DIR = "/var/lib/papaia-backup/erasure-journal"
KEY = ErasureKey(b"k" * 32)
NOW = datetime(2026, 11, 24, 9, 0, tzinfo=UTC)


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _addon(root: Path, name: str, compose: dict | None = None) -> Path:
    """An add-on with a replay action, a personal-area entry and a database."""
    path = root / "addons" / name
    _write(
        path / "papaia-app.yaml",
        {
            "name": name,
            "actions": {
                "erasure-replay": {"service": f"{name}-replay"},
                "person-erase": {"service": f"{name}-api", "args": ["person-erase"]},
            },
            "exposes": [
                {"id": f"{name}.me", "kind": "me",
                 "address": {"service": f"{name}-api", "port": 8000, "path": "/api/me"}},
            ],
        },
    )
    _write(
        path / "docker-compose.yml",
        compose or {
            "services": {
                f"{name}-api": {"image": "x"},
                f"{name}-replay": {"image": "x"},
                f"{name}-db": {"image": "x"},
            }
        },
    )
    return path


@pytest.fixture
def setup(tmp_path: Path) -> dict[str, Path]:
    """A config dir with the lifecycle profile, a backup target whose journal folder was
    set up, and two active add-ons `alpha` and `beta`."""
    backup = tmp_path / "backup"
    folder = backup / "erasure-journal"
    folder.mkdir(parents=True, mode=0o700)
    (folder / EPOCH_FILE).write_text(
        '{"format":"papaia.erasure-epoch/1","generation":1,"seq":{}}\n', "utf-8"
    )
    os.chmod(folder / EPOCH_FILE, 0o640)
    config = tmp_path / "papaia-config"
    (config / "overrides" / "addons").mkdir(parents=True)
    (config / ".env").write_text(
        f"COMPOSE_PROFILES=keycloak,lifecycle\nPAPAIA_BACKUP_DIR={backup}\n", "utf-8"
    )
    alpha, beta = _addon(tmp_path, "alpha"), _addon(tmp_path, "beta")
    _write(
        config / "deployment.yaml",
        {"addons": [{"name": "alpha", "path": str(alpha), "active": True},
                    {"name": "beta", "path": str(beta), "active": True}]},
    )
    return {"config": config, "repo": tmp_path / "repo", "folder": folder,
            "alpha": alpha, "beta": beta, "tmp": tmp_path}


def _override(config: Path, name: str) -> Path:
    return config / "overrides" / "addons" / f"docker-compose.{name}-erasure-journal.override.yml"


def _binds(service: dict) -> list[dict]:
    return [v for v in service.get("volumes") or [] if isinstance(v, dict)]


# ── the mount: own file only ─────────────────────────────────────────────────


def test_each_module_gets_its_own_journal_file_and_nothing_else(setup):
    erasure_journal.generate_overrides(setup["config"], setup["repo"])

    override = yaml.safe_load(_override(setup["config"], "alpha").read_text("utf-8"))
    services = override["services"]
    # The writer services: the replay action, the erase action and the personal area.
    assert sorted(services) == ["alpha-api", "alpha-replay"]
    for body in services.values():
        assert body["tmpfs"] == [f"{CONTAINER_DIR}:size=1m,mode=1777"]
        assert _binds(body) == [{
            "type": "bind",
            "source": str(setup["folder"] / "alpha.jsonl"),
            "target": f"{CONTAINER_DIR}/alpha.jsonl",
            "read_only": False,
            "bind": {"create_host_path": False},
        }]
    text = _override(setup["config"], "alpha").read_text("utf-8")
    assert "beta" not in text and EPOCH_FILE not in text
    assert str(setup["folder"]) + "\n" not in text  # never the folder itself


def test_the_core_creates_the_file_private_and_compose_never_does(setup):
    erasure_journal.generate_overrides(setup["config"], setup["repo"])

    for name in ("alpha", "beta"):
        st = os.lstat(setup["folder"] / f"{name}.jsonl")
        assert stat.S_ISREG(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o600
        assert st.st_size == 0
    # A second run keeps what the module wrote.
    (setup["folder"] / "alpha.jsonl").write_text("x\n", "utf-8")
    erasure_journal.generate_overrides(setup["config"], setup["repo"])
    assert (setup["folder"] / "alpha.jsonl").read_text("utf-8") == "x\n"


def test_no_override_without_the_lifecycle_profile_and_none_for_an_inactive_addon(setup):
    erasure_journal.generate_overrides(setup["config"], setup["repo"])
    deployed = yaml.safe_load((setup["config"] / "deployment.yaml").read_text("utf-8"))
    deployed["addons"][1]["active"] = False
    _write(setup["config"] / "deployment.yaml", deployed)
    erasure_journal.generate_overrides(setup["config"], setup["repo"])
    assert _override(setup["config"], "alpha").is_file()
    assert not _override(setup["config"], "beta").exists()

    (setup["config"] / ".env").write_text("COMPOSE_PROFILES=keycloak\n", "utf-8")
    erasure_journal.generate_overrides(setup["config"], setup["repo"])
    assert not _override(setup["config"], "alpha").exists()


def test_a_missing_folder_is_not_created_and_the_mount_stays_fail_closed(setup):
    for path in setup["folder"].iterdir():
        path.unlink()
    setup["folder"].rmdir()

    erasure_journal.generate_overrides(setup["config"], setup["repo"])

    assert not setup["folder"].exists()
    # The mount is still there: Compose refuses to start the service without its file.
    override = yaml.safe_load(_override(setup["config"], "alpha").read_text("utf-8"))
    assert _binds(override["services"]["alpha-api"])[0]["bind"] == {"create_host_path": False}


def test_a_planted_link_in_place_of_a_journal_stops_the_render(setup):
    outside = setup["tmp"] / "elsewhere.jsonl"
    outside.write_text("", "utf-8")
    (setup["folder"] / "beta.jsonl").symlink_to(outside)

    with pytest.raises(erasure_journal.ErasureJournalError, match="beta.jsonl"):
        erasure_journal.generate_overrides(setup["config"], setup["repo"])


def test_a_journal_another_account_could_write_stops_the_render(setup):
    (setup["folder"] / "alpha.jsonl").write_text("", "utf-8")
    os.chmod(setup["folder"] / "alpha.jsonl", 0o666)

    with pytest.raises(erasure_journal.ErasureJournalError, match="alpha.jsonl"):
        erasure_journal.generate_overrides(setup["config"], setup["repo"])


def _epoch(setup, seq: dict) -> None:
    (setup["folder"] / EPOCH_FILE).write_text(json.dumps(
        {"format": "papaia.erasure-epoch/1", "generation": 3, "seq": seq}) + "\n", "utf-8")


def test_a_journal_the_epoch_records_entries_of_is_never_created_again(setup):
    """A restore without alpha's journal: the epoch at the target still counts its
    entries. An empty journal would let `erasure-replay` end with nothing to do and the
    erased persons come back, so it is not created; the render goes on for the rest."""
    _epoch(setup, {"identity": 4, "alpha": 2})

    erasure_journal.generate_overrides(setup["config"], setup["repo"])

    assert not (setup["folder"] / "alpha.jsonl").exists()
    # beta's journal is made as always; alpha's mount stays, without a file Compose
    # refuses to start the service.
    assert (setup["folder"] / "beta.jsonl").read_text("utf-8") == ""
    override = yaml.safe_load(_override(setup["config"], "alpha").read_text("utf-8"))
    assert _binds(override["services"]["alpha-api"])[0]["bind"] == {"create_host_path": False}
    problem = erasure_journal.addon_journal_problem(setup["config"], setup["repo"], "alpha")
    assert problem is not None and problem.startswith("journal_missing")
    assert "alpha.jsonl" in problem and "2 entries" in problem and "accept-loss" in problem
    assert erasure_journal.addon_journal_problem(setup["config"], setup["repo"], "beta") is None


def test_a_lost_journal_keeps_only_its_addon_down(setup, monkeypatch, capsys):
    """The render of the whole platform goes on (Keycloak and the core start); `addon
    start`, which `start` runs for every add-on before its `up`, refuses that add-on."""
    import argparse

    from lib import cli_addon, model_gateway

    _epoch(setup, {"beta": 1})
    gen_override.generate_addon_join_overrides(setup["config"], setup["repo"])
    assert (setup["folder"] / "alpha.jsonl").exists()
    assert not (setup["folder"] / "beta.jsonl").exists()

    monkeypatch.setattr(cli_addon, "_compat_gate_addon", lambda *a, **k: False)
    monkeypatch.setattr(model_gateway, "module_need_classes", lambda manifest: None)
    args = argparse.Namespace(config_dir=str(setup["config"]), repo_root=str(setup["repo"]),
                              name="beta", force=False, no_keycloak=True)
    assert cli_addon.cmd_addon_start(args) == 2
    assert "journal_missing" in capsys.readouterr().err
    assert not (setup["folder"] / "beta.jsonl").exists()


def test_a_journal_without_recorded_entries_is_created_empty(setup):
    # Entries of another module only, or none: nothing was lost, an empty journal is right.
    _epoch(setup, {"identity": 7, "gamma": 2})

    erasure_journal.generate_overrides(setup["config"], setup["repo"])

    assert (setup["folder"] / "alpha.jsonl").read_text("utf-8") == ""
    assert (setup["folder"] / "beta.jsonl").read_text("utf-8") == ""


def test_an_epoch_that_cannot_be_read_creates_no_journal(setup):
    (setup["folder"] / EPOCH_FILE).write_text("not json\n", "utf-8")

    erasure_journal.generate_overrides(setup["config"], setup["repo"])

    assert not (setup["folder"] / "alpha.jsonl").exists()
    problem = erasure_journal.addon_journal_problem(setup["config"], setup["repo"], "alpha")
    assert problem is not None and "cannot be read" in problem


def test_an_existing_journal_needs_no_epoch_to_be_handed_over(setup):
    for name in ("alpha", "beta"):
        (setup["folder"] / f"{name}.jsonl").write_text("", "utf-8")
        os.chmod(setup["folder"] / f"{name}.jsonl", 0o600)
    (setup["folder"] / EPOCH_FILE).write_text("not json\n", "utf-8")

    erasure_journal.generate_overrides(setup["config"], setup["repo"])

    assert _override(setup["config"], "alpha").is_file()
    assert erasure_journal.addon_journal_problem(setup["config"], setup["repo"], "alpha") is None


# ── accepting a loss ─────────────────────────────────────────────────────────


class _Docker:
    """`docker ps` for accept-loss: the running containers of papaia-lifecycle and of
    the add-on."""

    def __init__(self, running: dict[str, list[str]] | None = None, reachable=True):
        self.running = running or {}
        self.reachable = reachable

    def __call__(self, argv, timeout=None):
        if not self.reachable:
            return CommandResult(1, "", "Cannot connect to the Docker daemon")
        # papaia-lifecycle is asked by its service in the core project; the add-on by its
        # own project.
        lifecycle = any(a.endswith("compose.service=papaia-lifecycle") for a in argv)
        key = "lifecycle" if lifecycle else "addon"
        return CommandResult(0, "".join(f"{c}\n" for c in self.running.get(key, [])))


def _accept(setup, monkeypatch, *flags: str, docker: _Docker | None = None) -> int:
    from lib import cli

    monkeypatch.setattr(cli.status, "run_command", docker or _Docker())
    return cli.main(["--repo-root", str(setup["repo"]), "--config-dir", str(setup["config"]),
                     "erasure-journal-accept-loss", *flags])


def _outbox(setup) -> list[dict]:
    path = setup["config"] / "audit" / "outbox" / "papaia-ctl.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line]


def test_accepting_a_loss_records_it_first_and_creates_the_empty_journal(
    setup, monkeypatch, capsys
):
    _epoch(setup, {"identity": 4, "alpha": 2, "beta": 5})
    before = (setup["folder"] / EPOCH_FILE).read_bytes()

    assert _accept(setup, monkeypatch, "--module=alpha", "--confirm") == 0

    # The epoch is papaia-lifecycle's: not touched.
    assert (setup["folder"] / EPOCH_FILE).read_bytes() == before
    journal = setup["folder"] / "alpha.jsonl"
    assert journal.read_text("utf-8") == ""
    assert stat.S_IMODE(os.stat(journal).st_mode) == 0o600
    assert os.stat(journal).st_uid == os.stat(setup["config"]).st_uid
    assert erasure_journal.addon_journal_problem(setup["config"], setup["repo"], "alpha") is None
    assert [(r["operation"], r["object_ref"], r["detail"]) for r in _outbox(setup)] == [
        ("erasure_journal.accept_loss", {"type": "erasure_journal", "id": "alpha"},
         {"count": 2}),
    ]
    out = capsys.readouterr().out
    assert out.index("WARNING: 2 erasure entries of 'alpha' are lost") < out.index("recorded")
    assert "may reappear in alpha and will not be erased again; re-run those erasures" in out
    assert "re-run the erasures" in out


_REQ_A = "0b5e9c1a-7d2f-4e3b-9a1c-2d3e4f5a6b7c"
_REQ_B = "1c6f0d2b-8e30-4f4c-8b2d-3e4f5a6b7c8d"


def _core_line(kind: str, request: str, at: str, seq: int) -> str:
    return json.dumps({"id": f"00000000-0000-4000-8000-{seq:012d}", "module": "core-chat",
                       "seq": seq, "kind": kind, "object_ref": f"person_request:{request}",
                       "subject_ref": "a" * 64, "at": at, "reason": "person_erase"}) + "\n"


def test_accept_loss_names_the_person_erasures_the_core_journaled_before_it_acts(
    setup, monkeypatch, capsys
):
    """The lost module journal named persons by HMAC only; the core journals name every
    person erasure by its request, which `person status` resolves to the person."""
    _epoch(setup, {"alpha": 2})
    (setup["folder"] / "core-chat.jsonl").write_text(
        _core_line("erase_subject", _REQ_B, "2026-12-03T10:00:00.000Z", 1)
        + _core_line("erase", _REQ_A, "2026-12-01T10:00:00.000Z", 2)
        + _core_line("erase_subject", _REQ_A, "2026-12-02T10:00:00.000Z", 3)
        + "{not json\n", "utf-8")
    (setup["folder"] / "model-gateway.jsonl").write_text(
        _core_line("erase_subject", _REQ_B, "2026-12-03T10:00:01.000Z", 1), "utf-8")

    assert _accept(setup, monkeypatch, "--module=alpha") == 2

    captured = capsys.readouterr()
    assert "needs --confirm" in captured.err
    lines = captured.out.splitlines()
    assert lines[0].startswith("WARNING: 2 erasure entries")
    assert [ln.split() for ln in lines if ln.startswith("  ")] == [
        ["2026-12-02", _REQ_A], ["2026-12-03", _REQ_B]]
    assert not (setup["folder"] / "alpha.jsonl").exists() and _outbox(setup) == []


def test_accept_loss_says_where_to_look_when_the_core_journals_name_no_erasure(
    setup, monkeypatch, capsys
):
    _epoch(setup, {"alpha": 1})
    os.symlink("/etc/hostname", setup["folder"] / "model-gateway.jsonl")
    assert _accept(setup, monkeypatch, "--module=alpha") == 2
    out = capsys.readouterr().out
    assert "1 erasure entry of 'alpha' is lost" in out
    assert "audit trail (operation person.erase)" in out
    assert "Not read: the core journal(s) model-gateway" in out


@pytest.mark.parametrize(("flags", "docker", "says"), [
    (("--module=alpha",), None, "--confirm"),
    (("--module=beta", "--confirm"), None, "exists"),
    (("--module=gamma", "--confirm"), None, "no entries"),
    (("--module=alpha", "--confirm"), _Docker({"lifecycle": ["lc1"]}), "papaia-lifecycle"),
    (("--module=alpha", "--confirm"), _Docker({"addon": ["a1"]}), "addon stop alpha"),
    (("--module=alpha", "--confirm"), _Docker(reachable=False), "Docker cannot be asked"),
])  # fmt: skip
def test_accept_loss_refuses_and_changes_nothing(setup, monkeypatch, capsys, flags, docker,
                                                 says):  # fmt: skip
    _epoch(setup, {"alpha": 2})
    (setup["folder"] / "beta.jsonl").write_text("", "utf-8")
    os.chmod(setup["folder"] / "beta.jsonl", 0o600)
    before = (setup["folder"] / EPOCH_FILE).read_bytes()

    assert _accept(setup, monkeypatch, *flags, docker=docker) == 2

    assert says in capsys.readouterr().err
    assert (setup["folder"] / EPOCH_FILE).read_bytes() == before
    assert not (setup["folder"] / "alpha.jsonl").exists()
    assert not (setup["folder"] / "gamma.jsonl").exists()
    assert _outbox(setup) == []


def test_accept_loss_asks_the_core_project_for_the_memory(setup, monkeypatch, capsys):
    """papaia-memory has a journal of its own and is no add-on: its two services of the core
    project are asked."""
    _epoch(setup, {"papaia-memory": 2})
    asked: list[list[str]] = []

    def run(argv, timeout=None):
        asked.append(argv)
        running = any(a.endswith("compose.service=papaia-memory") for a in argv)
        return CommandResult(0, "abc\n" if running else "", "")

    assert _accept(setup, monkeypatch, "--module=papaia-memory", "--confirm", docker=run) == 2

    assert "'papaia-ctl stop --profiles=memory'" in capsys.readouterr().err
    services = {a.split("=")[-1] for argv in asked for a in argv
                if a.startswith("label=com.docker.compose.service=")}
    assert services == {"papaia-lifecycle", "papaia-memory", "papaia-memory-schema"}
    assert all("label=com.docker.compose.project=papaia" in argv for argv in asked)
    assert not (setup["folder"] / "papaia-memory.jsonl").exists()


class _Nodes:
    """A distributed installation: papaia-lifecycle placed on `edge`, the add-on on the
    controller `internal`; `status` of each node as `papaia-ctl node-shell` answers it."""

    def __init__(self, answers: dict[str, dict | None]):
        self.answers = answers
        self.asked: list[str] = []

    def install(self, monkeypatch):
        from lib import cli, cluster, topology

        topo = topology.Topology(
            mode=topology.DISTRIBUTED, controller="internal",
            nodes={n: topology.Node(n) for n in ("internal", "edge")},
            placement={"lifecycle": "edge"})  # fmt: skip
        monkeypatch.setattr(cli.topology, "is_distributed", lambda config_dir: True)
        monkeypatch.setattr(cli.cluster, "load", lambda config_dir, repo_root: cluster.Cluster(
            config_dir, repo_root, topo, ["keycloak", "lifecycle"]))  # fmt: skip

        def node_json(cl, name, verb, timeout=120):
            self.asked.append(name)
            answer = self.answers.get(name)
            return (answer, "") if answer is not None else (None, "ssh: connection refused")

        monkeypatch.setattr(cli.cluster, "_node_json", node_json)


def _node_status(*running: tuple[str, str, str]) -> dict:
    """(kind, module name, service) of running containers."""
    return {"modules": [
        {"name": name, "kind": kind, "compose_project": name,
         "containers": [{"service": service, "state": "running"}]}
        for kind, name, service in running]}


@pytest.mark.parametrize(("answers", "says"), [
    ({"edge": _node_status(("core", "lifecycle", "papaia-lifecycle")),
      "internal": _node_status()}, "papaia-lifecycle is running on node 'edge'"),
    ({"edge": _node_status(), "internal": _node_status(("addon", "alpha", "web"))},
     "add-on 'alpha' is running on node 'internal'"),
    ({"edge": None, "internal": _node_status()},
     "node 'edge' cannot be asked whether papaia-lifecycle runs"),
])  # fmt: skip
def test_accept_loss_asks_the_nodes_of_a_distributed_installation(
    setup, monkeypatch, capsys, answers, says
):
    """papaia-lifecycle may run on another node than the one accept-loss runs on: the
    node the topology places it on is asked, as is the add-on's node."""
    _epoch(setup, {"alpha": 2})
    nodes = _Nodes(answers)
    nodes.install(monkeypatch)

    assert _accept(setup, monkeypatch, "--module=alpha", "--confirm") == 2

    err = capsys.readouterr().err
    assert says in err and "nothing was changed" in err
    assert "edge" in nodes.asked
    assert not (setup["folder"] / "alpha.jsonl").exists() and _outbox(setup) == []


def test_accept_loss_asks_the_controller_for_the_memory_of_a_distributed_installation(
    setup, monkeypatch, capsys
):
    _epoch(setup, {"papaia-memory": 2})
    nodes = _Nodes({"edge": _node_status(),
                    "internal": _node_status(("core", "memory", "papaia-memory"))})
    nodes.install(monkeypatch)

    assert _accept(setup, monkeypatch, "--module=papaia-memory", "--confirm") == 2

    err = capsys.readouterr().err
    assert "'papaia-memory' is running on node 'internal'" in err
    assert "papaia-ctl stop --profiles=memory" in err


def test_accept_loss_goes_ahead_when_every_node_has_them_stopped(setup, monkeypatch):
    _epoch(setup, {"alpha": 2})
    nodes = _Nodes({"edge": _node_status(("core", "keycloak", "keycloak")),
                    "internal": _node_status(("addon", "beta", "web"))})
    nodes.install(monkeypatch)
    assert _accept(setup, monkeypatch, "--module=alpha", "--confirm") == 0
    assert sorted(nodes.asked) == ["edge", "internal"]
    assert (setup["folder"] / "alpha.jsonl").exists()


def test_accept_loss_changes_nothing_when_the_audit_row_cannot_be_written(
    setup, monkeypatch, capsys
):
    from lib import realm_sync

    _epoch(setup, {"alpha": 2})

    def refused(*args, **kwargs):
        raise OSError("read-only file system")

    monkeypatch.setattr(realm_sync, "AuditLog", refused)
    assert _accept(setup, monkeypatch, "--module=alpha", "--confirm") == 2
    assert "audit row could not be written" in capsys.readouterr().err
    assert not (setup["folder"] / "alpha.jsonl").exists()


@pytest.mark.parametrize("name", ["identity", "core-chat", "model-gateway", "Bad_Name"])
def test_an_addon_cannot_take_a_core_journal_or_an_invalid_name(setup, name):
    path = _addon(setup["tmp"], name)
    deployed = yaml.safe_load((setup["config"] / "deployment.yaml").read_text("utf-8"))
    deployed["addons"].append({"name": name, "path": str(path), "active": True})
    _write(setup["config"] / "deployment.yaml", deployed)

    with pytest.raises(erasure_journal.ErasureJournalError, match=name):
        erasure_journal.generate_overrides(setup["config"], setup["repo"])
    assert not (setup["folder"] / f"{name}.jsonl").exists()


def test_the_join_overrides_bring_the_journal_override_along(setup):
    gen_override.generate_addon_join_overrides(setup["config"], setup["repo"])
    assert _override(setup["config"], "alpha").is_file()


# ── what a module can reach through its mounts ──────────────────────────────


def _container_view(override: dict, service: str, root: Path) -> Path:
    """The journal folder as the container sees it: an empty folder of its own (the
    tmpfs) and, inside it, each bound file as the very same inode as on the host."""
    view = root / "view" / service
    view.mkdir(parents=True)
    body = override["services"][service]
    assert body["tmpfs"] == [f"{CONTAINER_DIR}:size=1m,mode=1777"]
    for bind in _binds(body):
        assert Path(bind["target"]).parent == Path(CONTAINER_DIR)
        os.link(bind["source"], view / Path(bind["target"]).name)
    return view


def _writer(module: str, target: Path, local: Path) -> ErasureJournal:
    local.mkdir(parents=True, exist_ok=True)
    return ErasureJournal(module, key=KEY, target_dir=target, local_dir=local,
                          audit=lambda row: None, writer=module, clock=lambda: NOW)


def test_module_a_writes_its_own_journal_but_never_b_or_epoch(setup):
    erasure_journal.generate_overrides(setup["config"], setup["repo"])
    override = yaml.safe_load(_override(setup["config"], "alpha").read_text("utf-8"))
    view = _container_view(override, "alpha-api", setup["tmp"])
    epoch_before = (setup["folder"] / EPOCH_FILE).read_bytes()

    entry = _writer("alpha", view, setup["tmp"] / "local-a").record(
        Kind.ERASE, object_ref="note:1", sub="anna", reason="user_request")
    assert entry.seq == 1
    assert json.loads((setup["folder"] / "alpha.jsonl").read_text("utf-8"))["module"] == "alpha"

    # Alpha posing as beta writes into its own empty folder, never into beta's journal.
    _writer("beta", view, setup["tmp"] / "local-b").record(
        Kind.ERASE, object_ref="doc:9", sub="anna", reason="user_request")
    assert (setup["folder"] / "beta.jsonl").read_bytes() == b""
    assert not (view / EPOCH_FILE).exists()
    (view / EPOCH_FILE).write_text("{}", "utf-8")
    assert (setup["folder"] / EPOCH_FILE).read_bytes() == epoch_before


def test_only_papaia_lifecycle_mounts_the_journal_folder_among_core_services():
    mounting = []
    for path in compat.compose_files(REPO / "src" / "docker-compose.yml"):
        document = yaml.safe_load(path.read_text("utf-8")) or {}
        for name, body in (document.get("services") or {}).items():
            for volume in body.get("volumes") or []:
                source = volume.get("source", "") if isinstance(volume, dict) else volume
                if "PAPAIA_BACKUP_DIR" in str(source) and "erasure-journal" in str(source):
                    mounting.append(name)
    assert mounting == ["papaia-lifecycle"]


# ── the add-on's own compose file ───────────────────────────────────────────


def _compat_manifest(path: Path) -> dict:
    """The add-on's manifest without its personal-area entry, whose full declaration
    the exposes schema checks elsewhere."""
    manifest = yaml.safe_load((path / "papaia-app.yaml").read_text("utf-8"))
    manifest.pop("exposes")
    return manifest


@pytest.mark.parametrize(
    "volume",
    [
        "${PAPAIA_BACKUP_DIR}/erasure-journal:/var/lib/papaia-backup/erasure-journal",
        "${PAPAIA_BACKUP_DIR}:/backup:ro",
        "/srv/backup/erasure-journal/beta.jsonl:/j/beta.jsonl",
        {"type": "bind", "source": "${PAPAIA_BACKUP_DIR:-/srv/backup}/erasure-journal/epoch",
         "target": "/j/epoch"},
    ],
)
def test_an_addon_that_mounts_the_backup_target_is_refused_even_with_force(setup, volume):
    _write(setup["alpha"] / "docker-compose.yml",
           {"services": {"alpha-api": {"image": "x", "volumes": [volume]}}})
    manifest = _compat_manifest(setup["alpha"])

    result = compat.evaluate_addon("alpha", manifest, compat.CoreTarget(None, None, None),
                                   addon_path=setup["alpha"])

    assert result.status == compat.STATUS_ERROR
    assert result.axis == "erasure_journal"
    assert "write refused" in result.reason
    assert compat.gate([result], mode=compat.MODE_WARN, force=True) != 0


def test_an_addon_volume_bound_to_the_target_through_driver_options_is_refused(setup):
    _write(setup["alpha"] / "docker-compose.yml", {
        "services": {"alpha-api": {"image": "x", "volumes": ["j:/j"]}},
        "volumes": {"j": {"driver": "local", "driver_opts": {
            "type": "none", "o": "bind", "device": "${PAPAIA_BACKUP_DIR}/erasure-journal"}}},
    })
    manifest = _compat_manifest(setup["alpha"])
    result = compat.evaluate_addon("alpha", manifest, compat.CoreTarget(None, None, None),
                                   addon_path=setup["alpha"])
    assert result.status == compat.STATUS_ERROR


def test_an_addon_with_volumes_of_its_own_passes(setup):
    _write(setup["alpha"] / "docker-compose.yml", {
        "services": {"alpha-api": {"image": "x", "volumes": ["data:/data", "./conf:/conf:ro"]}},
        "volumes": {"data": {}},
    })
    manifest = _compat_manifest(setup["alpha"])
    result = compat.evaluate_addon("alpha", manifest, compat.CoreTarget(None, None, None),
                                   addon_path=setup["alpha"])
    assert result.status != compat.STATUS_ERROR


# ── a line planted at the host ──────────────────────────────────────────────


def _line(module: str, seq: int) -> str:
    return json.dumps({
        "id": f"8f0c1a2e-0b1d-4c3e-9f4a-{seq:012x}", "module": module, "seq": seq,
        "object_ref": "doc:9", "subject_ref": "a" * 64, "kind": "erase",
        "at": "2026-11-24T08:00:00.000Z", "reason": "user_request",
    }) + "\n"


def test_an_erase_line_of_a_planted_in_b_is_not_replayed_and_reported(setup):
    erasure_journal.generate_overrides(setup["config"], setup["repo"])
    with (setup["folder"] / "beta.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(_line("alpha", 1))

    with pytest.raises(JournalCorruptError):
        read_journal("beta", [setup["folder"]])
    # The same line is a valid entry of alpha: only its place makes it foreign.
    own = setup["tmp"] / "alpha-only"
    own.mkdir()
    (own / "alpha.jsonl").write_text(_line("alpha", 1), "utf-8")
    assert [e.seq for e in read_journal("alpha", [own])] == [1]

    findings = erasure_journal.inspect_folder(setup["folder"])
    assert [(f.subject, f.status) for f in findings if f.status != "pass"] == [
        ("beta.jsonl", "fail")
    ]
    assert "another module" in next(f.text for f in findings if f.subject == "beta.jsonl")


def test_the_folder_check_reports_links_and_files_others_can_write(setup):
    erasure_journal.generate_overrides(setup["config"], setup["repo"])
    os.link(setup["folder"] / "alpha.jsonl", setup["tmp"] / "second-name")
    os.chmod(setup["folder"] / "beta.jsonl", 0o620)
    os.chmod(setup["folder"] / EPOCH_FILE, 0o666)

    failed = {f.subject for f in erasure_journal.inspect_folder(setup["folder"])
              if f.status == "fail"}
    assert failed == {"alpha.jsonl", "beta.jsonl", EPOCH_FILE}


def test_the_folder_check_reports_a_folder_others_can_write(setup):
    erasure_journal.generate_overrides(setup["config"], setup["repo"])
    os.chmod(setup["folder"], 0o770)

    failed = [(f.subject, f.text) for f in erasure_journal.inspect_folder(setup["folder"])
              if f.status == "fail"]
    assert failed == [("erasure-journal", "can be written by other accounts")]


# ── doctor erasure_journal ──────────────────────────────────────────────────


class MountDocker(FakeDocker):
    """FakeDocker that also answers `docker inspect` for the mounts of containers."""

    def __init__(self, ps: list[str], mounts: dict[str, list[dict]]):
        super().__init__(ps)
        self.mounts = mounts

    def __call__(self, cmd, timeout):
        cmd = list(cmd)
        if cmd[:2] == ["docker", "inspect"] and any("{{json .Mounts}}" in c for c in cmd):
            self.calls.append(cmd)
            names = cmd[4:]  # docker inspect --format <format> <container>...
            return CommandResult(
                0, "".join(f"/{n}\t{json.dumps(self.mounts.get(n, []))}\n" for n in names), "")
        return super().__call__(cmd, timeout)


def _bind(source: Path | str, target: str, rw: bool = True) -> dict:
    return {"Type": "bind", "Source": str(source), "Destination": target, "RW": rw}


def _doctor_stack(tmp_path: Path) -> dict[str, Path]:
    stack = build_stack(tmp_path)
    folder = tmp_path / "backup" / "erasure-journal"
    folder.mkdir(parents=True)
    with (stack["config"] / ".env").open("a", encoding="utf-8") as fh:
        fh.write(f"PAPAIA_BACKUP_DIR={tmp_path / 'backup'}\n")
    env = (stack["config"] / ".env").read_text("utf-8")
    (stack["config"] / ".env").write_text(
        env.replace("COMPOSE_PROFILES=keycloak,", "COMPOSE_PROFILES=keycloak,lifecycle,"),
        "utf-8")
    (folder / "paperless.jsonl").write_text("", "utf-8")
    os.chmod(folder / "paperless.jsonl", 0o600)
    stack["folder"] = folder
    return stack


def _check(stack, mounts: dict[str, list[dict]]) -> doctor.CheckResult:
    ps = [*healthy_core(), *healthy_addon(),
          ps_line("papaia-lifecycle-1", "running", "Up 1 hour (healthy)", "papaia-lifecycle",
                  "papaia-lifecycle", "lifecycle")]
    ctx = doctor.Context(stack["config"], stack["repo"], run=MountDocker(ps, mounts),
                         probes=probes(), now=NOW)
    return doctor.check_erasure_journal(ctx)


def test_doctor_passes_with_the_own_file_mounted_and_the_core_folder(tmp_path):
    stack = _doctor_stack(tmp_path)
    folder = stack["folder"]
    result = _check(stack, {
        "paperless-paperless-1": [_bind(folder / "paperless.jsonl",
                                        f"{CONTAINER_DIR}/paperless.jsonl")],
        "papaia-lifecycle-1": [_bind(folder, CONTAINER_DIR)],
    })
    assert result.status == doctor.PASS, result.summary


def test_doctor_fails_on_a_shared_read_write_mount_of_the_folder(tmp_path):
    stack = _doctor_stack(tmp_path)
    result = _check(stack, {
        "paperless-paperless-1": [_bind(stack["folder"], CONTAINER_DIR)],
    })
    assert result.status == doctor.FAIL
    assert "shared read-write mount" in result.summary
    assert "paperless-paperless-1" in result.summary


@pytest.mark.parametrize("source", ["backup", "backup/erasure-journal/epoch",
                                    "backup/erasure-journal/identity.jsonl"])
def test_doctor_fails_when_a_module_can_write_the_target_or_a_core_file(tmp_path, source):
    stack = _doctor_stack(tmp_path)
    result = _check(stack, {"paperless-paperless-db-1": [_bind(tmp_path / source, "/x")]})
    assert result.status == doctor.FAIL


def test_doctor_fails_when_another_core_service_writes_the_folder(tmp_path):
    stack = _doctor_stack(tmp_path)
    result = _check(stack, {"papaia-keycloak-1": [_bind(stack["folder"], "/j")]})
    assert result.status == doctor.FAIL


def _manager_mounts(tmp_path: Path, folder: Path, *, overlay: bool) -> list[dict]:
    """papaia-manager's view: workspace and backup target read-write at their host paths,
    the journal folder read-only over them when the override is in place."""
    mounts = [
        _bind(tmp_path, str(tmp_path)),
        _bind(folder.parent, str(folder.parent)),
        _bind(tmp_path / "config" / "certs", "/certs", rw=False),
    ]
    if overlay:
        mounts.append(_bind(folder, str(folder), rw=False))
    return mounts


def test_doctor_passes_with_the_manager_reading_the_folder_over_its_target_mount(tmp_path):
    stack = _doctor_stack(tmp_path)
    folder = stack["folder"]
    result = _check(stack, {
        "papaia-keycloak-1": _manager_mounts(tmp_path, folder, overlay=True),
        "papaia-lifecycle-1": [_bind(folder, CONTAINER_DIR)],
    })
    assert result.status == doctor.PASS, result.summary


def test_doctor_fails_on_the_manager_target_mount_without_the_read_only_folder(tmp_path):
    stack = _doctor_stack(tmp_path)
    result = _check(stack, {
        "papaia-keycloak-1": _manager_mounts(tmp_path, stack["folder"], overlay=False),
    })
    assert result.status == doctor.FAIL
    assert "shared read-write mount" in result.summary


@pytest.mark.parametrize("role", ["core", "module"])
def test_a_deeper_mount_covers_the_folder_only_at_its_place(tmp_path, role):
    folder = tmp_path / "backup" / "erasure-journal"
    folder.mkdir(parents=True)
    target = _bind(folder.parent, "/srv/backup")
    # Covering the folder's place in the container (a tmpfs or another folder) hides it.
    for cover in ({"Type": "tmpfs", "Destination": "/srv/backup/erasure-journal"},
                  {"Type": "volume", "Source": "/var/lib/docker/volumes/v/_data",
                   "Destination": "/srv/backup", "RW": True},
                  _bind(tmp_path / "other", "/srv/backup/erasure-journal/sub")):
        findings = erasure_journal.inspect_mounts("c", [target, cover], folder, role=role)
        masked = cover["Destination"] == "/srv/backup/erasure-journal"
        assert (findings == []) is masked, (cover, findings)
    # A read-only mount of the folder in place: the core reads it, a module is warned.
    findings = erasure_journal.inspect_mounts(
        "c", [target, _bind(folder, "/srv/backup/erasure-journal", rw=False)], folder,
        role=role)
    assert [f.status for f in findings] == ([] if role == "core" else ["warn"])


def test_a_read_write_mount_of_the_folder_in_place_still_fails(tmp_path):
    folder = tmp_path / "backup" / "erasure-journal"
    folder.mkdir(parents=True)
    findings = erasure_journal.inspect_mounts(
        "c", [_bind(folder.parent, "/b"), _bind(folder, "/b/erasure-journal")], folder,
        role="core")
    assert [f.status for f in findings] == ["fail"]


def test_a_journal_the_read_only_folder_cannot_take_stops_with_the_way_out(setup,
                                                                           monkeypatch):
    real_open = os.open

    def read_only(path, flags, *args):
        if str(path).endswith("gamma.jsonl") and flags & os.O_CREAT:
            raise OSError(errno.EROFS, "Read-only file system", str(path))
        return real_open(path, flags, *args)

    monkeypatch.setattr(os, "open", read_only)
    with pytest.raises(erasure_journal.ErasureJournalError) as exc:
        erasure_journal.ensure_journal_file(setup["folder"], "gamma", os.getuid())
    assert "papaia-ctl addon start gamma" in str(exc.value)
    assert not (setup["folder"] / "gamma.jsonl").exists()
    # papaia-lifecycle not running: the reason and the same way out.
    with pytest.raises(erasure_journal.ErasureJournalError) as exc:
        erasure_journal.ensure_journal_file(setup["folder"], "gamma", os.getuid(),
                                            create=lambda _m: "papaia-lifecycle does not run")
    assert "papaia-lifecycle does not run" in str(exc.value)
    assert "papaia-ctl addon start gamma" in str(exc.value)
    # A journal that is there already is handed over as before.
    (setup["folder"] / "delta.jsonl").write_text("", "utf-8")
    os.chmod(setup["folder"] / "delta.jsonl", 0o600)
    erasure_journal.ensure_journal_file(setup["folder"], "delta", os.getuid())


def test_papaia_lifecycle_creates_the_journal_the_read_only_folder_cannot_take(setup,
                                                                               monkeypatch):
    """papaia-manager: the folder is read-only, papaia-lifecycle makes the empty file."""
    real_open = os.open
    made: list[str] = []

    def read_only(path, flags, *args):
        if str(path).endswith("gamma.jsonl") and flags & os.O_CREAT:
            raise OSError(errno.EROFS, "Read-only file system", str(path))
        return real_open(path, flags, *args)

    def lifecycle(module: str) -> None:
        made.append(module)
        fd = real_open(setup["folder"] / f"{module}.jsonl",
                       os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)

    monkeypatch.setattr(os, "open", read_only)
    erasure_journal.ensure_journal_file(setup["folder"], "gamma", os.getuid(), create=lifecycle)
    assert made == ["gamma"]
    assert (setup["folder"] / "gamma.jsonl").read_bytes() == b""
    # What papaia-lifecycle left must still be a file only its writer can change.
    os.unlink(setup["folder"] / "gamma.jsonl")

    def loose(module: str) -> None:
        (setup["folder"] / f"{module}.jsonl").write_text("", "utf-8")
        os.chmod(setup["folder"] / f"{module}.jsonl", 0o666)

    with pytest.raises(erasure_journal.ErasureJournalError) as exc:
        erasure_journal.ensure_journal_file(setup["folder"], "gamma", os.getuid(), create=loose)
    assert "can be written by other accounts" in str(exc.value)


def test_the_lifecycle_creator_asks_the_running_service_with_a_fixed_command(tmp_path):
    config = tmp_path / "papaia-config"
    config.mkdir()
    (config / ".env").write_text("COMPOSE_PROJECT_NAME=acme\n", "utf-8")
    calls: list[list[str]] = []
    answer = [0, '{"created": true}\n', ""]

    def run(args: list[str]) -> subprocess.CompletedProcess:
        calls.append(args)
        return subprocess.CompletedProcess(args, *answer)

    create = erasure_journal.lifecycle_creator(config, run=run)
    assert create("gamma") is None
    assert calls == [["journal-create", "--module=gamma"]]
    # What papaia-lifecycle reads on stdin; the name is never on its command line.
    assert json.loads(startgate._exec_request(calls[0])) == {"module": "gamma"}
    # Not running, an older image, a refusal: a reason each, no exception.
    answer[:] = [1, "", "papaia-lifecycle does not run"]
    assert create("gamma") == "papaia-lifecycle does not run"
    answer[:] = [2, "", "lifecycle.py: error: argument command: invalid choice"]
    assert "older than this papaia-ctl" in create("gamma")
    answer[:] = [2, "", "refused: journal create: the epoch records entries"]
    assert create("gamma") == "papaia-lifecycle refused to create it"
    with pytest.raises(erasure_journal.ErasureJournalError):
        create("../epoch")


def test_the_journal_request_takes_an_add_on_name_only():
    for bad in ([], ["--module=Gamma"], ["--module=../epoch"], ["--module=a", "--x=1"],
                ["--name=gamma"]):
        with pytest.raises(startgate.StartgateError):
            startgate._exec_request(["journal-create", *bad])


def test_the_runner_runs_the_fixed_create_command_in_the_service(monkeypatch):
    seen: list[tuple[list[str], str | None]] = []

    def fake_run(argv, **kwargs):
        seen.append((argv, kwargs.get("input")))
        out = "c0ffee\n" if argv[1] == "ps" else '{"created": true}\n'
        return subprocess.CompletedProcess(argv, 0, out, "")

    monkeypatch.setattr(startgate.subprocess, "run", fake_run)
    run = startgate.lifecycle_runner("acme")
    assert run(["journal-create", "--module=gamma"]).returncode == 0
    ps, (exec_argv, stdin) = seen[0][0], seen[1]
    assert "label=com.docker.compose.project=acme" in ps
    assert exec_argv[:4] == ["docker", "exec", "-i", "c0ffee"]
    assert exec_argv[4:] == ["python3", "-I", "/opt/papaia-lifecycle/lifecycle.py",
                             "journal-create", "--key-dir=/var/lib/papaia-lifecycle"]
    assert json.loads(stdin) == {"module": "gamma"}


def test_doctor_warns_when_a_module_reads_every_journal(tmp_path):
    stack = _doctor_stack(tmp_path)
    result = _check(stack, {
        "paperless-paperless-1": [_bind(stack["folder"], "/j", rw=False)],
    })
    assert result.status == doctor.WARN


def test_doctor_skips_without_the_lifecycle_profile(tmp_path):
    stack = build_stack(tmp_path)
    assert _check(stack, {}).status == doctor.SKIP


def test_doctor_fails_when_the_folder_is_missing(tmp_path):
    stack = _doctor_stack(tmp_path)
    for path in stack["folder"].iterdir():
        path.unlink()
    stack["folder"].rmdir()
    assert _check(stack, {}).status == doctor.FAIL


def test_doctor_fails_naming_the_module_whose_journal_is_lost(tmp_path):
    stack = _doctor_stack(tmp_path)
    folder = stack["folder"]
    addon = Path(yaml.safe_load((stack["config"] / "deployment.yaml").read_text("utf-8"))
                 ["addons"][0]["path"])
    (addon / "papaia-app.yaml").write_text(
        'name: paperless\npapaia_compat: ">=1.0.0"\n'
        "actions:\n  erasure-replay: {service: paperless}\n", encoding="utf-8")
    (folder / "paperless.jsonl").unlink()
    (folder / EPOCH_FILE).write_text(
        '{"format":"papaia.erasure-epoch/1","generation":2,"seq":{"paperless":3}}\n', "utf-8")

    result = _check(stack, {"papaia-lifecycle-1": [_bind(folder, CONTAINER_DIR)]})

    assert result.status == doctor.FAIL
    assert "paperless.jsonl" in result.summary and "journal_missing" in result.summary


def test_doctor_lists_the_check():
    assert "erasure_journal" in doctor.CHECK_NAMES

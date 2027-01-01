"""The forced command of a node's SSH key: what gets through, and what never does."""

from __future__ import annotations

import ast
import importlib.util
import io
import json
import os
import random
import re
import stat
import subprocess
import tarfile
import time
import types
import venv
from pathlib import Path

import pytest
import yaml
from install_helpers import REPO, Installation, run_cli
from test_topology import FULL, dmz_split, two_nodes, write_topology

from lib import (
    common,
    envtree,
    executor,
    node_shell,
    nodes,
    startgate,
    startgate_unreplayed,
    topology,
)
from lib import keycloak_role_sync as kcs
from lib import realm_sync as rs
from lib.node_shell import Context, Refused

# ─────────────────────────────────────────────────────────────────────────
# helpers
# ─────────────────────────────────────────────────────────────────────────


class Recorder:
    """Stands in for running a command: records the argv and returns `code`."""

    def __init__(self, code: int = 0):
        self.calls: list[list[str]] = []
        self.code = code

    def __call__(self, argv, **kwargs) -> int:
        self.calls.append(list(argv))
        return self.code


def remote_node(tmp_path: Path, name: str = "edge", *, checkout: Path | None = None) -> Context:
    root = tmp_path / "node-root"
    (root / "config").mkdir(parents=True)
    (root / "releases").mkdir()
    (root / "node-name").write_text(f"{name}\n", encoding="utf-8")
    if checkout is not None:
        os.symlink(checkout, root / "checkout")
    ctx = node_shell.context_from_args(
        ["--repo-root", str(root / "checkout"), f"--node-root={root}"]
    )
    ctx.run = Recorder()
    return ctx


def tar_bytes(entries: list[tuple[str, bytes | None, int]], *, kind=tarfile.REGTYPE) -> bytes:
    """A tar archive of (name, content, mode); content None makes a directory."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data, mode in entries:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.type = kind
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def run(ctx: Context, command: str, stdin: bytes = b"") -> int:
    ctx.stdin = io.BytesIO(stdin)
    return node_shell.execute(ctx, command)


@pytest.fixture
def projected(tmp_path: Path) -> Installation:
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    write_topology(inst.config, dmz_split())
    topology.project(inst.config, inst.repo, dmz_split())
    return inst


# ─────────────────────────────────────────────────────────────────────────
# parsing
# ─────────────────────────────────────────────────────────────────────────


def test_the_allowlist_is_exactly_the_documented_verbs():
    assert set(node_shell.VERBS) == {
        "ping",
        "version",
        "status",
        "doctor",
        "compose-up",
        "compose-down",
        "compose-stop",
        "compose-prune",
        "gateway-prune",
        "compose-restart",
        "gateway-reload",
        "links",
        "compose-ps",
        "compose-pull",
        "compose-logs",
        "bundle-put",
        "checkout-put",
        "image-load",
        "hook",
        "client-keys",
        "audit-outbox-read",
        "retained-volumes",
        "audit-outbox-drop",
        "model-admin",
        "backup-stream",
        "restore-put",
        "startgate-state",
        "startgate",
        "upgrade-step",
    }


@pytest.fixture
def gate_docker(monkeypatch):
    """What Docker answers about the volume of papaia-lifecycle and who uses it."""
    volume = "papaia_papaia-lifecycle-key"
    answers = {"volume": ["other", volume, f"{volume}-old"], "ps": [f"/srv/config,{volume}-old"],
               "code": 0}

    def fake(argv, **kwargs):
        listed = answers["volume" if argv[1] == "volume" else "ps"]
        return subprocess.CompletedProcess(argv, answers["code"], "\n".join(listed), "daemon")

    monkeypatch.setattr(node_shell.subprocess, "run", fake)
    return answers


def _gate_ctx(inst: Installation, services=("keycloak", "lifecycle")) -> Context:
    ctx = controller_ctx(inst, "edge")
    ctx._manifest = {"services": list(services), "profiles": []}
    return ctx


def test_the_state_of_the_start_gate_is_read_and_replaced(projected, gate_docker):
    ctx = _gate_ctx(projected)
    assert run(ctx, "startgate-state get") == 0
    argv = ctx.run.calls[-1]
    assert "papaia_papaia-lifecycle-key:/volume:ro" in argv
    assert argv[-1] == node_shell.STARTGATE_READ

    received = {}
    ctx.run = lambda argv, **kwargs: received.update(argv=argv, **kwargs) or 0
    assert run(ctx, "startgate-state put", stdin=b"archive") == 0
    assert "papaia_papaia-lifecycle-key:/volume" in received["argv"]
    assert received["argv"][-1] == node_shell.STARTGATE_WRITE
    assert received["input"] == b"archive"


def test_the_state_of_the_start_gate_is_not_replaced_under_a_running_service(
        projected, gate_docker):
    gate_docker["ps"] = ["/srv/config,papaia_papaia-lifecycle-key"]
    ctx = _gate_ctx(projected)
    assert run(ctx, "startgate-state put", stdin=b"archive") == node_shell.EXIT_BUSY
    assert ctx.run.calls == []


def test_without_the_volume_there_is_no_state(projected, gate_docker):
    gate_docker["volume"] = []
    ctx = _gate_ctx(projected)
    assert run(ctx, "startgate-state get") == node_shell.EXIT_MISSING
    assert ctx.run.calls == []


def test_a_docker_that_does_not_answer_is_not_an_empty_volume(projected, gate_docker):
    gate_docker.update(volume=[], code=1)
    assert run(_gate_ctx(projected), "startgate-state get") == 3


@pytest.mark.parametrize("command", [
    "startgate-state", "startgate-state delete", "startgate-state get signing.key",
])
def test_nothing_else_of_the_volume_can_be_asked_for(projected, gate_docker, command):
    ctx = _gate_ctx(projected)
    assert run(ctx, command) == 2
    assert ctx.run.calls == []


def _journal_ctx(inst: Installation, backup_dir: Path) -> Context:
    ctx = _gate_ctx(inst)
    env = ctx.bundle / ".env"
    env.write_text(f"{env.read_text(encoding='utf-8')}PAPAIA_BACKUP_DIR={backup_dir}\n",
                   encoding="utf-8")
    return ctx


def test_the_erasure_journal_of_a_node_is_read(projected, tmp_path, capsysbinary):
    folder = tmp_path / "target" / "erasure-journal"
    folder.mkdir(parents=True)
    ctx = _journal_ctx(projected, tmp_path / "target")
    assert run(ctx, "startgate-state journal") == node_shell.EXIT_MISSING
    (folder / "identity.jsonl").write_bytes(b'{"seq": 1}\n')
    capsysbinary.readouterr()
    assert run(ctx, "startgate-state journal") == 0
    assert capsysbinary.readouterr().out == b'{"seq": 1}\n'
    assert ctx.run.calls == []


def test_a_missing_journal_folder_is_not_an_empty_journal(projected, tmp_path):
    ctx = _journal_ctx(projected, tmp_path / "target")
    assert run(ctx, "startgate-state journal") == 3


def _mounted_paths(env: dict[str, str]) -> dict[str, Path]:
    """The bind mounts papaia-lifecycle and papaia-replay do not create, on this node."""
    found: dict[str, Path] = {}
    for fragment in ("infra/lifecycle", "infra/replay"):
        path = REPO / "src" / fragment / "docker-compose.yml"
        for service in yaml.safe_load(path.read_text(encoding="utf-8"))["services"].values():
            for volume in service.get("volumes") or []:
                if isinstance(volume, dict) and volume.get("type") == "bind" \
                        and volume.get("bind", {}).get("create_host_path") is False:
                    source = re.sub(r"\$\{(\w+)[^}]*\}", lambda m: env[m[1]], volume["source"])
                    found[volume["source"]] = Path(source)
    return found


def test_a_remote_keycloak_node_has_what_papaia_lifecycle_mounts(tmp_path: Path):
    inst = Installation(tmp_path / "controller", FULL)
    inst.setup(*FULL)
    env = inst.config / ".env"
    env.write_text(re.sub(r"(?m)^(COMPOSE_PROFILES=.+)$", r"\1,lifecycle",
                          env.read_text(encoding="utf-8")), encoding="utf-8")
    Path(common.parse_env_file(env)["PAPAIA_BACKUP_DIR"]).mkdir(parents=True, exist_ok=True)
    # `setup` writes the local CA; the Python steps of this fixture do not.
    (inst.config / "certs").mkdir(exist_ok=True)
    (inst.config / "certs" / "local-ca.crt").write_text("ca\n", encoding="utf-8")
    ctx = remote_node(tmp_path, checkout=inst.repo)
    topo = two_nodes(**topology.preset_placement("dmz-split", "edge"), lifecycle="edge")
    topo.nodes["edge"] = topology.Node("edge", address=topo.nodes["edge"].address,
                                       executor="ssh", root=str(ctx.checkout.parent))
    write_topology(inst.config, topo)
    run_cli(inst.repo, inst.config, "pki-issue")
    run_cli(inst.repo, inst.config, "render")

    assert run(ctx, "bundle-put", stdin=nodes.bundle_archive(inst.config, "edge")) == 0
    assert run(ctx, "compose-up lifecycle") == 0

    mounted = _mounted_paths(common.parse_env_file(ctx.config_dir / ".env"))
    assert mounted and not [str(p) for p in mounted.values() if not p.exists()]
    for name in ("papaia-lifecycle", "papaia-replay"):
        assert list((ctx.config_dir / "pki" / "core" / name).iterdir())
    # Only the folders of services of this node: never the CA with its key, nor the key of
    # a service that runs elsewhere.
    pki = ctx.config_dir / "pki"
    assert [p.name for p in pki.iterdir()] == ["core"]
    assert {p.name for p in (pki / "core").iterdir()} == {"papaia-lifecycle", "papaia-replay"}
    assert not list(ctx.config_dir.rglob("ca.key"))
    journal = Path(common.parse_env_file(ctx.config_dir / ".env")["PAPAIA_BACKUP_DIR"])
    assert (journal / "erasure-journal").is_dir()

    # A folder that went missing afterwards is not made anew: it may be an unmounted target.
    (journal / "erasure-journal").rmdir()
    assert run(ctx, "compose-up lifecycle") == 3
    assert not (journal / "erasure-journal").exists()


def test_a_node_without_the_service_refuses_its_state(projected, gate_docker):
    assert run(_gate_ctx(projected, services=["librechat"]), "startgate-state get") == 2


ADMIN = "2a1b0c9d-8e7f-4a6b-9c5d-4e3f2a1b0c9d"
SECOND_ADMIN = "8f7e6d5c-4b3a-4291-8f7e-6d5c4b3a2910"


@pytest.fixture
def keycloak_node(tmp_path: Path, monkeypatch):
    """A node that runs Keycloak and papaia-lifecycle, as its bundle leaves it. `ask`
    runs what `startgate-node` runs there; the realm and the running service are fakes."""
    inst = Installation(tmp_path / "controller", FULL)
    inst.setup(*FULL)
    env = inst.config / ".env"
    env.write_text(re.sub(r"(?m)^(COMPOSE_PROFILES=.+)$", r"\1,lifecycle",
                          env.read_text(encoding="utf-8")), encoding="utf-8")
    Path(common.parse_env_file(env)["PAPAIA_BACKUP_DIR"]).mkdir(parents=True, exist_ok=True)
    (inst.config / "certs").mkdir(exist_ok=True)
    (inst.config / "certs" / "local-ca.crt").write_text("ca\n", encoding="utf-8")
    ctx = remote_node(tmp_path, checkout=inst.repo)
    topo = two_nodes(**topology.preset_placement("dmz-split", "edge"), lifecycle="edge")
    topo.nodes["edge"] = topology.Node("edge", address=topo.nodes["edge"].address,
                                       executor="ssh", root=str(ctx.checkout.parent))
    write_topology(inst.config, topo)
    run_cli(inst.repo, inst.config, "pki-issue")
    run_cli(inst.repo, inst.config, "render")
    assert run(ctx, "bundle-put", stdin=nodes.bundle_archive(inst.config, "edge")) == 0
    # The placeholder CA of this fixture is no certificate; without the file the system's
    # store is used, and the realm is a fake anyway.
    (ctx.config_dir / "certs" / "local-ca.crt").unlink(missing_ok=True)
    now = int(time.time())

    def call(method, path, body=None):
        base, _, query = path.partition("?")
        parts = base.strip("/").split("/")
        if parts == ["events"]:
            return [{"time": (now - 30) * 1000, "type": "LOGIN"}]
        if len(parts) == 2:
            return {"id": parts[1], "enabled": True}
        return [{"name": "papaia-admin"}]

    sent: list[list[str]] = []

    def service(args):
        sent.append(args)
        job = {"kind": "chat_sessions_reset", "sub": None, "key_id": None,
               "service": "core-chat"}  # fmt: skip
        answer = {"status": "replay_failed", "jobs": [job], "code": "a" * 16, "last": None,
                  "correlation_id": "c", "waiting": [{"correlation_id": "c", "jobs": [job]}]}
        return subprocess.CompletedProcess(args, 0, json.dumps(answer), "")

    monkeypatch.setattr(kcs, "_wait_for_keycloak", lambda *a, **k: None)
    monkeypatch.setattr(rs, "MasterAdmin", lambda *a: types.SimpleNamespace(call=call))
    monkeypatch.setattr(startgate, "lifecycle_runner", lambda project: service)
    tree = envtree.load_config_dir_tree(ctx.config_dir, inst.repo)

    def ask(**request) -> int:
        return startgate_unreplayed.on_node(tree, ctx.config_dir, request)

    return types.SimpleNamespace(ctx=ctx, ask=ask, sent=sent)


def test_the_node_of_keycloak_takes_the_start_gate_requests(keycloak_node, capsys):
    """The persons are checked against the realm with the node's own settings, and the
    running service gets the request."""
    ask, sent = keycloak_node.ask, keycloak_node.sent
    assert ask(action="list") == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["project"]
    assert ask(action="open", reason="checked", requested_by=ADMIN, confirmed_by=SECOND_ADMIN,
               checked="a" * 16, kinds=["chat_sessions_reset"]) == 0  # fmt: skip
    assert any("--action=open" in call for call in sent)
    assert ask(action="settle", reason="done", by=ADMIN) == 0
    assert "--action=settle" in sent[-1]
    assert ask(action="open", reason="x", requested_by=ADMIN, confirmed_by=SECOND_ADMIN,
               checked="a" * 16, kinds=["everything"]) == 2  # fmt: skip
    rows = rs.audit_path(keycloak_node.ctx.config_dir).read_text(encoding="utf-8")
    assert "startgate_override_not_replayed" in rows


def test_the_node_of_keycloak_takes_an_acknowledgement(keycloak_node):
    assert keycloak_node.ask(action="acknowledge", reason="seen", by=ADMIN) == 0
    assert keycloak_node.sent[-1][0] == "startgate-acknowledge"


def test_a_start_gate_request_reaches_the_command_of_the_node_on_stdin(projected):
    ctx = _gate_ctx(projected)
    received = {}
    ctx.run = lambda argv, **kwargs: received.update(argv=argv, **kwargs) or 0
    request = b'{"action": "settle", "reason": "a; b $(c)", "by": "x"}'

    assert run(ctx, "startgate", stdin=request) == 0
    # Nothing a person typed is a word of the command.
    assert received["argv"][-1] == "startgate-node"
    assert received["input"] == request


@pytest.mark.parametrize(
    "command, services, stdin",
    [
        ("startgate open", ("keycloak", "lifecycle"), b'{"action": "list"}'),
        ("startgate", ("librechat",), b'{"action": "list"}'),
        ("startgate", ("keycloak", "lifecycle"), b"not json"),
        ("startgate", ("keycloak", "lifecycle"), b'["list"]'),
        ("startgate", ("keycloak", "lifecycle"), b'{"action": 1}'),
        ("startgate", ("keycloak", "lifecycle"), b'{"action": "' + b"x" * 9000 + b'"}'),
    ],
)
def test_nothing_else_is_taken_as_a_start_gate_request(projected, command, services, stdin):
    ctx = _gate_ctx(projected, services=services)
    assert run(ctx, command, stdin=stdin) == 2
    assert ctx.run.calls == []


def test_the_node_writes_the_state_as_one_host_does():
    shell = (REPO / "tools/lib/sh/backup.sh").read_text(encoding="utf-8")
    assert f"_STARTGATE_REWIND_WRITE='{node_shell.STARTGATE_WRITE}'" in shell


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        "ping; rm -rf /",
        "ping && id",
        "ping | sh",
        "compose-up $(id)",
        "compose-up `id`",
        "compose-up 'librechat'",
        'compose-up "librechat"',
        "compose-logs ../../etc/passwd",
        "compose-logs /etc/passwd",
        "hook ~root",
        "compose-up librechat\nid",
        "compose-up -d",
        "compose-up --volumes",
        "compose-logs --tail=1;id",
        "x" * 3000,
        " ".join(["ping"] * 30),
        "ping\x00",
    ],
)
def test_anything_but_plain_words_is_refused(raw):
    with pytest.raises(Refused):
        node_shell.parse_command(raw)


def test_plain_words_and_declared_options_pass():
    assert node_shell.parse_command("compose-logs librechat --tail=50") == [
        "compose-logs",
        "librechat",
        "--tail=50",
    ]


def test_random_input_never_yields_a_word_outside_the_character_set():
    rng = random.Random(20261030)
    alphabet = "abcz09-_.:=,+/\\$`'\";&|<>(){}[]*?~!#% \t\n\x00é"
    for _ in range(5000):
        raw = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        try:
            words = node_shell.parse_command(raw)
        except Refused:
            continue
        for word in words:
            assert not set(word) & set("/\\$`'\";&|<>(){}[]*?~!#% \t\n\x00é"), word


# ─────────────────────────────────────────────────────────────────────────
# dispatch and audit
# ─────────────────────────────────────────────────────────────────────────


def test_an_unknown_verb_is_refused_and_audited(tmp_path: Path, capsys):
    ctx = remote_node(tmp_path)
    assert run(ctx, "shell") == 2
    assert "unknown verb 'shell'" in capsys.readouterr().err
    line = ctx.audit_log.read_text(encoding="utf-8")
    assert "verb=shell" in line and "rc=2" in line
    assert stat.S_IMODE(ctx.audit_log.stat().st_mode) == 0o600
    assert ctx.run.calls == []


def test_no_command_at_all_is_refused(tmp_path: Path, capsys):
    ctx = remote_node(tmp_path)
    assert node_shell.execute(ctx, None) == 2
    assert "only runs papaia node commands" in capsys.readouterr().err


def test_a_node_without_its_identity_file_refuses(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    with pytest.raises(Refused, match="node-name"):
        node_shell.context_from_args(["--repo-root", str(root), f"--node-root={root}"])


def test_every_call_leaves_one_audit_line(tmp_path: Path):
    ctx = remote_node(tmp_path)
    run(ctx, "frobnicate")
    run(ctx, "ping x")
    lines = ctx.audit_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert all(line.split()[1] == "node=edge" for line in lines)


def test_an_unexpected_error_is_audited_and_exits_3(tmp_path: Path, monkeypatch, capsys):
    ctx = remote_node(tmp_path)

    def broken(ctx, args):
        raise PermissionError("[Errno 13] Permission denied: 'config'")

    monkeypatch.setitem(node_shell.VERBS, "ping", broken)
    assert run(ctx, "ping") == 3
    assert "failed: PermissionError" in capsys.readouterr().err
    line = ctx.audit_log.read_text(encoding="utf-8")
    assert "verb=ping" in line and "rc=3" in line


def test_a_terminated_call_leaves_an_audit_line(tmp_path: Path, monkeypatch):
    ctx = remote_node(tmp_path)

    def terminated(ctx, args):
        raise node_shell.Terminated(15)

    monkeypatch.setitem(node_shell.VERBS, "ping", terminated)
    assert run(ctx, "ping") == 143
    assert "rc=143" in ctx.audit_log.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "running, expected", [("abc\n", ["up", "-d", "--force-recreate"]), ("", None)]
)
def test_only_a_running_gateway_is_reloaded(
    projected: Installation, monkeypatch, running: str, expected
):
    ctx = controller_ctx(projected, "edge")
    monkeypatch.setattr(
        node_shell.subprocess,
        "run",
        lambda *a, **k: node_shell.subprocess.CompletedProcess(a, 0, running, ""),
    )
    assert run(ctx, "gateway-reload") == 0
    if expected is None:
        assert ctx.run.calls == []
    else:
        assert " ".join(expected) in " ".join(ctx.run.calls[0])


def test_an_interrupt_still_leaves_an_audit_line(tmp_path: Path, monkeypatch):
    ctx = remote_node(tmp_path)

    def interrupted(ctx, args):
        raise KeyboardInterrupt

    monkeypatch.setitem(node_shell.VERBS, "ping", interrupted)
    with pytest.raises(KeyboardInterrupt):
        run(ctx, "ping")
    assert "rc=130" in ctx.audit_log.read_text(encoding="utf-8")


# ─────────────────────────────────────────────────────────────────────────
# compose verbs
# ─────────────────────────────────────────────────────────────────────────


def controller_ctx(inst: Installation, name: str) -> Context:
    ctx = node_shell.context_from_args(
        ["--repo-root", str(inst.repo), f"--controller-config={inst.config}", f"--node={name}"]
    )
    ctx.run = Recorder()
    return ctx


def test_compose_up_runs_only_what_the_node_has(projected: Installation, monkeypatch):
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: True)
    ctx = controller_ctx(projected, "edge")
    assert run(ctx, "compose-up keycloak link-gateway") == 0
    argv = ctx.run.calls[-1]
    assert argv[:2] == ["docker", "compose"]
    assert str(projected.repo / "src/infra/link-gateway/docker-compose.yml") in argv
    up = argv.index("up")
    assert argv[up : up + 2] == ["up", "-d"]
    assert set(argv[up + 2 :]) == {"keycloak", "keycloak-postgres", "link-gateway"}
    assert argv[argv.index("--env-file") + 1] == str(projected.repo / "src" / ".env")


def test_a_service_of_another_node_is_refused(projected: Installation, capsys):
    ctx = controller_ctx(projected, "edge")
    assert run(ctx, "compose-up librechat") == 2
    assert "'librechat' does not run on node 'edge'" in capsys.readouterr().err
    assert ctx.run.calls == []


def test_unexpected_options_are_refused(projected: Installation):
    ctx = controller_ctx(projected, "edge")
    assert run(ctx, "compose-up --force-recreate=1") == 2
    assert run(ctx, "compose-logs keycloak --tail=0") == 2
    assert run(ctx, "compose-logs keycloak --tail=99999") == 2
    assert run(ctx, "compose-ps keycloak") == 2
    assert ctx.run.calls == []


def test_compose_down_of_one_service_keeps_the_rest(projected: Installation, monkeypatch):
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: True)
    ctx = controller_ctx(projected, "edge")
    run(ctx, "compose-down litellm")
    assert ctx.run.calls[-1][-6:-3] == ["rm", "--stop", "--force"]
    run(ctx, "compose-down")
    assert ctx.run.calls[-1][-1] == "down"


def test_materialize_brings_the_bundle_env_files_into_the_checkout(projected: Installation):
    ctx = controller_ctx(projected, "internal")
    stale = projected.repo / "src" / "infra" / "keycloak" / ".env"
    stale.write_text("KC_ADMIN_PASSWORD=from-another-node\n", encoding="utf-8")
    node_shell.materialize(ctx)
    root_env = (projected.repo / "src" / ".env").read_text(encoding="utf-8")
    assert "PAPAIA_NODE=internal" in root_env
    assert not stale.exists(), "a service that moved away leaves no .env behind"
    runtime = ctx.bundle / "overrides" / node_shell.RUNTIME_OVERRIDE
    text = runtime.read_text()
    assert text.startswith(common.GENERATED_MARKER + "\n")
    assert yaml.safe_load(text)["services"]["link-gateway"]["user"] == (
        f"{os.getuid()}:{os.getgid()}"
    )


def test_an_addon_override_waits_for_its_network(projected: Installation, monkeypatch):
    overrides = topology.bundle_dir(projected.config, "internal") / "overrides"
    (overrides / "docker-compose.docs.override.yml").write_text(
        "services:\n  librechat:\n    networks: [docs-net]\nnetworks:\n  docs-net:\n"
        "    external: true\n",
        encoding="utf-8",
    )
    ctx = controller_ctx(projected, "internal")
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: False)
    assert not any("docs.override" in f for f in node_shell.compose_files(ctx))
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: True)
    assert any("docs.override" in f for f in node_shell.compose_files(ctx))


# ─────────────────────────────────────────────────────────────────────────
# hooks
# ─────────────────────────────────────────────────────────────────────────


def test_a_hook_runs_where_its_service_runs(projected: Installation):
    ctx = controller_ctx(projected, "edge")
    assert run(ctx, "hook keycloak-role-sync") == 0
    argv = ctx.run.calls[-1]
    assert argv[1:3] == ["-m", "lib.cli"] and argv[-1] == "keycloak-role-sync"
    assert argv[argv.index("--config-dir") + 1] == str(projected.config)


def test_a_hook_for_a_service_elsewhere_is_refused(projected: Installation):
    ctx = controller_ctx(projected, "internal")
    assert run(ctx, "hook npm-provision") == 2
    assert run(ctx, "hook rm-rf") == 2
    assert ctx.run.calls == []


# ─────────────────────────────────────────────────────────────────────────
# uploads
# ─────────────────────────────────────────────────────────────────────────


def bundle_tar(node: str = "edge", extra=()) -> bytes:
    manifest = json.dumps(
        {
            "node": node,
            "services": ["keycloak"],
            "profiles": ["keycloak"],
            "state_dirs": ["infra/nginx/nginx-data"],
        }
    ).encode()
    return tar_bytes(
        [
            ("node.json", manifest, 0o644),
            (".env", b"COMPOSE_PROFILES=keycloak\n", 0o600),
            ("infra/keycloak/keycloak.conf", b"x=1\n", 0o644),
            *extra,
        ]
    )


def test_a_bundle_is_installed_with_its_modes(tmp_path: Path):
    ctx = remote_node(tmp_path)
    assert run(ctx, "bundle-put", bundle_tar()) == 0
    config = ctx.config_dir
    assert (config / "infra/keycloak/keycloak.conf").read_text() == "x=1\n"
    assert stat.S_IMODE((config / ".env").stat().st_mode) == 0o600
    assert stat.S_IMODE((config / "infra/keycloak/keycloak.conf").stat().st_mode) == 0o644
    assert (config / "infra/nginx/nginx-data").is_dir()


def test_a_new_bundle_removes_what_the_old_one_had(tmp_path: Path):
    ctx = remote_node(tmp_path)
    run(ctx, "bundle-put", bundle_tar(extra=[("ai/litellm/config.yaml", b"a\n", 0o644)]))
    assert (ctx.config_dir / "ai/litellm/config.yaml").is_file()
    (ctx.config_dir / "infra/nginx/nginx-data/database.sqlite").write_text("state")
    run(ctx, "bundle-put", bundle_tar())
    assert not (ctx.config_dir / "ai/litellm/config.yaml").exists()
    # State the bundle never shipped is never touched.
    assert (ctx.config_dir / "infra/nginx/nginx-data/database.sqlite").read_text() == "state"


def test_the_audit_outbox_written_on_the_node_stays(tmp_path: Path):
    ctx = remote_node(tmp_path)
    empty = [(f"audit/outbox/litellm.{end}", b"", 0o600) for end in ("jsonl", "seq")]
    assert run(ctx, "bundle-put", bundle_tar(extra=empty)) == 0
    outbox = ctx.config_dir / "audit" / "outbox"
    (outbox / "litellm.jsonl").write_bytes(b'{"row": 1}\n')
    held = (outbox / "litellm.jsonl").stat().st_ino

    assert run(ctx, "bundle-put", bundle_tar(extra=empty)) == 0
    # The same file, not only the same content: a running container holds it by its inode.
    assert (outbox / "litellm.jsonl").read_bytes() == b'{"row": 1}\n'
    assert (outbox / "litellm.jsonl").stat().st_ino == held

    assert run(ctx, "bundle-put", bundle_tar()) == 0
    assert (outbox / "litellm.jsonl").read_bytes() == b'{"row": 1}\n'


def test_a_failed_bundle_install_keeps_the_previous_bundle(tmp_path: Path, monkeypatch, capsys):
    ctx = remote_node(tmp_path)
    old_extra = [("ai/litellm/config.yaml", b"old\n", 0o644)]
    assert run(ctx, "bundle-put", bundle_tar(extra=old_extra)) == 0
    config = ctx.config_dir
    before = {
        str(p.relative_to(config)): p.read_bytes() for p in config.rglob("*") if p.is_file()
    }
    real_replace = os.replace
    moves = {"n": 0}

    def failing_replace(src, dst):
        # Fail on the third file moved into the config dir, after two are in place.
        if str(src).startswith(str(ctx.staging / "bundle")) and "previous" not in str(src):
            moves["n"] += 1
            if moves["n"] == 3:
                raise PermissionError(13, "Permission denied", str(dst))
        return real_replace(src, dst)

    monkeypatch.setattr(node_shell.os, "replace", failing_replace)
    new_extra = [("infra/smtp/relay.conf", b"new\n", 0o644)]
    assert run(ctx, "bundle-put", bundle_tar(extra=new_extra)) == 3
    assert "previous one is kept" in capsys.readouterr().err
    after = {str(p.relative_to(config)): p.read_bytes() for p in config.rglob("*") if p.is_file()}
    assert after == before
    assert "rc=3" in ctx.audit_log.read_text(encoding="utf-8").splitlines()[-1]


def test_a_bundle_for_another_node_is_refused(tmp_path: Path, capsys):
    ctx = remote_node(tmp_path)
    assert run(ctx, "bundle-put", bundle_tar(node="internal")) == 2
    assert "for node 'internal'" in capsys.readouterr().err
    assert not (ctx.config_dir / ".env").exists()


@pytest.mark.parametrize(
    "entries, kind, fragment",
    [
        ([("../evil", b"x", 0o644)], tarfile.REGTYPE, "outside the target"),
        ([("a/../../evil", b"x", 0o644)], tarfile.REGTYPE, "outside the target"),
        ([("/etc/cron.d/evil", b"x", 0o644)], tarfile.REGTYPE, "absolute"),
        ([("link", b"", 0o777)], tarfile.SYMTYPE, "not a plain file"),
        ([("hard", b"", 0o644)], tarfile.LNKTYPE, "not a plain file"),
        ([("dev", b"", 0o644)], tarfile.CHRTYPE, "not a plain file"),
        ([("fifo", b"", 0o644)], tarfile.FIFOTYPE, "not a plain file"),
    ],
)
def test_unsafe_archive_members_are_refused_before_anything_is_written(
    tmp_path: Path, capsys, entries, kind, fragment
):
    ctx = remote_node(tmp_path)
    assert run(ctx, "bundle-put", tar_bytes(entries, kind=kind)) == 2
    assert fragment in capsys.readouterr().err
    assert list(ctx.config_dir.iterdir()) == []
    assert not (tmp_path / "evil").exists()


def test_an_oversized_upload_is_refused(tmp_path: Path, monkeypatch, capsys):
    ctx = remote_node(tmp_path)
    monkeypatch.setattr(node_shell, "BUNDLE_LIMIT", 1024)
    assert run(ctx, "bundle-put", os.urandom(4096)) == 2
    assert "larger than" in capsys.readouterr().err


def test_an_archive_that_expands_too_far_is_refused(tmp_path: Path, monkeypatch, capsys):
    ctx = remote_node(tmp_path)
    monkeypatch.setattr(node_shell, "BUNDLE_LIMIT", 2048)
    archive = tar_bytes([("zeros", b"\0" * 64 * 1024, 0o644)])
    assert len(archive) < 2048
    assert run(ctx, "bundle-put", archive) == 2
    assert "expands beyond" in capsys.readouterr().err


def test_garbage_is_not_an_archive(tmp_path: Path, capsys):
    ctx = remote_node(tmp_path)
    assert run(ctx, "bundle-put", b"definitely not a tar file") == 2
    assert "not a tar archive" in capsys.readouterr().err


def test_the_controller_never_accepts_uploads(projected: Installation):
    ctx = controller_ctx(projected, "internal")
    assert run(ctx, "bundle-put", bundle_tar("internal")) == 2
    assert run(ctx, "checkout-put 1.8.0", b"") == 2


def checkout_tar(marker: str = "1") -> bytes:
    return tar_bytes(
        [
            ("tools/papaia-ctl", b"#!/usr/bin/env bash\n", 0o755),
            ("src/docker-compose.yml", f"# {marker}\n".encode(), 0o644),
        ]
    )


def test_a_release_is_installed_and_the_checkout_points_at_it(tmp_path: Path):
    ctx = remote_node(tmp_path)
    assert run(ctx, "checkout-put 1.8.0", checkout_tar()) == 0
    assert os.readlink(ctx.checkout) == "releases/1.8.0"
    assert (ctx.checkout / "tools/papaia-ctl").stat().st_mode & 0o100
    assert run(ctx, "checkout-put 1.9.0", checkout_tar("2")) == 0
    assert os.readlink(ctx.checkout) == "releases/1.9.0"
    assert (ctx.checkout / "src/docker-compose.yml").read_text() == "# 2\n"


def test_old_releases_are_pruned(tmp_path: Path):
    ctx = remote_node(tmp_path)
    for version in ("1.6.0", "1.7.0", "1.8.0", "1.9.0"):
        run(ctx, f"checkout-put {version}", checkout_tar(version))
    left = sorted(p.name for p in ctx.releases.iterdir() if not p.name.startswith("."))
    assert left == ["1.8.0", "1.9.0"]


def test_releases_are_pruned_by_version_not_by_time(tmp_path: Path):
    ctx = remote_node(tmp_path)
    for version in ("1.10.0", "1.9.0", "1.8.0-rc.1", "1.8.0"):
        run(ctx, f"checkout-put {version}", checkout_tar(version))
        os.utime(ctx.releases / version, (1_000_000, 1_000_000))  # every mtime the same
    run(ctx, "checkout-put 1.11.0", checkout_tar("1.11.0"))
    left = sorted(p.name for p in ctx.releases.iterdir() if not p.name.startswith("."))
    assert left == ["1.10.0", "1.11.0"]


@pytest.mark.parametrize("command", ["checkout-put", "checkout-put ../x", "checkout-put a b"])
def test_checkout_put_needs_a_version(tmp_path: Path, command: str):
    assert run(remote_node(tmp_path), command, checkout_tar()) == 2


def test_an_archive_that_is_not_a_checkout_is_refused(tmp_path: Path, capsys):
    ctx = remote_node(tmp_path)
    assert run(ctx, "checkout-put 1.8.0", tar_bytes([("README", b"x", 0o644)])) == 2
    assert "not a papAIa checkout" in capsys.readouterr().err
    assert not ctx.checkout.exists()


# ─────────────────────────────────────────────────────────────────────────
# end to end: the real bundle of a projected installation
# ─────────────────────────────────────────────────────────────────────────


def test_the_projected_bundle_installs_on_the_node(projected: Installation, tmp_path: Path):
    ctx = remote_node(tmp_path / "edge-host", checkout=projected.repo)
    archive = nodes.bundle_archive(projected.config, "edge")
    assert run(ctx, "bundle-put", archive) == 0
    installed = {
        p.relative_to(ctx.config_dir).as_posix() for p in ctx.config_dir.rglob("*") if p.is_file()
    }
    assert {
        "node.json",
        ".env",
        "infra/keycloak/.env",
        "link/haproxy.cfg",
        "link/node.key",
        "deployment.yaml",
    } <= installed
    assert "link-ca/ca.key" not in installed
    assert not any(name.endswith("id_ed25519") for name in installed)
    assert stat.S_IMODE((ctx.config_dir / "link/node.key").stat().st_mode) == 0o600
    assert run(ctx, "ping") == 0


# ─────────────────────────────────────────────────────────────────────────
# the node's own Python: PyYAML and nothing of papaia-ctl's runtime environment
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def node_python(tmp_path_factory) -> Path:
    """A Python as a node has it: the standard library and PyYAML. The steps node-shell
    starts with `sys.executable` run on it too."""
    root = tmp_path_factory.mktemp("node-python")
    venv.create(root, with_pip=False, symlinks=True)
    python = root / "bin" / "python3"
    site = subprocess.run(
        [python, "-c", "import site; print(site.getsitepackages()[0])"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    for name in ("yaml", "_yaml"):
        spec = importlib.util.find_spec(name)
        if spec is not None and spec.origin:
            os.symlink(Path(spec.origin).parent, Path(site) / name)
    return python


def node_modules() -> list[str]:
    """lib.node_shell, the modules its verbs import when they run, and lib.cli, which its
    hooks start."""
    source = ast.parse(Path(node_shell.__file__).read_text(encoding="utf-8"))
    imported = {
        alias.name
        for node in ast.walk(source)
        if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module is None
        for alias in node.names
    }
    assert {"backup", "doctor", "images"} <= imported
    return ["node_shell", "cli", *sorted(imported)]


def test_a_node_needs_no_python_package_but_pyyaml(node_python: Path):
    script = (
        "import importlib, sys\n"
        "for name in sys.argv[1:]:\n"
        "    try:\n"
        "        importlib.import_module(name)\n"
        "    except ImportError as exc:\n"
        "        print(f'{name}: {exc}')\n"
    )
    done = subprocess.run(
        [node_python, "-P", "-c", script, "papaia_kit", *(f"lib.{m}" for m in node_modules())],
        env={"PATH": os.environ["PATH"], "PYTHONPATH": str(REPO / "tools")},
        capture_output=True, text=True, check=False,
    )
    assert done.returncode == 0, done.stderr
    # papaia_kit itself shows that this Python lacks what a node lacks.
    assert done.stdout.splitlines() == ["papaia_kit: No module named 'papaia_kit'"]


def on_node(node_python: Path, ctx: Context, command: str, docker: str) -> tuple:
    """`command` through node-shell as a process of its own on the node's Python, with a
    `docker` that runs the shell text `docker`: (exit status, stdout, stderr)."""
    tools = ctx.checkout / "tools"
    if not (tools / "lib").exists():
        os.symlink(REPO / "tools" / "lib", tools / "lib")
    bin_dir = ctx.staging / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "docker").write_text(f"#!/bin/sh\n{docker}\n", encoding="utf-8")
    (bin_dir / "docker").chmod(0o755)
    done = subprocess.run(
        [node_python, "-P", "-m", "lib.node_shell", "--repo-root", str(ctx.checkout),
         f"--node-root={ctx.checkout.parent}"],
        env={"PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(ctx.staging),
             "PYTHONPATH": str(tools), "SSH_ORIGINAL_COMMAND": command},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=120,
    )
    return done.returncode, done.stdout, done.stderr


@pytest.fixture
def edge(projected: Installation, tmp_path: Path) -> Context:
    """Node `edge` with the projected installation's checkout and bundle."""
    ctx = remote_node(tmp_path / "edge-host", checkout=projected.repo)
    assert run(ctx, "bundle-put", nodes.bundle_archive(projected.config, "edge")) == 0
    return ctx


@pytest.mark.skipif(common.in_container(), reason="a container runs the step in place")
def test_the_role_sync_hook_runs_on_a_node(node_python: Path, edge: Context):
    code, out, err = on_node(node_python, edge, "hook keycloak-role-sync",
                             f'echo "$@" > {edge.staging}/docker-call')  # fmt: skip
    assert code == 0, err
    assert "one-shot container" in out
    call = (edge.staging / "docker-call").read_text(encoding="utf-8")
    assert call.startswith("run --rm ") and "keycloak-role-sync" in call


def test_the_doctor_of_a_node_runs_every_check(node_python: Path, edge: Context):
    code, out, err = on_node(node_python, edge, "doctor", "exit 1")
    assert code == 0, err
    checks = {c["name"]: c for c in json.loads(out)["doctor"]["checks"]}
    assert [c for c in checks.values() if "check crashed" in c["summary"]] == []
    # Both need the runtime environment; the controller's doctor runs them.
    assert checks["ctl_runtime"]["status"] == checks["state_epoch"]["status"] == "skip"


@pytest.mark.skipif(common.in_container(), reason="a container runs the step in place")
def test_the_state_of_the_start_gate_passes_the_controller_node_unchanged(
    projected: Installation, tmp_path: Path, monkeypatch
):
    """The controller's own node is a `node-shell` process too: what is uploaded arrives
    byte for byte, and the state comes back on stdout."""
    env = projected.config / ".env"
    changed = re.sub(r"(?m)^(COMPOSE_PROFILES=.+)$", r"\1,lifecycle", env.read_text("utf-8"))
    env.write_text(changed, encoding="utf-8")
    topo = two_nodes(**topology.preset_placement("dmz-edge", "edge"))
    write_topology(projected.config, topo)
    # The node's manifest says which services it has.
    topology.project(projected.config, projected.repo, topo)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (tmp_path / "state").write_text('{"generation": 4}', encoding="utf-8")
    (bin_dir / "docker").write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  volume) echo papaia_papaia-lifecycle-key ;;\n"
        "  run)\n"
        '    case "$*" in\n'
        f"      *'tar xf'*) cat > {tmp_path}/received ;;\n"
        f"      *) cat {tmp_path}/state ;;\n"
        "    esac ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    (bin_dir / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    node = executor.LocalExecutor(
        topology.Node("internal", address="10.0.2.10", executor="local"),
        repo_root=REPO, config_dir=projected.config,
    )
    payload = bytes(range(256)) * 64

    put = node.run(["startgate-state", "put"], stdin=payload, capture=True)
    assert put.returncode == 0, put.stderr
    assert (tmp_path / "received").read_bytes() == payload
    got = node.run(["startgate-state", "get"], capture=True)
    assert (got.returncode, got.stdout) == (0, '{"generation": 4}'), got.stderr

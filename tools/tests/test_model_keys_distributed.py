"""Module keys of LiteLLM when it runs on another node than the controller (#785): the
controller calls its management API through the node shell, writes the keys into its own
`.env` files and starts the modules with a new key again."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import pytest
from install_helpers import Installation
from test_cluster import FakeNode, distributed  # noqa: F401 - the fixture
from test_model_gateway import FakeLiteLLM
from test_topology import two_nodes, write_topology

from lib import cluster, common, executor, model_gateway, node_shell, topology
from lib.executor import Result

WORK_ENV = Path("infra") / "work" / ".env"


class _LiteLLM(FakeLiteLLM):
    def call(self, method, path, body=None):
        if path == "/health/readiness":
            return 200, {"status": "healthy"}
        return super().call(method, path, body)


class _Node(FakeNode):
    """Runs `model-admin` through the real node shell of this node."""

    def __init__(self, name, log, inst: Installation):
        super().__init__(name, log)
        self.inst = inst
        self.down = False

    def run(self, command, *, stdin=None, capture=False, stdout=None, timeout=None):
        if command != ["model-admin"]:
            return super().run(command, stdin=stdin)
        self.log.append((self.name, list(command)))
        if self.down:
            return Result(255, "", "ssh: connect to host edge port 22: Connection refused")
        ctx = _node_context(self.inst, self.name)
        ctx.stdin = io.BytesIO(stdin)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = node_shell.execute(ctx, "model-admin")
        return Result(code, out.getvalue(), err.getvalue())


def _node_context(inst: Installation, name: str) -> node_shell.Context:
    return node_shell.context_from_args(
        ["--repo-root", str(inst.repo), f"--controller-config={inst.config}", f"--node={name}"]
    )


@pytest.fixture
def litellm(monkeypatch) -> _LiteLLM:
    fake = _LiteLLM()
    monkeypatch.setattr(model_gateway, "local_admin", lambda config_dir, **kw: fake)
    return fake


@pytest.fixture
def nodes(distributed, monkeypatch):  # noqa: F811
    log: list = []
    found = {name: _Node(name, log, distributed) for name in ("internal", "edge")}
    monkeypatch.setattr(executor, "for_node", lambda topo, name, **kw: found[name])
    monkeypatch.setattr(cluster, "push", lambda c, names: log.append(("push", list(names))))
    return distributed, found, log


def _start(inst: Installation, **kwargs) -> int:
    return cluster.start(cluster.load(inst.config, inst.repo), **kwargs)


def _key(env_file: Path) -> str:
    return common.parse_env_file(env_file).get("WORK_LITELLM_API_KEY", "")


def test_start_makes_the_workplace_key_on_litellms_node(nodes, litellm):
    inst, found, log = nodes
    bundle = topology.bundle_dir(inst.config, "internal")
    assert _key(inst.config / WORK_ENV) == ""

    assert _start(inst) == 0

    key = _key(inst.config / WORK_ENV)
    assert key.startswith("sk-")
    assert _key(bundle / WORK_ENV) == key
    assert {node for node, command in log if command == ["model-admin"]} == {"edge"}
    # Started with the group of the controller, then again for the new key, from a new bundle.
    last_admin = max(i for i, (_, c) in enumerate(log) if c == ["model-admin"])
    after = log[last_admin + 1 :]
    # With rag on, its servers get their module keys in the same start (ADR 0031 amendment 2).
    up = next(i for i, (node, c) in enumerate(after)
              if node == "internal" and c[:1] == ["compose-up"] and "work" in c)
    assert after.index(("push", ["internal"])) < up
    assert len(after[up][1]) == len(set(after[up][1]))

    # A second start keeps the key and starts nothing again.
    log.clear()
    assert _start(inst) == 0
    assert _key(inst.config / WORK_ENV) == key
    assert not any(entry == ("push", ["internal"]) for entry in log)


def test_start_names_the_node_when_litellm_does_not_answer(nodes, litellm, monkeypatch, capsys):
    inst, found, _ = nodes
    found["edge"].down = True
    monkeypatch.setattr(cluster, "MODEL_KEYS_TIMEOUT_SECONDS", 0)

    assert _start(inst) == 3

    err = capsys.readouterr().err
    assert "module keys of LiteLLM on node 'edge' could not be checked" in err
    assert "papaia-ctl start" in err
    assert _key(inst.config / WORK_ENV) == ""


def test_a_start_of_another_node_leaves_the_keys_alone(nodes, litellm):
    inst, _, log = nodes
    topo = two_nodes(keycloak="edge", nginx="edge")
    write_topology(inst.config, topo)

    assert cluster._model_keys(
        cluster.load(inst.config, inst.repo), ["edge"], addons=False
    ) is None
    assert not litellm.calls


def test_the_connection_of_the_controller_goes_through_the_node(nodes, litellm):
    inst, _, log = nodes

    status, body = model_gateway.connect(inst.config).call("GET", "/health/readiness")

    assert (status, body) == (200, {"status": "healthy"})
    assert log == [("edge", ["model-admin"])]


def test_the_connection_stays_local_where_litellm_runs_on_the_controller(nodes, litellm):
    inst, _, log = nodes
    write_topology(inst.config, two_nodes(keycloak="edge", nginx="edge"))

    assert model_gateway.connect(inst.config) is litellm
    assert log == []


def _admin(ctx: node_shell.Context, request: object) -> int:
    ctx.stdin = io.BytesIO(json.dumps(request).encode())
    return node_shell.execute(ctx, "model-admin")


def test_the_node_shell_takes_key_management_calls_only(nodes, litellm, capsys):
    inst, _, _ = nodes
    edge = _node_context(inst, "edge")
    secret = {"method": "POST", "path": "/key/generate",
              "body": {"key_alias": "module:x", "metadata": {"note": "do-not-log"}}}

    assert _admin(edge, secret) == 0
    assert "sk-" in capsys.readouterr().out
    log = edge.audit_log.read_text(encoding="utf-8")
    assert "verb=model-admin" in log
    assert "do-not-log" not in log and "sk-" not in log

    for request in (
        {"method": "GET", "path": "/user/list", "body": None},
        {"method": "GET", "path": "/key/generate", "body": None},
        {"method": "GET", "path": "/health/readiness"},
        "nothing",
    ):
        assert _admin(edge, request) == 2, request
    assert len(litellm.calls) == 1


def test_the_node_shell_refuses_where_litellm_does_not_run(nodes, litellm, capsys):
    inst, _, _ = nodes

    assert _admin(_node_context(inst, "internal"),
                  {"method": "GET", "path": "/health/readiness", "body": None}) == 2
    assert "does not run on node 'internal'" in capsys.readouterr().err
    assert not litellm.calls

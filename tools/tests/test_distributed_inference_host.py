"""A declared inference host in a distributed installation with LiteLLM (docs/distributed.md,
"A declared inference host"). With LiteLLM on the controller node the override that puts it
behind papaia-egress is in the controller's bundle and in no other. With LiteLLM on another
node that node gets a papaia-egress of its own, which holds LiteLLM's source and nothing of
another. `topology firewall` lists the connection from the node that opens it, and `doctor`
asks the host from there. agentgateway: tests/test_agentgateway_distributed.py.
"""

from __future__ import annotations

import ipaddress
import json
import stat
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

from lib import cli, cluster, doctor, egress, hosted_model, node_shell, topology
from tests.install_helpers import Installation, run_cli
from tests.test_egress import proxy
from tests.test_hosted_model import _overlay, _set_root
from tests.test_model_endpoints import (
    ENDPOINT,
    HOST,
    KEY_VALUE,
    KEY_VAR,
    _entry,
    _gateway_key,
)
from tests.test_topology import FULL, dmz_split, two_nodes, write_topology

CORPORATE = "http://proxy.example.lan:3128"


@pytest.fixture
def installation(tmp_path: Path) -> Installation:
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    # The proxy at the edge, LiteLLM and the rest on the controller.
    write_topology(inst.config, two_nodes(nginx="edge"))
    _set_root(inst.config, **{hosted_model.TRUSTED_VAR: ENDPOINT})
    _overlay(inst.config, _entry())
    _gateway_key(inst.config)
    # As `setup` and `start` do: the trust bundle the gateway verifies the host against.
    run_cli(inst.repo, inst.config, "pki-issue")
    run_cli(inst.repo, inst.config, "render")
    return inst


@pytest.fixture
def remote(installation: Installation) -> Installation:
    # The preset places LiteLLM at the edge.
    write_topology(installation.config, dmz_split())
    run_cli(installation.repo, installation.config, "render")
    return installation


def _bundle(inst: Installation, node: str) -> Path:
    return topology.bundle_dir(inst.config, node)


def _override_in(inst: Installation, node: str) -> Path:
    name = hosted_model.override_path(inst.config).name
    return _bundle(inst, node) / "overrides" / name


def _exit_config(inst: Installation, node: str) -> dict:
    return json.loads((_bundle(inst, node) / egress.CONFIG_FILE).read_text(encoding="utf-8"))


def _manifest(inst: Installation, node: str) -> dict:
    return json.loads((_bundle(inst, node) / "node.json").read_text(encoding="utf-8"))


def _node_context(inst: Installation, node: str) -> node_shell.Context:
    return node_shell.context_from_args(
        [
            f"--repo-root={inst.repo}",
            f"--controller-config={inst.config}",
            f"--node={node}",
        ]
    )


def test_the_controller_starts_litellm_behind_the_exit(installation, monkeypatch):
    shipped = _override_in(installation, "internal")

    assert shipped.read_bytes() == hosted_model.override_path(installation.config).read_bytes()
    assert not _override_in(installation, "edge").exists()
    assert not (_bundle(installation, "edge") / egress.CONFIG_FILE).exists()
    assert egress.SERVICE not in _manifest(installation, "edge")["compose_services"]

    monkeypatch.setattr(node_shell, "_network_exists", lambda _name: True)
    assert str(shipped) in node_shell.compose_files(_node_context(installation, "internal"))


def test_the_key_of_the_host_goes_to_the_node_of_litellm_only(installation):
    gateway = _bundle(installation, "internal") / "ai" / "litellm" / ".env"
    edge = _bundle(installation, "edge")

    assert f"{KEY_VAR}={KEY_VALUE}" in gateway.read_text(encoding="utf-8")
    assert not any(
        KEY_VALUE in path.read_text(encoding="utf-8", errors="replace")
        for path in edge.rglob("*")
        if path.is_file()
    )


def test_removing_the_route_removes_the_override_from_the_bundle(installation):
    _set_root(installation.config, **{hosted_model.TRUSTED_VAR: ""})
    (installation.config / "overlay" / "ai" / "litellm" / "config.yaml").unlink()

    run_cli(installation.repo, installation.config, "render")

    assert not _override_in(installation, "internal").exists()


# ─────────────────────────────────────────────────────────────────────────
# LiteLLM on another node than the controller
# ─────────────────────────────────────────────────────────────────────────


def test_the_node_of_litellm_gets_an_exit_for_litellm_alone(remote):
    own = json.loads((remote.config / egress.CONFIG_FILE).read_text(encoding="utf-8"))
    config = _exit_config(remote, "edge")

    [source] = config["sources"]
    assert source == next(s for s in own["sources"] if s["name"] == hosted_model.SOURCE)
    assert source["allow"] == [{"host": HOST, "ports": [8443]}]
    assert config["protected"] == own["protected"] and config["upstream"] is None
    assert egress.SERVICE in _manifest(remote, "edge")["compose_services"]
    assert _override_in(remote, "edge").read_bytes() == (
        hosted_model.override_path(remote.config).read_bytes())
    assert not _override_in(remote, "internal").exists()
    assert (_bundle(remote, "edge") / "certs" / "trust" / "ca-bundle.pem").is_file()
    assert not (_bundle(remote, "edge") / egress.UPSTREAM_PASSWORD_FILE).exists()
    env = (_bundle(remote, "edge") / "ai" / "litellm" / ".env").read_text(encoding="utf-8")
    assert f"{KEY_VAR}={KEY_VALUE}" in env


def test_every_file_the_exit_mounts_is_on_the_node(remote):
    info = _manifest(remote, "edge")
    [service] = [
        s for s in topology.services_of(remote.repo, [egress.PROFILE]) if s.name == egress.SERVICE
    ]

    missing = [
        rel for rel in service.config_mounts()
        if rel not in info["state_dirs"] and not (_bundle(remote, "edge") / rel).exists()
    ]

    assert missing == []


def test_a_host_that_is_not_declared_stays_out_of_reach_from_the_node(remote):
    config = proxy.load_config(_exit_config(remote, "edge"))
    address = [ipaddress.ip_address("93.184.215.14")]

    def refusal(host: str, port: int, source: str = hosted_model.SOURCE) -> str | None:
        return proxy.decide(config, source, host, port, address, set()).error_code

    assert refusal(HOST, 8443) is None
    assert refusal("example.org", 443) == "not_allowed"
    assert refusal(HOST, 443) == "not_allowed"
    assert refusal(HOST, 8443, hosted_model.AGENTGATEWAY_SOURCE) == "unknown_source"


def test_the_password_of_the_corporate_proxy_goes_with_its_user(remote):
    password = remote.config / egress.UPSTREAM_PASSWORD_FILE
    password.parent.mkdir(parents=True, exist_ok=True)
    password.write_text("proxy-password\n", encoding="utf-8")
    password.chmod(0o600)
    copy = _bundle(remote, "edge") / egress.UPSTREAM_PASSWORD_FILE

    _set_root(remote.config, PAPAIA_EGRESS_UPSTREAM_PROXY="http://papaia@proxy.example.lan:3128")
    run_cli(remote.repo, remote.config, "render")

    assert copy.read_bytes() == password.read_bytes()
    assert stat.S_IMODE(copy.stat().st_mode) == 0o600
    assert _exit_config(remote, "edge")["upstream"]["user"] == "papaia"

    _set_root(remote.config, PAPAIA_EGRESS_UPSTREAM_PROXY=CORPORATE)
    run_cli(remote.repo, remote.config, "render")

    assert not copy.exists()


def test_the_node_starts_the_exit_and_reads_its_files_as_their_owner(remote, monkeypatch):
    found = cluster.load(remote.config, remote.repo)
    assert topology.EGRESS_SERVICE in found.services_on("edge")
    # The controller keeps its own.
    assert topology.EGRESS_SERVICE in found.services_on("internal")

    monkeypatch.setattr(node_shell, "_network_exists", lambda _name: True)
    context = _node_context(remote, "edge")
    assert egress.SERVICE in node_shell.compose_targets(context, [topology.EGRESS_SERVICE])
    assert str(_override_in(remote, "edge")) in node_shell.compose_files(context)
    assert egress.SERVICE in node_shell._reads_bundle_files(context)


def test_removing_the_route_takes_the_exit_off_the_node(remote):
    _set_root(remote.config, **{hosted_model.TRUSTED_VAR: ""})
    (remote.config / "overlay" / "ai" / "litellm" / "config.yaml").unlink()

    run_cli(remote.repo, remote.config, "render")

    assert not _override_in(remote, "edge").exists()
    assert not (_bundle(remote, "edge") / egress.CONFIG_FILE).exists()
    assert egress.SERVICE not in _manifest(remote, "edge")["compose_services"]
    found = cluster.load(remote.config, remote.repo)
    assert topology.EGRESS_SERVICE not in found.services_on("edge")


def _project(inst: Installation) -> int:
    return cli.main(
        ["--repo-root", str(inst.repo), "--config-dir", str(inst.config), "topology-project"]
    )


@pytest.mark.parametrize("placement", [{"nginx": "edge"}, {}])
def test_a_projection_with_litellm_on_the_controller_keeps_the_exit(installation, placement):
    write_topology(installation.config, two_nodes(**placement))

    assert _project(installation) == 0
    assert _override_in(installation, "internal").is_file()


def test_a_projection_without_a_render_gives_the_node_its_exit(installation):
    # As `node add` or `addon start` project: from a changed topology, without a render.
    write_topology(installation.config, dmz_split())

    assert _project(installation) == 0
    [source] = _exit_config(installation, "edge")["sources"]
    assert source["name"] == hosted_model.SOURCE


def test_a_projection_without_the_exits_configuration_writes_nothing(installation, capsys):
    write_topology(installation.config, dmz_split())
    (installation.config / egress.CONFIG_FILE).unlink()
    capsys.readouterr()

    code = _project(installation)

    assert code == 3
    assert "No node bundle was written" in capsys.readouterr().err
    assert not (_bundle(installation, "edge") / "ai" / "litellm" / ".env").exists()


def test_a_restart_for_new_keys_reports_the_refused_projection(installation):
    write_topology(installation.config, dmz_split())
    (installation.config / egress.CONFIG_FILE).unlink()
    found = cluster.load(installation.config, installation.repo)

    [problem] = cluster._restart_for_new_keys(
        found, ["internal", "edge"], ["papaia-work"], addons=False
    )

    assert "No node bundle was written" in problem


# ─────────────────────────────────────────────────────────────────────────
# topology firewall
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture(params=["internal", "edge"])
def placed(request, installation: Installation) -> tuple[Installation, str]:
    """The installation with LiteLLM on the controller or at the edge."""
    if request.param == "edge":
        write_topology(installation.config, dmz_split())
        run_cli(installation.repo, installation.config, "render")
    return installation, request.param


def _firewall(inst: Installation, capsys, fmt: str = "json") -> str:
    capsys.readouterr()
    code = cli.main(
        [
            "--repo-root",
            str(inst.repo),
            "--config-dir",
            str(inst.config),
            "topology-firewall",
            f"--format={fmt}",
        ]
    )
    assert code == 0
    return capsys.readouterr().out


@pytest.mark.parametrize(
    ("no_proxy", "through_proxy"),
    [("", True), (HOST, False), (HOST.partition(".")[2], False)],
)
def test_the_firewall_matrix_names_the_corporate_proxy_in_front_of_the_host(
    placed, capsys, no_proxy, through_proxy
):
    inst, node = placed
    _set_root(inst.config, PAPAIA_EGRESS_UPSTREAM_PROXY=CORPORATE, PAPAIA_EGRESS_NO_PROXY=no_proxy)

    rows = json.loads(_firewall(inst, capsys))

    [host] = [r for r in rows if r["to_address"] == HOST]
    assert host["from"] == ("corporate proxy" if through_proxy else node)
    proxied = [(r["from"], r["port"]) for r in rows if r["to_address"] == "proxy.example.lan"]
    assert proxied == ([(node, 3128)] if through_proxy else [])


@pytest.mark.parametrize("fmt", ["table", "json", "csv"])
def test_the_firewall_matrix_names_the_model_server(placed, capsys, fmt):
    inst, node = placed

    out = _firewall(inst, capsys, fmt)

    if fmt != "json":
        assert HOST in out and "8443" in out and "K-20" in out
        return
    [rule] = [r for r in json.loads(out) if r["to_address"] == HOST]
    assert (rule["from"], rule["port"], rule["protocol"]) == (node, 8443, "tcp")
    assert rule["purpose"].startswith("K-20")


# ─────────────────────────────────────────────────────────────────────────
# doctor
# ─────────────────────────────────────────────────────────────────────────


def _doctor(inst: Installation, node: str, run) -> doctor.Context:
    """As `doctor` runs on a node: its view is the node's bundle. On the controller the
    files are the configuration directory's, elsewhere the bundle is all there is
    (lib/node_shell.py)."""
    view = _bundle(inst, node)
    return doctor.Context(
        view,
        inst.repo,
        run=run,
        probes=None,
        now=datetime.now(timezone.utc),
        files_dir=inst.config if node == "internal" else view,
    )


def _answering(calls: list, answer: str):
    def run(argv, _timeout):
        calls.append(argv)
        return types.SimpleNamespace(returncode=0, stdout=answer + "\n", stderr="")

    return run


def test_the_doctor_of_the_controller_asks_the_host(installation, monkeypatch):
    calls: list[list[str]] = []
    monkeypatch.setattr(doctor, "_gateway_container", lambda _ctx: ("litellm-1", "running"))

    context = _doctor(installation, "internal", _answering(calls, '["ok"]'))
    result = doctor.check_model_endpoints(context)

    assert result.status == doctor.PASS, result.summary
    assert calls[0][-1] == f"https://{HOST}:8443"


@pytest.mark.parametrize(
    ("answer", "status_"),
    [('["ok"]', doctor.PASS), ('["unreachable"]', doctor.FAIL), ('["exit"]', doctor.FAIL)],
)
def test_the_doctor_of_the_gateways_node_asks_the_host_from_there(
    remote, monkeypatch, answer, status_
):
    calls: list[list[str]] = []
    monkeypatch.setattr(doctor, "_gateway_container", lambda _ctx: ("litellm-1", "running"))

    context = _doctor(remote, "edge", _answering(calls, answer))
    result = doctor.check_model_endpoints(context)

    assert result.status == status_, result.summary
    assert calls[0][:3] == ["docker", "exec", "litellm-1"]
    assert calls[0][-1] == f"https://{HOST}:8443"
    if status_ == doctor.FAIL:
        assert f"{HOST}:8443" in result.summary


def test_the_doctor_of_the_controller_leaves_the_host_to_the_gateways_node(remote):
    calls: list[list[str]] = []

    result = doctor.check_model_endpoints(_doctor(remote, "internal", _answering(calls, "[]")))

    assert (result.status, calls) == (doctor.SKIP, [])
    assert "another node" in result.summary


@pytest.mark.parametrize(
    ("answer", "status_", "words"),
    [
        (doctor.FAIL, doctor.FAIL, "node edge: inference.example.lan:8443: did not answer"),
        (doctor.PASS, doctor.PASS, "node edge: inference.example.lan:8443"),
        (None, doctor.FAIL, "node edge is unreachable (timed out)"),
    ],
)
def test_the_doctor_of_the_controller_reports_what_the_gateways_node_found(
    remote, answer, status_, words
):
    # `doctor` on the controller names the host, not only a failing check of the node.
    report = doctor.DoctorReport(
        "2027-01-01T00:00:00Z",
        "1.17.0",
        [doctor.CheckResult("model_endpoints", doctor.SKIP, "runs on another node", {})],
    )
    said = f"{HOST}:8443: did not answer" if answer == doctor.FAIL else f"{HOST}:8443 answers"
    check = {"name": "model_endpoints", "status": answer, "summary": said, "details": {}}
    found = None if answer is None else {"doctor": {"checks": [check]}}
    answers: dict[str, dict | None] = {}

    cluster._model_endpoints_of_node(
        cluster.load(remote.config, remote.repo),
        report,
        answers,
        {"edge": "timed out"},
        lambda name: answers.update({name: found}),
    )

    [result] = report.checks
    assert result.status == status_ and words in result.summary


def test_the_doctor_of_the_controller_asks_no_node_for_a_gateway_beside_it(installation):
    report = doctor.DoctorReport(
        "2027-01-01T00:00:00Z",
        "1.17.0",
        [doctor.CheckResult("model_endpoints", doctor.SKIP, "no model route", {})],
    )
    asked: list[str] = []

    cluster._model_endpoints_of_node(
        cluster.load(installation.config, installation.repo), report, {}, {}, asked.append
    )

    assert asked == [] and report.checks[0].summary == "no model route"


def test_the_doctor_of_the_gateways_node_asks_no_add_on_source_of_its_exit(remote, monkeypatch):
    # The controller's add-ons declare egress; the exit on the node serves none of them.
    monkeypatch.setattr(egress, "declarations", lambda *_: [{"name": "probe"}])
    monkeypatch.setattr(doctor, "_core_container", lambda _ctx, _s: ("egress-1", "running"))

    result = doctor.check_egress(_doctor(remote, "edge", _answering([], "")))

    assert result.status == doctor.PASS, result.summary
    assert result.details["sources"] == [hosted_model.SOURCE]

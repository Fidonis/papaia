"""A declared inference host in a distributed installation with LiteLLM on the controller node
(docs/model-gateway.md, "An inference host of your own"): the override that puts LiteLLM behind
papaia-egress is in the controller's bundle and in no other, `topology firewall` lists the
connection to the model server, and `doctor` asks the host from the controller's view.
"""

from __future__ import annotations

import json
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

from lib import cli, cluster, doctor, hosted_model, node_shell, topology
from tests.install_helpers import Installation, run_cli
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


@pytest.fixture
def installation(tmp_path: Path) -> Installation:
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    # The proxy at the edge, LiteLLM and the rest on the controller.
    write_topology(inst.config, two_nodes(nginx="edge"))
    _set_root(inst.config, **{hosted_model.TRUSTED_VAR: ENDPOINT})
    _overlay(inst.config, _entry())
    _gateway_key(inst.config)
    run_cli(inst.repo, inst.config, "render")
    return inst


def _override_in(inst: Installation, node: str) -> Path:
    name = hosted_model.override_path(inst.config).name
    return topology.bundle_dir(inst.config, node) / "overrides" / name


def test_the_controller_starts_litellm_behind_the_exit(installation, monkeypatch):
    shipped = _override_in(installation, "internal")

    assert shipped.read_bytes() == hosted_model.override_path(installation.config).read_bytes()
    assert not _override_in(installation, "edge").exists()

    monkeypatch.setattr(node_shell, "_network_exists", lambda _name: True)
    context = node_shell.context_from_args(
        [
            f"--repo-root={installation.repo}",
            f"--controller-config={installation.config}",
            "--node=internal",
        ]
    )
    assert str(shipped) in node_shell.compose_files(context)


def test_the_key_of_the_host_goes_to_the_node_of_litellm_only(installation):
    gateway = topology.bundle_dir(installation.config, "internal") / "ai" / "litellm" / ".env"
    edge = topology.bundle_dir(installation.config, "edge")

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


def _project(inst: Installation) -> int:
    return cli.main(
        ["--repo-root", str(inst.repo), "--config-dir", str(inst.config), "topology-project"]
    )


@pytest.mark.parametrize("placement", [{"nginx": "edge"}, {}])
def test_a_projection_with_litellm_on_the_controller_keeps_the_exit(installation, placement):
    write_topology(installation.config, two_nodes(**placement))

    assert _project(installation) == 0
    assert _override_in(installation, "internal").is_file()


def test_a_projection_without_a_render_refuses_litellm_off_the_controller(installation, capsys):
    # As `node add` or `addon start` project: from a changed topology, without a render.
    write_topology(installation.config, dmz_split())
    edge = topology.bundle_dir(installation.config, "edge")
    capsys.readouterr()

    code = _project(installation)

    assert code == 3
    assert "controller node 'internal'" in capsys.readouterr().err
    assert not (edge / "ai" / "litellm" / ".env").exists()


def test_a_restart_for_new_keys_reports_the_refused_projection(installation):
    write_topology(installation.config, dmz_split())
    found = cluster.load(installation.config, installation.repo)

    [problem] = cluster._restart_for_new_keys(
        found, ["internal", "edge"], ["papaia-work"], addons=False
    )

    assert "controller node 'internal'" in problem


def _firewall(inst: Installation, capsys) -> list[tuple[str, str, int, str]]:
    capsys.readouterr()
    code = cli.main(
        [
            "--repo-root",
            str(inst.repo),
            "--config-dir",
            str(inst.config),
            "topology-firewall",
            "--format=json",
        ]
    )
    assert code == 0
    return [
        (r["from"], r["to_address"], r["port"], r["purpose"])
        for r in json.loads(capsys.readouterr().out)
    ]


@pytest.mark.parametrize(
    ("no_proxy", "through_proxy"),
    [("", True), (HOST, False), (HOST.partition(".")[2], False)],
)
def test_the_firewall_matrix_names_the_corporate_proxy_in_front_of_the_host(
    installation, capsys, no_proxy, through_proxy
):
    _set_root(
        installation.config,
        PAPAIA_EGRESS_UPSTREAM_PROXY="http://proxy.example.lan:3128",
        PAPAIA_EGRESS_NO_PROXY=no_proxy,
    )

    rows = _firewall(installation, capsys)

    [host] = [r for r in rows if r[1] == HOST]
    assert host[0] == ("corporate proxy" if through_proxy else "internal")
    proxy = [(r[0], r[2]) for r in rows if r[1] == "proxy.example.lan"]
    assert proxy == ([("internal", 3128)] if through_proxy else [])


@pytest.mark.parametrize("fmt", ["table", "json", "csv"])
def test_the_firewall_matrix_names_the_model_server(installation, capsys, fmt):
    capsys.readouterr()
    code = cli.main(
        [
            "--repo-root",
            str(installation.repo),
            "--config-dir",
            str(installation.config),
            "topology-firewall",
            f"--format={fmt}",
        ]
    )
    out = capsys.readouterr().out

    assert code == 0
    if fmt != "json":
        assert HOST in out and "8443" in out and "K-20" in out
        return
    [rule] = [r for r in json.loads(out) if r["to_address"] == HOST]
    assert (rule["from"], rule["port"], rule["protocol"]) == ("internal", 8443, "tcp")
    assert rule["purpose"].startswith("K-20")


def test_the_doctor_of_the_controller_asks_the_host(installation, monkeypatch):
    calls: list[list[str]] = []

    def run(argv, _timeout):
        calls.append(argv)
        return types.SimpleNamespace(returncode=0, stdout='["ok"]\n', stderr="")

    monkeypatch.setattr(doctor, "_gateway_container", lambda _ctx: ("litellm-1", "running"))
    # As `doctor` runs on the controller: its view is its node's bundle, the files are the
    # configuration directory's (lib/node_shell.py).
    context = doctor.Context(
        topology.bundle_dir(installation.config, "internal"),
        installation.repo,
        run=run,
        probes=None,
        now=datetime.now(timezone.utc),
        files_dir=installation.config,
    )

    result = doctor.check_model_endpoints(context)

    assert result.status == doctor.PASS, result.summary
    assert calls[0][-1] == f"https://{HOST}:8443"

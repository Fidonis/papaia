"""`doctor` in a distributed installation: the controller reads the installation's files,
a node checks only what it runs (#755)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from install_helpers import Installation, run_cli
from stack_helpers import FakeDocker, ps_line
from test_cluster import fake_cluster, node_doctor
from test_doctor import probes
from test_topology import FULL, dmz_split, two_nodes, write_topology

from lib import (
    catalog,
    cluster,
    common,
    doctor,
    edge_guard,
    egress,
    keycloak_role_sync,
    module_health,
    node_shell,
    paperless_gate_users,
    realm_sync,
    status,
    topology,
)
from lib.doctor import FAIL, PASS, SKIP

# The checks that read what `render`, `start` and `npm-provision` write.
FILE_CHECKS = ("model_gateway_content", "egress", "edge_app_origin")


def _installation(tmp_path: Path, topo: topology.Topology) -> Installation:
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    write_topology(inst.config, topo)
    run_cli(inst.repo, inst.config, "render")
    return inst


class _Docker(FakeDocker):
    """A Docker whose probe containers do not run."""

    def __call__(self, cmd, timeout):
        if list(cmd[:2]) == ["docker", "run"]:
            return status.CommandResult(125, "", "no probe in this test")
        return super().__call__(cmd, timeout)


def _docker() -> FakeDocker:
    """The controller's containers that the file checks look for."""
    return _Docker(
        [ps_line("papaia-egress-1", "running", "Up 2 hours", egress.SERVICE, project="papaia")]
    )


@pytest.fixture
def fake_host(monkeypatch):
    docker = _docker()
    monkeypatch.setattr(status, "run_command", docker)
    monkeypatch.setattr(doctor, "Probes", probes)
    return docker


def _rows(report: doctor.DoctorReport) -> dict[str, doctor.CheckResult]:
    return {check.name: check for check in report.checks}


def _controller_report(inst: Installation, monkeypatch) -> dict[str, doctor.CheckResult]:
    version = "1.0.0"
    found, _ = fake_cluster(
        inst,
        monkeypatch,
        internal={"answers": {"doctor": node_doctor(version)}},
        edge={"answers": {"doctor": node_doctor(version)}},
    )
    return _rows(cluster.run_doctor(found))


def _node_report(inst: Installation, name: str, tmp_path: Path, capsys) -> dict[str, dict]:
    """What `doctor` answers through the node shell of `name`."""
    ctx = node_shell.context_from_args(
        ["--repo-root", str(inst.repo), f"--controller-config={inst.config}", f"--node={name}"]
    )
    if name != topology.load_config(inst.config).controller:
        # A node other than the controller has only its bundle.
        ctx.config_dir, ctx.remote = ctx.bundle, True
    capsys.readouterr()
    assert node_shell.verb_doctor(ctx, []) == 0
    answer = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    return {check["name"]: check for check in answer["doctor"]["checks"]}


def test_the_controller_reads_the_files_of_the_installation(tmp_path, monkeypatch, fake_host):
    inst = _installation(tmp_path, dmz_split())
    # What `start` renders on the controller, and LiteLLM's node gets a copy of.
    egress_config = inst.config / egress.CONFIG_FILE
    assert egress_config.is_file()
    bundle = topology.bundle_dir(inst.config, "internal")
    assert not (bundle / egress.CONFIG_FILE).exists()
    assert not (bundle / "ai" / "litellm" / "config.yaml").exists()

    rows = _controller_report(inst, monkeypatch)

    assert rows["model_gateway_content"].status == PASS
    assert rows["model_gateway_classes"].status != FAIL, rows["model_gateway_classes"].summary
    assert rows["egress"].status == PASS, rows["egress"].summary
    assert rows["halt"].status == PASS, rows["halt"].summary
    assert rows["rendered_files"].status == PASS, rows["rendered_files"].summary


def test_the_controller_probes_its_own_modules_only(tmp_path, monkeypatch, fake_host):
    # LibreChat and its web search on the edge: the sandbox server's module is not here.
    inst = _installation(
        tmp_path, two_nodes(keycloak="edge", librechat="edge", websearch="edge")
    )
    listed = module_health.load_entries(inst.config)
    assert listed, "render writes the platform catalog on the controller"
    remote_addon = module_health.Addon("elsewhere", "elsewhere", {}, "elsewhere-net", ())
    monkeypatch.setattr(
        module_health,
        "load_entries",
        lambda config_dir: (
            [*listed, module_health.Entry(
                "elsewhere", "elsewhere", "1.0.0", catalog.RUNNING, "http://elsewhere:8000")]
            if Path(config_dir) == inst.config else None
        ),
    )
    # The installation knows the add-on of the other node, the controller's bundle does not.
    monkeypatch.setattr(
        module_health, "active_addons", lambda config_dir, repo_root: [remote_addon]
    )

    rows = _controller_report(inst, monkeypatch)

    assert "no platform catalog yet" not in rows["revocations_age"].summary
    probed = {
        module["module"]: {health["status"] for health in module["health"]}
        for module in rows["modules"].details["modules"]
    }
    texts = {
        module["module"]: " ".join(health["text"] for health in module["health"])
        for module in rows["modules"].details["modules"]
    }
    for module in ("core:librechat-websearch", "elsewhere"):
        assert probed[module] == {SKIP}, (module, texts[module])
        assert "runs on another node" in texts[module]
    assert "another node" not in texts["core:work"]

def test_the_controller_node_answers_with_the_same_files(tmp_path, capsys, fake_host):
    inst = _installation(tmp_path, dmz_split())

    rows = _node_report(inst, "internal", tmp_path, capsys)

    assert rows["model_gateway_content"]["status"] == PASS
    assert rows["model_gateway_classes"]["status"] != FAIL
    assert rows["egress"]["status"] == PASS


def test_the_guard_of_the_controllers_proxy_is_read_from_the_installation(
    tmp_path, monkeypatch, fake_host
):
    topo = two_nodes(**topology.preset_placement("dmz-split", "edge"))
    topo.placement["nginx"] = "internal"
    inst = _installation(tmp_path, topo)
    bases = edge_guard.app_host_bases(common.parse_env_file(inst.config / ".env"))
    assert bases, "the fixture needs host names"
    for target, block in (
        (edge_guard.HTTP_TARGET, edge_guard.http_block(bases)),
        (edge_guard.SERVER_TARGET, edge_guard.server_block()),
    ):
        path = edge_guard.host_path(inst.config, target)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(block, encoding="utf-8")
    fake_host.ps_result = status.CommandResult(
        0,
        ps_line("papaia-nginx-1", "running", "Up 2 hours", doctor.EDGE_SERVICE, project="papaia")
        + "\n",
        "",
    )

    rows = _controller_report(inst, monkeypatch)

    assert "is missing or unreadable" not in rows["edge_app_origin"].summary


def test_a_node_skips_what_runs_elsewhere(tmp_path, capsys, fake_host):
    # LiteLLM and the mail relay on the controller, identity and the proxy on the edge.
    topo = two_nodes(keycloak="edge", nginx="edge")
    inst = _installation(tmp_path, topo)

    rows = _node_report(inst, "edge", tmp_path, capsys)

    for name in ("model_gateway_content", "model_gateway_classes", "egress", "smtp"):
        assert rows[name]["status"] == SKIP, (name, rows[name]["summary"])
        assert "another node" in rows[name]["summary"], (name, rows[name]["summary"])


def test_the_controller_skips_the_mail_relay_of_another_node(tmp_path, monkeypatch, fake_host):
    inst = _installation(tmp_path, dmz_split())

    rows = _controller_report(inst, monkeypatch)

    assert rows["smtp"].status == SKIP
    assert "another node" in rows["smtp"].summary


def test_one_host_is_checked_as_before(tmp_path, fake_host):
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    run_cli(inst.repo, inst.config, "render")

    rows = _rows(doctor.run_checks(inst.config, inst.repo))

    assert rows["model_gateway_content"].status == PASS
    assert not any("another node" in row.summary for row in rows.values())


def test_the_gate_list_is_read_from_the_installation(tmp_path, monkeypatch, fake_host):
    """`realm sync` writes the list of the Paperless gate on the controller, not into the
    bundle of the controller's node."""
    inst = _installation(tmp_path, dmz_split())
    seen: list[Path] = []

    def health(config_dir, repo_root, root):
        seen.append(config_dir)
        return "skip", "no active add-on", {}

    monkeypatch.setattr(paperless_gate_users, "health", health)
    _controller_report(inst, monkeypatch)
    assert seen == [inst.config]


def test_the_realm_is_compared_with_the_installation(tmp_path):
    """The bundle knows the add-ons of one node, the realm those of the installation."""
    seen: list[Path] = []
    keycloak = SimpleNamespace(service="keycloak", health=status.Health.HEALTHY)
    ctx = SimpleNamespace(
        configured=True,
        config_dir=tmp_path / "bundle",
        files_dir=tmp_path / "config",
        repo_root=tmp_path,
        tree={"": {}, keycloak_role_sync._KEYCLOAK_NODE: {realm_sync.SYNC_SECRET_KEY: "s3cret"}},
        probes=SimpleNamespace(
            in_container=lambda: False,
            realm_check=lambda config_dir, repo_root: seen.append(config_dir) or (0, ""),
        ),
        status_report=lambda: SimpleNamespace(
            modules=[SimpleNamespace(kind="core", containers=[keycloak])]
        ),
    )
    assert doctor.check_realm(ctx).status == PASS
    assert seen == [tmp_path / "config"]

"""agentgateway in a distributed installation: placement, what each node is given, the
connections of the link and the switch between the two gateways. No Docker: what runs on a
node is read from its bundle and from the Compose files."""

from __future__ import annotations

import io
import json
import subprocess
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from install_helpers import REPO, Installation, run_cli
from test_cluster import NODE_FLAGS, FakeNode
from test_hosted_model import _overlay, _set_root
from test_model_endpoints import ENDPOINT, HOST, KEY_VALUE, _entry, _gateway_key
from test_replay import _service_module
from test_topology import FULL, dmz_split, two_nodes, write_topology

from lib import (
    agentgateway,
    audit,
    cli,
    cluster,
    cluster_data,
    common,
    doctor,
    egress,
    envtree,
    executor,
    gateway_address,
    hosted_model,
    link,
    model_file,
    model_usage,
    node_shell,
    nodes,
    replay_access,
    topology,
)

AGENTGATEWAY_FULL = [f for f in FULL if not f.startswith("--model-gateway")] + [
    "--model-gateway=agentgateway",
]
OVERRIDE = "overrides/docker-compose.agentgateway.override.yml"
SECRET_FILES = (
    "ai/agentgateway/secrets/db-password",
    "ai/agentgateway/secrets/server-db-password",
    "ai/agentgateway/secrets/replay-db-password",
)


# The memory service and LocalAI both listen on 8080; a gateway on another node than both
# reaches only one of them, with either gateway. So the tests of the memory leave LocalAI off.
MEMORY_ONLY = ("--enable-memory=true", "--enable-local-ai=false")


def installation(tmp_path: Path, topo: topology.Topology, *flags: str) -> Installation:
    inst = Installation(tmp_path, AGENTGATEWAY_FULL)
    inst.setup(*AGENTGATEWAY_FULL, *flags)
    write_topology(inst.config, topo)
    run_cli(inst.repo, inst.config, "render")
    return inst


@pytest.fixture
def split(tmp_path: Path) -> Installation:
    return installation(tmp_path, dmz_split())


def profiles(inst: Installation) -> list[str]:
    return common.parse_env_file(inst.config / ".env")["COMPOSE_PROFILES"].split(",")


def bundle(inst: Installation, node: str) -> Path:
    return topology.bundle_dir(inst.config, node)


def manifest(inst: Installation, node: str) -> dict:
    return json.loads((bundle(inst, node) / "node.json").read_text(encoding="utf-8"))


def override(inst: Installation, node: str) -> dict:
    path = bundle(inst, node) / OVERRIDE
    return yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else {}


def plan(inst: Installation) -> link.LinkPlan:
    topo = topology.load_config(inst.config)
    return link.plan(topo, profiles(inst), topology.validation_env(inst.config, inst.repo))


# ─────────────────────────────────────────────────────────────────────────
# setup and placement
# ─────────────────────────────────────────────────────────────────────────


def test_a_distributed_setup_runs_agentgateway_alone(tmp_path: Path):
    inst = Installation(tmp_path, AGENTGATEWAY_FULL)
    inst.setup(*AGENTGATEWAY_FULL, *NODE_FLAGS)
    assert "agentgateway" in profiles(inst) and "litellm" not in profiles(inst)
    topo = topology.load_config(inst.config)
    # The preset places LiteLLM on the edge; agentgateway stands in its place.
    assert topo.node_of("agentgateway") == "edge"


@pytest.mark.parametrize(
    ("flags", "gateway"),
    [((), "agentgateway"), (("--enable-litellm=false",), "agentgateway"),
     (("--enable-litellm=true",), "litellm"), (("--model-gateway=litellm",), "litellm")],
    ids=["default", "litellm-off", "litellm-on", "asked-litellm"])
def test_a_first_distributed_setup_chooses_agentgateway_unless_told_otherwise(
        tmp_path: Path, flags: tuple[str, ...], gateway: str):
    bare = [f for f in FULL if not f.startswith("--model-gateway")]
    inst = Installation(tmp_path, bare)
    inst.setup(*bare, *NODE_FLAGS, *flags)
    other = {"litellm", "agentgateway"} - {gateway}
    assert gateway in profiles(inst) and not other & set(profiles(inst))
    # A repeated setup changes nothing.
    inst.setup()
    assert gateway in profiles(inst) and not other & set(profiles(inst))


def test_a_distributed_installation_from_before_keeps_litellm(tmp_path: Path):
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL, *NODE_FLAGS)
    # What an earlier release left: no gateway setting.
    path = inst.config / ".env"
    setting = f"{gateway_address.SETTING}=".encode()
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(line for line in lines if not line.startswith(setting)))
    inst.setup()
    assert "litellm" in profiles(inst) and "agentgateway" not in profiles(inst)


@pytest.mark.parametrize("proxy", ["internal_nginx", "external_proxy"])
@pytest.mark.parametrize("preset", ["dmz-split", "dmz-edge"])
def test_the_default_of_a_first_setup_gives_its_node_everything(
        tmp_path: Path, preset: str, proxy: str):
    bare = [f for f in FULL if not f.startswith("--model-gateway")]
    # Behind an own proxy too, no word about forwards: nothing was there to forward to.
    flags = [*NODE_FLAGS[:3], f"--preset={preset}", f"--reverse-proxy-provider={proxy}"]
    inst = Installation(tmp_path, bare)
    inst.setup(*bare, *flags)
    run_cli(inst.repo, inst.config, "render")
    node = topology.load_config(inst.config).node_of("agentgateway")
    assert "agentgateway" in manifest(inst, node)["compose_services"]
    assert _missing(inst, node) == []
    for rel in (*SECRET_FILES, "ai/agentgateway/config/config.yaml"):
        assert (bundle(inst, node) / rel).is_file()


def test_the_two_gateways_do_not_run_side_by_side(split: Installation, capsys):
    code = cli.main(["--repo-root", str(split.repo), "--config-dir", str(split.config),
                     "setup", "--env=papaia", "--enable-litellm=true"])
    assert code != 0
    assert "side by side" in capsys.readouterr().err


def test_a_switch_takes_the_other_gateway_out_and_keeps_litellms_settings(tmp_path: Path):
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL, *NODE_FLAGS)
    before = common.parse_env_file(inst.config / "ai/litellm/.env")
    out = io.StringIO()
    with redirect_stdout(out):
        inst.setup("--model-gateway=agentgateway")
    assert "does not run the two gateways side by side" in out.getvalue()
    assert "migrate-report" in out.getvalue()
    assert "agentgateway" in profiles(inst) and "litellm" not in profiles(inst)
    after = common.parse_env_file(inst.config / "ai/litellm/.env")
    for key in ("LITELLM_MASTER_KEY", "LITELLM_SALT_KEY", "POSTGRES_PASSWORD"):
        assert after.get(key) == before.get(key)
    inst.setup("--model-gateway=litellm")
    assert "litellm" in profiles(inst) and "agentgateway" not in profiles(inst)


def _answered_yes(inst: Installation, sets: dict) -> None:
    """What the release upgraded from leaves before it runs this one's setup: the settings
    of the yes, and nothing that a setup of this release writes."""
    path = inst.config / ".env"
    alias = f"{gateway_address.ALIAS_KEY}=".encode()
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(line for line in lines if not line.startswith(alias)))
    common.write_env_file(path, sets["env"])


def test_the_upgrade_switches_with_the_gateway_settings_alone(tmp_path: Path, capsys):
    manifest = yaml.safe_load((REPO / "changes" / "1.16.0.yaml").read_text("utf-8"))
    entries = {e["id"]: e for e in manifest["entries"]
               if e["id"].startswith("core.model-gateway-agentgateway-distributed")}
    # The release upgraded from applies the yes and stops the nodes right after; a profile
    # it added would name services no node knows yet.
    assert len(entries) == 3 and all(set(e["sets"]) == {"env"} for e in entries.values())
    sets = entries["core.model-gateway-agentgateway-distributed"]["sets"]

    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL, *NODE_FLAGS)
    broken = inst.config / model_file.KEYS_FILE
    broken.parent.mkdir(parents=True, exist_ok=True)
    broken.write_text("keys: none\n", encoding="utf-8")  # only agentgateway reads it
    _answered_yes(inst, sets)
    capsys.readouterr()
    inst.setup()  # the setup pass of the upgrade
    assert "NOT SWITCHED" in capsys.readouterr().err
    assert "litellm" in profiles(inst) and "agentgateway" not in profiles(inst)

    broken.unlink()
    _answered_yes(inst, sets)
    inst.setup()
    assert "agentgateway" in profiles(inst) and "litellm" not in profiles(inst)


def test_the_start_after_a_switch_removes_the_other_gateway_and_no_volume(
    tmp_path: Path, monkeypatch
):
    inst = installation(tmp_path, dmz_split())
    log: list = []
    found = {name: FakeNode(name, log) for name in ("internal", "edge")}
    monkeypatch.setattr(executor, "for_node", lambda topo, name, **kw: found[name])
    monkeypatch.setattr(cluster, "push", lambda c, names: None)
    monkeypatch.setattr(cluster, "_model_keys", lambda *a, **k: None)
    for gateway in ("litellm", "agentgateway"):
        inst.setup(f"--model-gateway={gateway}")
        log.clear()
        assert cluster.start(cluster.load(inst.config, inst.repo)) == 0
        sent = [command for node, command in log if node == "edge"]
        pruned = next(i for i, c in enumerate(sent) if c[0] == "compose-prune")
        serving = next(i for i, c in enumerate(sent) if c[0] == "compose-up" and gateway in c)
        assert pruned < serving
        started = [word for command in sent if command[0] == "compose-up" for word in command]
        other = {"litellm", "agentgateway"} - {gateway}
        assert gateway in started and not other & set(started)
        assert not any(word in ("-v", "--volumes") for command in sent for word in command)


def test_both_gateways_at_once_are_refused():
    found = topology.validate(dmz_split(), active_profiles=["litellm", "agentgateway"])
    assert any("side by side" in e for e in found.errors)


def test_agentgateway_takes_litellms_node_unless_placed_itself():
    assert two_nodes(litellm="edge").node_of("agentgateway") == "edge"
    assert two_nodes(litellm="edge", agentgateway="internal").node_of("agentgateway") == "internal"
    assert two_nodes().node_of("agentgateway") == "internal"
    topo = topology.from_flags(
        node_specs=["internal=10.0.2.10", "edge=10.0.1.10,ssh=papaia@10.0.1.10"],
        places=["litellm=edge", "agentgateway=internal"],
        preset=None, controller=None, link_port=None,
    )
    assert topo.node_of("agentgateway") == "internal"


def test_an_add_on_attached_to_the_gateway_follows_it(split: Installation):
    topo = topology.load_config(split.config)
    active = topology.active_services(profiles(split))
    wanted = {"networks": {"attach": ["model-gateway"]}}
    assert topology.default_addon_node(topo, split.repo, wanted, active) == "edge"
    assert "agentgateway (edge)" in topology.placement_problem(
        topo, split.repo, wanted, "internal", active)


# ─────────────────────────────────────────────────────────────────────────
# bundles
# ─────────────────────────────────────────────────────────────────────────


def _secret_files(inst: Installation) -> dict[str, str]:
    """Compose secret name -> file below the configuration directory."""
    found: dict[str, str] = {}
    for path in (inst.repo / "src").rglob("docker-compose*.yml"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for name, body in (doc.get("secrets") or {}).items():
            source = str((body or {}).get("file") or "")
            if source.startswith("${PAPAIA_CONFIG_DIR}/"):
                found[name] = source.split("/", 1)[1]
    return found


def _missing(inst: Installation, node: str, profile: str = "agentgateway") -> list[str]:
    """Files and folders the services of a profile (by default the gateway's) on a remote
    node mount that its bundle neither carries nor names as state."""
    info = manifest(inst, node)
    declared = _secret_files(inst)
    missing = []
    for service in topology.services_of(inst.repo, [profile]):
        if service.name not in info["compose_services"]:
            continue
        wanted = service.config_mounts()
        wanted += [declared[s] for s in service.body.get("secrets") or []]
        for rel in wanted:
            # The client key of the audit source stays on the controller, as it does with
            # LiteLLM on a remote node: Compose makes an empty folder, the rows wait.
            if rel in ("certs", "", "infra/audit/clients/litellm") or rel in info["state_dirs"]:
                continue
            if not (bundle(inst, node) / rel).exists():
                missing.append(f"{service.name}: {rel}")
    return missing


@pytest.mark.parametrize("memory", ["true", "false"])
def test_the_gateways_node_gets_everything_its_services_mount(tmp_path: Path, memory: str):
    inst = installation(tmp_path, dmz_split(), *(MEMORY_ONLY if memory == "true" else ()))
    info = manifest(inst, "edge")
    assert "agentgateway" in info["compose_services"]
    assert ("papaia-memory-gateway" in info["compose_services"]) == (memory == "true")
    assert _missing(inst, "edge") == []
    for rel in SECRET_FILES:
        assert (bundle(inst, "edge") / rel).is_file()
    assert (bundle(inst, "edge") / "ai/agentgateway/config/config.yaml").is_file()
    assert (bundle(inst, "edge") / "ai/model-guard").is_dir()
    # `doctor` on the node can ask its gateway whether it runs this file.
    assert agentgateway.loaded_question(bundle(inst, "edge"), 0) == (
        agentgateway.loaded_question(inst.config, 0)) is not None
    # The key of the gateway's audit source stays on the controller.
    assert not (bundle(inst, "edge") / "infra/audit/clients/litellm").exists()


def test_no_node_gets_the_keys_of_services_it_does_not_run(split: Installation):
    services = override(split, "edge")["services"]
    assert "session" not in json.dumps(override(split, "internal")).lower()
    assert {"agentgateway", "model-guard", "agentgateway-db-maintenance"} <= set(services)
    assert not {"librechat", "papaia-manager", "knowledge-map-mcp"} & set(services)
    internal = override(split, "internal")["services"]
    assert not {"agentgateway", "model-guard", "agentgateway-db-maintenance"} & set(internal)
    assert "LITELLM_API_KEY" in internal["librechat"]["environment"]
    for rel in SECRET_FILES:
        assert not (bundle(split, "internal") / rel).exists()
    assert not (bundle(split, "internal") / "ai/agentgateway/config").exists()
    assert "papaia-replay" not in internal


def test_a_gateway_kept_on_the_controller_needs_no_copy(tmp_path: Path):
    inst = installation(tmp_path, two_nodes(nginx="edge", agentgateway="internal"))
    assert "agentgateway" in override(inst, "internal")["services"]
    assert override(inst, "edge") == {}
    for rel in SECRET_FILES:
        assert not (bundle(inst, "internal") / rel).exists()
        assert not (bundle(inst, "edge") / rel).exists()


def test_the_reranker_address_reaches_across_the_nodes(split: Installation):
    for node in ("edge", "internal"):
        for body in override(split, node).get("services", {}).values():
            for value in (body.get("environment") or {}).values():
                assert "model-gateway:4000" not in str(value)


def declared(tmp_path: Path, topo: topology.Topology) -> Installation:
    """agentgateway with a route to a declared inference host."""
    inst = Installation(tmp_path, AGENTGATEWAY_FULL)
    inst.setup(*AGENTGATEWAY_FULL)
    write_topology(inst.config, topo)
    _set_root(inst.config, **{hosted_model.TRUSTED_VAR: ENDPOINT})
    _overlay(inst.config, _entry())
    _gateway_key(inst.config)
    # As `setup` and `start` do: the trust bundle the gateway verifies the host against.
    run_cli(inst.repo, inst.config, "pki-issue")
    run_cli(inst.repo, inst.config, "render")
    return inst


def _holding_the_key(inst: Installation, node: str) -> list[str]:
    return [
        path.relative_to(bundle(inst, node)).as_posix()
        for path in bundle(inst, node).rglob("*")
        if path.is_file() and KEY_VALUE in path.read_text(encoding="utf-8", errors="replace")
    ]


def test_a_declared_inference_host_works_with_the_gateway_on_the_controller(tmp_path: Path):
    inst = declared(tmp_path, two_nodes(nginx="edge"))
    assert egress.SERVICE in override(inst, "internal")["services"]
    assert override(inst, "edge") == {}
    assert egress.SERVICE not in manifest(inst, "edge")["compose_services"]
    assert not (bundle(inst, "edge") / egress.CONFIG_FILE).exists()
    assert _holding_the_key(inst, "edge") == []


def test_the_gateways_node_gets_an_exit_of_its_own_for_a_declared_host(tmp_path: Path):
    inst = declared(tmp_path, dmz_split())
    config = json.loads((bundle(inst, "edge") / egress.CONFIG_FILE).read_text(encoding="utf-8"))

    [source] = config["sources"]
    assert source["name"] == hosted_model.AGENTGATEWAY_SOURCE
    assert source["allow"] == [{"host": HOST, "ports": [8443]}]
    assert egress.SERVICE in manifest(inst, "edge")["compose_services"]
    assert egress.SERVICE in override(inst, "edge")["services"]
    assert egress.SERVICE not in override(inst, "internal").get("services", {})
    # The two meet on an internal network of their own, the exit under the source's name.
    document = override(inst, "edge")
    wired = document["services"][egress.SERVICE]["networks"]
    [shared] = [name for name, body in wired.items() if body.get("aliases")]
    assert wired[shared]["aliases"] == [egress.alias(hosted_model.AGENTGATEWAY_SOURCE)]
    assert shared in document["services"]["agentgateway"]["networks"]
    assert document["networks"][shared]["internal"] is True
    assert _missing(inst, "edge", egress.PROFILE) == []
    assert _missing(inst, "edge") == []
    assert (bundle(inst, "edge") / "certs/trust/ca-bundle.pem").is_file()
    assert OVERRIDE in _holding_the_key(inst, "edge")
    assert _holding_the_key(inst, "internal") == []

    context = node_context(inst, "edge")
    assert egress.SERVICE in node_shell.compose_targets(context, [topology.EGRESS_SERVICE])
    assert egress.SERVICE in node_shell._reads_bundle_files(context)
    assert topology.EGRESS_SERVICE in cluster.load(inst.config, inst.repo).services_on("edge")


def test_the_firewall_matrix_opens_the_host_from_the_gateways_node(tmp_path: Path, capsys):
    inst = declared(tmp_path, dmz_split())
    capsys.readouterr()

    assert cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "topology-firewall", "--format=json"]) == 0

    [rule] = [r for r in json.loads(capsys.readouterr().out) if r["to_address"] == HOST]
    assert (rule["from"], rule["port"]) == ("edge", 8443)


@pytest.mark.parametrize(("answer", "status_"),
                         [('["ok"]', doctor.PASS), ('["unreachable"]', doctor.FAIL)])
def test_the_doctor_of_the_gateways_node_asks_the_host_through_its_exit(
        tmp_path: Path, monkeypatch, answer: str, status_: str):
    inst = declared(tmp_path, dmz_split())
    calls: list[list[str]] = []

    def run(argv, _timeout):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout=answer + "\n", stderr="")

    monkeypatch.setattr(doctor, "_core_container", lambda _ctx, _service: ("egress-1", "running"))
    view = bundle(inst, "edge")
    context = doctor.Context(view, inst.repo, run=run, probes=None,
                             now=datetime.now(timezone.utc), files_dir=view)

    result = doctor.check_model_endpoints(context)

    assert result.status == status_, result.summary
    [argv] = calls
    proxy = f"http://{egress.alias(hosted_model.AGENTGATEWAY_SOURCE)}:{egress.PORT}"
    assert argv[:2] == ["docker", "exec"] and "egress-1" in argv
    assert f"HTTPS_PROXY={proxy}" in argv and f"https_proxy={proxy}" in argv
    assert "NO_PROXY=" in argv and "no_proxy=" in argv
    assert any(a.startswith("-----BEGIN CERTIFICATE-----") for a in argv)
    assert argv[-1] == f"https://{HOST}:8443"


# ─────────────────────────────────────────────────────────────────────────
# link
# ─────────────────────────────────────────────────────────────────────────


def test_callers_dial_litellms_address_and_reach_agentgateway(split: Installation):
    found = plan(split)
    internal = {(r.host, r.port): r for r in found.for_node("internal").routes}
    route = internal[("litellm", 4000)]
    assert (route.target_node, route.target_host, route.target_port) == (
        "edge", "agentgateway", 4000)
    manage = internal[("agentgateway", 15001)]
    assert (manage.sni, manage.target_port) == ("agentgateway-manage", 15001)
    inbound = found.for_node("edge").inbound
    assert inbound["litellm"][:2] == ("agentgateway", 4000)
    assert inbound["agentgateway-manage"][:2] == ("agentgateway", 15001)


def test_a_proxy_on_another_node_reaches_the_ui_port_only(tmp_path: Path):
    inst = installation(tmp_path, two_nodes(nginx="edge", agentgateway="internal"))
    edge = plan(inst).for_node("edge")
    assert {(r.host, r.port) for r in edge.routes if r.target_service == "agentgateway"} == {
        ("agentgateway", 15002)}
    assert plan(inst).for_node("internal").inbound["agentgateway-web"][:2] == (
        "agentgateway", 15002)


def test_the_memory_processor_finds_papaia_memory_on_its_network(tmp_path: Path):
    inst = installation(tmp_path, dmz_split(), *MEMORY_ONLY)
    edge = topology.load_config(inst.config).nodes["edge"]
    service = link.gateway_override(plan(inst), edge, "/bundle")["services"]["link-gateway"]
    assert service["networks"][link.PROCESSOR_NETWORK] == {"aliases": ["papaia-memory"]}
    assert "papaia-memory" not in service["networks"]["papaia-net"]["aliases"]
    # Nothing on the link leads to the processor's port.
    for node in ("edge", "internal"):
        assert " 9001" not in link.haproxy_config(plan(inst), node)
        assert ":9001" not in link.haproxy_config(plan(inst), node)


# ─────────────────────────────────────────────────────────────────────────
# the node
# ─────────────────────────────────────────────────────────────────────────


def node_context(inst: Installation, name: str) -> node_shell.Context:
    return node_shell.context_from_args(
        ["--repo-root", str(inst.repo), f"--controller-config={inst.config}", f"--node={name}"]
    )


@pytest.mark.parametrize("memory", ["true", "false"])
def test_a_node_starts_the_memory_processor_only_with_the_memory(tmp_path: Path, memory: str):
    inst = installation(tmp_path, dmz_split(), *(MEMORY_ONLY if memory == "true" else ()))
    targets = node_shell.compose_targets(node_context(inst, "edge"), ["agentgateway"])
    assert "agentgateway" in targets
    assert ("papaia-memory-gateway" in targets) == (memory == "true")


def test_a_switched_off_litellm_database_stays_in_the_restore_points(split: Installation):
    assert "litellm-postgresql" in manifest(split, "edge")["retained_volumes"]
    assert "retained_volumes" not in manifest(split, "internal")
    held = node_shell.node_volumes(node_context(split, "edge"))
    assert any(name.endswith("_litellm-postgresql") for name in held)


def _retained(inst: Installation, node: str) -> list[str]:
    project = common.parse_env_file(inst.config / ".env").get("COMPOSE_PROJECT_NAME") or "papaia"
    return [f"{project}_{key}" for key in manifest(inst, node)["retained_volumes"]]


def test_the_node_is_asked_for_the_volumes_it_still_holds(split: Installation, monkeypatch,
                                                          tmp_path: Path):
    held = "papaia_litellm-postgresql"
    log: list = []
    found = {
        "internal": FakeNode("internal", log),
        "edge": FakeNode("edge", log, answers={"retained-volumes": {
            "volumes": [held], "known": _retained(split, "edge")}}),
    }
    monkeypatch.setattr(executor, "for_node", lambda topo, name, **kw: found[name])
    made = cluster_data.build_plan(cluster.load(split.config, split.repo), tmp_path / "backups")
    [artifact] = [a for a in made.artifacts if a.source == held]
    assert artifact.node == "edge"
    # Nothing is stopped or started for it: its services do not run.
    assert not artifact.profiles and not artifact.services

    # A node that still holds the bundle from before the switch knows of none.
    found["edge"].answers = {"retained-volumes": {"volumes": [], "known": []}}
    with pytest.raises(cluster.ClusterError, match="papaia-ctl start"):
        cluster_data.build_plan(cluster.load(split.config, split.repo), tmp_path / "backups")

    found["edge"].fail = {"retained-volumes"}
    with pytest.raises(cluster.ClusterError, match="does not name its volumes"):
        cluster_data.build_plan(cluster.load(split.config, split.repo), tmp_path / "backups")


@pytest.mark.parametrize("held", [True, False])
def test_a_node_names_only_the_volumes_that_exist(split: Installation, monkeypatch, capsys, held):
    ctx = node_context(split, "edge")
    known = [f"{node_shell._project(ctx)}_{key}" for key in ctx.manifest["retained_volumes"]]

    def run(argv, **kwargs):
        assert argv == ["docker", "volume", "ls", "-q"]
        kwargs["stdout"].write("\n".join(["other", *(known if held else [])]) + "\n")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(node_shell.subprocess, "run", run)
    assert node_shell.verb_retained_volumes(ctx, []) == 0
    assert json.loads(capsys.readouterr().out) == {
        "volumes": known if held else [], "known": known,
    }
    assert any(name.endswith("_litellm-postgresql") for name in known)


def test_an_installation_that_never_ran_agentgateway_names_no_volume_of_it(tmp_path: Path):
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    write_topology(inst.config, dmz_split())
    run_cli(inst.repo, inst.config, "render")
    for node in ("edge", "internal"):
        assert "retained_volumes" not in manifest(inst, node)
        assert not (bundle(inst, node) / OVERRIDE).exists()


# ─────────────────────────────────────────────────────────────────────────
# keys
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture
def fake_nodes(split: Installation, monkeypatch):
    log: list = []
    found = {name: FakeNode(name, log) for name in ("internal", "edge")}
    monkeypatch.setattr(executor, "for_node", lambda topo, name, **kw: found[name])

    def push(loaded, names):
        log.append(("push", list(names)))
        for name in names:
            nodes.record_state(loaded.config_dir, name,
                               agentgateway_files=nodes.agentgateway_digest(
                                   loaded.config_dir, name))

    monkeypatch.setattr(cluster, "push", push)
    return split, log


def test_start_makes_the_module_keys_and_hands_them_to_the_gateway(fake_nodes):
    inst, log = fake_nodes
    assert cluster.start(cluster.load(inst.config, inst.repo)) == 0
    key = common.parse_env_file(inst.config / "infra/work/.env").get("WORK_LITELLM_API_KEY", "")
    assert key.startswith("sk-")
    guard = bundle(inst, "edge") / "ai/model-guard"
    assert any("module:" in p.read_text(encoding="utf-8") or p.stat().st_size
               for p in guard.iterdir())
    pushes = [entry for entry in log if entry[0] == "push"]
    assert ["edge"] in [names for _, names in pushes[1:]]
    # Nothing changed since: the gateway's node is not handed the same files again.
    log.clear()
    assert cluster.push_gateway(cluster.load(inst.config, inst.repo)) is None
    assert [entry for entry in log if entry[0] == "push"] == []


def test_the_signing_keys_are_fetched_for_the_gateways_nodes_only(split: Installation,
                                                                  monkeypatch):
    asked: list[str] = []

    def fetch(config_dir, root):
        asked.append("issuer")
        raise audit.AuditError("not here")

    monkeypatch.setattr(cli, "_fetch_token_keys_from_issuer", fetch)
    base = ["--repo-root", str(split.repo), "--config-dir", str(split.config),
            "agentgateway-ui-keys"]
    assert cli.main([*base, "--node=nowhere"]) == 0
    assert asked == []
    assert cli.main([*base, "--node=edge"]) == 1
    assert asked == ["issuer"]


@pytest.mark.parametrize("apart", [True, False])
def test_replay_reaches_the_gateway_only_from_beside_it(tmp_path: Path, apart: bool):
    # papaia-replay runs with papaia-lifecycle on Keycloak's node, here the controller. The
    # preset dmz-edge puts the gateway on the other node.
    topo = (two_nodes(**topology.preset_placement("dmz-edge", "edge")) if apart
            else two_nodes(nginx="edge"))
    inst = installation(tmp_path, topo)
    (inst.workspace / "backup").mkdir(exist_ok=True)  # the lifecycle profile asks for it
    common.write_env_file(inst.config / ".env",
                          {"COMPOSE_PROFILES": ",".join([*profiles(inst), "lifecycle"])})
    run_cli(inst.repo, inst.config, "render")
    folder = inst.config / replay_access.SECRET_DIR
    usage_key, password, gateway_key = (
        folder / name for name in (replay_access.USAGE_KEY, replay_access.USAGE_PASSWORD,
                                    replay_access.GATEWAY_KEY))
    if not apart:
        source = inst.config / model_usage.REPLAY_PASSWORD_FILE
        assert password.read_text().strip() == source.read_text().strip()
        assert not gateway_key.exists()
        return
    for path in (usage_key, password):
        assert path.read_text().strip() == replay_access.UNREACHABLE
    assert not gateway_key.exists()
    # With these files papaia-replay tries the request log and fails, so the start gate stays
    # closed. Port 9 stands for the names its node does not resolve. A revoked key needs no
    # job: the render keeps it out of the gateway's files.
    service = _service_module()
    replayer = service.Replayer(
        None, None, out=io.StringIO(),
        usage=service.UsageLog("127.0.0.1", 9, password, usage_key))
    with pytest.raises(service.ReplayError, match="not reachable"):
        replayer.run({"kind": "erase_subject", "sub": "0b9c7b1e-1c1f-4e55-9a51-2f7c0c3d4e5f"})
    assert replayer.run({"kind": "key_revoke", "key_id": "a" * 64}) == {}


def test_the_restore_note_names_no_key_revocation_for_agentgateway(tmp_path: Path):
    inst = installation(tmp_path, two_nodes(**topology.preset_placement("dmz-edge", "edge")))
    (inst.workspace / "backup").mkdir(exist_ok=True)
    common.write_env_file(inst.config / ".env",
                          {"COMPOSE_PROFILES": ",".join([*profiles(inst), "lifecycle"])})
    note = cluster_data._closed_gate_note(cluster.load(inst.config, inst.repo))
    assert note is not None
    assert "after this restore if erasures are recorded for it: " in note
    assert "the request log of agentgateway" in note
    assert "key revocations" not in note and "the chat database" not in note


def test_replay_beside_the_gateway_away_from_the_controller_gets_no_login(tmp_path: Path):
    # The preset dmz-split: the gateway is on Keycloak's node, and so is papaia-replay.
    topo = two_nodes(**topology.preset_placement("dmz-split", "edge"), lifecycle="edge")
    inst = installation(tmp_path, topo)
    (inst.workspace / "backup").mkdir(exist_ok=True)
    common.write_env_file(inst.config / ".env",
                          {"COMPOSE_PROFILES": ",".join([*profiles(inst), "lifecycle"])})
    run_cli(inst.repo, inst.config, "pki-issue")
    run_cli(inst.repo, inst.config, "render")
    topology.project(inst.config, inst.repo, topo)
    folder = topology.bundle_dir(inst.config, "edge") / replay_access.SECRET_DIR
    files = sorted(folder.iterdir())
    assert {replay_access.USAGE_KEY, replay_access.USAGE_PASSWORD} <= {p.name for p in files}
    assert {p.read_text() for p in files} == {replay_access.UNREACHABLE + "\n"}
    reach = replay_access.unreachable_backends(topo, set(common.cluster_profiles(
        common.parse_env_file(inst.config / ".env"))))
    assert "agentgateway" in reach["erase_subject"] and "key_revoke" not in reach


def test_a_gateway_node_that_does_not_answer_is_named(fake_nodes, monkeypatch):
    inst, _log = fake_nodes

    def unreachable(loaded, names):
        raise cluster.ClusterError(f"node '{names[0]}' does not answer")

    monkeypatch.setattr(cluster, "push", unreachable)
    problem = cluster.push_gateway(cluster.load(inst.config, inst.repo))
    assert "edge" in problem and "keys it had" in problem


@pytest.mark.parametrize("module", ["litellm", "agentgateway"])
def test_the_data_of_a_gateway_on_another_node_is_not_reported_as_deleted(
        tmp_path: Path, capsys, module):
    other = "agentgateway" if module == "litellm" else "litellm"
    topo = two_nodes(litellm="edge", agentgateway="edge", nginx="edge")
    inst = installation(tmp_path, topo, f"--model-gateway={other}")
    marker = inst.config / "ai/litellm/database-written"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("", encoding="utf-8")
    capsys.readouterr()

    code = cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "module-purge", f"--module={module}", "--data"])

    assert code == 3
    err = capsys.readouterr().err
    assert "on node 'edge'" in err and "docker volume rm papaia_" in err
    assert marker.exists()


_LOG = "papaia_agentgateway-postgresql"


@pytest.mark.parametrize(("answer", "status_", "words"), [
    (({"known": [_LOG], "volumes": [_LOG]}, ""), "warn", "is still on the volume"),
    (({"known": [_LOG], "volumes": []}, ""), "skip", "profile is off"),
    ((None, "no route to host"), "warn", "can still be on the volume"),
])  # fmt: skip
def test_doctor_asks_the_node_for_the_log_of_a_switched_off_gateway(
        tmp_path: Path, monkeypatch, answer, status_, words):
    topo = two_nodes(litellm="edge", agentgateway="edge", nginx="edge")
    inst = installation(tmp_path, topo, "--model-gateway=litellm")
    monkeypatch.setattr(cluster, "_node_json", lambda *a, **k: answer)
    ctx = SimpleNamespace(files_dir=inst.config, repo_root=inst.repo)

    found = doctor._request_log_on_a_node(ctx, "model_usage", _LOG)

    assert (found.status, words in found.summary) == (status_, True), found.summary
    assert status_ == "skip" or "node 'edge'" in found.summary


@pytest.mark.parametrize(("state", "runs", "pushed", "warns"), [
    ({}, "CURRENT", False, False),  # nothing was handed to the node yet
    ({"bundle_pushed_at": "x", "release": "CURRENT"}, None, True, False),
    # No record of a release: the node was joined with the one it runs.
    ({"bundle_pushed_at": "x"}, "CURRENT", True, False),
    ({"bundle_pushed_at": "x", "release": "0.0.1"}, "0.0.1", False, True),
    ({"bundle_pushed_at": "x"}, None, False, True),  # the node does not answer
])  # fmt: skip
def test_a_render_of_its_own_hands_the_gateway_node_its_files(
        split, monkeypatch, capsys, state, runs, pushed, warns):
    version = envtree.resolve_platform_version(split.repo)
    state = {k: version if v == "CURRENT" else v for k, v in state.items()}
    runs = version if runs == "CURRENT" else runs
    monkeypatch.setattr(nodes, "read_state", lambda config, name: state)
    monkeypatch.setattr(nodes, "node_version", lambda config, root, name: {
        "reachable": runs is not None, "papaia_version": runs, "reason": "no route"})
    handed = []
    monkeypatch.setattr(cluster, "push_gateway", lambda loaded: handed.append(loaded))
    command = ["--repo-root", str(split.repo), "--config-dir", str(split.config), "render"]
    capsys.readouterr()

    assert cli.main(command) == 0
    assert bool(handed) == pushed
    assert ("still has the keys it had" in capsys.readouterr().err) == warns
    handed.clear()
    # A command that hands the bundles itself asks for nothing here.
    assert cli.main([*command, "--push-follows"]) == 0
    assert handed == []


def test_node_sync_records_what_the_gateway_node_was_handed(split, monkeypatch):
    inst = split
    done = executor.Result(0)
    monkeypatch.setattr(nodes, "push_checkout", lambda *a: done)
    monkeypatch.setattr(nodes, "push_bundle", lambda *a: done)
    monkeypatch.setattr(nodes, "gateway_outdated", lambda *a: False)

    assert cli.main(["--repo-root", str(inst.repo), "--config-dir", str(inst.config),
                     "node-push", "--all"]) == 0

    assert (nodes.read_state(inst.config, "edge")["agentgateway_files"]
            == nodes.agentgateway_digest(inst.config, "edge"))


def test_a_restore_bounces_no_gateway_that_is_switched_off(split):
    # Its database stays on the node, so a selection can name it.
    affected = {"edge": (["litellm", "agentgateway"], [])}

    cluster_data._only_what_runs(cluster.load(split.config, split.repo), affected)

    assert affected == {"edge": (["agentgateway"], [])}


@pytest.mark.parametrize(("only", "handed"), [("internal", True), ("edge", False), (None, False)])
def test_a_start_of_another_node_hands_the_gateway_node_its_files_too(
        fake_nodes, monkeypatch, only, handed):
    inst, _log = fake_nodes
    # The module keys exist before: a start of one node makes none for the other one.
    assert cluster.start(cluster.load(inst.config, inst.repo)) == 0
    asked: list = []
    monkeypatch.setattr(agentgateway, "hand_over_after_render", lambda *a: asked.append(a))

    assert cluster.start(cluster.load(inst.config, inst.repo), node=only) == 0

    assert bool(asked) == handed


@pytest.mark.parametrize("on_node", [False, True])
def test_doctor_finds_the_distributed_gateway_set_as_rendered(split, on_node):
    files = bundle(split, "edge") if on_node else split.config

    assert agentgateway.kept_content(files) is None

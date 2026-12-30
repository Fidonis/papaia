"""The topology model of a distributed installation: catalogue, validation, presets and
the per-node bundles a render projects out of the config tree."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from install_helpers import REPO, Installation, run_cli

from lib import (
    cli,
    common,
    deployment,
    envtree,
    keycloak_role_sync,
    npm_provision,
    rag_network,
    realm_hardening,
    realm_sync,
    render_core,
    secrets,
    support,
    topology,
)
from lib.topology import Node, Topology
from tests.test_realm_sync import connected  # noqa: F401  (fixture)

# Every service switched on, public URLs on subdomains: what a distributed installation
# behind the bundled proxy looks like.
FULL = [
    "--app-host=https://papaia.example.org",
    "--auth-host=https://auth.papaia.example.org",
    "--librechat-host=https://chat.example.org",
    "--litellm-host=https://llm.example.org",
    "--npm-admin-host=https://npm.example.org",
    "--enable-web-search=true",
    "--enable-local-ai=true",
    "--localai-variant=cpu",
    "--localai-host=https://localai.example.org",
    "--enable-manager=true",
    "--manager-host=https://manager.example.org",
    "--enable-rag=true",
    "--qdrant-host=https://qdrant.example.org",
    "--enable-smtp=true",
    "--smtp-host=smtp.example.org",
    "--smtp-port=587",
    "--smtp-security=starttls",
    "--smtp-no-auth",
    "--smtp-from=noreply@example.org",
    # The tests of a distributed installation that predate agentgateway run LiteLLM.
    "--model-gateway=litellm",
]

ALL_PROFILES = [
    "keycloak",
    "oauth2-proxy",
    "librechat",
    "litellm",
    "nginx",
    "librechat-websearch",
    "localai",
    "manager",
    "rag",
    "smtp",
]


SIGN_IN = keycloak_role_sync.CORE_PROFILE_SIGN_IN


def two_nodes(**placement: str) -> Topology:
    return Topology(
        mode=topology.DISTRIBUTED,
        controller="internal",
        nodes={
            "internal": Node("internal", address="10.0.2.10", executor="local"),
            "edge": Node("edge", address="10.0.1.10", executor="ssh"),
        },
        placement=dict(placement),
    )


def dmz_split() -> Topology:
    return two_nodes(**topology.preset_placement("dmz-split", "edge"))


def write_topology(config: Path, topo: Topology) -> None:
    manifest = deployment.load(config)
    manifest["topology"] = topo.to_dict()
    deployment.save(config, manifest)


@pytest.fixture
def full(tmp_path: Path) -> Installation:
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    return inst


# ─────────────────────────────────────────────────────────────────────────
# catalogue
# ─────────────────────────────────────────────────────────────────────────


def test_every_core_profile_belongs_to_exactly_one_service():
    profiles = {p for s in topology.compose_services(REPO) for p in s.profiles}
    for profile in profiles:
        owners = [n for n, spec in topology.CATALOGUE.items() if profile in spec.profiles]
        assert len(owners) == 1, f"profile '{profile}' belongs to {owners or 'no service'}"


def test_every_service_env_dir_belongs_to_exactly_one_service():
    seed_dirs = {d for d in envtree.discover_env_examples(REPO) if d}
    for rel_dir in seed_dirs:
        owners = [n for n, spec in topology.CATALOGUE.items() if rel_dir in spec.env_dirs]
        assert len(owners) == 1, f"{rel_dir}/.env belongs to {owners or 'no service'}"
    claimed = {d for spec in topology.CATALOGUE.values() for d in spec.env_dirs}
    assert claimed <= seed_dirs, (
        f"catalogue names env dirs that do not exist: {claimed - seed_dirs}"
    )


def test_the_catalogue_profiles_exist_in_the_compose_files():
    profiles = {p for s in topology.compose_services(REPO) for p in s.profiles}
    for spec in topology.CATALOGUE.values():
        assert set(spec.profiles) <= profiles, spec.name


def test_start_order_puts_identity_first_and_the_proxy_last():
    groups = {name: spec.start_group for name, spec in topology.CATALOGUE.items()}
    assert groups["keycloak"] < groups["litellm"] < groups["librechat"] < groups["nginx"]
    assert groups["nginx"] == max(groups.values())


# ─────────────────────────────────────────────────────────────────────────
# parsing
# ─────────────────────────────────────────────────────────────────────────


def test_a_missing_block_is_a_single_node_installation():
    topo = topology.load({"customer": "x"})
    assert topo.mode == topology.SINGLE
    assert not topo.distributed


def test_a_block_round_trips():
    topo = dmz_split()
    assert topology.parse(topo.to_dict()) == topo


def test_defaults_are_filled_in():
    topo = topology.parse(
        {
            "mode": "distributed",
            "controller": "a",
            "nodes": {"a": {"address": "10.0.0.1", "executor": "local"}, "b": {"address": "b"}},
        }
    )
    edge = topo.nodes["b"]
    assert (edge.executor, edge.ssh_user, edge.ssh_port, edge.root) == (
        "ssh",
        "papaia",
        22,
        "/srv/papaia-node",
    )
    assert edge.config_dir == "/srv/papaia-node/config"
    assert topo.link_port == 7443


@pytest.mark.parametrize(
    "raw",
    [
        "distributed",
        {"mode": "cluster"},
        {"mode": "distributed", "nodes": ["a", "b"]},
        {"mode": "distributed", "placement": ["nginx"]},
        {"mode": "distributed", "link": {"port": "seven"}},
        {"mode": "distributed", "nodes": {"a": {"ssh": {"port": True}}}},
    ],
)
def test_a_malformed_block_is_refused(raw):
    with pytest.raises(topology.TopologyError):
        topology.parse(raw)


def test_unlisted_services_stay_on_the_controller():
    topo = dmz_split()
    assert topo.node_of("librechat") == "internal"
    assert topo.node_of("keycloak") == "edge"


# ─────────────────────────────────────────────────────────────────────────
# presets
# ─────────────────────────────────────────────────────────────────────────


def test_dmz_split_puts_ingress_identity_mail_and_llm_gateway_at_the_edge():
    assert topology.preset_placement("dmz-split", "edge") == {
        "nginx": "edge",
        "keycloak": "edge",
        "smtp": "edge",
        "litellm": "edge",
    }


def test_dmz_edge_keeps_identity_internal():
    placement = topology.preset_placement("dmz-edge", "dmz")
    assert placement == {"nginx": "dmz", "litellm": "dmz"}


def test_an_unknown_preset_is_refused():
    with pytest.raises(topology.TopologyError, match="unknown preset"):
        topology.preset_placement("dmz", "edge")


@pytest.mark.parametrize("preset", sorted(topology.PRESETS))
def test_both_presets_validate(preset):
    topo = two_nodes(**topology.preset_placement(preset, "edge"))
    found = topology.validate(topo, active_profiles=ALL_PROFILES)
    assert found.ok, found.errors


# ─────────────────────────────────────────────────────────────────────────
# validation
# ─────────────────────────────────────────────────────────────────────────


def errors(topo: Topology, profiles=None, env=None, repo_root=None) -> list[str]:
    return topology.validate(
        topo, active_profiles=profiles or ALL_PROFILES, env=env, repo_root=repo_root
    ).errors


def warnings(topo: Topology, profiles=None, env=None) -> list[str]:
    return topology.validate(topo, active_profiles=profiles or ALL_PROFILES, env=env).warnings


def test_single_mode_needs_no_nodes():
    assert topology.validate(Topology(), active_profiles=ALL_PROFILES).ok


def test_single_mode_with_a_placement_warns_that_it_is_ignored():
    found = topology.validate(Topology(placement={"nginx": "x"}), active_profiles=ALL_PROFILES)
    assert found.ok and "ignored" in found.warnings[0]


@pytest.mark.parametrize("service", ["manager", "rag"])
def test_manager_and_rag_must_stay_on_the_controller(service):
    found = errors(two_nodes(**{service: "edge"}))
    assert any(f"'{service}' must run on the controller" in e for e in found)


def test_web_search_must_run_with_librechat():
    assert any(
        "'websearch' must run on the node of 'librechat'" in e
        for e in errors(two_nodes(librechat="edge"))
    )
    assert errors(two_nodes(librechat="edge", websearch="edge")) == []


def test_unknown_service_and_unknown_node_are_named():
    found = errors(two_nodes(mailer="edge", nginx="dmz"))
    assert any("unknown service 'mailer'" in e for e in found)
    assert any("unknown node 'dmz'" in e for e in found)


def test_placing_an_inactive_service_is_a_warning():
    found = topology.validate(
        two_nodes(localai="edge"), active_profiles=["keycloak", "librechat", "litellm"]
    )
    assert found.ok
    assert any("'localai' has no effect" in w for w in found.warnings)


def test_the_controller_must_exist_and_be_local():
    topo = two_nodes()
    assert any(
        "not one of the nodes" in e
        for e in errors(Topology(mode="distributed", controller="x", nodes=topo.nodes))
    )
    remote_controller = Topology(
        mode="distributed",
        controller="edge",
        nodes=topo.nodes,
    )
    found = errors(remote_controller)
    assert any("must use the 'local' executor" in e for e in found)
    assert any("uses the 'local' executor but is not the controller" in e for e in found)


def test_one_node_is_not_distributed():
    topo = Topology(
        mode="distributed",
        controller="a",
        nodes={"a": Node("a", address="10.0.0.1", executor="local")},
    )
    assert any("at least two nodes" in e for e in errors(topo))


@pytest.mark.parametrize(
    "node, fragment",
    [
        (Node("Edge", address="10.0.1.10"), "names are lowercase"),
        (Node("edge", address=""), "an address is required"),
        (Node("edge", address="10.0.1.10; rm -rf /"), "is not a host name"),
        (Node("edge", address="10.0.1.10", executor="docker"), "executor must be one of"),
        (Node("edge", address="10.0.1.10", ssh_user="Root!"), "not a valid user name"),
        (Node("edge", address="10.0.1.10", ssh_port=70000), "out of range"),
        (Node("edge", address="10.0.1.10", root="relative/dir"), "absolute path"),
        (Node("edge", address="10.0.1.10", root="/srv/../etc"), "without '..'"),
        (Node("edge", address="10.0.1.10", root="/srv/x';touch /p;'"), "absolute path"),
        (Node("edge", address="10.0.1.10", root='/srv/x" evil'), "absolute path"),
        (Node("edge", address="10.0.1.10", root="/srv/my node"), "absolute path"),
        (Node("edge", address="10.0.1.10", ssh_host="-oProxyCommand=x"), "ssh host"),
        (Node("edge", address="10.0.1.10", ssh_host="a b"), "ssh host"),
        (Node("edge", address="10.0.1.10", gpu="tpu"), "gpu must be one of"),
        (Node("edge", address="10.0.1.10", ingress_ip="edge.example.org"), "ingress_ip"),
        (Node("edge", address="10.0.1.10", ingress_ip="10.0.1.10;x"), "ingress_ip"),
    ],
)
def test_node_fields_are_checked(node: Node, fragment: str):
    topo = Topology(
        mode="distributed",
        controller="internal",
        nodes={
            "internal": Node("internal", address="10.0.2.10", executor="local"),
            node.name: node,
        },
    )
    assert any(fragment in e for e in errors(topo)), errors(topo)


def test_localai_on_a_node_without_the_gpu_is_refused():
    topo = two_nodes(localai="edge")
    topo.nodes["edge"] = Node("edge", address="10.0.1.10", gpu="none")
    env = {"LOCALAI_IMAGE_VARIANT": "nvidia-cuda-13"}
    assert any("has gpu: none" in e for e in errors(topo, env=env))


def test_localai_on_a_node_with_unknown_hardware_is_a_warning():
    env = {"LOCALAI_IMAGE_VARIANT": "hipblas"}
    found = warnings(two_nodes(localai="edge"), env=env)
    assert any("not recorded" in w for w in found)


def test_localai_on_the_cpu_needs_no_hardware():
    env = {"LOCALAI_IMAGE_VARIANT": "cpu"}
    topo = two_nodes(localai="edge")
    topo.nodes["edge"] = Node("edge", address="10.0.1.10", gpu="none")
    assert errors(topo, env=env) == []


VOICE_PROFILES = [*ALL_PROFILES, "voice"]


def test_voice_tts_on_a_node_without_the_gpu_is_refused():
    topo = two_nodes(voice="edge")
    topo.nodes["edge"] = Node("edge", address="10.0.1.10", gpu="none")
    env = {"VOICE_TTS_IMAGE_VARIANT": "nvidia"}
    assert any("has gpu: none" in e for e in errors(topo, profiles=VOICE_PROFILES, env=env))


def test_voice_tts_on_a_node_with_unknown_hardware_is_a_warning():
    env = {"VOICE_TTS_IMAGE_VARIANT": "hipblas"}
    found = warnings(two_nodes(voice="edge"), profiles=VOICE_PROFILES, env=env)
    assert any("not recorded" in w for w in found)


def test_voice_tts_on_the_cpu_needs_no_hardware():
    env = {"VOICE_TTS_IMAGE_VARIANT": "cpu"}
    topo = two_nodes(voice="edge")
    topo.nodes["edge"] = Node("edge", address="10.0.1.10", gpu="none")
    assert errors(topo, profiles=VOICE_PROFILES, env=env) == []


def test_the_link_port_must_not_collide_with_a_published_port():
    # Only the edge proxy publishes ports (CORE-007b): its NPM API port on the edge node.
    env = {"NPM_API_LOCAL_PORT": "7443", "HOST_IP": "0.0.0.0"}
    topo = two_nodes(**topology.preset_placement("dmz-split", "edge"))
    found = errors(topo, env=env, repo_root=REPO)
    assert any(
        "collides with the port 'nginx-proxy-manager' publishes on node 'edge'" in e
        for e in found
    ), found


PUBLISHED_MANAGER = {"MANAGER_PUBLIC_URL": "https://manager.example.org"}


def test_a_placement_the_link_cannot_carry_is_an_error():
    topo = two_nodes(nginx="edge", librechat="edge", websearch="edge")
    found = errors(topo, env=PUBLISHED_MANAGER)
    message = next(e for e in found if "on port 8000" in e)
    # It names who calls them, and does not suggest moving what stays on the controller.
    assert "called by" in message and "librechat" in message and "nginx" in message
    assert "'papaia-manager' on 'edge'" not in message


def test_the_proxy_and_librechat_fit_on_the_edge_while_the_manager_is_internal():
    topo = two_nodes(nginx="edge", librechat="edge", websearch="edge")
    assert not any("on port 8000" in e for e in errors(topo, env={}))


def test_an_unpublished_manager_needs_no_public_url():
    topo = two_nodes(**topology.preset_placement("dmz-split", "edge"))
    assert errors(topo, env={"MANAGER_PUBLIC_URL": "http://localhost:8120"}) == []
    published = {"MANAGER_PUBLIC_URL": "http://localhost:8120", "DOMAIN_SERVER": "http://x:1"}
    assert any("LibreChat" in e for e in errors(topo, env=published))


def test_the_controllers_root_is_not_held_against_it():
    topo = two_nodes()
    topo.nodes["internal"] = Node("internal", address="10.0.2.10", executor="local", root="x y")
    assert topology.unsafe_node_field(topo.nodes["internal"]) == ""


def test_the_link_port_must_be_unprivileged():
    topo = Topology(**{**dmz_split().__dict__, "link_port": 443})
    assert any("between 1024 and 65535" in e for e in errors(topo))


def test_public_urls_must_be_host_names_without_a_port_behind_the_bundled_proxy():
    env = {
        "AUTH_HOST": "https://auth.example.org",
        "LITELLM_PUBLIC_URL": "https://papaia.example.org:8200",
        "DOMAIN_SERVER": "https://chat.example.org",
    }
    found = errors(dmz_split(), env=env)
    assert len([e for e in found if "public URL" in e]) == 1
    assert "LiteLLM" in next(e for e in found if "public URL" in e)


def test_without_the_bundled_proxy_a_warning_points_at_the_external_one():
    profiles = [p for p in ALL_PROFILES if p != "nginx"]
    assert any("external proxy" in w for w in warnings(two_nodes(), profiles=profiles))


def test_relay_away_from_keycloak_is_a_warning():
    assert any("SMTP relay" in w for w in warnings(two_nodes(keycloak="edge")))


# ─────────────────────────────────────────────────────────────────────────
# cluster-wide profiles
# ─────────────────────────────────────────────────────────────────────────


def test_cluster_profiles_fall_back_to_compose_profiles():
    assert common.cluster_profiles({"COMPOSE_PROFILES": "a,b"}) == {"a", "b"}


def test_cluster_profiles_prefer_the_active_modules_of_a_node():
    env = {"COMPOSE_PROFILES": "keycloak", "PAPAIA_ACTIVE_MODULES": "keycloak,rag"}
    assert common.cluster_profiles(env) == {"keycloak", "rag"}
    assert keycloak_role_sync._active_profile_clients(env) == {
        "mcp-qdrant",
        "mcp-qdrant-ingest",
    }


def test_npm_provisioning_reads_the_librechat_url_from_the_node_root():
    tree = {
        "": {"LIBRECHAT_PUBLIC_URL": "https://chat.example.org"},
        "ai/librechat": {"DOMAIN_SERVER": "http://host.docker.internal:8000"},
    }
    assert npm_provision._public_url(tree, "ai/librechat", "DOMAIN_SERVER") == (
        "https://chat.example.org"
    )
    del tree[""]["LIBRECHAT_PUBLIC_URL"]
    assert npm_provision._public_url(tree, "ai/librechat", "DOMAIN_SERVER") == (
        "http://host.docker.internal:8000"
    )


# ─────────────────────────────────────────────────────────────────────────
# projection
# ─────────────────────────────────────────────────────────────────────────


def bundle_env(inst: Installation, node: str, rel: str = "") -> dict[str, str]:
    path = topology.bundle_dir(inst.config, node) / rel / ".env"
    return common.parse_env_file(path)


def bundle_files(inst: Installation, node: str) -> list[Path]:
    return [p for p in topology.bundle_dir(inst.config, node).rglob("*") if p.is_file()]


def project(inst: Installation, topo: Topology) -> list[topology.NodeBundle]:
    write_topology(inst.config, topo)
    return topology.project(inst.config, inst.repo, topo)


def test_single_mode_writes_no_bundle(full: Installation):
    assert topology.project(full.config, full.repo, Topology()) == []
    assert not (full.config / "nodes").exists()


def test_each_node_starts_only_its_own_profiles(full: Installation):
    project(full, dmz_split())
    edge = bundle_env(full, "edge")
    internal = bundle_env(full, "internal")
    cluster = common.parse_env_file(full.config / ".env")["COMPOSE_PROFILES"]
    assert set(edge["COMPOSE_PROFILES"].split(",")) == {
        "keycloak",
        "oauth2-proxy",
        "litellm",
        "smtp",
        "nginx",
        "link-gateway",
    }
    assert set(internal["COMPOSE_PROFILES"].split(",")) == {
        "librechat",
        "web-search",
        "librechat-websearch",
        "web-search-mcp",
        "localai",
        "manager",
        "rag",
        # The single exit, the audit store, Mein Bereich and the workplace (both mandatory)
        # and the workplace's web search server stay on the controller (CONTROLLER_ONLY).
        "egress",
        "audit",
        "me",
        "work",
        "link-gateway",
    }
    # In the installation's own order, so a bundle diff only shows real changes.
    order = cluster.split(",")
    for env in (edge, internal):
        profiles = [p for p in env["COMPOSE_PROFILES"].split(",") if p != "link-gateway"]
        assert profiles == sorted(profiles, key=order.index)
    assert edge["PAPAIA_ACTIVE_MODULES"] == internal["PAPAIA_ACTIVE_MODULES"] == cluster


def test_the_controller_bundle_carries_the_networks_of_the_rag_system(full: Installation):
    """A node starts with the overrides of its bundle only. Without this one the services of
    the profile rag stay on their internal network, and the workplace has no way to the TLS
    bridges the catalog names."""
    project(full, dmz_split())
    name = rag_network.OVERRIDE
    shipped = topology.bundle_dir(full.config, "internal") / "overrides" / name
    assert shipped.read_bytes() == (full.config / "overrides" / name).read_bytes()
    services = yaml.safe_load(shipped.read_text(encoding="utf-8"))["services"]
    work_net = rag_network.workplace_network(common.parse_env_file(full.config / ".env"))
    for service in (rag_network.WORKPLACE, *rag_network.BRIDGES):
        assert work_net in services[service]["networks"], service


def test_a_remote_node_gets_its_own_directories_and_a_local_bind_address(full: Installation):
    project(full, dmz_split())
    edge = bundle_env(full, "edge")
    assert edge["PAPAIA_CONFIG_DIR"] == "/srv/papaia-node/config"
    assert edge["PAPAIA_BACKUP_DIR"] == "/srv/papaia-node/backup"
    assert edge["PAPAIA_NODE"] == "edge"
    assert edge["HOST_IP"] == "127.0.0.1"
    # The controller keeps the paths of the full tree: the manager mounts it.
    internal = bundle_env(full, "internal")
    assert internal["PAPAIA_CONFIG_DIR"] == str(full.config)


def test_the_edge_of_a_remote_node_listens_on_the_node_address(full: Installation):
    """HOST_IP of a node behind the bundled proxy is loopback, which keeps the legacy
    ports off the network. The edge proxy itself must stay reachable, so the node that
    runs it binds the edge ports to its own address; no other node gets one."""
    project(full, dmz_split())
    edge = bundle_env(full, "edge")
    assert edge["HOST_IP"] == "127.0.0.1"
    assert edge["INGRESS_HOST_IP"] == "10.0.1.10"
    internal = bundle_env(full, "internal")
    assert internal.get("INGRESS_HOST_IP", "") == ""


def test_an_explicit_bind_ip_also_binds_the_edge(full: Installation):
    topo = dmz_split()
    topo.nodes["edge"] = dataclasses.replace(topo.nodes["edge"], bind_ip="10.0.1.20")
    project(full, topo)
    edge = bundle_env(full, "edge")
    assert edge["HOST_IP"] == "10.0.1.20"
    assert edge.get("INGRESS_HOST_IP", "") == ""


def test_an_ingress_ip_binds_the_edge_alone(full: Installation):
    """A dual-homed edge node takes user traffic on another interface than the one the
    peers use: ingress_ip moves the edge there and leaves HOST_IP on loopback."""
    topo = dmz_split()
    topo.nodes["edge"] = dataclasses.replace(topo.nodes["edge"], ingress_ip="192.0.2.10")
    project(full, topo)
    edge = bundle_env(full, "edge")
    assert edge["HOST_IP"] == "127.0.0.1"
    assert edge["INGRESS_HOST_IP"] == "192.0.2.10"


def test_an_ingress_ip_wins_over_bind_ip_for_the_edge(full: Installation):
    topo = dmz_split()
    topo.nodes["edge"] = dataclasses.replace(
        topo.nodes["edge"], bind_ip="10.0.1.20", ingress_ip="192.0.2.10"
    )
    project(full, topo)
    edge = bundle_env(full, "edge")
    assert edge["HOST_IP"] == "10.0.1.20"
    assert edge["INGRESS_HOST_IP"] == "192.0.2.10"


def test_an_ingress_ip_round_trips_and_is_read_from_a_node_spec():
    topo = dmz_split()
    topo.nodes["edge"] = dataclasses.replace(topo.nodes["edge"], ingress_ip="192.0.2.10")
    assert topology.parse(topo.to_dict()) == topo
    name, values = topology.parse_node_spec("edge=10.0.1.10,ingress_ip=192.0.2.10")
    assert (name, values["ingress_ip"]) == ("edge", "192.0.2.10")


def test_an_ingress_ip_on_a_node_without_the_proxy_is_a_warning():
    topo = dmz_split()
    topo.nodes["internal"] = dataclasses.replace(
        topo.nodes["internal"], ingress_ip="192.0.2.20"
    )
    assert any("ingress_ip" in w and "internal" in w for w in warnings(topo))


def test_an_edge_node_known_by_name_listens_everywhere(full: Installation):
    topo = dmz_split()
    topo.nodes["edge"] = dataclasses.replace(topo.nodes["edge"], address="edge.example.org")
    project(full, topo)
    edge = bundle_env(full, "edge")
    assert edge["INGRESS_HOST_IP"] == "0.0.0.0"


def test_a_node_gets_only_the_env_files_of_its_services(full: Installation):
    project(full, dmz_split())
    edge_dirs = {
        p.parent.relative_to(topology.bundle_dir(full.config, "edge")).as_posix()
        for p in bundle_files(full, "edge")
        if p.name == ".env"
    }
    assert edge_dirs == {
        ".",
        "infra/keycloak",
        "infra/nginx",
        "infra/oauth2-proxy",
        "ai/litellm",
        "infra/smtp-relay",
    }


def test_a_remote_node_gets_the_rendered_configuration_of_its_services(full: Installation):
    project(full, dmz_split())
    edge = topology.bundle_dir(full.config, "edge")
    assert (edge / "ai/litellm/config.yaml").is_file()
    assert (edge / "infra/keycloak/keycloak.conf").is_file()
    assert (edge / "infra/keycloak/realm-import/papaia-realm.json").is_file()
    assert (edge / "infra/smtp-relay/upstream-password").is_file()
    assert not (edge / "ai/librechat/librechat.yaml").exists()
    # The proxy's database and certificates are state on the edge, never shipped.
    assert not (edge / "infra/nginx/nginx-data").exists()
    manifest = json.loads((edge / "node.json").read_text(encoding="utf-8"))
    assert "infra/nginx/nginx-data" in manifest["state_dirs"]
    assert "keycloak" in manifest["compose_services"]
    assert "librechat" not in manifest["compose_services"]


def test_a_remote_node_gets_the_label_of_its_litellm_configuration(full: Installation):
    project(full, dmz_split())
    edge = topology.bundle_dir(full.config, "edge")
    path = edge / "overrides/docker-compose.litellm-config.override.yml"
    labels = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]["litellm"]["labels"]
    content = (edge / "ai/litellm/config.yaml").read_bytes()
    assert labels["org.papaia.config-hash"] == hashlib.sha256(content).hexdigest()[:16]


def test_no_bundle_contains_the_ca_key(full: Installation):
    certs = full.config / "certs"
    certs.mkdir(exist_ok=True)
    keys = full.config / "keys"
    keys.mkdir(exist_ok=True)
    for name in ("local-ca.crt", "keycloak.crt"):
        (certs / name).write_text(f"{name}\n", encoding="utf-8")
    for name in ("local-ca.key", "keycloak.key"):
        (keys / name).write_text(f"{name}\n", encoding="utf-8")
    project(full, dmz_split())
    for node in ("edge", "internal"):
        names = {p.name for p in bundle_files(full, node)}
        assert "local-ca.key" not in names
        assert "local-ca.crt" in names
        # certs/ holds certificates only, on every node as on the controller.
        assert not list((topology.bundle_dir(full.config, node) / "certs").glob("*.key"))
    # Keycloak's key travels as its own mount, to Keycloak's node only.
    assert (topology.bundle_dir(full.config, "edge") / "keys/keycloak.key").is_file()
    assert not (topology.bundle_dir(full.config, "internal") / "keys").exists()


def test_a_keycloak_on_another_node_gets_the_trust_bundle(full: Installation):
    # Keycloak reads the trust bundle as its truststore; without the file it does not
    # start. The bundle holds certificates only.
    trust = full.config / "certs" / "trust"
    trust.mkdir(parents=True, exist_ok=True)
    (trust / "ca-bundle.pem").write_text("bundle\n", encoding="utf-8")
    (trust / "company.pem").write_text("company\n", encoding="utf-8")
    project(full, dmz_split())
    edge = topology.bundle_dir(full.config, "edge")
    assert (edge / "certs/trust/ca-bundle.pem").read_text(encoding="utf-8") == "bundle\n"
    assert not (edge / "certs/trust/company.pem").exists()
    assert not (topology.bundle_dir(full.config, "internal") / "certs/trust").exists()
    # papaia-lifecycle reads it for the status sync of a federation, next to Keycloak.
    assert "trust/ca-bundle.pem" in topology.CATALOGUE["lifecycle"].certs


def test_the_audit_key_of_the_gateway_never_leaves_the_controller(full: Installation):
    # `start` issues the gateway's certificate of the audit source litellm on the
    # controller. A gateway on another node gets an empty folder of its own instead: it
    # reaches no papaia-audit there, and its rows wait in that node's outbox.
    folder = full.config / "infra/audit/clients/litellm"
    folder.mkdir(parents=True)
    for name in ("client.key", "client.crt", "ca.crt"):
        (folder / name).write_text(f"{name}\n", encoding="utf-8")
    project(full, dmz_split())
    edge = topology.bundle_dir(full.config, "edge")
    assert not (edge / "infra/audit/clients/litellm").exists()
    assert "client.key" not in {p.name for p in bundle_files(full, "edge")}
    manifest = json.loads((edge / "node.json").read_text(encoding="utf-8"))
    assert "infra/audit/clients/litellm" in manifest["state_dirs"]


def _secrets_by_dir(inst: Installation) -> dict[str, set[str]]:
    seed = envtree.load_seed_tree(inst.repo)
    tree = envtree.load_config_dir_tree(inst.config, inst.repo)
    found: dict[str, set[str]] = {}
    for rel_dir, values in seed.items():
        for key, seed_value in values.items():
            value = tree.get(rel_dir, {}).get(key, "")
            if (
                common.marks_generated_secret(seed_value)
                and value
                and not common.is_placeholder(value)
            ):
                found.setdefault(rel_dir, set()).add(value)
    return found


@pytest.mark.parametrize("preset", sorted(topology.PRESETS))
def test_no_bundle_contains_a_secret_of_another_node(full: Installation, preset: str):
    topo = two_nodes(**topology.preset_placement(preset, "edge"))
    project(full, topo)
    by_dir = _secrets_by_dir(full)
    active = topology.active_services(
        common.parse_env_file(full.config / ".env")["COMPOSE_PROFILES"].split(",")
    )
    for node in topo.nodes:
        own_dirs = {
            d for s in topo.services_on(node, active) for d in topology.CATALOGUE[s].env_dirs
        }
        own = {v for d in own_dirs for v in by_dir.get(d, set())}
        # A secret that setup copies into one of the node's own files is one its services
        # use (LiteLLM sends LocalAI's key), wherever the service that owns it runs.
        tree = envtree.load_config_dir_tree(full.config, full.repo)
        own |= {
            tree.get(canon_dir, {}).get(canon_key, "")
            for (canon_dir, canon_key), aliases in secrets.SECRET_ALIASES.items()
            if any(alias_dir in own_dirs for alias_dir, _ in aliases)
        } - {""}
        # Keycloak holds the secret of every client that signs in there.
        if "infra/keycloak" in own_dirs:
            own |= {tree[d][key] for _, d, key in SIGN_IN.values()}
        referenced = topology.referenced_variables(
            topology.services_of(full.repo, topo.services_on(node, active))
        )
        root_seed = envtree.load_seed_tree(full.repo)[""]
        root_tree = envtree.load_config_dir_tree(full.config, full.repo)[""]
        own |= {root_tree[k] for k in referenced if k in root_seed and k in root_tree}
        foreign = {v for d, values in by_dir.items() for v in values} - own
        assert foreign, "the fixture should leave something foreign for every node"
        for path in bundle_files(full, node):
            text = path.read_text(encoding="utf-8", errors="replace")
            leaked = [v for v in foreign if v in text]
            assert not leaked, f"{node}: {path.name} carries secrets of another node"


def test_the_role_sync_on_keycloaks_node_has_the_secrets_of_the_controllers_clients(
    full: Installation,
):
    """Mein Bereich and the workplace run on the controller, the role sync on the node of
    Keycloak: it creates and aligns their clients with the secrets the services hold."""
    project(full, dmz_split())
    bundle = topology.bundle_dir(full.config, "edge")
    tree = envtree.load_config_dir_tree(bundle, full.repo)
    clients = {
        c["clientId"]: c["secret"] for c in keycloak_role_sync.core_profile_clients(tree)
    }
    held = envtree.load_config_dir_tree(full.config, full.repo)
    assert clients == {client_id: held[d][key] for client_id, d, key in SIGN_IN.values()}
    assert set(clients) == {"papaia-me", "papaia-work"} and all(clients.values())
    # In Keycloak's .env, with the secrets of the other clients, and in no other file.
    for path in bundle_files(full, "edge"):
        if path != bundle / "infra/keycloak/.env":
            text = path.read_text(encoding="utf-8", errors="replace")
            assert not any(secret in text for secret in clients.values()), path.name


def test_a_new_secret_and_a_profile_switched_off_reach_the_next_bundle(full: Installation):
    """`start` renders the bundles, hands them out and runs the role sync last
    (cluster.start), so the sync always sees what the services hold."""
    project(full, dmz_split())
    common.write_env_file(
        full.config / "infra/me/.env", {"ME_OIDC_CLIENT_SECRET": "canary-new-me-client-secret"}
    )
    root = common.parse_env_file(full.config / ".env")
    profiles = [p for p in root["COMPOSE_PROFILES"].split(",") if p != "work"]
    common.write_env_file(full.config / ".env", {"COMPOSE_PROFILES": ",".join(profiles)})
    held = bundle_env(full, "edge", "infra/keycloak")["WORK_OIDC_CLIENT_SECRET"]
    project(full, dmz_split())
    keycloak = bundle_env(full, "edge", "infra/keycloak")
    assert keycloak["ME_OIDC_CLIENT_SECRET"] == "canary-new-me-client-secret"
    assert "WORK_OIDC_CLIENT_SECRET" not in keycloak
    for path in bundle_files(full, "edge"):
        assert held not in path.read_text(encoding="utf-8", errors="replace"), path.name


def test_the_support_bundle_masks_the_secrets_in_a_nodes_bundle(full: Installation):
    project(full, dmz_split())
    values = bundle_env(full, "edge", "infra/keycloak")
    known = support.installation_secrets(full.config, full.repo)
    for _, _, key in SIGN_IN.values():
        assert values[key] in known
        assert values[key] not in support.mask(f"{key}={values[key]}", known)


def test_keycloaks_env_has_no_second_copy_where_the_clients_services_run_too(full: Installation):
    project(full, two_nodes(**topology.preset_placement("dmz-edge", "edge")))
    keys = {key for _, _, key in SIGN_IN.values()}
    assert not keys & set(bundle_env(full, "internal", "infra/keycloak"))
    assert not (topology.bundle_dir(full.config, "edge") / "infra/keycloak").exists()
    # The configuration itself, which a single host starts from, never has one.
    assert not keys & set(common.parse_env_file(full.config / "infra/keycloak/.env"))


def test_a_secret_that_is_not_generated_yet_is_not_handed_to_keycloaks_node():
    tree = {
        "": {"COMPOSE_PROFILES": "keycloak,me,work"},
        "infra/me": {"ME_OIDC_CLIENT_SECRET": "GENERATE_ME_OIDC_CLIENT_SECRET"},
        "infra/work": {"WORK_OIDC_CLIENT_SECRET": "canary-work-client-secret"},
    }
    handed = keycloak_role_sync.sign_in_secrets_elsewhere(tree, ["infra/keycloak"])
    assert handed == {"WORK_OIDC_CLIENT_SECRET": "canary-work-client-secret"}
    tree[""]["COMPOSE_PROFILES"] = "keycloak,me"
    assert keycloak_role_sync.sign_in_secrets_elsewhere(tree, ["infra/keycloak"]) == {}


def test_root_secrets_are_blanked_where_no_service_uses_them(full: Installation):
    project(full, dmz_split())
    assert bundle_env(full, "internal")["OAUTH2_PROXY_CLIENT_SECRET"] == ""
    assert bundle_env(full, "edge")["OAUTH2_PROXY_CLIENT_SECRET"] != ""


def test_every_node_knows_the_librechat_url(full: Installation):
    project(full, dmz_split())
    assert bundle_env(full, "edge")["LIBRECHAT_PUBLIC_URL"] == "https://chat.example.org"


def _sync_on(inst: Installation, node: str) -> int:
    """The realm sync as the node runs it: with its bundle as the configuration."""
    bundle = topology.bundle_dir(inst.config, node)
    return realm_sync.sync(envtree.load_config_dir_tree(bundle, inst.repo), bundle, inst.repo)


def _chat_client(redirects: list[str], origins: list[str], logout: str) -> dict:
    return {
        "clientId": "librechat",
        "standardFlowEnabled": True,
        "redirectUris": redirects,
        "webOrigins": origins,
        "attributes": {"post.logout.redirect.uris": logout},
    }


def _chat_addresses(realm) -> tuple[list[str], list[str], str]:
    client = realm.by_client_id("librechat")
    return (
        client["redirectUris"],
        client["webOrigins"],
        client["attributes"]["post.logout.redirect.uris"],
    )


def test_the_realm_sync_on_keycloaks_node_uses_the_public_address_of_the_chat(
    full: Installation, connected, capsys  # noqa: F811
):
    project(full, dmz_split())
    bundle = topology.bundle_dir(full.config, "edge")
    assert not (bundle / "ai/librechat/.env").exists(), "the chat runs on the other node"
    connected.call("POST", "/clients", _chat_client([], [], ""))
    assert _sync_on(full, "edge") == 0
    host = "https://chat.example.org"
    assert _chat_addresses(connected) == ([f"{host}/*"], [host], f"{host}/*")
    assert "public address is not known" not in capsys.readouterr().out


def test_without_an_address_of_the_chat_the_realm_sync_leaves_its_client_and_says_so(
    full: Installation, connected, capsys  # noqa: F811
):
    project(full, dmz_split())
    bundle = topology.bundle_dir(full.config, "edge")
    common.write_env_file(bundle / ".env", {"LIBRECHAT_PUBLIC_URL": ""})
    host = "https://chat.example.org"
    connected.call("POST", "/clients", _chat_client([f"{host}/*"], [host], f"{host}/*"))
    assert _sync_on(full, "edge") == 0
    assert _chat_addresses(connected) == ([f"{host}/*"], [host], f"{host}/*")
    assert "librechat: its public address is not known here" in capsys.readouterr().out


def test_on_a_single_host_the_chats_own_settings_decide(full: Installation):
    tree = envtree.load_config_dir_tree(full.config, full.repo)
    tree[""]["LIBRECHAT_PUBLIC_URL"] = "https://other.example.org"
    assert realm_hardening.chat_settings(tree, full.config) == tree["ai/librechat"]


def test_a_removed_node_loses_its_bundle(full: Installation):
    topo = dmz_split()
    project(full, topo)
    assert topology.bundle_dir(full.config, "edge").is_dir()
    moved = Topology(
        mode=topo.mode,
        controller=topo.controller,
        nodes={
            "internal": topo.nodes["internal"],
            "dmz": Node("dmz", address="10.0.1.11"),
        },
        placement=topology.preset_placement("dmz-split", "dmz"),
    )
    project(full, moved)
    assert not topology.bundle_dir(full.config, "edge").exists()
    assert topology.bundle_dir(full.config, "dmz").is_dir()


def test_projection_refuses_a_config_dir_that_does_not_keep_file_modes(
    full: Installation, monkeypatch
):
    # The link keys are written with mode 600; on DrvFs without `metadata` that fails or
    # does nothing, so the projection stops before it writes anything (#274).
    monkeypatch.setattr(
        topology.common, "file_mode_problem", lambda d: "chmod failed: Operation not permitted"
    )
    with pytest.raises(topology.TopologyError, match="does not keep file modes"):
        project(full, dmz_split())
    assert not topology.bundle_dir(full.config, "edge").exists()


def test_projection_names_a_config_dir_it_cannot_write_to(full: Installation, monkeypatch):
    def _refuse(directory):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(topology.common, "file_mode_problem", _refuse)
    with pytest.raises(topology.TopologyError, match="Cannot create a file in the config dir"):
        project(full, dmz_split())
    assert not topology.bundle_dir(full.config, "edge").exists()


def test_render_reports_a_config_dir_without_file_modes_as_an_error(
    full: Installation, monkeypatch, capsys
):
    # Every caller of the projection (setup, render and with it start, node sync,
    # topology-project) gets exit 3 and one line, not a traceback.
    write_topology(full.config, dmz_split())
    monkeypatch.setattr(
        topology.common, "file_mode_problem", lambda d: "chmod 600 left mode 777"
    )
    code = cli.main(["--repo-root", str(full.repo), "--config-dir", str(full.config), "render"])
    assert code == 3
    err = capsys.readouterr().err
    assert err.startswith("ERROR: The config dir ")
    assert "does not keep file modes (chmod 600 left mode 777)" in err
    assert "Traceback" not in err
    assert not topology.bundle_dir(full.config, "edge").exists()


def test_a_single_host_never_probes_file_modes(full: Installation, monkeypatch):
    def _fail(directory):
        raise AssertionError("probed on a single host")

    monkeypatch.setattr(topology.common, "file_mode_problem", _fail)
    assert topology.project(full.config, full.repo, Topology()) == []


def test_projection_is_repeatable(full: Installation):
    project(full, dmz_split())
    first = {p: p.read_bytes() for p in bundle_files(full, "edge")}
    project(full, dmz_split())
    assert {p: p.read_bytes() for p in bundle_files(full, "edge")} == first


# ─────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────


def test_render_projects_the_bundles_in_distributed_mode(full: Installation):
    write_topology(full.config, dmz_split())
    run_cli(full.repo, full.config, "render")
    assert topology.bundle_dir(full.config, "edge").is_dir()


def test_a_repeated_setup_keeps_the_topology_and_projects(full: Installation):
    write_topology(full.config, dmz_split())
    full.setup()
    assert deployment.load(full.config)["topology"]["mode"] == "distributed"
    assert topology.bundle_dir(full.config, "internal").is_dir()


def test_render_refuses_a_broken_topology(full: Installation, capsys):
    write_topology(full.config, two_nodes(manager="edge"))
    code = cli.main(["--repo-root", str(full.repo), "--config-dir", str(full.config), "render"])
    assert code == 3
    assert "'manager' must run on the controller" in capsys.readouterr().err
    assert not (full.config / "nodes").exists()


def test_topology_validate_exit_codes(full: Installation, capsys):
    argv = ["--repo-root", str(full.repo), "--config-dir", str(full.config), "topology-validate"]
    assert cli.main(argv) == 0
    assert "single" in capsys.readouterr().out
    write_topology(full.config, dmz_split())
    assert cli.main(argv) == 0
    write_topology(full.config, two_nodes(rag="edge"))
    assert cli.main(argv) == 2


def test_topology_show_lists_where_each_service_runs(full: Installation, capsys):
    write_topology(full.config, dmz_split())
    argv = ["--repo-root", str(full.repo), "--config-dir", str(full.config)]
    assert cli.main([*argv, "topology-show", "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["services"]["keycloak"] == "edge"
    assert document["services"]["librechat"] == "internal"
    assert cli.main([*argv, "topology-show"]) == 0
    table = capsys.readouterr().out
    assert "ssh papaia@10.0.1.10" in table


_MODE_HARNESS = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
py_cli() { echo "py_cli $*" >> "@LOG@"; echo distributed; }
source "@TOPOLOGY@"
_topology_mode
"""


def _mode(tmp_path: Path, manifest: dict | None) -> tuple[str, str]:
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not available")
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    if manifest is not None:
        (config / "deployment.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    log = tmp_path / "py.log"
    log.write_text("", encoding="utf-8")
    script = (
        _MODE_HARNESS.replace("@CONFIG@", config.as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@TOPOLOGY@", (REPO / "tools/lib/sh/lifecycle.sh").as_posix())
    )
    done = subprocess.run([bash, "-c", script], capture_output=True, text=True, check=True)
    return done.stdout, log.read_text(encoding="utf-8")


@pytest.mark.parametrize("manifest", [None, {"customer": "x", "addons": []}])
def test_a_single_node_installation_is_recognised_without_python(tmp_path: Path, manifest):
    mode, calls = _mode(tmp_path, manifest)
    assert mode == "single"
    assert calls == ""


def test_a_topology_block_is_handed_to_python(tmp_path: Path):
    mode, calls = _mode(tmp_path, {"customer": "x", "topology": {"mode": "distributed"}})
    assert mode == "distributed"
    assert "topology-mode" in calls


@pytest.mark.parametrize(
    "args, ok",
    [
        ("show --json", True),
        ("firewall --format=csv", True),
        ("show --format=json", False),
        ("firewall --json", False),
    ],
)
def test_topology_options_belong_to_their_subcommand(tmp_path: Path, args: str, ok: bool):
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not available")
    script = (
        "set -euo pipefail\n"
        'error() { echo "ERROR: $*" >&2; }\n'
        "usage() { :; }\n_require_setup_done() { :; }\n"
        'py_cli() { echo "py_cli $*"; }\n'
        f'source "{REPO / "tools/lib/sh/topology.sh"}"\n'
        f'DEFAULT_CONFIG_DIR="{tmp_path}"\n'
        f"cmd_topology {args}\n"
    )
    done = subprocess.run([bash, "-c", script], capture_output=True, text=True)
    assert (done.returncode == 0) is ok, done.stderr


# ─────────────────────────────────────────────────────────────────────────
# the setup wizard
# ─────────────────────────────────────────────────────────────────────────


def _wizard(answers: list[str]) -> list[str]:
    """Run setup's topology questions with `answers` and return SETUP_TOPOLOGY_ARGS."""
    script = (
        'CYAN="" NC=""\n'
        f'source "{REPO}/tools/lib/sh/prompt.sh"\n'
        f'source "{REPO}/tools/lib/sh/setup.sh"\n'
        "_prompt_topology\n"
        'printf "%s\\n" "${SETUP_TOPOLOGY_ARGS[@]}"\n'
    )
    done = subprocess.run(
        [shutil.which("bash"), "-c", script],
        input="\n".join(answers) + "\n",
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.splitlines()


def test_the_wizard_places_web_search_with_librechat():
    # several machines; controller internal at 10.0.2.10; edge at 10.0.1.10, default ssh;
    # per service: nginx edge, keycloak internal, smtp internal, litellm edge,
    # librechat edge, localai internal; default link port.
    args = _wizard(
        ["2", "", "10.0.2.10", "", "10.0.1.10", "", "3"]
        + ["edge", "internal", "internal", "edge", "edge", "internal", ""]
    )
    assert "--place=librechat=edge" in args and "--place=websearch=edge" in args
    topo = topology.from_flags(
        node_specs=[a.split("=", 1)[1] for a in args if a.startswith("--node=")],
        places=[a.split("=", 1)[1] for a in args if a.startswith("--place=")],
        preset=None,
        controller="internal",
        link_port=7443,
    )
    assert errors(topo) == []


# ─────────────────────────────────────────────────────────────────────────
# LocalAI runtime (ADR 0012)
# ─────────────────────────────────────────────────────────────────────────


def test_a_native_localai_is_refused_in_a_distributed_installation():
    topo = two_nodes(**topology.preset_placement("dmz-split", "edge"))
    found = errors(topo, env={"LOCALAI_RUNTIME": "native"})
    assert any("LOCALAI_RUNTIME=native" in e for e in found)
    # The command it recommends is one setup accepts on any host (test_ctl_localai_runtime).
    assert any("'papaia-ctl setup --localai-runtime=container'" in e for e in found)
    container = errors(topo, env={"LOCALAI_RUNTIME": "container"})
    assert not any("LOCALAI_RUNTIME" in e for e in container)


def test_the_models_override_belongs_to_the_core():
    assert "docker-compose.localai-models.override.yml" in topology.CORE_OVERRIDES


def test_the_runtime_override_belongs_to_the_core():
    assert "docker-compose.localai-runtime.override.yml" in topology.CORE_OVERRIDES


def test_the_litellm_config_override_belongs_to_the_core():
    """LiteLLM may run on another node; its label must travel with its configuration."""
    assert "docker-compose.litellm-config.override.yml" in topology.CORE_OVERRIDES


# ── where the Keycloak clients of an add-on are created ──────────────────────


def _clients_deployment(**fields) -> dict:
    """A distributed installation: Keycloak on `hub`, the add-ons `wiki` (no `node`: the
    controller `hub`) and `crm` (on `edge`)."""
    block = {
        "mode": "distributed",
        "controller": "hub",
        "nodes": {"hub": {"address": "10.0.0.1", "executor": "local"}, "edge": {"address": "e"}},
        "placement": {"keycloak": "hub"},
    }
    block.update(fields)
    return {
        "core": {"profiles": ["keycloak", "librechat"]},
        "topology": block,
        "addons": [{"name": "wiki"}, {"name": "crm", "node": "edge"}],
    }


@pytest.mark.parametrize(
    ("name", "expected"),
    [("crm", ("edge", "hub")), ("wiki", None), ("unknown", None)],
)
def test_an_addon_off_the_node_of_keycloak_is_named_with_both_nodes(name, expected):
    assert topology.off_keycloak_node(_clients_deployment(), name) == expected


def test_keycloak_may_run_on_another_node_than_the_controller():
    deployed = _clients_deployment(placement={"keycloak": "edge"})

    assert topology.off_keycloak_node(deployed, "wiki") == ("hub", "edge")
    assert topology.off_keycloak_node(deployed, "crm") is None


def test_nothing_is_off_the_node_of_keycloak_on_a_single_host():
    deployed = _clients_deployment()
    del deployed["topology"]

    assert topology.off_keycloak_node(deployed, "crm") is None
    assert topology.off_keycloak_node({}, "crm") is None
    assert topology.off_keycloak_node(None, "crm") is None


def test_nothing_is_off_the_node_of_keycloak_without_the_bundled_keycloak():
    deployed = _clients_deployment()
    deployed["core"]["profiles"] = ["librechat"]

    assert topology.off_keycloak_node(deployed, "crm") is None


def test_a_topology_that_cannot_be_read_names_no_node():
    deployed = _clients_deployment(nodes=["hub"])

    assert topology.off_keycloak_node(deployed, "crm") is None


# What an add-on brings for LibreChat: its subdirectory -> (rendered directory, suffixes).
CHAT_CONTENT = render_core.LIBRECHAT_ADDON_CONTENT
CHAT_DIRS = [f"ai/librechat/{dirname}" for dirname, _ in CHAT_CONTENT.values()]


def _chat_content_addon(inst: Installation, *, active: bool = True) -> None:
    """An add-on with one LibreChat file of each kind, rendered as `start` does."""
    content = inst.repo / "addons" / "notes" / "integration" / "ai" / "librechat"
    for kind, (_, suffixes) in CHAT_CONTENT.items():
        (content / kind).mkdir(parents=True, exist_ok=True)
        (content / kind / f"helper{suffixes[0]}").write_text(
            "id: notes_helper\nname: Notes\nprovider: Private-LLM\nmodel: m\n", encoding="utf-8"
        )
    manifest = deployment.load(inst.config)
    manifest["addons"] = [{"name": "notes", "path": "addons/notes", "active": active}]
    deployment.save(inst.config, manifest)
    render_core.render_librechat_addon_content(inst.config, inst.repo)


def _chat_mounts(bundle: Path) -> dict[str, str]:
    text = (bundle / render_core.LIBRECHAT_ADDON_OVERRIDE).read_text(encoding="utf-8")
    assert common.is_generated_override(text)
    librechat = yaml.safe_load(text)["services"]["librechat"]
    assert isinstance(librechat["labels"]["org.papaia.addon-content"], str)
    return {v["target"]: v["source"] for v in librechat["volumes"]}


def _mounted_from(config_dir: object) -> dict[str, str]:
    return {
        f"/app/api/data/{dirname}": f"{config_dir}/ai/librechat/{dirname}"
        for dirname, _ in CHAT_CONTENT.values()
    }


def test_the_node_of_librechat_gets_what_the_addons_bring_for_it(full: Installation):
    topo = two_nodes(librechat="edge", websearch="edge")
    _chat_content_addon(full)
    project(full, topo)
    edge = topology.bundle_dir(full.config, "edge")
    internal = topology.bundle_dir(full.config, "internal")

    assert _chat_mounts(edge) == _mounted_from(topo.nodes["edge"].config_dir)
    for dirname, suffixes in CHAT_CONTENT.values():
        assert (edge / "ai/librechat" / dirname / f"notes__helper{suffixes[0]}").is_file()
    assert not (internal / render_core.LIBRECHAT_ADDON_OVERRIDE).exists()
    assert not any((internal / rel).exists() for rel in CHAT_DIRS)

    # The add-on gone, the next render takes its content off the node again.
    _chat_content_addon(full, active=False)
    project(full, topo)
    assert not (edge / render_core.LIBRECHAT_ADDON_OVERRIDE).exists()
    assert not any((edge / rel).exists() for rel in CHAT_DIRS)


def test_librechat_on_the_controller_mounts_the_addon_content_of_its_config_dir(
    full: Installation,
):
    """The controller's Compose reads the overrides of its bundle, not of its config dir."""
    _chat_content_addon(full)
    project(full, two_nodes(localai="edge"))
    internal = topology.bundle_dir(full.config, "internal")
    edge = topology.bundle_dir(full.config, "edge")

    assert _chat_mounts(internal) == _mounted_from(full.config)
    assert not any((internal / rel).exists() for rel in CHAT_DIRS)
    assert not (edge / render_core.LIBRECHAT_ADDON_OVERRIDE).exists()
    assert not any((edge / rel).exists() for rel in CHAT_DIRS)

"""An add-on on another node than core services it attaches to (ADR 0062): the routes the link
carries for it, the lanes and stand-in networks on each side, what its node's bundle brings,
and the placements that stay refused."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from install_helpers import Installation, run_cli
from test_cluster import FakeNode
from test_topology import FULL, two_nodes, write_topology

from lib import (
    addon_carry,
    addon_link,
    cluster,
    common,
    deployment,
    direct_ports,
    executor,
    gen_override,
    link,
    node_shell,
    nodes,
    proxies,
    topology,
)
from lib.topology import Node, Topology

NET = "${PAPAIA_PROJECT:-papaia}-papaia-notes-net"
PROFILES = ["me", "audit", "egress"]

# The shape of the suite's modules: several services on one port, a service that answers
# under a further name, TLS material, an audit certificate, folders of the core.
MANIFEST = {
    "name": "papaia-notes",
    "version": "1.0.0",
    "requires": {"addon_api": [32]},
    "networks": {
        "app_network": NET,
        "attach": ["nginx-proxy-manager", "keycloak", "me-web", "prefs", "model-gateway",
                   "papaia-audit"],
        "egress": {"network": "${PAPAIA_PROJECT:-papaia}-papaia-notes-egress", "allow": []},
    },
    "pki": {"services": [
        {"name": "notes-db", "uid": 999, "server": {"dns": ["notes-db"]}},
        {"name": "notes-api", "server": {"dns": ["notes-api"]}},
    ]},
    "exposes": [
        {"id": "notes.api", "kind": "rest", "title": {"de": "Notizen", "en": "Notes"},
         "identity": ["person"], "address": {"service": "notes-relay", "port": 8080}},
    ],
    "integration": {"nginx": [
        {"host_key": "notes", "service": "notes-api", "port": 8080},
        {"host_key": "hooks", "service": "notes-hooks", "port": 8080},
    ]},
}  # fmt: skip
COMPOSE = {
    "services": {
        "notes-api": {
            "image": "busybox", "networks": ["app", "data"],
            "volumes": [
                "${PAPAIA_PKI_DIR:-./pki}/papaia-notes/notes-api:/tls:ro",
                "${PAPAIA_CONFIG_DIR}/platform:/platform:ro",
                {"type": "bind", "source": "${PAPAIA_CONFIG_DIR:?set}/certs", "target": "/certs"},
                {"type": "bind", "source": "${PAPAIA_CONFIG_DIR:?set}/state", "target": "/halt"},
                {"type": "bind", "source": "${PAPAIA_CONFIG_DIR:?set}/security",
                 "target": "/security"},
                "${PAPAIA_CONFIG_DIR}/addons/papaia-notes:/config:ro",
                "notes-data:/data",
            ],
        },
        "notes-relay": {"image": "busybox",
                        "networks": {"app": {"aliases": ["papaia-notes-api"]}}},
        "notes-hooks": {"image": "busybox", "networks": ["app"]},
        "notes-db": {
            "image": "busybox", "networks": ["data"],
            "volumes": ["${PAPAIA_PKI_DIR:-./pki}/papaia-notes/notes-db:/tls:ro"],
        },
        "notes-out": {"image": "busybox", "networks": ["out"]},
    },
    "networks": {
        "app": {"name": NET},
        "data": {"internal": True},
        "out": {"name": "${PAPAIA_PROJECT:-papaia}-papaia-notes-egress", "internal": True},
    },
    "volumes": {"notes-data": None},
}  # fmt: skip


def write_addon(folder: Path, manifest: dict = MANIFEST, compose: dict = COMPOSE) -> Path:
    folder.mkdir(parents=True)
    (folder / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (folder / "docker-compose.yml").write_text(yaml.safe_dump(compose), encoding="utf-8")
    return folder


def register(inst: Installation, name: str, path: Path, node: str) -> None:
    deployed = deployment.load(inst.config)
    deployed.setdefault("addons", []).append(
        {"name": name, "path": str(path), "active": True, "node": node, "project": name}
    )
    deployment.save(inst.config, deployed)


@pytest.fixture
def base(tmp_path: Path) -> Installation:
    """A distributed installation with every profile the modules of the suite use."""
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    env = inst.config / ".env"
    lines = [
        line + "," + ",".join(PROFILES) if line.startswith("COMPOSE_PROFILES=") else line
        for line in env.read_text(encoding="utf-8").splitlines()
    ]
    env.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return inst


def render(inst: Installation, topo: Topology) -> None:
    write_topology(inst.config, topo)
    gen_override.generate_overrides(inst.config, inst.repo)
    topology.project(inst.config, inst.repo, topo)


def place(inst: Installation, tmp_path: Path, topo: Topology, node: str, **changes) -> Path:
    path = write_addon(tmp_path / "bundles" / "papaia-notes", {**MANIFEST, **changes})
    write_topology(inst.config, topo)
    register(inst, "papaia-notes", path, node)
    render(inst, topo)
    return path


def bundle(inst: Installation, node: str) -> Path:
    return topology.bundle_dir(inst.config, node)


def lanes(inst: Installation, node: str, addon: str = "papaia-notes") -> dict:
    return yaml.safe_load(addon_link.compose_file(bundle(inst, node), addon).read_text("utf-8"))


def carried(inst: Installation, topo: Topology) -> set[tuple]:
    profiles = topology.active_services(
        topology.validation_env(inst.config, inst.repo)["COMPOSE_PROFILES"].split(",")
    )
    return {
        (r.network, r.caller_node, r.target_node, r.target, r.port)
        for r in addon_link.routes(inst.config, inst.repo, topo, profiles)
    }


APP, OUT = "papaia-papaia-notes-net", "papaia-papaia-notes-egress"


# ─────────────────────────────────────────────────────────────────────────
# routes
# ─────────────────────────────────────────────────────────────────────────


def test_a_module_on_a_node_of_its_own_reaches_what_it_attaches_and_nothing_else(base, tmp_path):
    topo = two_nodes()
    place(base, tmp_path, topo, "edge")
    assert carried(base, topo) == {
        # outward: the services of the manifest on their ports
        (APP, "edge", "internal", "keycloak", 8443),
        (APP, "edge", "internal", "litellm", 4000),
        (APP, "edge", "internal", "me-web", 8000),
        (APP, "edge", "internal", "nginx-proxy-manager", 443),
        (APP, "edge", "internal", "papaia-audit", 8443),
        (APP, "edge", "internal", "prefs", 8080),
        (OUT, "edge", "internal", "papaia-egress", 3128),
        # inward: the interfaces for the proxy, the declared server for Mein Bereich
        (APP, "internal", "edge", "notes-api", 8080),
        (APP, "internal", "edge", "notes-hooks", 8080),
        (APP, "internal", "edge", "notes-relay", 8080),
    }


def test_with_the_proxy_and_the_gateway_at_the_edge_only_they_cross(base, tmp_path):
    topo = two_nodes(**topology.preset_placement("dmz-edge", "edge"))
    place(base, tmp_path, topo, "internal")
    assert carried(base, topo) == {
        (APP, "internal", "edge", "litellm", 4000),
        (APP, "internal", "edge", "nginx-proxy-manager", 443),
        # The edge calls the two interfaces, and not the server for Mein Bereich.
        (APP, "edge", "internal", "notes-api", 8080),
        (APP, "edge", "internal", "notes-hooks", 8080),
    }


def test_a_proxy_that_is_not_attached_only_calls(base, tmp_path):
    """The bundled proxy joins for the interfaces without `attach` (generation 12); the add-on
    gets no way to it."""
    networks = {**MANIFEST["networks"], "attach": ["papaia-audit"]}
    topo = two_nodes()
    place(base, tmp_path, topo, "edge", networks=networks)
    found = carried(base, topo)
    assert (APP, "internal", "edge", "notes-api", 8080) in found
    assert not any(target == "nginx-proxy-manager" for *_, target, _port in found)
    assert not any(target == "keycloak" for *_, target, _port in found)


def test_an_add_on_beside_its_services_changes_nothing(base, tmp_path):
    topo = two_nodes(nginx="edge", litellm="edge")
    write_topology(base.config, topo)
    path = write_addon(
        tmp_path / "bundles" / "wiki",
        {"name": "wiki", "version": "1", "networks": {
            "app_network": "papaia-wiki-net", "attach": ["nginx-proxy-manager", "litellm"]}},
        {"services": {"wiki": {"image": "busybox", "networks": ["n"]}},
         "networks": {"n": {"name": "papaia-wiki-net"}}},
    )  # fmt: skip
    render(base, topo)
    before = {node: _gateway_files(base, node) for node in topo.nodes}
    register(base, "wiki", path, "edge")
    render(base, topo)
    for node in topo.nodes:
        assert _gateway_files(base, node) == before[node]
        assert not (bundle(base, node) / "link" / "addons").exists()
        assert addon_carry.MANIFEST_KEY not in json.loads(
            (bundle(base, node) / "node.json").read_text("utf-8"))
        assert deployment.ELSEWHERE_KEY not in deployment.load(bundle(base, node))


def _gateway_files(inst: Installation, node: str) -> dict[str, str]:
    root = bundle(inst, node)
    names = ("link/haproxy.cfg", "link/edges.json", f"overrides/{link.GATEWAY_OVERRIDE}")
    return {name: (root / name).read_text("utf-8") for name in names}


def test_a_route_follows_the_joins_the_render_wrote(base, tmp_path):
    """A pairing brings a core server onto a network by the override; the link follows it,
    and drops the route once the override no longer names the service."""
    topo = two_nodes()
    place(base, tmp_path, topo, "edge")
    path = gen_override.override_path(base.config, "papaia-notes")
    doc = yaml.safe_load(path.read_text("utf-8"))
    doc["services"]["manager-tls"] = {"networks": [APP]}
    path.write_text(yaml.safe_dump(doc), "utf-8")
    assert (APP, "edge", "internal", "manager-tls", 8443) in carried(base, topo)
    del doc["services"]["manager-tls"]
    path.write_text(yaml.safe_dump(doc), "utf-8")
    assert not any(target == "manager-tls" for *_, target, _port in carried(base, topo))


def test_a_joined_service_the_link_does_not_know_stops_the_render(base, tmp_path):
    topo = two_nodes()
    place(base, tmp_path, topo, "edge")
    path = gen_override.override_path(base.config, "papaia-notes")
    doc = yaml.safe_load(path.read_text("utf-8"))
    doc["services"]["librechat-ragapi"] = {"networks": [APP]}
    path.write_text(yaml.safe_dump(doc), "utf-8")
    with pytest.raises(topology.TopologyError, match="librechat-ragapi.*does not carry"):
        topology.project(base.config, base.repo, topo)


def test_two_modules_on_different_nodes_meet_on_the_offered_network(base, tmp_path):
    offered = "${PAPAIA_PROJECT:-papaia}-papaia-notes-modules"
    compose = json.loads(json.dumps(COMPOSE))
    compose["networks"]["modules"] = {"name": offered, "internal": True}
    compose["services"]["notes-relay"]["networks"]["modules"] = {"aliases": ["papaia-notes-api"]}
    topo = two_nodes()
    write_topology(base.config, topo)
    register(base, "papaia-notes",
             write_addon(tmp_path / "b" / "papaia-notes", MANIFEST, compose), "edge")
    guest = {
        "name": "papaia-tasks", "version": "1", "requires": {"addon_api": [32]},
        "networks": {"app_network": "papaia-papaia-tasks-net", "join_addons": [
            {"addon": "papaia-notes", "services": ["tasks-api"], "network": offered,
             "optional": True}]},
        "exposes": [{"id": "tasks.api", "kind": "rest", "title": {"de": "T", "en": "T"},
                     "identity": ["person"], "address": {"service": "tasks-api", "port": 9000}}],
    }  # fmt: skip
    register(base, "papaia-tasks", write_addon(tmp_path / "b" / "papaia-tasks", guest, {
        "services": {"tasks-api": {"image": "busybox", "networks": ["n"]}},
        "networks": {"n": {"name": "papaia-papaia-tasks-net"}}}), "internal")  # fmt: skip
    gen_override.generate_addon_join_overrides(base.config, base.repo)
    render(base, topo)
    network = "papaia-papaia-notes-modules"
    assert {r for r in carried(base, topo) if r[0] == network} == {
        (network, "internal", "edge", "notes-relay", 8080),
        (network, "edge", "internal", "tasks-api", 9000),
    }
    # The guest's node makes the network its override declares external.
    assert lanes(base, "internal")["networks"][network] == {"name": network, "internal": True}
    assert lanes(base, "edge")["networks"][network] == {"name": network, "external": True}


# ─────────────────────────────────────────────────────────────────────────
# lanes
# ─────────────────────────────────────────────────────────────────────────


def test_a_lane_is_on_one_network_of_the_add_on_and_the_gateway_on_none(base, tmp_path):
    topo = two_nodes()
    place(base, tmp_path, topo, "edge")
    for node in topo.nodes:
        doc = lanes(base, node)
        for service in doc["services"].values():
            assert link.RELAY_NETWORK in service["networks"]
            assert len(service["networks"]) == 2
            assert "ports" not in service
            assert service["cap_drop"] == ["ALL"] and service["read_only"] is True
        gateway = yaml.safe_load(
            (bundle(base, node) / "overrides" / link.GATEWAY_OVERRIDE).read_text("utf-8"))
        joined = gateway["services"][link.GATEWAY_SERVICE]["networks"]
        assert set(joined) == {"papaia-net", link.RELAY_NETWORK}
        assert gateway["networks"] == {link.RELAY_NETWORK: {"name": "papaia-link-relay"}}


def test_names_and_ports_are_answered_without_a_clash(base, tmp_path):
    topo = two_nodes()
    place(base, tmp_path, topo, "edge")
    for node, wanted in (
        ("edge", {"keycloak", "papaia-audit", "litellm", "model-gateway", "prefs", "me-web",
                  "nginx-proxy-manager", "papaia-egress", "egress-papaia-notes"}),
        ("internal", {"notes-api", "notes-hooks", "notes-relay", "papaia-notes-api"}),
    ):  # fmt: skip
        doc = lanes(base, node)
        seen: list[str] = []
        for name, service in doc["services"].items():
            text = (bundle(base, node) / "link" / "addons" / f"{name}.cfg").read_text("utf-8")
            binds = [line.split()[1] for line in text.splitlines() if line.startswith("    bind")]
            assert len(binds) == len(set(binds)), (node, name, binds)
            for options in service["networks"].values():
                seen += (options or {}).get("aliases") or []
        assert set(seen) == wanted
        assert len(seen) == len(set(seen))


def test_the_node_that_answers_admits_the_node_that_calls(base, tmp_path):
    topo = Topology(
        mode="distributed", controller="internal",
        nodes={
            "internal": Node("internal", address="10.0.2.10", executor="local"),
            "edge": Node("edge", address="10.0.1.10"),
            "apps": Node("apps", address="10.0.3.10"),
        },
        placement={"nginx": "edge", "litellm": "edge"},
    )  # fmt: skip
    place(base, tmp_path, topo, "apps")
    env = topology.validation_env(base.config, base.repo)
    plan = link.plan(topo, env["COMPOSE_PROFILES"].split(","), env)
    addon_link.extend(plan, base.config, base.repo, env["COMPOSE_PROFILES"].split(","))
    by_node = {
        node: {sni: clients for sni, (_h, _p, clients) in plan.for_node(node).inbound.items()
               if "notes" in sni}
        for node in topo.nodes
    }
    assert by_node["edge"] == {
        f"litellm.4000.{APP}": ["apps"], f"nginx-proxy-manager.443.{APP}": ["apps"],
    }
    assert set(by_node["internal"]) == {
        f"keycloak.8443.{APP}", f"papaia-audit.8443.{APP}", f"prefs.8080.{APP}",
        f"me-web.8000.{APP}", f"papaia-egress.3128.{OUT}",
    }
    assert all(clients == ["apps"] for clients in by_node["internal"].values())
    # The proxy's node gets the interfaces, the controller the server Mein Bereich calls.
    assert by_node["apps"][f"notes-api.8080.{APP}"] == ["edge"]
    assert by_node["apps"][f"notes-relay.8080.{APP}"] == ["internal"]
    # Every name on the link is in the certificate of the node that answers.
    names = (link.leaf_dir(base.config, "apps") / "names").read_text("utf-8").split()
    assert f"DNS:notes-api.8080.{APP}" in names


def test_the_firewall_matrix_names_the_routes_of_an_add_on(base, tmp_path, capsys):
    place(base, tmp_path, two_nodes(), "edge")
    run_cli(base.repo, base.config, "topology-firewall")
    out = capsys.readouterr().out
    assert "notes-api:8080 (papaia-notes)" in out
    assert "papaia-audit:8443 (papaia-notes)" in out


# ─────────────────────────────────────────────────────────────────────────
# the bundle of the add-on's node
# ─────────────────────────────────────────────────────────────────────────


def _fill(inst: Installation, topo: Topology) -> None:
    """Files a running installation has, after the render; then the bundles once more."""
    config = inst.config
    for rel, text in {
        "pki/papaia-notes/notes-db/tls.key": "db key",
        "pki/papaia-notes/notes-api/tls.key": "api key",
        "pki/ca/ca.key": "never",
        "pki/core/me-web/tls.key": "never",
        "platform/services.json": "{}",
        "security/protected-hosts.yaml": "hosts: []",
        "security/pairings.yaml": "never",
        "security/erasure-hmac": "not mounted, not carried",
        "security/service-accounts/svc-flow-notify/private-key.pem": "never",
        "certs/edge-trust.crt": "public",
    }.items():
        path = config / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600 if rel.endswith(".key") else 0o644)
    topology.project(config, inst.repo, topo)


def test_a_node_gets_what_the_add_on_mounts_and_no_more(base, tmp_path):
    place(base, tmp_path, two_nodes(), "edge")
    policy = base.config / "addons" / "papaia-notes" / "policy.toml"
    policy.parent.mkdir(parents=True)
    policy.write_text("purposes = []", encoding="utf-8")
    _fill(base, two_nodes())
    root = bundle(base, "edge")
    assert (root / "addons/papaia-notes/policy.toml").is_file()
    assert (root / "pki/papaia-notes/notes-db/tls.key").read_text() == "db key"
    assert (root / "platform/services.json").is_file()
    assert (root / "security/protected-hosts.yaml").is_file()
    assert (root / "certs/edge-trust.crt").is_file()
    text = "".join(p.read_text("utf-8", "ignore") for p in root.rglob("*") if p.is_file())
    assert "never" not in [p.read_text("utf-8", "ignore") for p in root.rglob("*") if p.is_file()]
    assert "not mounted, not carried" not in text
    env = (root / ".env").read_text("utf-8")
    assert "PAPAIA_PKI_DIR=/srv/papaia-node/config/pki" in env
    files = json.loads((root / "node.json").read_text("utf-8"))[addon_carry.MANIFEST_KEY]
    assert files["papaia-notes"]["owners"] == {"pki/papaia-notes/notes-db": 999}
    assert "state" in files["papaia-notes"]["folders"]


def test_a_folder_root_writes_to_is_left_to_docker(tmp_path):
    """A service without capabilities that runs as root writes only into a folder of root's;
    one that runs as the node's account only into one of that account."""
    def folders(user: str) -> addon_carry.Carry:
        path = write_addon(tmp_path / user.strip("${}").partition(":")[0], MANIFEST, {"services": {
            "publish": {"image": "busybox", "user": user, "volumes": [
                {"type": "bind", "source": "${PAPAIA_CONFIG_DIR:?set}/addons/papaia-notes/keys",
                 "target": "/keys"}]}}})  # fmt: skip
        return addon_carry.ship(tmp_path, tmp_path / "s", "papaia-notes", MANIFEST, path)

    assert folders("0:0").root_folders == ["addons/papaia-notes/keys"]
    assert folders("${UID:-1000}").folders == ["addons/papaia-notes/keys"]


def test_an_add_on_beside_its_services_gets_its_certificates_too(base, tmp_path):
    manifest = {"name": "papaia-notes", "version": "1", "pki": MANIFEST["pki"], "networks": {
        "app_network": NET, "attach": ["nginx-proxy-manager"]}}  # fmt: skip
    topo = two_nodes(nginx="edge")
    write_topology(base.config, topo)
    register(base, "papaia-notes", write_addon(tmp_path / "b" / "papaia-notes", manifest), "edge")
    render(base, topo)
    _fill(base, topo)
    root = bundle(base, "edge")
    assert (root / "pki/papaia-notes/notes-db/tls.key").is_file()
    assert "PAPAIA_PKI_DIR=/srv/papaia-node/config/pki" in (root / ".env").read_text("utf-8")
    assert not (root / "link" / "addons").exists()


def test_the_controllers_bundle_carries_no_copies(base, tmp_path):
    topo = two_nodes(**topology.preset_placement("dmz-edge", "edge"))
    place(base, tmp_path, topo, "internal")
    _fill(base, topo)
    assert addon_carry.MANIFEST_KEY not in json.loads(
        (bundle(base, "internal") / "node.json").read_text("utf-8"))
    assert not (bundle(base, "edge") / "pki" / "papaia-notes").exists()


def test_the_proxys_node_knows_the_interfaces_of_an_add_on_elsewhere(base, tmp_path):
    place(base, tmp_path, two_nodes(**topology.preset_placement("dmz-edge", "edge")), "internal")
    root = bundle(base, "edge")
    guests = deployment.load(root)[deployment.ELSEWHERE_KEY]
    assert [(g["name"], g["node"]) for g in guests] == [("papaia-notes", "internal")]
    assert deployment.active_addons(deployment.load(root)) == []
    # Its manifest and nothing else of it: no .env, no compose file.
    assert [p.name for p in (root / "addons").rglob("*") if p.is_file()] == ["papaia-app.yaml"]
    # The override puts the proxy there on the stand-in.
    assert (root / "overrides" / "docker-compose.papaia-notes.override.yml").is_file()
    assert lanes(base, "edge")["networks"][APP] == {"name": APP, "internal": True}


def test_a_host_name_goes_to_the_default_proxy_or_the_one_ingress_names(base, tmp_path):
    nodes_ = {
        "internal": Node("internal", address="10.0.2.10", executor="local"),
        "edge": Node("edge", address="10.0.1.10"),
        "dmz": Node("dmz", address="10.0.4.10", npm_admin_host="https://npm2.example.org"),
    }
    topo = Topology(mode="distributed", controller="internal", nodes=nodes_,
                    placement={"nginx": "edge"}, proxies=("edge", "dmz"),
                    ingress={"hooks.papaia.example.org": "dmz"})  # fmt: skip
    place(base, tmp_path, topo, "internal")
    tree = topology.envtree.load_config_dir_tree(base.config, base.repo)
    served = {a.hostname: a.node for a in proxies.assignments(base.config, base.repo, topo, tree)}
    assert served["notes.papaia.example.org"] == "edge"
    assert served["hooks.papaia.example.org"] == "dmz"


# ─────────────────────────────────────────────────────────────────────────
# placement
# ─────────────────────────────────────────────────────────────────────────


def problem(base, manifest, topo, node, compose=COMPOSE, tmp_path=None, active=None):
    active = active or topology.active_services(
        topology.validation_env(base.config, base.repo)["COMPOSE_PROFILES"].split(","))
    path = write_addon(tmp_path / "p", manifest, compose) if tmp_path else None
    return topology.placement_problem(topo, base.repo, manifest, node, active, path)


def test_the_modules_shape_is_placeable_on_both_nodes(base, tmp_path):
    for node in ("internal", "edge"):
        for topo in (two_nodes(), two_nodes(nginx="edge", litellm="edge")):
            assert problem(base, MANIFEST, topo, node, tmp_path=tmp_path / f"{node}{id(topo)}") \
                is None
    # Without --node it stays with the data, on the controller.
    assert topology.default_addon_node(
        two_nodes(nginx="edge", litellm="edge"), base.repo, MANIFEST,
        ["nginx", "keycloak", "litellm", "me", "audit"]) == "internal"


@pytest.mark.parametrize(
    ("change", "topo", "node", "said"),
    [
        ({"exposes": []}, two_nodes(), "edge", "declares no address 'me-web' could call"),
        ({"networks": {"attach": ["nginx-proxy-manager", "librechat-ragapi"]}},
         two_nodes(librechat="edge"), "internal", "does not carry 'librechat-ragapi'"),
        ({"integration": {}}, two_nodes(nginx="edge"), "internal", "integration.nginx"),
        ({"name": "paperless"}, two_nodes(nginx="edge"), "internal", "request header"),
        ({"client_keys": [{"client": "notes"}]},
         two_nodes(keycloak="edge", nginx="edge"), "internal", "bundled Keycloak runs on 'edge'"),
    ],
)  # fmt: skip
def test_what_the_link_cannot_carry_stays_refused(base, tmp_path, change, topo, node, said):
    assert said in problem(base, {**MANIFEST, **change}, topo, node, tmp_path=tmp_path)


def test_an_external_keycloak_needs_no_realm_sync_on_the_controller(base):
    active = ["nginx", "idp-bridge", "litellm", "me", "audit"]
    topo = two_nodes(keycloak="edge", nginx="edge", litellm="edge")
    manifest = {**MANIFEST, "client_keys": [{"client": "notes"}]}
    assert problem(base, manifest, topo, "internal", active=active) is None


@pytest.mark.parametrize("rel", [
    "infra/audit/clients/papaia-me", "security/service-accounts/svc-flow-notify", "ai", "",
    "pki/core/me-web", "security/../pki/ca",
])  # fmt: skip
def test_a_mount_that_is_not_the_add_ons_own_keeps_it_off_another_node(base, tmp_path, rel):
    compose = json.loads(json.dumps(COMPOSE))
    compose["services"]["notes-api"]["volumes"].append(f"${{PAPAIA_CONFIG_DIR}}/{rel}:/x:ro")
    said = problem(base, MANIFEST, two_nodes(), "edge", compose, tmp_path)
    assert "of the configuration directory" in said
    assert problem(base, MANIFEST, two_nodes(nginx="edge"), "internal", compose,
                   tmp_path / "2") is None


def test_revocations_stay_beside_papaia_lifecycle(base):
    said = problem(base, {**MANIFEST, "revocations": ["notes-api"]}, two_nodes(), "edge",
                   active=["nginx", "keycloak", "lifecycle"])
    assert "revocation list" in said


# ─────────────────────────────────────────────────────────────────────────
# start, stop and the node's shim
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture
def placed(base, tmp_path, monkeypatch):
    place(base, tmp_path, two_nodes(), "edge")
    log: list = []
    fakes = {name: FakeNode(name, log) for name in ("internal", "edge")}
    monkeypatch.setattr(executor, "for_node", lambda topo, name, **kw: fakes[name])
    monkeypatch.setattr(cluster, "push", lambda c, names: log.append(("push", list(names))))
    monkeypatch.setattr(cluster, "_model_keys", lambda *a, **k: None)
    monkeypatch.setattr(cluster, "_replay_chat_role", lambda *a: True)
    return cluster.load(base.config, base.repo), log


def test_start_makes_the_stand_in_before_the_core_and_joins_the_add_on_after_it(placed):
    loaded, log = placed
    assert cluster.start(loaded, addons=True) == 0
    ups = [(node, " ".join(c[1:])) for node, c in log if c and c[0] == "compose-up"]
    stand_in = ups.index(("internal", "link:papaia-notes"))
    addon = ups.index(("edge", "addon:papaia-notes"))
    joined = ups.index(("edge", "link:papaia-notes"))
    core = next(i for i, (_n, names) in enumerate(ups) if "keycloak" in names)
    assert stand_in < addon < joined < core


def test_an_add_on_that_is_gone_loses_its_lanes_at_the_next_start(placed):
    loaded, log = placed
    assert cluster.start(loaded) == 0
    deployed = deployment.load(loaded.config_dir)
    deployed["addons"] = []
    deployment.save(loaded.config_dir, deployed)
    gen_override.override_path(loaded.config_dir, "papaia-notes").unlink()
    log.clear()
    assert cluster.start(cluster.load(loaded.config_dir, loaded.repo_root)) == 0
    downs = [(n, c[1]) for n, c in log if c and c[0] == "compose-down"]
    assert downs == [("internal", "link:papaia-notes"), ("edge", "link:papaia-notes")]
    assert nodes.read_state(loaded.config_dir, "edge")["addon_links"] == []


def test_the_link_leaves_the_add_ons_networks_before_the_add_on_goes(placed):
    loaded, log = placed
    assert cluster.addon_action(loaded, "papaia-notes", "down") == 0
    assert [(n, c) for n, c in log] == [
        ("edge", ["compose-down", "link:papaia-notes"]),
        ("edge", ["compose-down", "addon:papaia-notes"]),
    ]


def _context(root: Path, tmp_path: Path, calls: list) -> node_shell.Context:
    node_root = tmp_path / "node"
    shutil.copytree(root, node_root / "config")
    return node_shell.Context(
        node="edge", checkout=node_root / "checkout", config_dir=node_root / "config",
        bundle=node_root / "config", audit_log=node_root / "audit.log",
        staging=node_root / "staging", remote=True,
        run=lambda argv, **kw: calls.append((argv, kw)) or 0,
    )  # fmt: skip


def test_the_shim_starts_the_lanes_once_the_add_ons_networks_exist(base, tmp_path, monkeypatch):
    place(base, tmp_path, two_nodes(), "edge")
    calls: list = []
    ctx = _context(bundle(base, "edge"), tmp_path, calls)
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: name == "papaia-link-relay")
    assert node_shell.verb_compose_up(ctx, ["link:papaia-notes"]) == 0
    assert calls == []
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: True)
    monkeypatch.setattr(node_shell, "_listing", lambda argv, env=None: [])
    assert node_shell.verb_compose_up(ctx, ["link:papaia-notes"]) == 0
    argv, options = calls[0]
    assert argv[:4] == ["docker", "compose", "-p", "papaia-link-papaia-notes"]
    assert options["env"][addon_link.USER_VARIABLE] == f"{os.getuid()}:{os.getgid()}"
    with pytest.raises(node_shell.Refused):
        node_shell.verb_compose_up(ctx, ["link:papaia-notes", "link:other"])
    with pytest.raises(node_shell.Refused):
        node_shell.verb_compose_up(ctx, ["link:other"])


def test_the_shim_hands_a_key_to_the_user_of_its_service(base, tmp_path):
    place(base, tmp_path, two_nodes(), "edge")
    _fill(base, two_nodes())
    calls: list = []
    ctx = _context(bundle(base, "edge"), tmp_path, calls)
    node_shell._prepare_addon(ctx, "papaia-notes")
    assert [argv[-3] for argv, _ in calls] == ["999"]
    assert f"{ctx.config_dir}/pki/papaia-notes/notes-db:/files" in calls[0][0]
    assert (ctx.config_dir / "state").is_dir()
    assert (ctx.config_dir / "addons" / "papaia-notes").stat().st_mode & 0o022 == 0


@pytest.mark.skipif(not shutil.which("haproxy"), reason="needs an haproxy binary")
def test_the_lane_configuration_is_one_haproxy_takes(base, tmp_path):
    place(base, tmp_path, two_nodes(), "edge")
    folder = bundle(base, "edge") / "link"
    for cfg in (folder / "addons").glob("*.cfg"):
        text = cfg.read_text("utf-8").replace(link.GATEWAY_CONFIG_PATH, str(folder))
        probe = tmp_path / cfg.name
        probe.write_text(text, "utf-8")
        done = subprocess.run(["haproxy", "-c", "-f", str(probe)], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr


def test_doctor_names_a_lane_that_does_not_run(base, tmp_path, monkeypatch):
    place(base, tmp_path, two_nodes(), "edge")
    ctx = _context(bundle(base, "edge"), tmp_path, [])
    services = list(lanes(base, "edge")["services"])
    monkeypatch.setattr(node_shell, "probe_link", lambda peer, *a: {"peer": peer, "ok": True})
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: True)
    monkeypatch.setattr(node_shell, "_listing", lambda argv, env=None: services[1:])
    probes = node_shell._probe_links(ctx)
    assert probes[0] == {"peer": "internal", "ok": True}
    assert probes[1]["ok"] is False and services[0] in probes[1]["reason"]
    # The add-on is stopped: nothing to report.
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: "notes" not in name)
    assert len(node_shell._probe_links(ctx)) == 1


def test_a_node_with_an_add_on_is_not_removed(base, tmp_path):
    place(base, tmp_path, two_nodes(), "edge")
    with pytest.raises(nodes.NodeError, match="papaia-notes"):
        nodes.check_removable(base.config, base.repo, "edge")


def test_a_node_without_the_proxy_has_no_direct_ports(base, tmp_path):
    """The proxy runs on another node: that is no direct port access (doctor addon_ports)."""
    place(base, tmp_path, two_nodes(), "edge")
    root = common.parse_env_file(bundle(base, "edge") / ".env")
    assert "nginx" not in root["COMPOSE_PROFILES"].split(",")
    assert direct_ports.direct_mode(root) is None


def test_doctor_knows_which_node_answers(base, tmp_path):
    place(base, tmp_path, two_nodes(), "edge")
    assert addon_link.peer_of(bundle(base, "edge"), "papaia-notes", "keycloak") == "internal"
    assert addon_link.peer_of(bundle(base, "edge"), "papaia-notes", "librechat") is None
    assert addon_link.peer_of(base.config, "papaia-notes", "keycloak") is None


def test_an_isolated_network_reaches_its_service_and_the_proxys_node_learns_nothing(
    base, tmp_path
):
    """Paperless beside its proxy, the model gateway on another node: its isolated network
    gets the gateway over the link. The proxy there serves nothing of it."""
    model = "${PAPAIA_PROJECT:-papaia}-reader-model"
    manifest = {"name": "reader", "version": "1", "requires": {"addon_api": [32]}, "networks": {
        "app_network": "papaia-reader-net", "attach": ["me-web"],
        "isolated": [{"network": model, "attach": ["litellm"]}]},
        "exposes": MANIFEST["exposes"]}  # fmt: skip
    compose = {"services": {"reader": {"image": "busybox", "networks": ["m", "n"]}}, "networks": {
        "m": {"name": model, "internal": True}, "n": {"name": "papaia-reader-net"}}}  # fmt: skip
    topo = two_nodes(nginx="edge", litellm="edge")
    write_topology(base.config, topo)
    register(base, "reader", write_addon(tmp_path / "b" / "reader", manifest, compose), "internal")
    render(base, topo)
    assert carried(base, topo) == {("papaia-reader-model", "internal", "edge", "litellm", 4000)}
    assert set(lanes(base, "internal", "reader")["networks"]) == {
        link.RELAY_NETWORK, "papaia-reader-model"}
    assert deployment.ELSEWHERE_KEY not in deployment.load(bundle(base, "edge"))
    assert not (bundle(base, "edge") / "addons").exists()


@pytest.mark.skipif(os.getuid() == 0, reason="root may write everywhere")
def test_a_folder_docker_made_for_root_is_taken_before_a_bundle_goes_in(base, tmp_path):
    place(base, tmp_path, two_nodes(), "edge")
    calls: list = []
    ctx = _context(bundle(base, "edge"), tmp_path, calls)
    clients = ctx.config_dir / "infra" / "audit" / "clients"
    clients.mkdir(parents=True)
    clients.chmod(0o555)
    files = ["infra/audit/clients/papaia-notes/client.key", "platform/services.json"]
    try:
        node_shell._take_folders(ctx, files)
    finally:
        clients.chmod(0o755)
    (argv, _), = calls
    assert argv[-1] == "/files/infra/audit/clients"
    calls.clear()
    node_shell._take_folders(ctx, files)
    assert calls == []


@pytest.mark.parametrize(
    ("project", "members", "done"),
    [
        ("papaia-link-papaia-notes", [], []),
        ("papaia-notes", ["papaia-me-web-1\tpapaia"], [
            ["docker", "network", "disconnect", "--force", APP, "papaia-me-web-1"],
            ["docker", "network", "rm", APP]]),
        ("papaia-notes", ["notes-api-1\tpapaia-notes"], None),
    ],
)  # fmt: skip
def test_a_network_from_an_earlier_placement_makes_room(
    base, tmp_path, monkeypatch, project, members, done
):
    place(base, tmp_path, two_nodes(), "edge")
    calls: list = []
    ctx = _context(bundle(base, "edge"), tmp_path, calls)
    monkeypatch.setattr(node_shell, "_network_exists", lambda name: True)
    monkeypatch.setattr(node_shell, "_listing", lambda argv, env=None: (
        [project] if "inspect" in argv else members))  # fmt: skip
    if done is None:
        with pytest.raises(node_shell.Failed, match="notes-api-1"):
            node_shell._clear_earlier_network(ctx, APP, "papaia-link-papaia-notes")
        return
    node_shell._clear_earlier_network(ctx, APP, "papaia-link-papaia-notes")
    assert [argv for argv, _ in calls] == done

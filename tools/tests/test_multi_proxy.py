"""More than one Nginx Proxy Manager in a distributed installation: the topology block,
its validation, which proxy serves which host name, the link edges and the firewall
matrix that follow, the bundles of the proxy nodes, the realm's login callbacks and what
`npm-provision` does on one proxy of several. A single proxy keeps every output as it was;
the existing suites of those modules prove that side."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest
from install_helpers import REPO, Installation
from test_link import ENV
from test_topology import (
    ALL_PROFILES,
    _wizard,
    bundle_env,
    dmz_split,
    errors,
    full,
    project,
    two_nodes,
)

from lib import envtree, link, npm_provision, proxies, realm_hardening, startgate, topology
from lib.topology import Topology, TopologyError

__all__ = ["full"]  # the fixture, imported for the projection tests

INTERNAL_ADMIN = "https://npm-internal.example.org"


def split_two_proxies(**ingress: str) -> Topology:
    """dmz-split with a second proxy on the internal node, the edge's the default."""
    topo = dmz_split()
    nodes = dict(topo.nodes)
    nodes["internal"] = dataclasses.replace(nodes["internal"], npm_admin_host=INTERNAL_ADMIN)
    return dataclasses.replace(
        topo, nodes=nodes, proxies=("edge", "internal"), ingress=dict(ingress)
    )


# ─────────────────────────────────────────────────────────────────────────
# the topology block
# ─────────────────────────────────────────────────────────────────────────


def test_nginx_takes_a_list_of_nodes_and_the_first_is_the_default():
    topo = topology.parse(
        {
            "mode": "distributed",
            "controller": "internal",
            "nodes": {"internal": {"executor": "local"}, "edge": {}},
            "placement": {"nginx": ["edge", "internal"], "keycloak": "edge"},
        }
    )
    assert topo.proxy_nodes == ("edge", "internal")
    assert topo.node_of("nginx") == "edge"
    assert topo.multi_proxy
    assert topo.to_dict()["placement"]["nginx"] == ["edge", "internal"]


def test_a_list_of_one_proxy_is_the_same_as_its_node():
    topo = topology.parse({"mode": "distributed", "placement": {"nginx": ["edge"]}})
    assert topo.proxies == () and not topo.multi_proxy
    assert topo.to_dict()["placement"] == {"nginx": "edge"}
    assert "ingress" not in topo.to_dict()


def test_only_the_proxy_runs_on_more_than_one_node():
    with pytest.raises(TopologyError, match="only 'nginx'"):
        topology.parse({"mode": "distributed", "placement": {"keycloak": ["a", "b"]}})


def test_the_block_round_trips():
    topo = split_two_proxies(**{"llm.example.org": "internal"})
    again = topology.parse(topo.to_dict())
    assert again == topo
    assert again.nodes["internal"].npm_admin_host == INTERNAL_ADMIN


def test_setup_flags_name_several_proxies_and_their_admin_urls():
    topo = topology.from_flags(
        node_specs=[
            f"internal=10.0.2.10,npm_admin_host={INTERNAL_ADMIN}",
            "edge=10.0.1.10,ssh=papaia@10.0.1.10",
        ],
        places=["nginx=edge,internal"],
        preset="dmz-split",
        controller=None,
        link_port=None,
    )
    assert topo.proxy_nodes == ("edge", "internal")
    assert topo.nodes["internal"].npm_admin_host == INTERNAL_ADMIN
    assert topo.placement["keycloak"] == "edge"
    with pytest.raises(TopologyError, match="only 'nginx'"):
        topology.from_flags(
            node_specs=["internal=10.0.2.10", "edge=10.0.1.10,ssh=papaia@10.0.1.10"],
            places=["keycloak=edge,internal"],
            preset=None,
            controller=None,
            link_port=None,
        )


def test_a_proxy_runs_on_every_node_of_the_list():
    topo = split_two_proxies()
    active = topology.active_services(ALL_PROFILES)
    assert "nginx" in topo.services_on("edge", active)
    assert "nginx" in topo.services_on("internal", active)
    assert topo.nodes_of("nginx") == ("edge", "internal")
    assert topo.nodes_of("keycloak") == ("edge",)


def test_each_url_goes_to_the_proxy_on_its_services_node():
    topo = split_two_proxies()
    assert topo.proxy_of("keycloak") == "edge"
    assert topo.proxy_of("litellm") == "edge"
    assert topo.proxy_of("librechat") == "internal"
    assert topo.proxy_of("manager") == "internal"
    # A service on a node without a proxy goes to the default one.
    three = dataclasses.replace(
        topo,
        nodes={**topo.nodes, "gpu": topology.Node("gpu", address="10.0.3.10")},
        placement={**topo.placement, "localai": "gpu"},
    )
    assert three.proxy_of("localai") == "edge"


def test_an_ingress_entry_moves_one_url_and_is_ignored_with_a_single_proxy():
    topo = split_two_proxies(**{"llm.example.org": "internal"})
    assert topo.proxy_of_host("llm.example.org", "litellm") == "internal"
    assert topo.proxy_of_host("auth.example.org", "keycloak") == "edge"
    single = dataclasses.replace(dmz_split(), ingress={"llm.example.org": "internal"})
    assert single.proxy_of_host("llm.example.org", "litellm") == "edge"


# ─────────────────────────────────────────────────────────────────────────
# validation
# ─────────────────────────────────────────────────────────────────────────

VALID_ENV = {"NPM_ADMIN_HOST": "https://npm.example.org"}


def test_two_proxies_with_their_admin_urls_are_valid():
    found = topology.validate(split_two_proxies(), active_profiles=ALL_PROFILES, env=VALID_ENV)
    assert found.errors == []


def test_a_further_proxy_needs_its_admin_url():
    topo = split_two_proxies()
    internal = dataclasses.replace(topo.nodes["internal"], npm_admin_host="")
    nodes = {**topo.nodes, "internal": internal}
    found = topology.validate(
        dataclasses.replace(topo, nodes=nodes), active_profiles=ALL_PROFILES, env=VALID_ENV
    )
    assert any("npm_admin_host" in e for e in found.errors)


def test_two_proxies_cannot_share_an_admin_url():
    found = topology.validate(
        split_two_proxies(),
        active_profiles=ALL_PROFILES,
        env={"NPM_ADMIN_HOST": INTERNAL_ADMIN},
    )
    assert any("already the admin URL" in e for e in found.errors)


@pytest.mark.parametrize(
    "proxies_,message",
    [(("edge", "nowhere"), "unknown node 'nowhere'"), (("edge", "edge"), "twice")],
)
def test_the_proxy_list_names_known_nodes_once(proxies_, message):
    topo = dataclasses.replace(split_two_proxies(), proxies=proxies_)
    found = topology.validate(topo, active_profiles=ALL_PROFILES, env=VALID_ENV)
    assert any(message in e for e in found.errors)


def test_an_ingress_entry_must_name_a_proxy_node():
    topo = split_two_proxies()
    three = dataclasses.replace(
        topo,
        nodes={**topo.nodes, "gpu": topology.Node("gpu", address="10.0.3.10")},
        ingress={"llm.example.org": "gpu"},
    )
    found = topology.validate(three, active_profiles=ALL_PROFILES, env=VALID_ENV)
    assert any("'gpu' runs no proxy" in e for e in found.errors)


def test_several_proxies_need_the_bundled_proxy():
    profiles = [p for p in ALL_PROFILES if p != "nginx"]
    found = topology.validate(split_two_proxies(), active_profiles=profiles, env=VALID_ENV)
    assert any("not switched on" in e for e in found.errors)


def test_an_admin_url_on_a_node_without_a_second_proxy_is_named():
    topo = dmz_split()
    internal = dataclasses.replace(topo.nodes["internal"], npm_admin_host=INTERNAL_ADMIN)
    nodes = {**topo.nodes, "internal": internal}
    found = topology.validate(
        dataclasses.replace(topo, nodes=nodes), active_profiles=ALL_PROFILES, env=VALID_ENV
    )
    assert found.errors == []
    assert any("npm_admin_host has no effect" in w for w in found.warnings)


# ─────────────────────────────────────────────────────────────────────────
# add-ons
# ─────────────────────────────────────────────────────────────────────────

PAPERLESS = {"networks": {"attach": ["nginx-proxy-manager", "librechat"]}}
WIKI = {"networks": {"attach": ["nginx-proxy-manager"]}}
N8N = {"networks": {"attach": ["keycloak", "nginx-proxy-manager"]}}
ACTIVE = topology.active_services(ALL_PROFILES)


def test_paperless_is_not_placeable_with_one_proxy_at_the_edge():
    problem = topology.placement_problem(dmz_split(), REPO, PAPERLESS, "internal", ACTIVE)
    assert problem and "nginx (edge)" in problem


def test_paperless_is_placeable_next_to_librechat_with_a_proxy_there():
    topo = split_two_proxies()
    assert topology.placement_problem(topo, REPO, PAPERLESS, "internal", ACTIVE) is None
    assert topology.default_addon_node(topo, REPO, PAPERLESS, ACTIVE) == "internal"


def test_an_add_on_that_attaches_to_the_proxy_alone_stays_internal():
    assert topology.default_addon_node(dmz_split(), REPO, WIKI, ACTIVE) == "edge"
    topo = split_two_proxies()
    assert topology.default_addon_node(topo, REPO, WIKI, ACTIVE) == "internal"
    assert topology.placement_problem(topo, REPO, WIKI, "internal", ACTIVE) is None


def test_an_add_on_that_attaches_to_keycloak_follows_keycloak():
    # dmz-split keeps Keycloak at the edge; the edge's proxy is the one n8n can use.
    assert topology.default_addon_node(split_two_proxies(), REPO, N8N, ACTIVE) == "edge"
    edge_preset = dataclasses.replace(
        split_two_proxies(), placement=topology.preset_placement("dmz-edge", "edge")
    )
    assert topology.default_addon_node(edge_preset, REPO, N8N, ACTIVE) == "internal"
    assert topology.placement_problem(edge_preset, REPO, N8N, "internal", ACTIVE) is None


# ─────────────────────────────────────────────────────────────────────────
# link and firewall
# ─────────────────────────────────────────────────────────────────────────

URL_ENV = {
    **ENV,
    "DOMAIN_SERVER": "https://chat.example.org",
    "LITELLM_PUBLIC_URL": "https://llm.example.org",
}


def test_internal_urls_no_longer_pass_through_the_edge():
    plan = link.plan(split_two_proxies(), ALL_PROFILES, URL_ENV)
    # The edge's proxy no longer reaches the chat, the manager, Qdrant or LocalAI: the
    # internal proxy serves them on their own node. What is left is LiteLLM's own call.
    (route,) = plan.for_node("edge").routes
    assert (route.host, route.purposes) == ("localai", ("local models",))
    # The internal proxy's login sidecar still reaches Keycloak, LibreChat the auth host.
    internal = plan.for_node("internal").aliases
    assert {"keycloak", "litellm", "auth.example.org"} <= set(internal)


def test_the_firewall_lists_only_the_routes_the_layout_needs():
    def carried(topo: Topology, profiles: list[str]) -> dict[tuple[str, str], str]:
        rules = link.firewall_rules(link.plan(topo, profiles, URL_ENV))
        return {(r.source, r.destination): r.purpose for r in rules if r.port != 22}

    two = carried(split_two_proxies(), ALL_PROFILES)
    assert two[("edge", "internal")] == "link: localai:8080"
    single = carried(dmz_split(), ALL_PROFILES)
    assert single[("edge", "internal")] == (
        "link: librechat:3080, localai:8080, papaia-manager:8000, qdrant:6333"
    )
    # Without LocalAI nothing at the edge calls inside any more.
    without = [p for p in ALL_PROFILES if p != "localai"]
    assert ("edge", "internal") not in carried(split_two_proxies(), without)
    assert ("internal", "edge") in carried(split_two_proxies(), without)


def test_an_ingress_entry_brings_back_exactly_its_route():
    topo = split_two_proxies(**{"chat.example.org": "edge"})
    plan = link.plan(topo, ALL_PROFILES, URL_ENV)
    assert plan.for_node("edge").aliases == ["librechat", "localai"]
    (rule,) = [
        r for r in link.firewall_rules(plan) if (r.source, r.destination) == ("edge", "internal")
    ]
    assert rule.purpose == "link: librechat:3080, localai:8080"


def test_the_auth_host_leads_to_the_proxy_that_serves_it():
    topo = split_two_proxies(**{"auth.example.org": "internal"})
    plan = link.plan(topo, ALL_PROFILES, URL_ENV)
    # Keycloak is at the edge, its public name served inside: the edge's callers go in.
    assert "auth.example.org" in plan.for_node("edge").aliases
    assert "auth.example.org" not in plan.for_node("internal").aliases
    assert plan.for_node("internal").inbound["auth.example.org"][:2] == (
        "nginx-proxy-manager",
        443,
    )


def test_every_proxy_reaches_keycloak_for_its_login_sidecar():
    edge_preset = dataclasses.replace(
        split_two_proxies(), placement=topology.preset_placement("dmz-edge", "edge")
    )
    plan = link.plan(edge_preset, ALL_PROFILES, URL_ENV)
    assert "keycloak" in plan.for_node("edge").aliases


def test_every_further_proxy_reaches_the_start_gate():
    # papaia-lifecycle runs with Keycloak, at the edge.
    topo = split_two_proxies()
    topo = dataclasses.replace(topo, placement={**topo.placement, "lifecycle": "edge"})
    profiles = [*ALL_PROFILES, "lifecycle"]
    assert topology.validate(topo, active_profiles=profiles, env=VALID_ENV).errors == []
    plan = link.plan(topo, profiles, URL_ENV)
    internal = {r.host: (r.port, r.target_node) for r in plan.for_node("internal").routes}
    assert internal[startgate.CHECK_SERVICE] == (link.GATE_LINK_PORT, "edge")
    # The edge's proxy has it on its own node, and one proxy changes nothing.
    assert startgate.CHECK_SERVICE not in plan.for_node("edge").aliases
    single = dataclasses.replace(dmz_split(), placement={**topo.placement, "nginx": "edge"})
    plan = link.plan(dataclasses.replace(single, proxies=()), profiles, URL_ENV)
    assert startgate.CHECK_SERVICE not in plan.for_node("internal").aliases


# ─────────────────────────────────────────────────────────────────────────
# bundles and host names (a real installation)
# ─────────────────────────────────────────────────────────────────────────


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_every_proxy_node_gets_its_proxy_and_its_hosts(full: Installation):
    project(full, split_two_proxies())
    edge, internal = bundle_env(full, "edge"), bundle_env(full, "internal")
    for env in (edge, internal):
        assert "nginx" in env["COMPOSE_PROFILES"].split(",")
        assert env["NPM_ADMIN_HOSTS"] == f"https://npm.example.org,{INTERNAL_ADMIN}"
    assert edge["NPM_ADMIN_HOST"] == "https://npm.example.org"
    assert internal["NPM_ADMIN_HOST"] == INTERNAL_ADMIN
    # The internal node now binds the edge ports of its own proxy.
    assert internal["INGRESS_HOST_IP"] == "10.0.2.10"

    files = {
        node: _read(topology.bundle_dir(full.config, node) / proxies.ASSIGNMENT_FILE)
        for node in ("edge", "internal")
    }
    assert files["edge"]["default"] and not files["internal"]["default"]
    assert {"auth.papaia.example.org", "llm.example.org", "npm.example.org"} <= set(
        files["edge"]["hosts"]
    )
    assert {"chat.example.org", "manager.example.org", "npm-internal.example.org"} <= set(
        files["internal"]["hosts"]
    )
    assert not set(files["edge"]["hosts"]) & set(files["internal"]["hosts"])
    assert files["edge"]["elsewhere"]["chat.example.org"] == "internal"
    assert files["internal"]["admin_host"] == INTERNAL_ADMIN


def test_status_doctor_and_backup_see_the_proxy_on_both_nodes(full: Installation):
    """`status`, `doctor`, `backup` and `restore` read each node's bundle manifest: its
    services, its containers and the state directories it keeps (the proxy's database and
    certificates)."""
    bundles = {b.node: b for b in project(full, split_two_proxies())}
    for node in ("edge", "internal"):
        manifest = bundles[node].manifest
        assert "nginx" in manifest["services"]
        assert {"nginx-proxy-manager", "nginx-proxy-manager-auth"} <= set(
            manifest["compose_services"]
        )
        assert {"infra/nginx/nginx-data", "infra/nginx/nginx-letsencrypt"} <= set(
            manifest["state_dirs"]
        )


def test_a_single_proxy_writes_nothing_new(full: Installation):
    project(full, dmz_split())
    for node in ("edge", "internal"):
        assert not (topology.bundle_dir(full.config, node) / proxies.ASSIGNMENT_FILE).exists()
        assert "NPM_ADMIN_HOSTS" not in bundle_env(full, node)
    assert bundle_env(full, "internal").get("INGRESS_HOST_IP", "") == ""


def test_validate_names_the_proxy_of_every_public_url(full: Installation):
    topo = split_two_proxies()
    project(full, topo)
    tree = envtree.load_config_dir_tree(full.config, full.repo)
    found = proxies.assignments(full.config, full.repo, topo, tree)
    table = proxies.format_table(found)
    assert "chat.example.org" in table and "internal" in table
    assert topology.validate_config(full.config, full.repo, topo).errors == []


def test_an_unknown_ingress_host_is_refused(full: Installation):
    topo = split_two_proxies(**{"typo.example.org": "internal"})
    project_problem = topology.validate_config(full.config, full.repo, topo).errors
    assert any("typo.example.org" in e for e in project_problem)
    with pytest.raises(TopologyError, match="typo.example.org"):
        project(full, topo)


# ─────────────────────────────────────────────────────────────────────────
# realm
# ─────────────────────────────────────────────────────────────────────────


def test_the_realm_gives_every_proxy_its_login_callback():
    env = {
        "NPM_ADMIN_HOST": "https://npm.example.org",
        "NPM_ADMIN_HOSTS": f"https://npm.example.org,{INTERNAL_ADMIN}",
    }
    redirects = realm_hardening.load(env, chat=False).clients["oauth2-proxy"].redirects
    assert redirects == (
        "https://npm.example.org/oauth2/callback",
        f"{INTERNAL_ADMIN}/oauth2/callback",
    )


# ─────────────────────────────────────────────────────────────────────────
# npm-provision on one proxy of several
# ─────────────────────────────────────────────────────────────────────────


class _FakeNpm:
    def __init__(self, hosts: list[dict]):
        self.hosts = hosts
        self.calls: list[tuple[str, str, dict | None]] = []

    def __call__(self, base_url, token, path, method, body=None):
        self.calls.append((method, path, body))
        return self.hosts if method == "GET" else None


def _tree() -> dict[str, dict[str, str]]:
    return {
        "": {
            "REVERSE_PROXY_PROVIDER": "internal_nginx",
            "COMPOSE_PROFILES": "keycloak,nginx,librechat,litellm",
            "AUTH_HOST": "https://auth.example.org",
            "LITELLM_PUBLIC_URL": "https://llm.example.org",
            "NPM_ADMIN_HOST": "https://npm.example.org",
        },
        "ai/librechat": {"DOMAIN_SERVER": "https://chat.example.org"},
        "infra/nginx": {"NPM_ADMIN_PASSWORD": "x" * 32},
    }


def _assignment(config: Path) -> None:
    proxies.write_assignment(
        config,
        {
            "format": proxies.FORMAT,
            "node": "internal",
            "default": False,
            "admin_host": INTERNAL_ADMIN,
            "hosts": ["chat.example.org", "npm-internal.example.org"],
            "elsewhere": {
                "auth.example.org": "edge",
                "llm.example.org": "edge",
                "npm.example.org": "edge",
            },
        },
    )


def _provision(monkeypatch, config: Path, hosts: list[dict]) -> _FakeNpm:
    fake = _FakeNpm(hosts)
    monkeypatch.setattr(npm_provision, "_wait_for_npm", lambda base_url, timeout=60: None)
    monkeypatch.setattr(npm_provision, "_get_token", lambda base_url, email, password: "t")
    monkeypatch.setattr(npm_provision, "_send", fake)
    monkeypatch.setattr(npm_provision, "_gate_steps", lambda *a, **k: True)
    assert npm_provision.provision_npm_hosts(_tree(), config) is True
    return fake


def test_a_proxy_of_several_creates_only_its_own_hosts(tmp_path: Path, monkeypatch):
    _assignment(tmp_path)
    fake = _provision(monkeypatch, tmp_path, hosts=[])
    created = {tuple(body["domain_names"]) for method, _, body in fake.calls if method == "POST"}
    assert created == {("chat.example.org",), ("npm-internal.example.org",)}


def test_a_core_host_another_proxy_serves_now_is_removed(tmp_path: Path, monkeypatch):
    _assignment(tmp_path)
    moved = {
        "id": 9,
        "domain_names": ["llm.example.org"],
        "forward_host": "litellm",
        "forward_port": 4000,
    }
    operators = {
        "id": 10,
        "domain_names": ["llm.example.org"],
        "forward_host": "somewhere-else",
        "forward_port": 4000,
    }
    fake = _provision(monkeypatch, tmp_path, hosts=[moved, operators])
    deleted = [path for method, path, _ in fake.calls if method == "DELETE"]
    assert deleted == [f"{npm_provision._PROXY_HOSTS_PATH}/9"]


def test_a_damaged_assignment_stops_the_provisioning(tmp_path: Path, monkeypatch, capsys):
    (tmp_path / proxies.ASSIGNMENT_FILE).write_text("{}", encoding="utf-8")
    monkeypatch.setattr(npm_provision, "_wait_for_npm", lambda base_url, timeout=60: None)
    assert npm_provision.provision_npm_hosts(_tree(), tmp_path) is False
    assert "ingress-proxy" in capsys.readouterr().err


# ─────────────────────────────────────────────────────────────────────────
# the setup wizard
# ─────────────────────────────────────────────────────────────────────────


def _from_wizard(args: list[str]) -> Topology:
    return topology.from_flags(
        node_specs=[a.split("=", 1)[1] for a in args if a.startswith("--node=")],
        places=[a.split("=", 1)[1] for a in args if a.startswith("--place=")],
        preset=next((a.split("=", 1)[1] for a in args if a.startswith("--preset=")), None),
        controller="internal",
        link_port=7443,
    )


def test_the_wizard_offers_a_second_proxy_on_this_machine():
    # several machines; controller internal at 10.0.2.10; edge at 10.0.1.10, default ssh;
    # choice 4; the internal proxy's admin URL; default link port.
    args = _wizard(["2", "", "10.0.2.10", "", "10.0.1.10", "", "4", INTERNAL_ADMIN, ""])
    topo = _from_wizard(args)
    assert topo.proxy_nodes == ("edge", "internal")
    assert topo.nodes["internal"].npm_admin_host == INTERNAL_ADMIN
    assert topo.placement["keycloak"] == "edge"
    assert errors(topo) == []


def test_the_wizard_takes_a_proxy_list_per_service():
    # per service: nginx on both (internal first), the rest as dmz-edge; the edge proxy's
    # admin URL; default link port.
    args = _wizard(
        ["2", "", "10.0.2.10", "", "10.0.1.10", "", "3"]
        + ["internal,edge", "internal", "internal", "edge", "internal", "internal"]
        + ["https://npm-edge.example.org", ""]
    )
    topo = _from_wizard(args)
    assert topo.proxy_nodes == ("internal", "edge")
    assert topo.nodes["edge"].npm_admin_host == "https://npm-edge.example.org"
    assert not topo.nodes["internal"].npm_admin_host
    assert errors(topo) == []


# ─────────────────────────────────────────────────────────────────────────
# the start gate of a proxy on another node than papaia-lifecycle
# ─────────────────────────────────────────────────────────────────────────


def _dmz_edge_with_lifecycle() -> tuple[Topology, list[str]]:
    # dmz-edge keeps Keycloak, and with it papaia-lifecycle, inside; the one proxy is at
    # the edge. LocalAI is published, so the edge reaches localai:8080 inside as well.
    return two_nodes(**topology.preset_placement("dmz-edge", "edge")), [
        *ALL_PROFILES,
        "lifecycle",
    ]


def test_a_single_proxy_reaches_the_start_gate_on_lifecycles_node():
    topo, profiles = _dmz_edge_with_lifecycle()
    plan = link.plan(topo, profiles, URL_ENV)
    routes = {r.host: r for r in plan.for_node("edge").routes}
    gate = routes[startgate.CHECK_SERVICE]
    assert (gate.port, gate.target_node) == (link.GATE_LINK_PORT, "internal")
    # The check's node forwards to the port it listens on; LocalAI keeps 8080.
    assert (gate.target_host, gate.target_port) == (startgate.CHECK_SERVICE, startgate.CHECK_PORT)
    assert routes["localai"].port == 8080
    assert plan.for_node("internal").inbound[startgate.CHECK_SERVICE] == (
        startgate.CHECK_SERVICE, startgate.CHECK_PORT, ["edge"]
    )
    (rule,) = [
        r for r in link.firewall_rules(plan) if (r.source, r.destination) == ("edge", "internal")
    ]
    assert f"{startgate.CHECK_SERVICE}:{link.GATE_LINK_PORT}" in rule.purpose


def test_a_proxy_next_to_lifecycle_needs_no_route_to_the_gate():
    # dmz-split: papaia-lifecycle runs with Keycloak at the edge, next to the proxy.
    topo = dataclasses.replace(dmz_split(), placement={**dmz_split().placement,
                                                      "lifecycle": "edge"})  # fmt: skip
    profiles = [*ALL_PROFILES, "lifecycle"]
    assert topology.validate(topo, active_profiles=profiles).errors == []
    plan = link.plan(topo, profiles, URL_ENV)
    assert all(startgate.CHECK_SERVICE not in n.aliases for n in plan.nodes.values())
    # Without lifecycle there is no gate at all.
    topo, _ = _dmz_edge_with_lifecycle()
    plan = link.plan(topo, ALL_PROFILES, URL_ENV)
    assert startgate.CHECK_SERVICE not in plan.for_node("edge").aliases


def test_the_gate_block_dials_the_port_its_node_reaches_the_check_on(tmp_path: Path):
    topo, profiles = _dmz_edge_with_lifecycle()
    plan = link.plan(topo, profiles, URL_ENV)
    # A remote node's config dir is its bundle, with the link summary in it.
    (tmp_path / link.LINK_DIR).mkdir()
    (tmp_path / link.LINK_DIR / "edges.json").write_text(
        json.dumps(link.edge_summary(plan, "edge")), encoding="utf-8"
    )
    assert link.gate_check_port(tmp_path) == link.GATE_LINK_PORT
    block = startgate.edge_block({}, contact=None, check_port=link.gate_check_port(tmp_path))
    assert f'"http://{startgate.CHECK_SERVICE}:{link.GATE_LINK_PORT}"' in block
    # A single host, or a node with the check next to its proxy: the check's own port.
    assert link.gate_check_port(tmp_path / "single") == startgate.CHECK_PORT
    assert f":{startgate.CHECK_PORT}\"" in startgate.edge_block({}, contact=None)


def test_the_gateway_configuration_with_the_gate_check_is_valid_haproxy(tmp_path: Path):
    import shutil
    import subprocess

    if shutil.which("haproxy") is None:
        pytest.skip("haproxy is not installed")
    topo, profiles = _dmz_edge_with_lifecycle()
    plan = link.plan(topo, profiles, URL_ENV)
    for node in ("edge", "internal"):
        conf = tmp_path / f"{node}.cfg"
        conf.write_text(link.haproxy_config(plan, node), encoding="utf-8")
        done = subprocess.run(["haproxy", "-c", "-f", str(conf)], capture_output=True, text=True)
        assert done.returncode == 0 or "ca.crt" in done.stderr or "node.pem" in done.stderr

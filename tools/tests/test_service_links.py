"""The link network of a module and the service grant of an add-on's audience (ADR 0061).

A module that calls the service of an installed add-on from a component of its own, on a
network of its own, cannot reach a service that serves its API itself over https unless that
service joins the network. The core attaches it, in an offer override of the add-on, while a
service grant from an account of that module to the audience is active in the plan, and only
then. Without a grant nothing is written.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from lib import catalog, cli_addon, common, gen_override
from lib import realm_sync as rs
from tests.test_addon_azp import _install
from tests.test_addon_names import REAL_REPO, _args, _hash, world  # noqa: F401
from tests.test_service_accounts import _account, _flow

AUDIENCE = "mcp-paperless"
OFFER = "${PAPAIA_PROJECT:-papaia}-paperless-pn"
PERSONS = {"requested_by": "host:anna", "confirmed_by": "host:bert"}
SHARED = "papaia-papaia-flow-p-link"
LINK = gen_override.resolve_app_network(
    gen_override.link_network_name("papaia-flow", "paperless"), Path("/nonexistent")
)


REAL_ENGINE_VERSION = gen_override._engine_version


@pytest.fixture(autouse=True)
def _engine(monkeypatch):
    """The generated network does not depend on the Docker Engine of the machine."""
    monkeypatch.setattr(gen_override, "_engine_version", lambda: (28, 1))


def _flow_manifest() -> dict:
    return {"name": "papaia-flow", "exposes": _flow(_account(audiences=[])).exposes}


FLOW_COMPOSE = {
    "services": {
        "provider-link": {"networks": {"flow-p-link": {"ipv4_address": "10.231.61.21"}}},
        "flow-egress": {"networks": {"flow-p-link": {}}},
        "flow-api": {"networks": ["flow-net"]},
        "flow-ingress": {"networks": ["flow-net"]},
    },
    "networks": {
        "flow-p-link": {"name": "${PAPAIA_PROJECT:-papaia}-papaia-flow-p-link",
                        "internal": True},
        "flow-net": {"name": "${PAPAIA_PROJECT:-papaia}-papaia-flow-net"},
    },
}


def _served_manifest(scheme: str = "https", dns: list[str] | None = None,
                     service: str = "mcp") -> dict:
    manifest = {
        "name": "paperless",
        "exposes": [{
            "id": "paperless.mcp", "kind": "mcp", "audience": AUDIENCE,
            "identity": ["person", "service"],
            "address": {"service": service, "port": 8443, "scheme": scheme},
            "operations": [{"name": "get", "effect": "read"}],
        }],
    }
    if dns is not None:
        manifest["pki"] = {"services": [{"name": service, "server": {"dns": dns}}]}
    return manifest


def _grant(config_dir: Path, state: str = "confirmed", effects=("r",)) -> None:
    path = rs.service_grants_path(config_dir)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    row = {"account": "svc-flow-events", "audience": AUDIENCE, "effects": list(effects),
           "state": state, **({"confirmed_by": "host:anna"} if state == "confirmed" else {})}
    if "w" in effects:
        row.update(PERSONS)
    path.write_text(yaml.safe_dump({"format": rs.SERVICE_GRANTS_FORMAT, "grants": [row]}))
    path.chmod(0o600)


def _world(tmp_path: Path, *, served: dict | None = None, service: str = "mcp",
           dock: list[str] | None = None, **grant) -> Path:
    """`dock`: services of the module that also dock onto a network the add-on offers (`OFFER`),
    through a `join_addons` entry, next to the link the grant creates."""
    flow = _flow_manifest()
    paperless = {"services": {service: {}, "db": {}}}
    if dock is not None:
        flow["requires"] = {"addon_api": [22]}
        flow["networks"] = {"join_addons": [
            {"addon": "paperless", "services": dock, "network": OFFER, "optional": True},
        ]}
        paperless = {"services": {service: {"networks": ["pn"]}, "db": {}},
                     "networks": {"pn": {"name": OFFER, "internal": True}}}
    config_dir, _ = _install(
        tmp_path, flow, served or _served_manifest(dns=[service], service=service)
    )
    for name, compose in (("papaia-flow", FLOW_COMPOSE), ("paperless", paperless)):
        (tmp_path / "addons-src" / name / "docker-compose.yml").write_text(yaml.safe_dump(compose))
    if grant.get("state") != "none":
        _grant(config_dir, **grant)
    return config_dir


def _generate(config_dir: Path) -> tuple[Path, Path]:
    """(the add-on's link override, the module's offer override for it)"""
    gen_override.generate_addon_join_overrides(config_dir, REAL_REPO)
    return (gen_override.link_override_path(config_dir, "paperless", "papaia-flow"),
            gen_override.linked_override_path(config_dir, "papaia-flow", "paperless"))


def test_an_active_grant_creates_a_network_of_two_members(tmp_path, capsys):
    addon_side, module_side = _generate(_world(tmp_path))
    mine = yaml.safe_load(addon_side.read_text())
    assert mine["services"] == {"mcp": {"networks": {"default": {}, LINK: {}}}}
    # Created by the core for the pair: a plain bridge network, internal and without the
    # host's gateway address, labelled `<module>:<add-on>`, no fixed address, no range.
    assert mine["networks"] == {LINK: {
        "name": LINK, "driver": "bridge", "internal": True,
        "labels": {gen_override.LINK_LABEL: "papaia-flow:paperless"},
        "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
    }}
    theirs = yaml.safe_load(module_side.read_text())
    # The module's component keeps what it has (its fixed address) and gains the network.
    assert theirs["services"] == {"provider-link": {"networks": {
        "flow-p-link": {"ipv4_address": "10.231.61.21"}, LINK: {},
    }}}
    assert theirs["networks"] == {LINK: {"external": True}}
    assert theirs[gen_override.DOCKING_KEY] == gen_override.DOCKING_OPTIONAL
    # Nothing of the shared segment, no other container, no alias.
    assert SHARED not in json.dumps(mine) and "db" not in mine["services"]
    assert "aliases" not in json.dumps([mine, theirs])
    assert "provider-link joins the network of its link" in capsys.readouterr().err


def test_the_network_name_is_bound_to_both_modules():
    names = {
        gen_override.link_network_name(x, y)
        for x, y in (("a", "b"), ("b", "a"), ("a", "bb"), ("a" * 40, "b"), ("a" * 40 + "x", "b"))
    }
    assert len(names) == 5
    assert all(len(n) <= 63 for n in names)


def test_the_link_network_gets_a_block_from_the_subnet_pool(tmp_path):
    from lib import subnet_pool

    config_dir = _world(tmp_path)
    _generate(config_dir)
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text())
    addon = next(a for a in deployed["addons"] if a["name"] == "paperless")
    assert LINK in subnet_pool.addon_keys(config_dir, REAL_REPO, addon, deployed)


@pytest.mark.parametrize(
    ("grant", "served", "why"),
    [
        ({"state": "none"}, None, None),
        ({"state": "pending"}, None, None),
        ({"state": "revoked"}, None, None),
        # The second check fails: the entry does not declare the granted effect.
        ({"effects": ("r", "w")}, None, None),
        ({}, _served_manifest(scheme="http", dns=["mcp"]), "not https"),
        ({}, _served_manifest(dns=None), "pki"),
        ({}, _served_manifest(dns=["db"]), "does not cover the name 'mcp'"),
        ({}, _served_manifest(dns=["flow-ingress"]), "is not a name of add-on"),
    ],
    ids=["no grant", "pending", "revoked", "inactive", "http", "no certificate", "wrong name",
         "foreign name"],
)
def test_nothing_joins_without_an_active_grant_over_https(tmp_path, capsys, grant, served, why):
    for path in _generate(_world(tmp_path, served=served, **grant)):
        assert not path.exists()
    if why:
        assert why in capsys.readouterr().err


@pytest.mark.parametrize("service", ["flow-ingress", "provider-link", "flow-api", "qdrant-mcp-tls"])
def test_a_service_named_like_another_server_does_not_join(tmp_path, capsys, service):
    for path in _generate(_world(tmp_path, service=service)):
        assert not path.exists()
    assert "does not link to 'papaia-flow'" in capsys.readouterr().err


def test_revoking_removes_the_network_and_both_overrides_on_the_next_generation(tmp_path):
    config_dir = _world(tmp_path)
    assert all(p.is_file() for p in _generate(config_dir))
    _grant(config_dir, state="revoked")
    assert not any(p.exists() for p in _generate(config_dir))


def test_a_stopped_add_on_leaves_nothing_behind(tmp_path):
    config_dir = _world(tmp_path)
    assert all(p.is_file() for p in _generate(config_dir))
    deployment = config_dir / "deployment.yaml"
    doc = yaml.safe_load(deployment.read_text())
    for addon in doc["addons"]:
        addon["active"] = addon["name"] != "paperless"
    deployment.write_text(yaml.safe_dump(doc))
    assert not any(p.exists() for p in _generate(config_dir))


def test_a_module_without_a_bridge_component_gets_no_link(tmp_path, capsys):
    config_dir = _world(tmp_path)
    compose = tmp_path / "addons-src" / "papaia-flow" / "docker-compose.yml"
    doc = yaml.safe_load(compose.read_text())
    del doc["services"]["provider-link"]
    compose.write_text(yaml.safe_dump(doc))
    assert not any(p.exists() for p in _generate(config_dir))
    assert "has no service 'provider-link'" in capsys.readouterr().err


def test_a_failure_of_the_lookup_is_a_warning_and_keeps_the_other_overrides(
    tmp_path, capsys, monkeypatch
):
    from lib import addon_azp

    config_dir = _world(tmp_path)

    def fails(*_a, **_k):
        raise TypeError("a broken declaration")

    monkeypatch.setattr(addon_azp, "audiences", fails)
    gen_override.generate_addon_join_overrides(config_dir, REAL_REPO)
    assert "no add-on joins a link network" in capsys.readouterr().err
    assert not gen_override.link_override_path(config_dir, "paperless", "papaia-flow").exists()
    # What the run writes besides is still there.
    assert any("logging" in p.name for p in (config_dir / "overrides" / "addons").iterdir())


class _Docker:
    """A fake `docker`: the containers of a project with their networks, and the labels of
    each network (None: the network cannot be inspected)."""

    def __init__(self, containers: dict[str, list[str]], labels: dict[str, dict | None]):
        self.containers, self.labels, self.calls = containers, labels, []

    def __call__(self, args: list[str], _timeout: float):
        self.calls.append(args)
        out, code = "", 0
        if args[1] == "ps":
            out = "".join(f"{c}\t{','.join(n)}\n" for c, n in self.containers.items())
        elif args[1:3] == ["network", "inspect"]:
            labels = self.labels.get(args[3])
            if labels is None and args[3] not in self.labels:
                code = 1
            elif labels is None:
                code = 1
            else:
                out = json.dumps(labels)
        return type("Done", (), {"returncode": code, "stdout": out})()

    def disconnected(self) -> list[tuple[str, str]]:
        return [(a[3], a[4]) for a in self.calls if a[1:3] == ["network", "disconnect"]]


def test_a_running_service_leaves_a_link_network_no_override_names(tmp_path):
    config_dir = _world(tmp_path)
    _generate(config_dir)
    _grant(config_dir, state="revoked")
    _generate(config_dir)
    docker = _Docker({"paperless-mcp-1": ["papaia_default", LINK]},
                     {LINK: {gen_override.LINK_LABEL: "papaia-flow:paperless"}})
    left = gen_override.late_leaves(config_dir, "paperless", "paperless", docker)
    assert left == [{"container": "paperless-mcp-1", "network": LINK}]
    assert docker.disconnected() == [(LINK, "paperless-mcp-1")]


def test_a_network_an_override_still_names_stays(tmp_path):
    config_dir = _world(tmp_path)
    _generate(config_dir)
    docker = _Docker({"paperless-mcp-1": [LINK]}, {LINK: {gen_override.LINK_LABEL: "x:y"}})
    assert gen_override.late_leaves(config_dir, "paperless", "paperless", docker) == []


def test_the_networks_of_an_add_on_called_link_are_never_taken_for_links(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    addon = tmp_path / "addons" / "link"
    addon.mkdir(parents=True)
    (config_dir / ".env").write_text("AUTH_PROVIDER=internal_keycloak\n")
    (addon / "docker-compose.yml").write_text(yaml.safe_dump({
        "services": {"web": {}},
        "networks": {"net": {"name": "${PAPAIA_PROJECT:-papaia}-link-net"}, "data": {}},
    }))
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(
        {"addons": [{"name": "link", "path": str(addon), "active": True}]}
    ))
    containers = {"link-web-1": ["papaia-link-net", "papaia-link-data", "link_data"]}
    # Declared in its compose file: kept, whatever the labels say.
    docker = _Docker(containers, {"papaia-link-net": {gen_override.LINK_LABEL: "x:y"}})
    assert gen_override.late_leaves(config_dir, "link", "link", docker, repo_root=tmp_path) == []
    # Not declared, but no label: not a generated link.
    docker = _Docker(containers, {"papaia-link-data": {}})
    assert gen_override.late_leaves(config_dir, "link", "link", docker, repo_root=tmp_path) == []
    # A label that cannot be read: only the exact generated name counts.
    docker = _Docker({"link-web-1": ["papaia-link-data", LINK]}, {})
    left = gen_override.late_leaves(config_dir, "link", "link", docker, repo_root=tmp_path)
    assert [x["network"] for x in left] == [LINK]


# ── the uninstall removes what belongs to the add-on, and only that ─────────


def _generated(body: dict, pair: str | None = None) -> str:
    return common.generated_override_text(
        {**({"x-papaia-link": pair} if pair else {}), **body}
    )


def test_removing_the_links_of_an_add_on_touches_no_other_add_on(tmp_path):
    folder = tmp_path / "overrides" / "addons"
    folder.mkdir(parents=True)
    deployed = {"addons": [{"name": "acme"}, {"name": "papaia-flow"}, {"name": "other"}]}
    own = [
        folder / "docker-compose.acme-link-papaia-flow.override.yml",
        folder / "docker-compose.acme-offer-other.override.yml",
    ]
    module_link = folder / "docker-compose.papaia-flow-linked-acme.override.yml"
    module_link.write_text(_generated({"networks": {"x": {"external": True}}}, "papaia-flow:acme"))
    kept = [
        folder / "docker-compose.other-offer-papaia-flow.override.yml",
        folder / "docker-compose.other-offer-acme.override.yml",  # a manifest's own join
        folder / "docker-compose.other-ssl-cert.override.yml",
        # The module's docking onto the add-on is its manifest's own, not the link's.
        folder / "docker-compose.papaia-flow-offer-acme.override.yml",
    ]
    own[0].write_text(_generated({"networks": {"plain": {}}}, "papaia-flow:acme"))
    own[1].write_text(_generated({"networks": {"plain": {"external": True}}}))
    for path in kept:
        path.write_text(yaml.safe_dump({"networks": {"plain": {"external": True}}}))
    removed = gen_override.remove_link_overrides(tmp_path, "acme", deployed)
    assert removed == [module_link]
    assert not any(p.exists() for p in [*own, module_link])
    assert all(p.is_file() for p in kept)


def test_an_offer_file_without_the_marker_is_not_deleted(tmp_path):
    folder = tmp_path / "overrides" / "addons"
    folder.mkdir(parents=True)
    mine = folder / "docker-compose.acme-offer-other.override.yml"
    mine.write_text("services: {}\n")
    deployed = {"addons": [{"name": "acme"}, {"name": "other"}]}
    gen_override.remove_link_overrides(tmp_path, "acme", deployed)
    assert mine.is_file()


def test_the_file_of_a_pair_is_deleted_for_that_pair_only(tmp_path):
    """Add-ons `foo`, `bar` and `foo-linked-bar` (a name that is allowed): the file
    `docker-compose.foo-linked-bar.override.yml` is the link of `foo` to `bar` or a file of the
    add-on `foo-linked-bar` itself. Removing `bar` takes it only when it records that pair."""
    folder = tmp_path / "overrides" / "addons"
    folder.mkdir(parents=True)
    deployed = {"addons": [{"name": n} for n in ("foo", "bar", "foo-linked-bar")]}
    path = folder / "docker-compose.foo-linked-bar.override.yml"
    path.write_text(_generated({"services": {}}))  # generated, but for no pair of the two
    assert gen_override.remove_link_overrides(tmp_path, "bar", deployed) == []
    assert path.is_file()
    path.write_text(_generated({"services": {}}, "foo-linked-bar:other"))
    assert gen_override.remove_link_overrides(tmp_path, "bar", deployed) == []
    assert path.is_file()
    path.write_text(_generated({"services": {}}, "foo:bar"))
    assert gen_override.remove_link_overrides(tmp_path, "bar", deployed) == [path]
    assert not path.exists()


def test_uninstalling_the_add_on_keeps_the_offers_of_another_add_on(world, capsys):  # noqa: F811
    assert cli_addon.cmd_addon_install(_args(world, accept_names=_hash(world, capsys))) == 0
    folder = world["config"] / "overrides" / "addons"
    folder.mkdir(parents=True, exist_ok=True)
    own = folder / "docker-compose.acme-link-papaia-flow.override.yml"
    other = folder / "docker-compose.other-offer-papaia-flow.override.yml"
    own.write_text(_generated({"services": {}}, "papaia-flow:acme"))
    other.write_text("services: {}\n")
    assert cli_addon.cmd_addon_uninstall(_args(world, purge_data=False)) == 0
    assert not own.exists() and other.is_file()


def test_the_catalog_gives_the_bridge_an_https_address_under_the_service_name():
    declared = {"service": "mcp", "port": 8443, "scheme": "https"}
    services = {"mcp": {}}
    assert catalog._address(declared, services, "x") == "https://mcp:8443/"
    # Under a profile that reaches module services over TLS it is https under a name the
    # server certificate covers, the service name here.
    assert catalog._address(declared, services, "x", {"mcp": ("mcp",)}) == "https://mcp:8443/"


def test_the_drift_check_matches_generated_link_files_by_their_names():
    from lib import overlay_drift

    def known(name, *registered):
        return overlay_drift.legacy_generated(name, addons_folder=True, registered=registered)

    both = ("papaia-flow", "paperless")
    assert known("docker-compose.paperless-link-papaia-flow.override.yml", *both)
    assert known("docker-compose.papaia-flow-offer-paperless.override.yml", *both)
    # An add-on called `foo-link-bar` is no link of `foo`, although `foo` is installed too.
    assert not known("docker-compose.foo-link-bar.override.yml", "foo", "foo-link-bar")
    assert known("docker-compose.foo-link-baz.override.yml", "foo", "foo-link-bar")


@pytest.mark.parametrize(
    ("version", "option"),
    [((28, 0), True), ((28, 1), True), ((27, 5), False), ((27, 1), False), (None, False)],
)
def test_the_gateway_option_is_set_where_the_engine_knows_it(
    tmp_path, capsys, monkeypatch, version, option
):
    monkeypatch.setattr(gen_override, "_engine_version", lambda: version)
    addon_side, _ = _generate(_world(tmp_path))
    body = yaml.safe_load(addon_side.read_text())["networks"][LINK]
    assert ("driver_opts" in body) is option
    assert body["internal"] is True and body["driver"] == "bridge"
    assert ("keeps an address of the Docker host" in capsys.readouterr().err) is (not option)


def test_an_engine_before_28_0_gets_the_network_and_the_add_on_starts(
    tmp_path, capsys, monkeypatch
):
    """27.x refuses the mode `isolated`: the network is written without the option, so it is
    created and the add-on starts, and the warning names the version that knows it."""
    monkeypatch.setattr(gen_override, "_engine_version", lambda: (27, 5))
    addon_side, module_side = _generate(_world(tmp_path))
    body = yaml.safe_load(addon_side.read_text())["networks"][LINK]
    assert "driver_opts" not in body and body["internal"] is True
    assert yaml.safe_load(module_side.read_text())["networks"] == {LINK: {"external": True}}
    assert "Docker 28.0 or newer" in capsys.readouterr().err


def test_the_engine_version_is_read_from_docker(monkeypatch):
    from lib import status

    class Done:
        returncode, stdout = 0, "27.5.1\n"

    monkeypatch.setattr(status, "run_command", lambda *_a: Done())
    assert REAL_ENGINE_VERSION() == (27, 5)
    Done.returncode = 1
    assert REAL_ENGINE_VERSION() is None


# ── an operator's override with Compose's merge tags ────────────────────────


def test_an_override_with_a_merge_tag_does_not_stop_the_networks_being_left(tmp_path):
    """`late_leaves` reads every override of the add-on, the operator's own too: one with
    `!reset` or `!override` is read, and the network no file names is still left."""
    config_dir = _world(tmp_path)
    _generate(config_dir)
    _grant(config_dir, state="revoked")
    _generate(config_dir)
    folder = config_dir / "overrides" / "addons"
    (folder / "docker-compose.paperless-ports.override.yml").write_text(
        "services:\n  mcp:\n    ports: !reset []\n    environment: !override\n      A: b\n"
    )
    docker = _Docker({"paperless-mcp-1": ["papaia_default", LINK]},
                     {LINK: {gen_override.LINK_LABEL: "papaia-flow:paperless"}})
    left = gen_override.late_leaves(config_dir, "paperless", "paperless", docker)
    assert left == [{"container": "paperless-mcp-1", "network": LINK}]


def test_a_file_that_cannot_be_read_takes_no_network_away(tmp_path):
    config_dir = _world(tmp_path)
    _generate(config_dir)
    _grant(config_dir, state="revoked")
    _generate(config_dir)
    folder = config_dir / "overrides" / "addons"
    (folder / "docker-compose.paperless-ports.override.yml").write_text("services: [oops\n")
    docker = _Docker({"paperless-mcp-1": [LINK]}, {LINK: {gen_override.LINK_LABEL: "x:y"}})
    assert gen_override.late_leaves(config_dir, "paperless", "paperless", docker) == []
    assert docker.disconnected() == []


# ── distributed installations ───────────────────────────────────────────────


def _distributed(config_dir: Path, flow: str, addon: str) -> None:
    path = config_dir / "deployment.yaml"
    deployed = yaml.safe_load(path.read_text(encoding="utf-8"))
    deployed["topology"] = {
        "mode": "distributed", "controller": "hub",
        "nodes": {"hub": {"address": "10.0.0.1", "executor": "local"},
                  "edge": {"address": "10.0.0.2"}},
    }
    for entry in deployed["addons"]:
        if entry["name"] == "papaia-flow":
            entry["node"] = flow
        elif entry["name"] == "paperless":
            entry["node"] = addon
    path.write_text(yaml.safe_dump(deployed), encoding="utf-8")


def test_two_ends_on_different_nodes_get_no_link_and_no_reference(tmp_path, capsys):
    """A network does not span two nodes: the module on one node would name a network that
    does not exist there. Neither file is written, and the warning says why."""
    config_dir = _world(tmp_path)
    _distributed(config_dir, flow="hub", addon="edge")
    gen_override.generate_addon_join_overrides(config_dir, REAL_REPO)
    folder = config_dir / "overrides" / "addons"
    assert not list(folder.glob("*-link-*")) and not list(folder.glob("*-linked-*"))
    err = capsys.readouterr().err
    assert "does not link to 'papaia-flow'" in err and "does not span two nodes" in err


def test_two_ends_on_one_node_of_a_distributed_installation_are_linked(tmp_path):
    config_dir = _world(tmp_path)
    _distributed(config_dir, flow="edge", addon="edge")
    addon_side, module_side = _generate(config_dir)
    assert addon_side.is_file() and module_side.is_file()


# ── the module's side is a file of its own ──────────────────────────────────


def test_the_link_is_not_in_the_offer_override_of_the_module(tmp_path):
    """The offer of a `join_addons` entry onto the add-on is a file of its own; the link is in
    another. An entry that lists the link component is no error."""
    config_dir = _world(tmp_path, dock=["provider-link", "flow-engine"])
    gen_override.generate_addon_join_overrides(config_dir, REAL_REPO)
    offer = gen_override.offer_override_path(config_dir, "papaia-flow", "paperless")
    linked = gen_override.linked_override_path(config_dir, "papaia-flow", "paperless")
    assert LINK not in offer.read_text() and LINK in linked.read_text()
    assert "provider-link" in yaml.safe_load(offer.read_text())["services"]


def test_a_missing_link_network_leaves_out_the_link_file_only(tmp_path, monkeypatch):
    config_dir = _world(tmp_path, dock=["flow-engine"])
    gen_override.generate_addon_join_overrides(config_dir, REAL_REPO)
    offer = gen_override.offer_override_path(config_dir, "papaia-flow", "paperless")
    linked = gen_override.linked_override_path(config_dir, "papaia-flow", "paperless")
    monkeypatch.setattr(gen_override, "network_exists", lambda net: net != LINK)
    usable = gen_override.usable_addon_override_files(config_dir, "papaia-flow")
    assert offer in usable and linked not in usable


# ── only the files the core wrote are the core's to delete ──────────────────


def test_an_operator_file_named_like_a_link_override_stays(tmp_path):
    config_dir = _world(tmp_path)
    folder = config_dir / "overrides" / "addons"
    folder.mkdir(parents=True, exist_ok=True)
    mine = folder / "docker-compose.paperless-link-notes.override.yml"
    mine.write_text("services:\n  mcp:\n    labels: [a=b]\n")
    module_mine = folder / "docker-compose.papaia-flow-linked-notes.override.yml"
    module_mine.write_text("services: {}\n")
    _generate(config_dir)
    assert mine.is_file() and module_mine.is_file()
    _grant(config_dir, state="revoked")
    _generate(config_dir)
    assert mine.is_file() and module_mine.is_file()
    assert not gen_override.link_override_path(config_dir, "paperless", "papaia-flow").exists()


def test_a_compose_file_whose_services_cannot_be_determined_leaves_out_that_link_only(
    tmp_path, capsys
):
    """An `include:` that names a missing file: the add-on's names cannot be judged, so it is
    named in a warning and gets no link; the render is not stopped."""
    config_dir = _world(tmp_path)
    compose = tmp_path / "addons-src" / "paperless" / "docker-compose.yml"
    compose.write_text(yaml.safe_dump({"include": ["missing.yml"],
                                       "services": {"mcp": {}, "db": {}}}))
    gen_override.generate_addon_join_overrides(config_dir, REAL_REPO)
    err = capsys.readouterr().err
    assert "add-on 'paperless' does not link to 'papaia-flow'" in err
    assert "cannot be determined" in err and "cannot be worked out" not in err
    assert not gen_override.link_override_path(config_dir, "paperless", "papaia-flow").exists()


def test_an_operator_offer_file_with_a_merge_tag_does_not_stop_the_late_joins(tmp_path):
    """A file of the operator under the name of an offer override, with `!reset`, is read like
    any Compose file: the link the grant made still joins the running component."""
    config_dir = _world(tmp_path)
    _generate(config_dir)
    folder = config_dir / "overrides" / "addons"
    (folder / "docker-compose.papaia-flow-offer-other.override.yml").write_text(
        "services:\n  provider-link:\n    ports: !reset []\n"
    )
    docker = _Docker({"provider-link": ["papaia_default"]}, {LINK: {}})
    joins = gen_override.late_joins(config_dir, "papaia-flow", "papaia-flow", docker)
    assert joins == [{"service": "provider-link", "network": LINK, "target": "paperless"}]


def test_a_service_under_reset_is_no_service_to_link(tmp_path, capsys):
    """Compose drops `mcp: !reset {}`: the add-on has no such service, so it gets no link."""
    config_dir = _world(tmp_path)
    compose = tmp_path / "addons-src" / "paperless" / "docker-compose.yml"
    compose.write_text("services:\n  mcp: !reset {}\n  db: {}\n")
    gen_override.generate_addon_join_overrides(config_dir, REAL_REPO)
    assert "its compose file has no service 'mcp'" in capsys.readouterr().err
    assert not gen_override.link_override_path(config_dir, "paperless", "papaia-flow").exists()


def test_a_network_under_reset_is_not_repeated_on_the_linked_service(tmp_path):
    config_dir = _world(tmp_path)
    compose = tmp_path / "addons-src" / "paperless" / "docker-compose.yml"
    compose.write_text("services:\n  mcp:\n    networks: !reset [inner]\n  db: {}\n")
    addon_side, _ = _generate(config_dir)
    assert yaml.safe_load(addon_side.read_text())["services"]["mcp"]["networks"] == {
        "default": {}, LINK: {},
    }

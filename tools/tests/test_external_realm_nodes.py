"""papaia-ctl realm external in a distributed installation (lib/external_realm.py): the keys
an add-on makes on another node are registered, and what `apply` writes on the controller
reaches the node of its consumer, and no other.

The node runs the real verbs of the forced command (lib/node_shell.py) over a loopback and
gets its bundle as `start` hands it over; the realm is the in-memory one of
tests/realm_fake.py. Between two machines only the SSH transport is added.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from test_audit_nodes import Loopback
from test_node_shell import remote_node, run

from lib import cluster, common, deployment, idp_bridge, node_shell, nodes, topology
from lib import external_realm as er
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_external_realm import PROFILES, REPO, Installation
from tests.test_realm_sync_client_keys import _write, ec_jwk

FLOW, ACCOUNT = "papaia-flow", "svc-flow-notify"
KEY = f"security/service-accounts/{ACCOUNT}/private-key.pem"
FILES = {"flow-console": "keys/console.json", "flow-engine": "keys/engine.json"}
START = f"papaia-ctl addon start {FLOW} && papaia-ctl start"
AGAIN = "then this command once more to register the keys"


class Distributed(Installation):
    """The installation of test_external_realm on two nodes, with the add-on on `edge`."""

    def __init__(self, tmp_path: Path, monkeypatch) -> None:
        super().__init__(tmp_path, f"{PROFILES},idp-bridge", flow=True)
        for name in FILES.values():
            (self.keys / name).unlink()  # the module runs on the other node
        manifest = deployment.load(self.config)
        manifest["topology"] = {
            "mode": "distributed", "controller": "internal",
            "nodes": {"internal": {"address": "10.0.2.10", "executor": "local"},
                      "edge": {"address": "10.0.1.10", "root": f"{tmp_path}/edge/node-root"}},
            "placement": {"idp-bridge": "edge", "librechat": "edge"},
        }  # fmt: skip
        manifest["addons"][0]["node"] = "edge"
        deployment.save(self.config, manifest)
        self.edge = remote_node(tmp_path / "edge", "edge", checkout=REPO)
        self.loop = Loopback(self.edge)
        monkeypatch.setattr(cluster.Cluster, "executor", lambda _self, name: {
            "edge": self.loop}[name])  # fmt: skip
        self.push()

    def push(self) -> None:
        """What `addon start` and `start` do before anything runs on the node."""
        topology.project(self.config, REPO, topology.load_config(self.config))
        assert run(self.edge, "bundle-put", nodes.bundle_archive(self.config, "edge")) == 0

    def module_writes_keys(self) -> dict[str, dict]:
        folder = self.edge.config_dir / "addons" / FLOW
        for path in (folder, folder / "keys"):
            path.mkdir(exist_ok=True)
            path.chmod(0o755)
        found = {client: ec_jwk() for client in FILES}
        for client, name in FILES.items():
            _write(folder, [found[client]], name)
        return found

    def registered(self, client_id: str) -> list[dict]:
        attributes = self.realm.by_client_id(client_id)["attributes"]
        return json.loads(attributes.get("jwks.string") or "{}").get("keys") or []


@pytest.fixture
def two(tmp_path, monkeypatch) -> Distributed:
    return Distributed(tmp_path, monkeypatch)


def test_keys_made_on_another_node_are_registered_once_the_module_wrote_them(two, capsys):
    applier, code = two.run()
    out = capsys.readouterr().out
    assert code == 1 and not applier.refused and not applier.conflicts
    assert two.registered("flow-console") == []
    assert "waits: client flow-console: the key file keys/console.json on node edge" in out
    assert f"Next: run 'papaia-ctl setup -y && {START}', {AGAIN}" in out
    assert f"{FLOW} makes its keys on node edge" in out
    # Nothing is generated any more: the keys alone are awaited.
    two.run()
    assert f"Next: run '{START}', {AGAIN}" in capsys.readouterr().out

    keys = two.module_writes_keys()
    _, code = two.run("plan")
    assert code == 1 and two.registered("flow-console") == []
    applier, code = two.run()
    assert code == 0, applier.waiting
    assert {c: two.registered(c) for c in FILES} == {c: [keys[c]] for c in FILES}
    assert "Next: run" not in capsys.readouterr().out
    # The keys stay where their module made them.
    assert not (two.keys / "keys" / "console.json").exists()
    two.realm.writes.clear()
    applier, code = two.run()
    assert code == 0 and applier.changes == [] and two.realm.writes == []


def test_a_key_file_left_on_the_controller_does_not_count(two):
    keys = two.module_writes_keys()
    _write(two.keys, [ec_jwk()], FILES["flow-console"])
    two.run()
    assert two.registered("flow-console") == [keys["flow-console"]]


@pytest.mark.parametrize("down", ["exit", "error"])
def test_a_node_that_does_not_answer_is_named_and_its_keys_stay(two, capsys, down):
    keys = two.module_writes_keys()
    two.run()
    two.loop.down = down
    capsys.readouterr()
    applier, code = two.run()
    assert code == 1 and applier.changes == []
    assert two.registered("flow-console") == [keys["flow-console"]]
    assert "WARNING: node edge: the public keys of its add-ons cannot be read" in (
        capsys.readouterr().err)  # fmt: skip


def test_a_private_key_in_the_file_never_leaves_the_node(two, capsys):
    two.module_writes_keys()
    _write(two.edge.config_dir / "addons" / FLOW, [ec_jwk() | {"d": "c2VjcmV0"}],
           FILES["flow-console"])  # fmt: skip
    capsys.readouterr()
    result = two.loop.run(["client-keys"])
    assert result.returncode == 3 and "private key member d" in result.stderr
    assert "c2VjcmV0" not in result.stdout + result.stderr
    _, code = two.run()
    assert code == 1 and two.registered("flow-console") == []


def test_the_controller_checks_what_a_node_answers(two, monkeypatch):
    answer = json.dumps({"flow-console": {"keys": [ec_jwk() | {"kty": "oct", "k": "x"}]}})
    monkeypatch.setitem(node_shell.VERBS, "client-keys", lambda ctx, args: print(answer) or 0)
    with pytest.raises(er.ExternalRealmError, match="add-on papaia-flow on node edge"):
        er.nodes_of(two.config, REPO)


def test_what_apply_writes_reaches_the_node_of_its_consumer_and_no_other(two, capsys):
    two.run()
    out = capsys.readouterr().out
    assert "the nodes get the secrets this run generated" in out
    secret = two.secret("ai/librechat", "OPENID_CLIENT_SECRET")
    me = two.secret("infra/me", "ME_OIDC_CLIENT_SECRET")
    private = (two.config / KEY).read_bytes()
    assert secret not in out and private.decode().splitlines()[1] not in out
    two.push()
    node = two.edge.config_dir
    assert common.parse_env_file(node / "ai/librechat/.env")["OPENID_CLIENT_SECRET"] == secret
    assert (node / KEY).read_bytes() == private
    assert (node / KEY).stat().st_mode & 0o777 == 0o600
    for path in node.rglob("*"):
        if path.is_file():
            assert me.encode() not in path.read_bytes(), path
    # The controller reads its own tree; its bundle needs no copy.
    assert not (topology.bundle_dir(two.config, "internal") / KEY).exists()


def test_with_the_bundled_keycloak_no_account_key_travels(two):
    rs.keystore(two.config).generate(ACCOUNT)
    common.write_env_file(two.config / ".env", {"AUTH_PROVIDER": "internal_keycloak"})
    two.push()
    assert not (two.edge.config_dir / KEY).exists()


def test_every_node_gets_the_ca_file_of_the_external_keycloak(two):
    ca = two.config / idp_bridge.ADDON_CA
    ca.parent.mkdir(parents=True, exist_ok=True)
    ca.write_text("the CAs\n")
    override = two.config / "overrides" / "docker-compose.ssl-cert.override.yml"
    override.parent.mkdir(exist_ok=True)
    override.write_text(yaml.safe_dump({"services": {"oauth2-proxy": {"environment": {
        "SSL_CERT_FILE": f"/{idp_bridge.ADDON_CA.as_posix()}"}}}}))
    topo = topology.load_config(two.config)
    # The bridge on the controller this time: the edge runs services without it.
    two.root["COMPOSE_PROFILES"] = PROFILES
    topology.project(two.config, REPO, topo)
    for node in topo.nodes:
        bundle = topology.bundle_dir(two.config, node)
        assert (bundle / idp_bridge.ADDON_CA).read_text() == "the CAs\n"
        assert (bundle / "overrides" / override.name).read_text() == override.read_text()


def test_the_provider_is_asked_by_the_controller_alone(two, monkeypatch):
    from lib import doctor

    asked: list[list[str]] = []

    def checks(*args, skip, **kw):
        asked.append(list(skip))
        return doctor.DoctorReport("now", "1", [], [])

    monkeypatch.setattr(doctor, "run_checks", checks)
    assert run(two.edge, "doctor") == 0
    common.write_env_file(two.edge.config_dir / ".env", {"AUTH_PROVIDER": "internal_keycloak"})
    assert run(two.edge, "doctor") == 0
    assert ["realm" in skip for skip in asked] == [True, False]


def test_an_add_on_with_the_audit_store_runs_with_the_bridge_on_the_controller_only():
    """What docs/external-realm.md says about Flow, Studio, Data and Assist."""
    nodes_ = {"internal": topology.Node("internal", executor="local"),
              "edge": topology.Node("edge")}  # fmt: skip
    manifest = {"networks": {"attach": ["keycloak", "papaia-audit"]}}
    active = ["idp-bridge", "audit"]
    for bridge, places in (("internal", ["internal"]), ("edge", [])):
        topo = topology.Topology(topology.DISTRIBUTED, "internal", nodes_, {"idp-bridge": bridge})
        assert places == [
            n for n in nodes_
            if topology.placement_problem(topo, REPO, manifest, n, active) is None
        ]  # fmt: skip


def test_on_one_host_no_node_is_asked(tmp_path, monkeypatch, capsys):
    inst = Installation(tmp_path, PROFILES, flow=True)
    monkeypatch.setattr(cluster, "load", lambda *a: pytest.fail("a node was looked for"))
    assert er.nodes_of(inst.config, REPO) == er.Nodes()
    assert isinstance(inst.realm, FakeRealm) and inst.run()[1] == 0
    out = capsys.readouterr().out
    assert "A secret was generated: run 'papaia-ctl setup -y && papaia-ctl start' so" in out
    assert "Next: run" not in out

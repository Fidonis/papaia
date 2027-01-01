"""The neutral name of the model gateway, `model-gateway` (add-on contract generation 32,
lib/gateway_address.py): the alias of LiteLLM's service, the manifests that use the name,
and the address the services and add-ons get."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from install_helpers import Installation

from lib import (
    addon_core_env,
    addon_upgrade,
    common,
    compat,
    doctor,
    gateway_address,
    gen_override,
    memory_profile,
    module_health,
    rag_chat,
    rag_network,
    render_core,
    topology,
)
from tests.test_topology import FULL, bundle_env, dmz_split, project

REPO = Path(__file__).resolve().parents[2]
NEUTRAL = "model-gateway"
ALIASED = {"aliases": [NEUTRAL]}
APP = "${PAPAIA_PROJECT:-papaia}-reader-net"
READER = "${PAPAIA_PROJECT:-papaia}-reader-reader-net"


def _manifest(attach: str, isolated: str, addon_api: int = 32) -> dict:
    return {
        "name": "reader",
        "requires": {"addon_api": [addon_api]},
        "networks": {
            "app_network": APP,
            "attach": ["keycloak", attach],
            "isolated": [{"network": READER, "attach": [isolated]}],
        },
    }


def _addon(tmp_path: Path) -> Path:
    path = tmp_path / "addons" / "reader"
    path.mkdir(parents=True)
    compose = {
        "services": {"app": {"image": "busybox", "networks": ["app"]},
                     "reader": {"image": "busybox", "networks": ["iso"]}},
        "networks": {"app": {"name": APP}, "iso": {"name": READER, "internal": True}},
    }
    (path / "docker-compose.yml").write_text(yaml.safe_dump(compose), encoding="utf-8")
    return path


def _core(current: int) -> compat.CoreTarget:
    return compat.CoreTarget(
        platform_version=None, addon_api=(1, current),
        services=compat.resolve_core_services(REPO),
    )


# ── the alias ───────────────────────────────────────────────────────────────


def test_only_litellm_answers_to_the_neutral_name_in_the_compose_files():
    """A second holder of the alias would answer half of the requests."""
    holders = {}
    for path in (REPO / "src").rglob("docker-compose.yml"):
        services = yaml.safe_load(path.read_text("utf-8")).get("services") or {}
        for name, service in services.items():
            networks = service.get("networks")
            if not isinstance(networks, dict):
                continue
            for network, options in networks.items():
                # LiteLLM's holds it unless agentgateway serves (lib/gateway_address.py).
                if {NEUTRAL, f"${{PAPAIA_LITELLM_ALIAS:-{NEUTRAL}}}"} & set(
                        (options or {}).get("aliases") or []):
                    holders[name] = network
    assert holders == {"litellm": "papaia-net"}


@pytest.mark.parametrize("attach", ["litellm", NEUTRAL])
def test_every_addon_network_of_the_gateway_carries_the_name(tmp_path, attach):
    (tmp_path / "config" / "overrides").mkdir(parents=True)
    out = gen_override.generate_override(
        _manifest(attach, attach), tmp_path / "config", _addon(tmp_path)
    )
    services = yaml.safe_load(out.read_text("utf-8"))["services"]

    assert NEUTRAL not in services, "the name is no service of the core"
    assert services["litellm"] == {"networks": {
        "papaia-reader-net": ALIASED, "papaia-reader-reader-net": ALIASED,
    }}
    assert services["keycloak"] == {"networks": ["papaia-reader-net"]}
    assert gen_override.attached_services(out) == ["keycloak", "litellm"]


def test_both_names_on_one_isolated_network_are_one_service_twice():
    manifest = _manifest("litellm", "litellm")
    manifest["networks"]["isolated"][0]["attach"] = ["litellm", NEUTRAL]
    with pytest.raises(ValueError, match="names litellm twice"):
        compat.isolated_networks(manifest)


def test_placement_sees_the_gateway_under_its_neutral_name():
    manifest = {"networks": {"attach": [NEUTRAL]}}
    assert topology.attached_services(REPO, manifest) == ["litellm"]


def test_an_update_to_the_neutral_name_removes_no_attached_service(tmp_path):
    old = {"name": "reader", "networks": {"attach": ["keycloak", "litellm"]}}
    new = {"name": "reader", "networks": {"attach": ["keycloak", NEUTRAL]}}
    candidate = addon_upgrade.Candidate(
        name="reader", entry={"name": "reader", "path": "/srv/v1/reader", "active": True},
        current_path=Path("/srv/v1/reader"), current_manifest=old,
        new_path=Path("/srv/v2/reader"), new_manifest=new)
    plan = addon_upgrade.plan_upgrade(
        candidate, current_example={}, new_example={}, bundle_env={}, core_env={})
    assert plan["manifest"]["attach"] == {"added": [], "removed": []}


def test_doctor_looks_for_the_gateway_under_the_name_of_its_service(tmp_path):
    path = _addon(tmp_path)
    (path / "papaia-app.yaml").write_text(
        yaml.safe_dump(_manifest(NEUTRAL, NEUTRAL)), encoding="utf-8")
    config = tmp_path / "config"
    config.mkdir()
    (config / "deployment.yaml").write_text(yaml.safe_dump(
        {"addons": [{"name": "reader", "path": str(path), "active": True}]}), encoding="utf-8")
    (found,) = module_health.active_addons(config, tmp_path)
    assert found.attach == ("keycloak", "litellm")


@pytest.mark.parametrize(("setting", "profiles", "running", "status", "text"), [
    ("agentgateway", "agentgateway", "agentgateway", "pass",
     "agentgateway (as litellm) reachable on net"),
    ("agentgateway", "agentgateway", "", "warn",
     "neighbour agentgateway (as litellm) does not run on this host"),
    ("agentgateway", "agentgateway,litellm", "agentgateway", "warn",
     "neighbour litellm does not run on this host"),
    ("", "agentgateway", "agentgateway", "warn", "neighbour litellm does not run on this host"),
])
def test_doctor_accepts_the_gateway_that_answers_to_litellm(
        monkeypatch, tmp_path, setting, profiles, running, status, text):
    monkeypatch.setattr(doctor, "_core_container", lambda _ctx, service: (
        (f"papaia-{service}-1", "running") if service == running else None))
    monkeypatch.setattr(doctor, "_network_members", lambda *_: {f"papaia-{running}-1"})
    ctx = SimpleNamespace(
        env={"PAPAIA_MODEL_GATEWAY": setting, "COMPOSE_PROFILES": profiles},
        config_dir=tmp_path, installation_profiles=set(profiles.split(",")),
        status_report=lambda: SimpleNamespace(docker=SimpleNamespace(reachable=True)))
    addon = SimpleNamespace(name="reader", attach=("litellm",), network_of=lambda _service: "net")
    assert doctor._neighbours(ctx, addon) == [
        {"neighbour": "litellm", "network": "net", "status": status, "text": text}]


def test_the_network_of_the_rag_system_carries_the_name(tmp_path):
    config = tmp_path / "cfg"
    config.mkdir()
    (config / ".env").write_text("PAPAIA_PROJECT=papaia\nCOMPOSE_PROFILES=rag,litellm\n")
    services = rag_network.override(config, connect=False)["services"]
    assert services["litellm"] == {"networks": {rag_network.NETWORK: ALIASED}}
    # The ingester has a proxy to the outside; the gateway is not reached through it.
    no_proxy = services["qdrant-ingest"]["environment"]["NO_PROXY"].split(",")
    assert {"litellm", NEUTRAL} <= set(no_proxy)


# ── the contract ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("where", ["attach", "isolated"])
def test_the_neutral_name_needs_generation_32(tmp_path, where):
    attach, isolated = (NEUTRAL, "litellm") if where == "attach" else ("litellm", NEUTRAL)
    manifest = _manifest(attach, isolated, addon_api=16)
    addon = _addon(tmp_path)

    served = compat.evaluate_addon("reader", manifest, _core(32), addon_path=addon)
    assert served.status == compat.STATUS_OK, served.reason

    older = compat.evaluate_addon("reader", manifest, _core(31), addon_path=addon)
    assert older.status == compat.STATUS_INCOMPATIBLE
    assert "missing generation 32" in older.reason


def test_a_manifest_with_the_old_name_still_installs_on_an_older_core(tmp_path):
    manifest = _manifest("litellm", "litellm", addon_api=16)
    result = compat.evaluate_addon("reader", manifest, _core(31), addon_path=_addon(tmp_path))
    assert result.status == compat.STATUS_OK, result.reason


# ── the address ─────────────────────────────────────────────────────────────


def test_the_core_hands_addons_the_address():
    values = addon_core_env.values({})
    assert values["PAPAIA_MODEL_GATEWAY_URL"] == "http://model-gateway:4000"
    # The add-on's .env neither replaces nor blanks it; the root .env does.
    env = addon_core_env.interpolation_env({}, {"PAPAIA_MODEL_GATEWAY_URL": ""})
    assert env["PAPAIA_MODEL_GATEWAY_URL"] == "http://model-gateway:4000"
    own = {"PAPAIA_MODEL_GATEWAY_URL": "http://elsewhere:4000"}
    assert addon_core_env.values(own)["PAPAIA_MODEL_GATEWAY_URL"] == "http://elsewhere:4000"


@pytest.mark.parametrize("url", ["http://model-gateway:4000", "http://litellm:4000"])
def test_the_chat_counts_both_names_as_the_gateway(url):
    chat = {"endpoints": {"custom": [{"name": "Near", "baseURL": url + "/v1"}]}}
    assert rag_chat.gateway_endpoints(chat) == {"Near"}
    assert url in memory_profile.GATEWAY_URLS and url + "/v1" in memory_profile.GATEWAY_URLS


@pytest.mark.parametrize("url", [
    "http://model-gateway:40000/v1", "http://model-gateway:4000.example.org/v1",
    "http://model-gateway.example.org:4000/v1", "https://model-gateway:4000/v1",
])
def test_a_lookalike_is_outside(url):
    chat = {"endpoints": {"custom": [{"name": "Near", "baseURL": url}]}}
    assert rag_chat.gateway_endpoints(chat) == set()


def test_a_configuration_across_nodes_names_the_service():
    chat = {"endpoints": {"custom": [{"baseURL": "http://model-gateway:4000/v1"}]},
            "speech": {"stt": {"allowedAddresses": ["model-gateway:4000", "other:4000"]}},
            "note": "http://model-gateway:40000", "on": True}
    assert gateway_address.across_nodes(chat) == {
        "endpoints": {"custom": [{"baseURL": "http://litellm:4000/v1"}]},
        "speech": {"stt": {"allowedAddresses": ["litellm:4000", "other:4000"]}},
        "note": "http://model-gateway:40000", "on": True,
    }


def test_a_distributed_installation_keeps_the_address_of_the_service(tmp_path):
    inst = Installation(tmp_path, FULL)
    inst.setup(*FULL)
    chat = inst.config / "ai" / "librechat" / "librechat.yaml"
    assert "http://model-gateway:4000/v1" in chat.read_text("utf-8")

    project(inst, dmz_split())
    for node in ("internal", "edge"):
        assert bundle_env(inst, node)["PAPAIA_MODEL_GATEWAY_URL"] == "http://litellm:4000"
    # The setting of one host is untouched.
    assert "PAPAIA_MODEL_GATEWAY_URL" not in common.parse_env_file(inst.config / ".env")

    render_core.render(inst.config, inst.repo)
    assert "model-gateway" not in chat.read_text("utf-8")
    assert "http://litellm:4000/v1" in chat.read_text("utf-8")

"""The sandbox as the profile `sandbox` (ADR 0061): off by default, its place in the
catalog, the caller list, the realm and the audit, and the override that gives it a way out
and the revocation list. The server itself: tests/test_sandbox_server.py; the isolation of
the built image: tests/test_sandbox_isolation.py.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import yaml

from lib import (
    addon_azp,
    audit,
    backup,
    catalog,
    chat_servers,
    comm_matrix,
    compat,
    egress,
    envtree,
    gen_override,
    modules,
    resolve,
    sandbox_profile,
    topology,
)
from lib import realm_sync as rs
from tests.test_librechat_optional import _profiles, _setup
from tests.test_me_setup import real_repo  # noqa: F401  (fixture)

REPO = Path(__file__).resolve().parents[2]
SANDBOX = REPO / "src" / "ai" / "sandbox"


def _compose() -> dict:
    return yaml.safe_load((SANDBOX / "docker-compose.yml").read_text(encoding="utf-8"))


def _installation(tmp_path: Path, profiles: str, *lines: str) -> Path:
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    (config / ".env").write_text(
        "\n".join((f"COMPOSE_PROFILES={profiles}", *lines)) + "\n", encoding="utf-8"
    )
    return config


# ── the switch ──────────────────────────────────────────────────────────────


def test_it_is_off_until_the_operator_switches_it_on(repo_root):
    tree = envtree.load_seed_tree(repo_root)
    assert "sandbox" not in tree[""]["COMPOSE_PROFILES"].split(",")
    tree[""]["COMPOSE_PROFILES"] = "keycloak,work,nginx"
    args = resolve.SetupArgs(config_dir=repo_root)
    assert resolve.resolve_sandbox(tree, args)[""]["COMPOSE_PROFILES"] == "keycloak,work,nginx"


def test_setup_switches_it_on_and_off_and_keeps_the_choice(real_repo, config_dir):  # noqa: F811
    assert _setup(real_repo, config_dir) == 0
    assert "sandbox" not in _profiles(config_dir)
    assert _setup(real_repo, config_dir, "--enable-sandbox=true") == 0
    assert "sandbox" in _profiles(config_dir)
    assert _setup(real_repo, config_dir) == 0
    assert "sandbox" in _profiles(config_dir)
    listed = {e["id"]: e for e in catalog.build(config_dir, real_repo)["services"]}
    assert listed["sandbox.code"]["address"] == "https://mcp-sandbox:8443/mcp"
    offered = {s.audience for s in chat_servers.servers(config_dir, real_repo)}
    assert "mcp-sandbox" not in offered, "the chat is not offered it (ADR 0061)"
    assert _setup(real_repo, config_dir, "--enable-sandbox=false") == 0
    assert "sandbox" not in _profiles(config_dir)


def test_setup_of_the_shell_passes_the_switch_on():
    text = (REPO / "tools" / "lib" / "sh" / "setup.sh").read_text(encoding="utf-8")
    assert "--sandbox) SETUP_SANDBOX_ARGS=(--enable-sandbox=true) ;;" in text
    assert "--no-sandbox) SETUP_SANDBOX_ARGS=(--enable-sandbox=false) ;;" in text
    assert 'extra+=(${SETUP_SANDBOX_ARGS[@]+"${SETUP_SANDBOX_ARGS[@]}"})' in text


def test_the_module_can_be_switched_off_and_its_data_deleted():
    found = modules.spec("sandbox")
    assert found.profile == "sandbox" and not found.mandatory and not found.env_dirs
    assert topology.CATALOGUE["sandbox"].profiles == ("sandbox",)
    assert "sandbox" in topology.CONTROLLER_ONLY


# ── what it declares ────────────────────────────────────────────────────────


def test_a_backup_takes_the_audit_rows_and_not_the_sockets():
    volumes = backup.resolve_core_volumes(REPO)
    assert "papaia-sandbox-audit" in volumes
    assert "papaia-sandbox-control" not in volumes


def test_every_part_of_the_platform_knows_the_server():
    declared = yaml.safe_load((SANDBOX / "exposes.yaml").read_text(encoding="utf-8"))
    [entry] = declared["exposes"]
    assert entry["identity"] == ["person"] and entry["audience"] == "mcp-sandbox"
    assert catalog.CORE_PROFILES["sandbox"] == "src/ai/sandbox"
    assert addon_azp.CORE_PROFILES["sandbox"][1] == "src/ai/sandbox"
    assert audit.PROFILE_SOURCES["sandbox"] == ("mcp-sandbox",)
    assert "mcp-sandbox" in audit.SOURCES and "mcp-sandbox" not in audit.AUDIENCE_SOURCES
    assert {"mcp-sandbox", "papaia-sandbox-executor"} <= compat.NEVER_ATTACHABLE
    env = yaml.safe_load(
        (REPO / "src/infra/work/docker-compose.yml").read_text(encoding="utf-8")
    )["services"]["papaia-work-bff"]["environment"]
    assert env["WORK_SANDBOX_SERVER"] == entry["id"]


def test_the_audit_key_is_read_by_the_user_of_the_image():
    dockerfile = (SANDBOX / "gateway" / "Dockerfile").read_text(encoding="utf-8")
    assert f"USER {audit.SOURCE_READERS['mcp-sandbox']}:" in dockerfile


def test_the_name_is_registered_beside_the_kits_register():
    snapshot = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
    # Drop the entries of PROFILE_ENTRIES once the kit lists the name.
    assert not [e for e in snapshot["entries"] if e["name"] == "mcp-sandbox"]
    register = rs.load_register()
    assert "mcp-sandbox" in register.audiences
    assert register.clients["mcp-sandbox"].owner == "papaia-sandbox"


def test_a_confirmed_pairing_of_the_workplace_reaches_the_server(tmp_path):
    register = rs.load_register()
    config = _installation(tmp_path, "work,sandbox")
    pairings = rs.parse_pairings(
        {
            "format": "papaia.pairings/1",
            "pairings": [{
                "client": "papaia-work", "audience": "mcp-sandbox", "effects": ["r", "x"],
                "state": "confirmed", "requested_by": "host:anna", "confirmed_by": "host:bert",
            }],
        },
        register,
    )
    plan = rs.build_plan(register, rs.core_profile_modules(config, REPO), pairings)
    assert plan.exchange_scopes["aud-mcp-sandbox"] == "mcp-sandbox"
    assert "aud-mcp-sandbox" in plan.clients["papaia-work"].optional_scopes
    assert plan.clients["mcp-sandbox"].owner == "papaia-sandbox"
    config = _installation(tmp_path, "work")
    plan = rs.build_plan(register, rs.core_profile_modules(config, REPO), pairings)
    assert "aud-mcp-sandbox" not in plan.exchange_scopes


# ── the network ─────────────────────────────────────────────────────────────


def test_the_compose_file_gives_code_no_network_and_nothing_to_take():
    services = _compose()["services"]
    executor = services["papaia-sandbox-executor"]
    assert executor["network_mode"] == "none" and "networks" not in executor
    assert executor["read_only"] and executor["cap_drop"] == ["ALL"]
    assert executor["security_opt"] == ["no-new-privileges:true"]
    assert not {"privileged", "cap_add", "devices", "pid", "ipc"} & set(executor)
    # One volume, the socket, read-only: no configuration, no certificate, no secret.
    assert executor["volumes"] == ["papaia-sandbox-control:/run/papaia-sandbox:ro"]
    assert all(name.startswith("SANDBOX_") for name in executor["environment"])
    for service in services.values():
        assert service["profiles"] == ["sandbox"]
        assert "ports" not in service
        assert not any("docker.sock" in str(volume) for volume in service["volumes"])


def test_the_hosts_the_operator_names_are_the_allow_list():
    assert sandbox_profile.allow_list({}) == []
    env = {"SANDBOX_NETWORK_ALLOW": " API.example.org, api.example.org:8443 ,pypi.org:443,"}
    assert sandbox_profile.allow_list(env) == [
        {"host": "api.example.org", "ports": [443, 8443]},
        {"host": "pypi.org", "ports": [443]},
    ]


@pytest.mark.parametrize(
    "value",
    ["keycloak", "mcp-qdrant:8443", "host.docker.internal", "example.org:0", "example.org:x",
     "*.example.org", ":443"],
)
def test_a_name_inside_the_stack_or_a_bad_entry_is_refused(tmp_path, value):
    with pytest.raises(sandbox_profile.SandboxProfileError):
        sandbox_profile.allow_list({"SANDBOX_NETWORK_ALLOW": value})
    config = _installation(tmp_path, "work,sandbox", f"SANDBOX_NETWORK_ALLOW={value}")
    with pytest.raises(egress.EgressError):
        sandbox_profile.egress_source(config)


def test_without_a_release_there_is_no_way_out(tmp_path):
    config = _installation(tmp_path, "work,sandbox")
    assert sandbox_profile.egress_source(config) is None
    assert sandbox_profile.generate_override(config) is None
    off = _installation(tmp_path, "work", "SANDBOX_NETWORK_ALLOW=api.example.org")
    assert sandbox_profile.egress_source(off) is None
    assert sandbox_profile.generate_override(off) is None


def test_a_release_gives_the_gateway_the_exit_and_the_executors_nothing(tmp_path):
    config = _installation(
        tmp_path, "work,sandbox", "SANDBOX_NETWORK_ALLOW=api.example.org",
        "COMPOSE_PROJECT_NAME=acme",
    )
    assert sandbox_profile.egress_source(config) == {
        "name": "papaia-sandbox",
        "alias": "egress-papaia-sandbox",
        "allow": [{"host": "api.example.org", "ports": [443]}],
        "internal": [],
    }
    path = sandbox_profile.generate_override(config)
    assert path is not None and path.name in topology.CORE_OVERRIDES
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    network = "acme-papaia-sandbox-egress"
    assert document["networks"] == {network: {"name": network, "internal": True}}
    services = document["services"]
    assert set(services) == {"mcp-sandbox", "papaia-egress"}
    assert services["mcp-sandbox"] == {
        "networks": {network: {}},
        "environment": {"SANDBOX_EGRESS_PROXY": "egress-papaia-sandbox:3128"},
    }
    assert services["papaia-egress"]["networks"][network] == {
        "aliases": ["egress-papaia-sandbox"]
    }
    # The setting goes and so does the override.
    _installation(tmp_path, "work,sandbox")
    assert sandbox_profile.generate_override(config) is None and not path.exists()


def test_the_gateway_gets_the_revocation_list_where_lifecycle_runs_beside_it(tmp_path):
    config = _installation(tmp_path, "work,sandbox,lifecycle")
    server = sandbox_profile.override(config)["services"]["mcp-sandbox"]
    assert server["environment"] == {"SANDBOX_REVOCATIONS_DIR": "/run/papaia/revocations"}
    assert server["volumes"] == [{
        "type": "volume", "source": "papaia-security-state",
        "target": "/run/papaia/revocations", "read_only": True,
    }]


def test_an_external_provider_clears_the_internal_key_address():
    assert gen_override._LOCAL_CA_VARIABLES["mcp-sandbox"] == ("OIDC_JWKS_URL",)


# ── the firewall list ───────────────────────────────────────────────────────


_RELEASED = "api.example.org,files.example.org:8443"
_BOTH = [("api.example.org", [443]), ("files.example.org", [8443])]


@pytest.mark.parametrize(
    "profiles, allow, expected",
    [
        ("keycloak,work", _RELEASED, []),
        ("keycloak,work,sandbox", "", []),
        ("keycloak,work,sandbox", _RELEASED, _BOTH),
    ],
)
def test_the_firewall_list_names_the_released_hosts_only_while_they_apply(
    tmp_path, profiles, allow, expected
):
    config = _installation(tmp_path, profiles, f"SANDBOX_NETWORK_ALLOW={allow}")
    found = [r for r in comm_matrix.routes(config, REPO) if r["id"] == "K-38"]
    assert [(r["to_address"], r["ports"]) for r in found] == expected
    assert all(r["from_network"] == "papaia-papaia-sandbox-egress" for r in found)


def test_the_templates_folder_is_made_readable_for_the_server(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text("COMPOSE_PROFILES=sandbox\n", "utf-8")
    old = os.umask(0o077)
    try:
        sandbox_profile.generate_override(config)
    finally:
        os.umask(old)
    for folder in (config / "sandbox", config / "sandbox" / "templates"):
        assert folder.is_dir()
        if os.name != "nt":
            assert folder.stat().st_mode & 0o755 == 0o755

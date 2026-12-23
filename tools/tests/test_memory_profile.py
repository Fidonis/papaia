"""The core profile `memory` (tools/lib/memory_profile.py, src/infra/memory, docs/adr/0050):
its secrets, the switch the gateway reads, and the chat's configuration."""

from __future__ import annotations

import copy
import re
import stat
from pathlib import Path

import pytest
import yaml

from lib import audit, compat, memory_profile, realm_sync, resolve

REPO = Path(__file__).resolve().parents[2]
COMPOSE = yaml.safe_load(
    (REPO / "src/infra/memory/docker-compose.yml").read_text(encoding="utf-8"))
GATEWAY = yaml.safe_load(
    (REPO / "src/ai/litellm/docker-compose.yml").read_text(encoding="utf-8"))["services"]["litellm"]
ON, OFF = {"memory", "librechat"}, {"librechat"}


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# ── Secrets and the switch ────────────────────────────────────────────────


def test_the_secrets_are_made_once_and_differ(tmp_path):
    memory_profile.ensure_files(tmp_path, ON)
    first = {rel: (tmp_path / rel).read_text() for rel in memory_profile.FILE_SECRETS}
    assert len(set(first.values())) == len(first) == 6
    assert all(re.fullmatch(r"[0-9a-f]{64}", value) for value in first.values())
    assert _mode(tmp_path / memory_profile.SECRETS_DIR) == 0o700
    assert _mode(tmp_path / memory_profile.GATEWAY_DIR) == 0o700
    memory_profile.ensure_files(tmp_path, ON)
    assert first == {rel: (tmp_path / rel).read_text() for rel in memory_profile.FILE_SECRETS}


def test_switching_off_takes_the_key_from_the_gateway_and_keeps_the_store_open(tmp_path):
    memory_profile.ensure_files(tmp_path, ON)
    owner = tmp_path / memory_profile.SECRETS_DIR / "memory_owner_password"
    password, key = owner.read_text(), (tmp_path / memory_profile.GATEWAY_KEY).read_text()
    memory_profile.ensure_files(tmp_path, OFF)
    assert not (tmp_path / memory_profile.GATEWAY_KEY).exists()
    assert owner.read_text() == password
    memory_profile.ensure_files(tmp_path, ON)
    assert owner.read_text() == password
    assert (tmp_path / memory_profile.GATEWAY_KEY).read_text() != key


def test_without_the_profile_only_the_empty_folder_exists(tmp_path):
    memory_profile.ensure_files(tmp_path, OFF)
    assert [p.relative_to(tmp_path).as_posix() for p in sorted(tmp_path.rglob("*"))] == [
        "infra", "infra/memory", "infra/memory/gateway"]


@pytest.mark.parametrize("content", ["", "short", "g" * 64, "a" * 64 + "\n"])
def test_a_damaged_secret_stops_the_start_and_is_not_replaced(tmp_path, content):
    memory_profile.ensure_files(tmp_path, ON)
    owner = tmp_path / memory_profile.SECRETS_DIR / "memory_owner_password"
    owner.write_text(content)
    with pytest.raises(memory_profile.MemoryProfileError) as caught:
        memory_profile.ensure_files(tmp_path, ON)
    assert "memory_owner_password" in str(caught.value)
    assert owner.read_text() == content


# ── The chat ──────────────────────────────────────────────────────────────

SHIPPED = yaml.safe_load((REPO / "src/ai/librechat/librechat.yaml").read_text(encoding="utf-8"))


def test_the_chat_sends_the_token_to_the_gateway_and_to_nobody_else():
    config = copy.deepcopy(SHIPPED)
    config["endpoints"]["custom"] += [
        {"name": "Own", "baseURL": "https://models.example.org/v1", "headers": {"x-a": "1"}},
        {"name": "Near", "baseURL": "http://litellm:4000.example.org/v1"},
        {"name": "Second", "baseURL": "http://litellm:4000/v1/",
         "headers": {"x-a": "1", "X-Papaia-Person-Token": "fixed"}},
    ]
    before = copy.deepcopy(config)
    out = memory_profile.chat_configuration(config, ON)
    shipped, own, near, second = out["endpoints"]["custom"]
    token = {memory_profile.PERSON_TOKEN_HEADER: "{{LIBRECHAT_OPENID_ACCESS_TOKEN}}"}
    assert shipped["headers"] == token
    assert (own, near) == tuple(before["endpoints"]["custom"][1:3])
    assert second["headers"] == {"x-a": "1", **token}
    assert out["memory"]["disabled"] is True
    assert config == before


def test_without_the_profile_the_chat_is_as_shipped():
    assert memory_profile.chat_configuration(SHIPPED, OFF) is SHIPPED


@pytest.mark.parametrize("config", [None, [], {}, {"endpoints": None}, {"endpoints": {}},
                                    {"endpoints": {"custom": [None, "x", {}]}}])
def test_an_incomplete_configuration_is_no_fault(config):
    memory_profile.chat_configuration(config, ON)


def test_the_header_is_the_one_the_gateway_reads():
    hooks = (REPO / "src/ai/litellm/papaia_hooks.py").read_text(encoding="utf-8")
    assert f'PERSON_TOKEN_HEADER = "{memory_profile.PERSON_TOKEN_HEADER}"' in hooks


# ── The services ──────────────────────────────────────────────────────────


def test_the_gateway_mounts_only_the_folder_of_its_key():
    [mount] = [v for v in GATEWAY["volumes"]
               if isinstance(v, dict) and "infra/memory" in v["source"]]
    assert mount == {
        "type": "bind", "source": "${PAPAIA_CONFIG_DIR}/infra/memory/gateway",
        "target": "/run/papaia-memory", "read_only": True, "bind": {"create_host_path": False}}
    hooks = (REPO / "src/ai/litellm/papaia_hooks.py").read_text(encoding="utf-8")
    assert f'MEMORY_KEY_FILE = "/run/papaia-memory/{memory_profile.GATEWAY_KEY.name}"' in hooks
    assert GATEWAY["environment"]["PAPAIA_MEMORY_URL"] == "http://papaia-memory:8080"


def test_nothing_is_published_and_the_database_is_reached_by_its_service_alone():
    services = COMPOSE["services"]
    assert all("ports" not in service for service in services.values())
    assert COMPOSE["networks"] == {"papaia-memory-db-net": {"driver": "bridge", "internal": True}}
    assert services["papaia-memory-db"]["networks"] == ["papaia-memory-db-net"]
    assert services["papaia-memory-schema"]["networks"] == ["papaia-memory-db-net"]
    assert {"papaia-memory-db", "papaia-memory-schema"} <= compat.NEVER_ATTACHABLE


def test_the_running_service_never_holds_the_password_of_the_owner():
    services = COMPOSE["services"]
    assert "memory_owner_password" not in services["papaia-memory"]["secrets"]
    assert "memory_gateway_key" not in services["papaia-memory-schema"]["secrets"]
    for name in ("papaia-memory", "papaia-memory-schema"):
        service = services[name]
        assert service["read_only"] is True and service["cap_drop"] == ["ALL"]
        assert service["security_opt"] == ["no-new-privileges:true"]


def test_every_secret_of_the_compose_file_is_one_papaia_ctl_makes():
    files = {entry["file"].removeprefix("${PAPAIA_CONFIG_DIR}/")
             for entry in COMPOSE["secrets"].values()}
    assert files == {rel.as_posix() for rel in memory_profile.FILE_SECRETS}


def test_the_audit_source_reads_its_key_as_the_user_of_the_image():
    dockerfile = (REPO / "src/infra/memory/Dockerfile").read_text(encoding="utf-8")
    user = int(re.search(r"^USER (\d+):", dockerfile, re.MULTILINE).group(1))
    assert audit.SOURCE_READERS["papaia-memory"] == user


# ── Names and setup ───────────────────────────────────────────────────────


def test_no_add_on_can_take_the_names_of_the_memory():
    register = realm_sync.load_register()
    assert "papaia-memory" in realm_sync.CORE_OWNERS
    assert "belongs to the core" in realm_sync.audience_claim_refusal(
        register, "acme", "papaia-memory", set())


@pytest.mark.parametrize(("choice", "before", "after"), [
    (None, "librechat", False), (None, "librechat,memory", True),
    (True, "librechat", True), (False, "librechat,memory", False)])
def test_setup_switches_the_profile_and_keeps_the_choice(choice, before, after):
    tree = {"": {"COMPOSE_PROFILES": before}}
    args = type("Args", (), {"enable_memory": choice})()
    profiles = resolve.resolve_memory(tree, args)[""]["COMPOSE_PROFILES"].split(",")
    assert ("memory" in profiles) is after and "librechat" in profiles

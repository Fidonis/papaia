"""The core profile `memory` (tools/lib/memory_profile.py, src/infra/memory, docs/adr/0052):
its secrets, the switch the gateway reads, and the chat's configuration."""

from __future__ import annotations

import argparse
import copy
import inspect
import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest
import yaml

from lib import (
    audit,
    catalog,
    chat_servers,
    chat_tools,
    cli,
    compat,
    erasure_journal,
    me_area,
    memory_profile,
    model_gateway,
    realm_sync,
    render_core,
    resolve,
    settings,
)
from tests.realm_fake import FakeRealm
from tests.test_catalog import _install as install_with_catalog
from tests.test_realm_sync import REGISTER, _run

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src" / "infra" / "memory"))

from papaia_memory.settings import Settings, SettingsFile  # noqa: E402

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
    assert len(set(first.values())) == len(first) == 9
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
        "infra", "infra/memory", "infra/memory/gateway", "infra/memory/work"]


def test_nobody_else_on_the_host_reaches_the_files(tmp_path):
    memory_profile.ensure_files(tmp_path, ON)
    # The files are readable for the users of the containers, the folder above is not.
    assert _mode(tmp_path / memory_profile.MODULE_DIR) == 0o700
    assert _mode(tmp_path / memory_profile.SETTINGS_FILE) == 0o644


# ── The switches of the installation ──────────────────────────────────────


def _settings(config: Path) -> dict:
    return json.loads((config / memory_profile.SETTINGS_FILE).read_text())


def test_the_switches_reach_the_service_in_the_form_it_reads(tmp_path):
    memory_profile.ensure_files(tmp_path, ON, four_eyes=False)
    service = SettingsFile(tmp_path / memory_profile.SETTINGS_FILE)
    gather = {"gather_company": "review", "gather_teams": "review", "gather_consent": "opt_out"}
    assert service() == Settings(True, True, True, False, False, True, **gather)
    overlay = tmp_path / memory_profile.OVERLAY
    overlay.parent.mkdir(parents=True)
    overlay.write_text("learning: true\nteams: false\ngather_company: auto\ngather_min_team: 4\n")
    memory_profile.write_settings(tmp_path, four_eyes=True)
    assert service() == Settings(True, False, True, True, True, True, **{
        **gather, "gather_company": "auto", "gather_min_team": 4})


@pytest.mark.parametrize(("name", "text", "value"), [
    ("learning", "on", True), ("gather_teams", "auto", "auto"), ("gather_min_team", "5", 5),
    ("gather_consent", "opt_in", "opt_in"), ("gather_teams", "off", "off"),
    ("learning", "auto", None), ("gather_teams", "on", None), ("gather_min_team", "1", None),
    ("gather_min_company", "101", None), ("gather_min_company", "\u00b2", None),
])
def test_a_setting_takes_only_its_own_values(name, text, value):
    if value is None:
        with pytest.raises(ValueError, match="the value must be"):
            memory_profile.parse(name, text)
    else:
        assert memory_profile.parse(name, text) == value


@pytest.mark.parametrize("line", [
    "gather_min_team: 1", "gather_min_team: true", "gather_teams: on", "gather_teams: maybe",
    "gather_consent: all"])
def test_a_wrong_value_in_the_file_is_an_error_and_never_a_default(tmp_path, line):
    path = tmp_path / memory_profile.OVERLAY
    path.parent.mkdir(parents=True)
    path.write_text(line + "\n")
    with pytest.raises(memory_profile.MemoryProfileError):
        memory_profile.stored_switches(tmp_path)


@pytest.mark.parametrize("content", ["learning: maybe", "modules_off: flow", "modules_off: [true]",
                                     "learn: false", "- learning", "a: [", "5"])
def test_a_broken_overlay_stops_and_does_not_switch_the_memory_back_on(tmp_path, content):
    memory_profile.ensure_files(tmp_path, ON)
    overlay = tmp_path / memory_profile.OVERLAY
    overlay.parent.mkdir(parents=True)
    overlay.write_text(content)
    with pytest.raises(memory_profile.MemoryProfileError):
        memory_profile.ensure_files(tmp_path, ON)


# ── The realm ─────────────────────────────────────────────────────────────


def test_the_groups_never_travel_in_the_token_of_the_chat():
    realm = json.loads((REPO / "src/infra/keycloak/realm-import/papaia-realm.json.template")
                       .read_text(encoding="utf-8"))
    chat = next(c for c in realm["clients"] if c["clientId"] == "librechat")
    [groups] = [m for m in chat["protocolMappers"]
                if m["config"].get("claim.name") == memory_profile.GROUPS_CLAIM]
    assert groups["config"] == memory_profile.groups_mapper(access=False)["config"]
    assert groups["config"]["access.token.claim"] == groups["config"]["id.token.claim"] == "false"
    # The scope of papaia-memory alone carries them, and no other exchange scope does.
    def claims(audience: str) -> list:
        return [m["config"].get("claim.name") for m in realm_sync._exchange_mappers(audience)]

    assert memory_profile.GROUPS_CLAIM in claims("papaia-memory")
    assert memory_profile.GROUPS_CLAIM not in claims("papaia-prefs")


def test_me_and_the_manager_may_exchange_while_the_profile_is_on():
    def pairs(profiles: str) -> set:
        return {(p.client, p.audience, p.effects)
                for p in me_area.platform_pairings({"": {"COMPOSE_PROFILES": profiles}})
                if p.audience == "papaia-memory"}

    assert pairs("me,memory") == {("papaia-me", "papaia-memory", ("x",)),
                                  ("papaia-manager", "papaia-memory", ("x",))}
    assert pairs("me") == set()
    # The workplace hands the token it gets on to the model gateway.
    assert pairs("me,memory,work") - pairs("me,memory") == {
        ("papaia-work", "papaia-memory", ("x",))}
    assert pairs("me,work") == set()


def test_the_scope_of_the_memory_keeps_its_groups_over_every_sync(tmp_path):
    """The second sync once took away what the first had made."""
    tree = {"": {"COMPOSE_PROFILES": "me,manager,memory"}}
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=me,memory\n", encoding="utf-8")
    plan = realm_sync.build_plan(
        REGISTER, realm_sync.core_profile_modules(tmp_path, REPO), [],
        platform_pairings=[p for p in me_area.platform_pairings(tree)
                           if (p.client, p.audience) == ("papaia-me", "papaia-memory")])
    assert plan.exchange_scopes["aud-papaia-memory"] == "papaia-memory"
    realm = FakeRealm()
    _run(realm, plan)
    scope = realm.scope_by_name("aud-papaia-memory")
    names = {"audience", "roles", "papaia-memory-groups"}
    assert {m["name"] for m in scope["protocolMappers"]} == names
    assert _run(realm, plan) == []
    # One that is missing or changed comes back; a foreign one goes.
    groups = next(m for m in scope["protocolMappers"] if m["name"] == "papaia-memory-groups")
    groups["config"] = {**groups["config"], "userinfo.token.claim": "true"}
    scope["protocolMappers"].append({**groups, "id": "foreign", "name": "more"})
    _run(realm, plan)
    kept = realm.scope_by_name("aud-papaia-memory")["protocolMappers"]
    assert sorted(m["name"] for m in kept) == sorted(names)
    assert next(m for m in kept if m["name"] == "papaia-memory-groups")["config"] == \
        memory_profile.groups_mapper(access=True)["config"]
    assert _run(realm, plan) == []


def _chat_mappers(profiles: str) -> set:
    template = json.loads((REPO / "src/infra/keycloak/realm-import/papaia-realm.json.template")
                          .read_text(encoding="utf-8"))
    if memory_profile.PROFILE not in profiles.split(","):
        memory_profile.without_chat_mappers(template)
    chat = next(c for c in template["clients"] if c["clientId"] == "librechat")
    return {m["name"] for m in chat["protocolMappers"]}


def test_with_the_profile_off_nobody_reads_groups_with_a_token_of_the_chat(tmp_path):
    both = set(memory_profile.CHAT_MAPPERS)
    assert both <= _chat_mappers("librechat,memory")
    assert not both & _chat_mappers("librechat") and _chat_mappers("librechat")

    def plan(profiles: str):
        (tmp_path / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
        return realm_sync.build_plan(
            REGISTER, realm_sync.core_profile_modules(tmp_path, REPO), [])

    realm = FakeRealm()
    realm.call("POST", "/clients", {"clientId": "librechat", "publicClient": False})
    chat = realm.by_client_id("librechat")
    chat["protocolMappers"] = [
        {"id": "1", **chat_servers.audience_mapper("papaia-memory")},
        {"id": "2", **memory_profile.groups_mapper(access=False)},
        {"id": "3", **chat_servers.audience_mapper("mcp-knowledge-map")}]

    def names() -> list:
        return [m["name"] for m in realm.by_client_id("librechat")["protocolMappers"]]

    _run(realm, plan("librechat,memory"))
    assert names() == [*memory_profile.CHAT_MAPPERS, "mcp-knowledge-map-audience"]
    changes = _run(realm, plan("librechat"))
    assert names() == ["mcp-knowledge-map-audience"]
    assert [c.operation for c in changes if c.name == "librechat"] == ["remove_mapper"] * 2
    assert _run(realm, plan("librechat")) == []


def test_a_new_model_key_starts_nothing_again(tmp_path, monkeypatch, capsys):
    """The service reads the key at every call; `start` once took it for an add-on."""
    monkeypatch.setattr(model_gateway, "connect", lambda *a, **k: None)
    monkeypatch.setattr(model_gateway, "wait_ready", lambda *a, **k: None)
    monkeypatch.setattr(model_gateway, "sync", lambda *a, **k: ([memory_profile.MODULE], []))
    monkeypatch.setattr(cli.cli_addon, "report_core_route_classes", lambda *a: None)
    args = argparse.Namespace(config_dir=str(tmp_path), repo_root=str(REPO), timeout=1)
    assert cli.cmd_model_keys_sync(args) == 0
    assert "MODEL_KEY_CHANGED" not in capsys.readouterr().out


def test_a_switch_set_by_the_operator_reaches_the_service_and_the_audit(tmp_path):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=memory\n", encoding="utf-8")
    memory_profile.ensure_files(tmp_path, ON)
    service = SettingsFile(tmp_path / memory_profile.SETTINGS_FILE)
    assert service().learning is False  # nobody learns before the operator says so
    outcome = settings.set_value(tmp_path, REPO, "memory.learning", "on")
    assert (outcome.changed, outcome.at_once) == (True, True) and service().learning is True
    assert settings.set_value(tmp_path, REPO, "memory.learning", "on").changed is False
    assert settings.show(tmp_path)["memory"] == {
        "installed": True, "company": "on", "teams": "on", "personal": "on", "learning": "on",
        "modules": "on", "modules_off": "none",
        "gather_company": "review", "gather_teams": "review", "gather_min_company": "3",
        "gather_min_team": "3", "gather_consent": "opt_out"}
    with pytest.raises(settings.SettingsError):
        settings.set_value(tmp_path, REPO, "memory.learning", "perhaps")
    assert settings.unset(tmp_path, REPO, "memory.learning").changed and not service().learning
    rows = [json.loads(line) for line in
            realm_sync.audit_path(tmp_path).read_text().splitlines()]
    assert [r["operation"] for r in rows] == ["settings.memory_switch_write"] * 2


def test_the_operator_takes_the_memory_from_single_modules(tmp_path):
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=memory\n", encoding="utf-8")
    memory_profile.ensure_files(tmp_path, ON)
    service = SettingsFile(tmp_path / memory_profile.SETTINGS_FILE)
    key = "memory.modules_off"
    assert settings.set_value(tmp_path, REPO, key, "papaia-flow,assist").at_once
    assert service().modules_off == ("assist", "papaia-flow") and service().modules
    settings.set_value(tmp_path, REPO, "memory.modules", "off")
    assert service().modules_off == ("assist", "papaia-flow") and not service().modules
    assert settings.show(tmp_path)["memory"]["modules_off"] == "assist,papaia-flow"
    for wrong in ("", "A", "a,", "a b", "on," + "x" * 65):
        with pytest.raises(settings.SettingsError):
            settings.set_value(tmp_path, REPO, key, wrong)
    assert settings.set_value(tmp_path, REPO, key, "none").changed
    assert service().modules_off == ()


def test_the_gateway_learns_the_keys_of_modules_and_no_key_itself(tmp_path):
    listed = tmp_path / memory_profile.MODULE_KEYS_FILE
    model_gateway._write_key(tmp_path, "papaia-flow", "sk-flow")
    assert not listed.exists()  # the profile is off
    memory_profile.ensure_files(tmp_path, ON)
    model_gateway._write_key(tmp_path, "papaia-flow", "sk-flow")
    model_gateway._write_key(tmp_path, "assist", "sk-assist")
    first = json.loads(listed.read_text())["modules"]
    assert sorted(first.values()) == ["assist", "papaia-flow"]
    for key in ("sk-flow", "sk-assist"):
        assert key not in listed.read_text()
        assert model_gateway.key_id(key) not in listed.read_text()  # it may open LiteLLM
    model_gateway._write_key(tmp_path, "papaia-flow", "sk-new")
    model_gateway._write_key(tmp_path, "assist", None)
    now = json.loads(listed.read_text())["modules"]
    assert list(now.values()) == ["papaia-flow"] and not set(now) & set(first)
    memory_profile.ensure_files(tmp_path, OFF)
    assert not listed.exists()


def test_a_key_that_stays_is_listed_at_the_next_start(tmp_path):
    """The profile may be switched on long after the keys were made."""
    model_gateway._write_key(tmp_path, "papaia-flow", "sk-flow")
    memory_profile.ensure_files(tmp_path, ON)
    row = {"token": model_gateway.key_id("sk-flow"), "key_alias": "module-papaia-flow",
           "models": ["papaia-chat"], "metadata": {model_gateway.NEED_CLASSES_KEY: {}},
           "allowed_routes": list(model_gateway.MODULE_ROUTES)}

    class Admin:
        def call(self, method, path, body=None):
            return 200, {"keys": [row]}

    assert model_gateway.ensure_module_key(
        tmp_path, REPO, "papaia-flow", ["papaia-chat"], Admin()) == "unchanged"
    listed = json.loads((tmp_path / memory_profile.MODULE_KEYS_FILE).read_text())
    assert list(listed["modules"].values()) == ["papaia-flow"]


def test_the_model_key_lies_in_a_file_and_in_no_env(tmp_path):
    memory_profile.ensure_files(tmp_path, ON)
    module = memory_profile.MODULE
    assert model_gateway._current_key(tmp_path, module) is None
    model_gateway._write_key(tmp_path, module, "sk-test")
    assert model_gateway._current_key(tmp_path, module) == "sk-test"
    assert (tmp_path / memory_profile.MODEL_KEY_FILE).read_text() == "sk-test"
    assert [p for p in tmp_path.rglob(".env")] == []
    model_gateway._write_key(tmp_path, module, None)
    assert model_gateway._current_key(tmp_path, module) is None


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
         "headers": {"x-a": "1", "X-Papaia-Person-Token": "fixed",
                                 "X-Papaia-Module-Key": "fixed"}},
    ]
    before = copy.deepcopy(config)
    out = memory_profile.chat_configuration(config, ON)
    shipped, own, near, second = out["endpoints"]["custom"]
    token = {memory_profile.PERSON_TOKEN_HEADER: "{{LIBRECHAT_OPENID_ACCESS_TOKEN}}",
             memory_profile.CONVERSATION_HEADER: "{{LIBRECHAT_BODY_CONVERSATIONID}}",
             memory_profile.MODULE_KEY_HEADER: "${PAPAIA_MEMORY_CHAT_KEY}"}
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


def test_the_proof_of_the_chat_lies_in_no_configuration(tmp_path):
    """LibreChat writes its whole configuration to its log; an end-to-end run found the key
    there. The override carries it into the container and belongs to the owner alone."""
    memory_profile.ensure_files(tmp_path, ON)
    key = (tmp_path / memory_profile.CHAT_KEY).read_text()
    config = tmp_path / render_core.LIBRECHAT_CONFIG
    config.parent.mkdir(parents=True)
    config.write_text(yaml.safe_dump(memory_profile.chat_configuration(SHIPPED, ON)))
    render_core.render_librechat_config_label(tmp_path)
    override = tmp_path / render_core.LIBRECHAT_CONFIG_OVERRIDE
    assert key not in config.read_text() and _mode(override) == 0o600
    service = yaml.safe_load(override.read_text())["services"]["librechat"]
    assert service["environment"] == {"PAPAIA_MEMORY_CHAT_KEY": key}
    memory_profile.ensure_files(tmp_path, OFF)
    render_core.render_librechat_config_label(tmp_path)
    assert key not in override.read_text()


def test_the_web_crawler_of_the_chat_is_told_public_things_only(tmp_path):
    """The catalog calls it `internal`, and it fetches whatever address a model names."""
    config_dir = install_with_catalog(tmp_path, "librechat,librechat-websearch,memory", [])
    memory_profile.ensure_files(config_dir, ON)
    config = config_dir / render_core.LIBRECHAT_CONFIG
    config.parent.mkdir(parents=True, exist_ok=True)
    url = "http://mcp-firecrawl:3000/mcp"
    config.write_text(yaml.safe_dump({"mcpServers": {
        "FirecrawlMCP": {"url": url}, "renamed-by-the-operator": {"url": url + "/"}}}))
    found = chat_tools.available_servers(config_dir, REPO)
    assert [(s.data_class, s.described, s.outside) for s in found] == [
        ("internal", True, True)] * 2
    render_core._render_memory_tools(config_dir, REPO)
    table = json.loads((config_dir / memory_profile.TOOLS_FILE).read_text())
    assert table["modules"]["chat"]["servers"] == {}


def test_every_tool_server_of_the_core_is_said_to_stay_inside_or_not():
    """A new one has to be sorted here: does what it is told leave the installation?"""
    inside = {"mcp-qdrant", "mcp-qdrant-ingest", "mcp-knowledge-map"}
    declared = {entry["audience"] for path in (REPO / "src").rglob("exposes.yaml")
                for entry in yaml.safe_load(path.read_text(encoding="utf-8"))["exposes"]
                if entry.get("kind") == "mcp"}
    assert declared - inside == memory_profile.OUTSIDE_AUDIENCES


def test_the_gateway_learns_which_tools_stay_inside(tmp_path):
    memory_profile.write_tools(tmp_path, {"rag": "internal"})
    assert not (tmp_path / memory_profile.TOOLS_FILE).exists()  # the profile is off
    memory_profile.ensure_files(tmp_path, ON)
    config = tmp_path / render_core.LIBRECHAT_CONFIG
    config.parent.mkdir(parents=True)
    config.write_text(yaml.safe_dump({"mcpServers": {"nobody-knows": {
        "url": "https://tools.example.org/mcp"}}}))
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=librechat,memory\n", encoding="utf-8")
    render_core._render_memory_tools(tmp_path, REPO)
    table = json.loads((tmp_path / memory_profile.TOOLS_FILE).read_text())
    # A server the catalog does not describe, the web search and the code interpreter are no
    # tools of the inside: the gateway tells them nothing.
    assert table["format"] == "papaia.memory-tools/1"
    assert table["modules"]["chat"] == {"servers": {},
                                        "tools": {"file_search": "professional_secret"}}
    assert table["modules"]["work"]["tools"] == {}
    hooks = (REPO / "src/ai/litellm/papaia_hooks.py").read_text(encoding="utf-8")
    assert f'TOOLS_FILE = "{memory_profile.TOOLS_FILE.name}"' in hooks
    assert f'TOOLS_FORMAT = "{memory_profile.TOOLS_FORMAT}"' in hooks
    memory_profile.ensure_files(tmp_path, OFF)
    assert not (tmp_path / memory_profile.TOOLS_FILE).exists()


def test_the_secrets_exist_before_what_names_them():
    source = inspect.getsource(render_core.render)
    assert source.index("memory_profile.ensure_files(") < source.index("in BASE_RENDER_TARGETS")


def test_the_header_is_the_one_the_gateway_reads():
    hooks = (REPO / "src/ai/litellm/papaia_hooks.py").read_text(encoding="utf-8")
    assert f'PERSON_TOKEN_HEADER = "{memory_profile.PERSON_TOKEN_HEADER}"' in hooks
    assert f'MODULE_KEY_HEADER = "{memory_profile.MODULE_KEY_HEADER}"' in hooks
    assert f'CONVERSATION_HEADER = "{memory_profile.CONVERSATION_HEADER}"' in hooks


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


def test_the_service_has_room_for_its_connections_and_not_more():
    service = COMPOSE["services"]["papaia-memory"]
    assert service["pids_limit"] == 600 and service["mem_limit"] == "512m"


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
    # The proofs of the modules are between them and the gateway; the service never sees them.
    assert files == {rel.as_posix() for rel in memory_profile.FILE_SECRETS
                     if rel not in (memory_profile.CHAT_KEY, memory_profile.WORK_KEY)}


def test_the_services_read_their_files_as_the_owner_of_the_configuration(tmp_path):
    for name in ("papaia-memory", "papaia-memory-schema"):
        assert COMPOSE["services"][name]["user"] == "${UID:-1000}:${GID:-1000}"
    (tmp_path / ".env").write_text("UID=1234\n")
    assert audit.source_reader(tmp_path, "papaia-memory") == 1234


def _with_lifecycle(tmp_path, profiles):
    config, backup = tmp_path / "config", tmp_path / "backup"
    config.mkdir()
    (backup / "erasure-journal").mkdir(parents=True)
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\nPAPAIA_BACKUP_DIR={backup}\n")
    return config, backup / "erasure-journal"


def test_the_services_reach_their_own_journal_and_nothing_else_of_the_target(tmp_path):
    config, folder = _with_lifecycle(tmp_path, "lifecycle,memory")
    render_core.render_memory_journal(config)
    override = config / render_core.MEMORY_JOURNAL_OVERRIDE
    services = yaml.safe_load(override.read_text())["services"]
    assert set(services) == {"papaia-memory", "papaia-memory-schema"}
    for body in services.values():
        journal, key = body["volumes"]
        assert (journal["source"], journal["read_only"]) == (
            f"{folder}/papaia-memory.jsonl", False)
        assert (key["source"], key["read_only"]) == (f"{config}/security/erasure-hmac", True)
        assert body["environment"]["MEMORY_JOURNAL"] == journal["target"]
        assert body["environment"]["MEMORY_JOURNAL_KEY"] == key["target"]
        mounts = [{"Type": "bind", "Source": journal["source"], "RW": True}]
        assert erasure_journal.inspect_mounts(
            "x", mounts, folder, role="core", own="papaia-memory.jsonl") == []
    assert stat.S_IMODE((folder / "papaia-memory.jsonl").stat().st_mode) == 0o600
    (config / ".env").write_text("COMPOSE_PROFILES=memory\n")
    render_core.render_memory_journal(config)
    assert not override.exists()


def test_a_start_as_root_hands_the_journal_to_the_owner(tmp_path, monkeypatch, capsys):
    """The services run as the owner of the configuration: root's own file stays closed."""
    path = tmp_path / "papaia-memory.jsonl"
    path.touch()
    mine = os.lstat(path).st_uid
    handed: list[int] = []
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(os, "chown", lambda path, uid, gid, **kw: handed.append(uid),
                        raising=False)
    render_core._hand_over(path, mine)
    render_core._hand_over(path, mine + 1)
    assert handed == [mine + 1]

    def refused(path, uid, gid, **kw):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "chown", refused, raising=False)
    render_core._hand_over(path, mine + 1)
    assert "cannot be handed to user" in capsys.readouterr().err


def test_a_lost_journal_with_entries_stops_the_start(tmp_path):
    config, folder = _with_lifecycle(tmp_path, "lifecycle,memory")
    (folder / "epoch").write_text(json.dumps({
        "format": "papaia.erasure-epoch/1", "generation": 1, "seq": {"papaia-memory": 3}}))
    with pytest.raises(render_core.RenderError, match="journal_missing"):
        render_core.render_memory_journal(config)
    assert not (folder / "papaia-memory.jsonl").exists()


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


# ── The workplace ─────────────────────────────────────────────────────────


def test_the_workplace_gets_its_own_key_and_nothing_else(tmp_path):
    memory_profile.ensure_files(tmp_path, ON)
    folder = tmp_path / memory_profile.WORK_DIR
    assert [p.name for p in folder.iterdir()] == ["key"]
    # Another user than the owner opens the key by name; the folder above keeps the host out.
    assert _mode(folder) == 0o711 and _mode(folder / "key") == 0o644
    assert _mode(tmp_path / memory_profile.MODULE_DIR) == 0o700
    key = (folder / "key").read_text()
    assert key == (tmp_path / memory_profile.WORK_KEY).read_text()
    assert key != (tmp_path / memory_profile.CHAT_KEY).read_text()
    # Replacing one key leaves the other as it is.
    chat = (tmp_path / memory_profile.CHAT_KEY).read_text()
    (tmp_path / memory_profile.WORK_KEY).unlink()
    memory_profile.ensure_files(tmp_path, ON)
    assert (folder / "key").read_text() == (tmp_path / memory_profile.WORK_KEY).read_text() != key
    assert (tmp_path / memory_profile.CHAT_KEY).read_text() == chat
    memory_profile.ensure_files(tmp_path, OFF)
    assert list(folder.iterdir()) == [] and not (tmp_path / memory_profile.WORK_KEY).exists()


def test_the_backend_of_the_workplace_mounts_the_folder_of_its_key():
    work = yaml.safe_load((REPO / "src/infra/work/docker-compose.yml").read_text("utf-8"))
    service = work["services"]["papaia-work-bff"]
    assert {"type": "bind", "source": "${PAPAIA_CONFIG_DIR}/infra/memory/work",
            "target": "/run/papaia-memory", "read_only": True,
            "bind": {"create_host_path": False}} in service["volumes"]
    assert service["environment"]["WORK_MEMORY_KEY_FILE"] == "/run/papaia-memory/key"
    others = [n for n, body in work["services"].items() if n != "papaia-work-bff"
              and "infra/memory" in json.dumps(body)]
    assert others == []


@pytest.mark.parametrize(("entry", "slug"), [
    ("mcp-qdrant", "mcp-qdrant"), ("Lager Bestand", "lager-bestand"), ("--", "server"),
    ("a" * 40, "a" * 30), ("x_y.z", "x-y-z")])
def test_a_server_has_the_name_the_workplace_gives_it(entry, slug):
    assert memory_profile.work_slug(entry) == slug


def test_the_classes_of_the_workplace_come_from_the_catalog(monkeypatch, tmp_path):
    def entry(name, cls, kind="mcp"):
        return {"kind": kind, "id": name,
                "operations": [{"name": "t", "via": "tools", "data_class_max": cls}]}

    services = [entry("wiki", "internal"), entry("Files", "confidential"),
                entry("same.name", "personal"), entry("same-name", "internal"),
                entry("page", "internal", "ui"), {"kind": "mcp", "id": "blank"}]
    monkeypatch.setattr(chat_tools, "_catalog", lambda *_: {"services": services})
    assert chat_tools.catalog_servers(tmp_path, REPO) == {
        "wiki": "internal", "files": "confidential"}
    monkeypatch.setattr(chat_tools, "_catalog", lambda *_: None)
    assert chat_tools.catalog_servers(tmp_path, REPO) == {}


def test_the_web_search_of_the_workplace_is_told_public_things_only(tmp_path):
    """The catalog calls it `internal`, and the search text leaves the installation."""
    config_dir = install_with_catalog(
        tmp_path, "work,rag,librechat-websearch,web-search-mcp,sandbox,memory", [])
    listed = {e["audience"] for e in catalog.build(config_dir, REPO)["services"]
              if e["kind"] == "mcp"}
    assert memory_profile.OUTSIDE_AUDIENCES < listed  # both run here, and the knowledge base
    found = chat_tools.catalog_servers(config_dir, REPO)
    assert found and not {"websearch-web", "firecrawl"} & set(found)

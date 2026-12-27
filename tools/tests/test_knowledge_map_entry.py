"""The catalog entry of the knowledge map (profile `knowledge-map`, Fidonis/papaia#927).

`src/ai/knowledge-map/exposes.yaml` lists the map's tool server for persons in
`platform/services.json` while the profile is on, so the workplace can offer it once an
administrator confirmed the pairing `papaia-work` -> `mcp-knowledge-map`. The chat keeps its
direct path through its own fragment: the entry's address is the fragment's, so the core
generates no second server and no second audience mapper for it.
"""

from __future__ import annotations

import argparse
import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from papaia_kit.authz import AzpAllowList, ServerConfig

from lib import (
    catalog,
    chat_servers,
    chat_tools,
    common,
    exposes,
    knowledge_map,
    knowledge_map_access,
    pairing_approval,
    render_core,
    schema_check,
)
from lib import realm_sync as rs
from tests.test_catalog import NOW, REPO, _install, _schema, _services, _write_env
from tests.test_catalog_azp import _write_pairings

AUDIENCE = "mcp-knowledge-map"
ENTRY = "knowledge-map"
SRC = REPO / "src" / "ai" / "knowledge-map"
REGISTER = rs.load_register()
CHAT_FRAGMENT = SRC / "integration" / "ai" / "librechat" / "librechat.yaml"
LIBRECHAT_CONFIG = "ai/librechat/librechat.yaml"

# The tools papaia-knowledge-map 0.4.0 reports, standard operations and `list_candidates`
# included: operation -> (effect, data class).
OPERATIONS = {
    "find_knowledge_source": ("read", "internal"),
    "plan_lookup": ("read", "internal"),
    "find_agent": ("read", "internal"),
    "describe_source": ("read", "internal"),
    "list_topics": ("read", "internal"),
    "list_candidates": ("read", "internal"),
    "report_outcome": ("write", "internal"),
    "describe_access": ("read", "internal"),
    "check_access": ("check", "internal"),
}


def _section() -> list[dict]:
    doc = yaml.safe_load((SRC / "exposes.yaml").read_text(encoding="utf-8"))
    assert set(doc) == {"exposes"}
    return doc["exposes"]


def _render(config_dir: Path) -> dict:
    catalog.render(config_dir, REPO, now=NOW)
    doc = _services(config_dir)
    schema_check.validate(doc, _schema("platform-services.v1.schema.json"))
    for entry in doc["services"]:
        assert entry["content_hash"] == catalog.content_hash(entry)
    return doc


def _ids(doc: dict) -> list[str]:
    return [e["id"] for e in doc["services"]]


def _env(config_dir: Path, **extra: str) -> None:
    values = {**common.parse_env_file(config_dir / ".env"), **extra}
    _write_env(config_dir / ".env", values)


# ── the declaration ──────────────────────────────────────────────────────────


def test_the_declaration_passes_the_kit_schema_and_names_the_audience_for_persons():
    section = _section()
    exposes.check(section, "core:knowledge-map")
    (entry,) = section
    assert entry["id"] == ENTRY
    assert entry["kind"] == "mcp"
    assert entry["audience"] == AUDIENCE
    # The server takes persons only (PERSON_ONLY_AUDIENCES): a service entry would be wrong.
    assert entry["identity"] == ["person"]
    assert entry["standard_operations"] == ["describe_access", "check_access"]
    assert AUDIENCE in rs.PERSON_ONLY_AUDIENCES


def test_the_operations_are_the_tools_of_the_server_with_effect_and_class():
    (entry,) = _section()
    declared = {o["name"]: (o["effect"], o["data_class_max"]) for o in entry["operations"]}
    assert declared == OPERATIONS
    assert all(o["via"] == "tools" for o in entry["operations"])
    assert all(o["rights_check"] == "server" for o in entry["operations"])
    # Only a report is no lookup, and it is never repeated by itself.
    (report,) = (o for o in entry["operations"] if o["name"] == "report_outcome")
    assert report["retry"] == "at_most_once"
    assert all(o["retry"] == "safe" for o in entry["operations"] if o is not report)


def test_the_declaration_follows_the_pinned_image():
    """The declaration names the operations of papaia-knowledge-map 0.4.0. While the compose
    file still pins an earlier release the test is skipped. With that pin it asks for the
    three operations 0.4.0 adds, and a newer pin fails here so that the list is decided
    again. It does not compare the declaration with the server's tool list."""
    compose = yaml.safe_load((SRC / "docker-compose.yml").read_text(encoding="utf-8"))
    (image,) = {
        service["image"]
        for service in compose["services"].values()
        if "papaia-knowledge-map:" in service.get("image", "")
    }
    tag = image.split("@")[0].rsplit(":", 1)[1]
    if tuple(int(n) for n in tag.split(".")) < (0, 4, 0):
        pytest.skip(f"papaia-knowledge-map {tag} is pinned; the declaration is for 0.4.0")
    assert tag == "0.4.0"  # a newer pin: review the operations and the NO_WIDGETS rule
    names = {o["name"] for o in _section()[0]["operations"]}
    assert {"list_candidates", "describe_access", "check_access"} <= names


def test_list_candidates_takes_at_most_three_questions_and_a_class_of_the_scale():
    (entry,) = _section()
    (op,) = (o for o in entry["operations"] if o["name"] == "list_candidates")
    properties = op["input_schema"]["properties"]
    assert properties["questions"]["maxItems"] == 3
    scale = exposes.load_schema(exposes.EXPOSES_SCHEMA)["$defs"]["DataClass"]["enum"]
    assert properties["data_class"]["enum"] == scale
    assert "required" not in op["input_schema"]


def test_the_address_is_the_one_of_the_chat_fragment_and_of_the_compose_service():
    (entry,) = _section()
    fragment = yaml.safe_load(CHAT_FRAGMENT.read_text(encoding="utf-8"))
    (server,) = fragment["mcpServers"].values()
    address = entry["address"]
    assert f"{address['scheme']}://{address['service']}:{address['port']}{address['path']}" == (
        server["url"]
    )
    compose = yaml.safe_load((SRC / "docker-compose.yml").read_text(encoding="utf-8"))
    service = compose["services"][address["service"]]
    assert service["environment"]["OIDC_AUDIENCE"] == AUDIENCE
    assert service["environment"]["MCP_PORT"] == str(address["port"])
    assert service["environment"]["MCP_PATH"] == address["path"]
    assert service["profiles"] == ["knowledge-map"]


def test_no_manifest_can_set_the_approved_callers_of_the_entry():
    section = copy.deepcopy(_section())
    section[0]["azp"] = ["papaia-work"]
    with pytest.raises(exposes.ExposesError):
        exposes.check(section, "core:knowledge-map")


# ── the profile decides ──────────────────────────────────────────────────────


def test_with_the_profile_on_the_catalog_lists_the_map(tmp_path):
    config_dir = _install(tmp_path, "rag,knowledge-map", [])
    doc = _render(config_dir)
    entry = next(e for e in doc["services"] if e["id"] == ENTRY)
    assert entry["provider"] == "core:knowledge-map"
    assert entry["kind"] == "mcp"
    assert entry["audience"] == AUDIENCE
    assert entry["identity"] == ["person"]
    assert entry["address"] == "http://knowledge-map-mcp:8200/mcp"
    assert {o["name"]: o["effect"] for o in entry["operations"]}["find_knowledge_source"] == "read"
    # Nothing approved yet: no caller is named, and the entry holds none of the fields a
    # reader of an older kit refuses (the map's own reader is one).
    assert "azp" not in entry
    assert all("data_class_declared" not in o for o in entry["operations"])
    assert "widgets" not in entry


def test_with_the_profile_off_the_catalog_does_not(tmp_path):
    config_dir = _install(tmp_path, "rag", [])
    assert ENTRY not in _ids(_render(config_dir))
    # The map's own server entry stays out as well, whatever else is on.
    assert AUDIENCE not in {e.get("audience") for e in _services(config_dir)["services"]}


@pytest.mark.parametrize(
    ("profiles", "listed"),
    [("rag,knowledge-map", True), ("knowledge-map", True), ("rag", False), ("", False)],
)
def test_the_catalog_follows_the_compose_profiles_like_every_core_entry(
    tmp_path, profiles, listed
):
    config_dir = _install(tmp_path, profiles, [])
    assert (ENTRY in _ids(_render(config_dir))) is listed


@pytest.mark.parametrize(
    ("values", "on"),
    [
        # PAPAIA_ACTIVE_MODULES is read before COMPOSE_PROFILES (common.cluster_profiles):
        # what the realm sync serves follows the installation, not what runs on this host.
        ({"COMPOSE_PROFILES": "work", "PAPAIA_ACTIVE_MODULES": "work,knowledge-map"}, True),
        ({"COMPOSE_PROFILES": "work,knowledge-map", "PAPAIA_ACTIVE_MODULES": "work"}, False),
        ({"COMPOSE_PROFILES": "work,knowledge-map"}, True),
        ({"COMPOSE_PROFILES": "work"}, False),
    ],
)
def test_the_realm_side_follows_the_active_modules_before_the_compose_profiles(
    tmp_path, values, on
):
    config = tmp_path / "papaia-config"
    _write_env(config / ".env", values)
    served = rs.core_profile_audiences(config, REPO, REGISTER)
    assert (AUDIENCE in served) is on
    root = common.parse_env_file(config / ".env")
    assert knowledge_map_access.enabled(root) is on


def test_switching_the_profile_off_takes_the_entry_out_again(tmp_path):
    config_dir = _install(tmp_path, "knowledge-map", [])
    assert ENTRY in _ids(_render(config_dir))
    _env(config_dir, COMPOSE_PROFILES="rag")
    assert ENTRY not in _ids(_render(config_dir))


def test_under_kritis_the_address_stays_the_one_of_the_chat_fragment(tmp_path):
    """The map is no module service of the TLS rule (lib/module_tls.py), as the other tool
    servers of the core are not: its address is the plain one under both profiles."""
    for profile in ("standard", "kritis"):
        config_dir = _install(tmp_path / profile, "knowledge-map", [])
        _env(config_dir, PAPAIA_SECURITY_PROFILE=profile)
        entry = next(e for e in _render(config_dir)["services"] if e["id"] == ENTRY)
        assert entry["address"] == "http://knowledge-map-mcp:8200/mcp", profile


# ── the pairing of the workplace ─────────────────────────────────────────────


def _config(tmp_path: Path, profiles: str) -> Path:
    config = tmp_path / "papaia-config"
    config.mkdir(parents=True)
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    return config


def _work() -> rs.Module:
    doc = yaml.safe_load((REPO / "src/infra/work/exposes.yaml").read_text(encoding="utf-8"))
    return rs.Module("papaia-work", doc["exposes"], {})


def _pairings(*rows) -> list[rs.Pairing]:
    doc = {
        "format": "papaia.pairings/1",
        "pairings": [
            {"client": c, "audience": a, "effects": e, "state": s, **(extra[0] if extra else {})}
            for c, a, e, s, *extra in rows
        ],
    }
    return rs.parse_pairings(doc, REGISTER)


def test_the_profile_serves_the_audience_for_persons_to_the_realm_sync(tmp_path):
    config = _config(tmp_path, "work,knowledge-map")
    assert rs.core_profile_audiences(config, REPO, REGISTER) == {
        AUDIENCE: frozenset({"person"})
    }
    assert rs.core_profile_audiences(_config(tmp_path / "off", "work"), REPO, REGISTER) == {}


def test_a_confirmed_pairing_of_the_workplace_is_assigned_and_released_at_the_map(tmp_path):
    config = _config(tmp_path, "librechat,work,knowledge-map")
    served = rs.core_profile_audiences(config, REPO, REGISTER)
    pairings = _pairings(("papaia-work", AUDIENCE, ["r", "x"], "confirmed"))
    plan = rs.build_plan(REGISTER, [_work()], pairings, profile_audiences=served)
    assert rs.exchange_scope(AUDIENCE) in plan.clients["papaia-work"].optional_scopes
    assert plan.exchange_scopes[rs.exchange_scope(AUDIENCE)] == AUDIENCE
    assert not any("inactive until both sides are installed" in n for n in plan.notes)

    root = common.parse_env_file(config / ".env")
    doc = knowledge_map_access.allowlist(root, plan, pairings)
    assert doc["audiences"][AUDIENCE] == {
        "librechat": ["read"], "papaia-work": ["read", "check"],
    }
    # The map builds its configuration from the list with the kit's own reader.
    server = ServerConfig(
        audience=AUDIENCE, issuer="https://auth.papaia.example/realms/papaia",
        trust="platform", writer=AUDIENCE, allowlist=AzpAllowList.from_dict(doc),
    )
    assert {e.value for e in server.allowlist.effects(AUDIENCE, "papaia-work")} == {
        "read", "check",
    }


def test_the_pairing_waits_while_it_is_not_confirmed_and_while_the_profile_is_off(tmp_path):
    served = rs.core_profile_audiences(_config(tmp_path, "work,knowledge-map"), REPO, REGISTER)
    waiting = _pairings(
        ("papaia-work", AUDIENCE, ["r"], "pending", {"requested_by": "host:anna"})
    )
    plan = rs.build_plan(REGISTER, [_work()], waiting, profile_audiences=served)
    assert rs.exchange_scope(AUDIENCE) not in plan.clients["papaia-work"].optional_scopes
    assert any("pairing waiting for approval" in n for n in plan.notes)

    confirmed = _pairings(("papaia-work", AUDIENCE, ["r"], "confirmed"))
    plan = rs.build_plan(REGISTER, [_work()], confirmed, profile_audiences={})
    assert rs.exchange_scope(AUDIENCE) not in plan.clients["papaia-work"].optional_scopes
    assert any(
        n == f"pairing inactive until both sides are installed: papaia-work -> {AUDIENCE} (r)"
        for n in plan.notes
    )


def test_only_persons_may_exchange_for_the_audience(tmp_path):
    served = rs.core_profile_audiences(_config(tmp_path, "work,knowledge-map"), REPO, REGISTER)
    pairings = _pairings(("papaia-work", AUDIENCE, ["r"], "confirmed"))
    plan = rs.build_plan(REGISTER, [_work()], pairings, profile_audiences=served)
    assert {f"{rs.PERSON_POLICY_PREFIX}{AUDIENCE}-client-credentials",
            f"{rs.PERSON_POLICY_PREFIX}{AUDIENCE}-exchange"} <= set(plan.policies)


def test_the_catalog_names_the_workplace_as_approved_caller_once_confirmed(tmp_path):
    config_dir = _install(tmp_path, "work,knowledge-map", [])
    _write_pairings(config_dir, ("papaia-work", AUDIENCE, ["r"], "pending",
                                 {"requested_by": "host:anna"}))
    entry = next(e for e in _render(config_dir)["services"] if e["id"] == ENTRY)
    assert "azp" not in entry
    _write_pairings(config_dir, ("papaia-work", AUDIENCE, ["r", "x"], "confirmed"))
    entry = next(e for e in _render(config_dir)["services"] if e["id"] == ENTRY)
    assert entry["azp"] == ["papaia-work"]


def test_an_administrator_confirms_the_pairing_with_pairing_approve(tmp_path, monkeypatch):
    """The documented step: `pairing approve --client=papaia-work --audience=mcp-knowledge-map
    --effects=rx` confirms the read pairing at once (no second person) and renders the
    catalog again."""
    config_dir = _install(tmp_path, "work,knowledge-map", [])
    _write_pairings(config_dir)
    _render(config_dir)
    monkeypatch.setattr(pairing_approval, "acting_person", lambda: "host:anna")
    args = argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(REPO), client="papaia-work",
        audience=AUDIENCE, effects="rx", roles=None,
    )
    assert pairing_approval.cmd_approve(args) == 0
    entry = next(e for e in _services(config_dir)["services"] if e["id"] == ENTRY)
    assert entry["azp"] == ["papaia-work"]
    pairing = next(
        p for p in rs.load_pairings(rs.pairings_path(config_dir), REGISTER)
        if (p.client, p.audience) == ("papaia-work", AUDIENCE)
    )
    assert pairing.confirmed and not pairing.writes


# ── LibreChat keeps its access ───────────────────────────────────────────────


def _without_the_entry(monkeypatch) -> None:
    monkeypatch.setattr(
        catalog, "CORE_PROFILES",
        {p: d for p, d in catalog.CORE_PROFILES.items() if p != "knowledge-map"},
    )


def _chat_artifacts(tmp_path: Path, profile: str) -> dict[str, str]:
    """What the chat's access consists of, rendered for `profile`: the effective
    librechat.yaml (fragment of the profile plus the layer generated from the catalog), the
    mappers of the realm template's `librechat` client after the core added the audiences of
    the catalog's tool servers, and the allow list the map reads."""
    config_dir = _install(tmp_path, "keycloak,librechat,rag,work,knowledge-map", [])
    _env(config_dir, PAPAIA_SECURITY_PROFILE=profile)
    root = common.parse_env_file(config_dir / ".env")
    yaml_text = render_core.preview(config_dir, REPO, LIBRECHAT_CONFIG, None)["current"]
    realm = json.loads(
        (REPO / "src/infra/keycloak/realm-import/papaia-realm.json.template").read_text()
    )
    added = chat_servers.add_audience_mappers(realm, chat_servers.servers(config_dir, REPO))
    client = next(c for c in realm["clients"] if c["clientId"] == "librechat")
    return {
        "librechat.yaml": yaml_text,
        "librechat-mappers": json.dumps(client["protocolMappers"], sort_keys=True),
        "mappers-added": json.dumps(added),
        "allowlist": json.dumps(knowledge_map_access.allowlist(root), sort_keys=True),
    }


@pytest.mark.parametrize("profile", ["standard", "kritis"])
def test_the_chat_gets_byte_identical_configuration_with_and_without_the_entry(
    tmp_path, monkeypatch, profile
):
    with_entry = _chat_artifacts(tmp_path / "with", profile)
    _without_the_entry(monkeypatch)
    without_entry = _chat_artifacts(tmp_path / "without", profile)
    assert with_entry == without_entry
    # The one server of the map in the chat is the fragment's, at the entry's address, and
    # the template's own mapper carries the audience.
    config = yaml.safe_load(with_entry["librechat.yaml"])
    assert config["mcpServers"]["KnowledgeMap"]["url"] == "http://knowledge-map-mcp:8200/mcp"
    assert AUDIENCE not in config["mcpServers"]
    assert AUDIENCE not in json.loads(with_entry["mappers-added"])
    assert f"{AUDIENCE}-audience" in with_entry["librechat-mappers"]
    assert json.loads(with_entry["allowlist"])["audiences"][AUDIENCE] == {"librechat": ["read"]}


def test_the_chat_lists_the_map_among_the_servers_it_may_call_and_generates_nothing_for_it(
    tmp_path,
):
    config_dir = _install(tmp_path, "keycloak,librechat,knowledge-map", [])
    listed = {s.audience: s for s in chat_servers.servers(config_dir, REPO)}
    assert listed[AUDIENCE].url == "http://knowledge-map-mcp:8200/mcp"
    shipped = chat_servers.shipping_fragments(
        config_dir, REPO, render_core.PROFILE_FRAGMENTS
    )
    assert shipped["core:knowledge-map"] == {"http://knowledge-map-mcp:8200/mcp"}
    assert chat_servers.fragment(list(listed.values()), shipped) == {}


# ── what the entry changes around the chat ───────────────────────────────────


def _chat_config(config_dir: Path, extra_model_specs: bool = True) -> dict:
    """The merged chat configuration of a map-only installation: the profile's fragment, a
    gateway endpoint and one model spec per route class."""
    fragment = yaml.safe_load(CHAT_FRAGMENT.read_text(encoding="utf-8"))
    return {
        "endpoints": {"custom": [{"name": "Private-LLM", "baseURL": "http://litellm:4000/v1"}]},
        "mcpServers": fragment["mcpServers"],
        "modelSpecs": {"list": [
            {"name": name, "preset": {"endpoint": "Private-LLM", "model": name}}
            for name in ("internal-route", "secret-route")
        ]},
    }


def _preselected(tmp_path: Path) -> dict[str, list[str]]:
    config_dir = _install(tmp_path, "keycloak,librechat,knowledge-map", [])
    overlay = config_dir / chat_tools.OVERLAY
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_bytes(chat_tools.updated(config_dir, chat_tools.SERVERS_KEY, ["KnowledgeMap"]))
    merged = _chat_config(config_dir)
    routes = {"internal-route": "internal", "secret-route": "professional_secret"}
    chat_tools.apply_servers(merged, config_dir, REPO, lambda: routes)
    return {s["name"]: s.get("mcpServers", []) for s in merged["modelSpecs"]["list"]}


def test_a_chosen_default_server_knowledge_map_follows_the_class_the_catalog_gives_it(
    tmp_path, monkeypatch
):
    """The one change for the chat: the catalog now describes `KnowledgeMap` (class
    `internal`), where it counted as undescribed (`professional_secret`) before, as every
    other core server the catalog describes does. Only an operator's
    `chat.default_mcp_servers` is affected; the defaults (no server) are not."""
    with_entry = _preselected(tmp_path / "with")
    assert with_entry == {
        "internal-route": ["KnowledgeMap"], "secret-route": ["KnowledgeMap"],
    }
    _without_the_entry(monkeypatch)
    without_entry = _preselected(tmp_path / "without")
    assert without_entry == {"internal-route": [], "secret-route": ["KnowledgeMap"]}


def test_the_chat_server_is_described_by_the_catalog_with_the_entry(tmp_path):
    config_dir = _install(tmp_path, "keycloak,librechat,knowledge-map", [])
    doc = catalog.build(config_dir, REPO)
    (server,) = chat_tools._servers_of(_chat_config(config_dir), doc)
    assert (server.name, server.data_class, server.described) == (
        "KnowledgeMap", "internal", True
    )


def _render_map(base: Path, monkeypatch, *, entry: bool) -> tuple[dict, dict[str, bytes]]:
    with monkeypatch.context() as patch:
        if not entry:
            _without_the_entry(patch)
        config_dir = _install(base, "keycloak,librechat,knowledge-map", [])
        doc = catalog.build(config_dir, REPO)
        librechat = config_dir / knowledge_map.LIBRECHAT_CONFIG_REL_PATH
        librechat.parent.mkdir(parents=True, exist_ok=True)
        servers = _chat_config(config_dir)["mcpServers"]
        librechat.write_text(yaml.safe_dump({"mcpServers": servers}))
        patch.setattr(knowledge_map, "load_catalog", lambda *a: (doc, []))
        knowledge_map.render(
            config_dir, REPO, {"knowledge-map"}, [],
            now=datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc),
        )
        tree = config_dir / "knowledge-map"
        return doc, {
            str(p.relative_to(tree)): p.read_bytes()
            for p in sorted(tree.rglob("*")) if p.is_file()
        }


def test_the_rendered_map_is_the_same_with_and_without_the_entry(tmp_path, monkeypatch):
    """`KnowledgeMap` becomes an alias of the catalog id `knowledge-map` (by address). The
    map server skips the entry of its own audience, and the rendered manifests, the
    server's own chat entry included, are byte-identical either way."""
    doc, with_entry = _render_map(tmp_path / "with", monkeypatch, entry=True)
    aliases, _ = knowledge_map.catalog_aliases(
        doc, _chat_config(tmp_path)["mcpServers"], REPO, []
    )
    assert aliases["KnowledgeMap"] == ENTRY
    _, without_entry = _render_map(tmp_path / "without", monkeypatch, entry=False)
    assert with_entry == without_entry


def test_the_declaration_names_no_storage_because_the_schema_cannot_say_it_truthfully():
    """The routing telemetry has to be treated as personal data (need texts are not masked
    for names), and exposes.v1 asks for a per-person export wherever personal data is
    declared, which records kept per role profile cannot give. A `personal_data: false` would
    be wrong, so nothing is declared until the kit's contract can say it; the operator
    enters it in the record of processing (docs/knowledge-map.md)."""
    (entry,) = _section()
    assert "storage" not in entry and "volumes" not in entry and "export" not in entry
    compose = yaml.safe_load((SRC / "docker-compose.yml").read_text(encoding="utf-8"))
    assert "knowledge-map-telemetry" in compose["volumes"]
    env = compose["services"]["knowledge-map-mcp"]["environment"]
    assert env["KM_TELEMETRY_RETENTION_DAYS"] == "${KM_TELEMETRY_RETENTION_DAYS:-30}"
    text = (REPO / "docs" / "knowledge-map.md").read_text(encoding="utf-8")
    assert "**not names**" in text and "enters this processing by hand" in text

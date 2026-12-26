"""The azp allow list of the knowledge map (profile `knowledge-map`, papaia-knowledge-map 0.3.0).

The map server checks every token with the platform kit's check chain and releases only
the clients its allow list names. The core writes that list into
`security/knowledge-map/azp-allowlist.json`: the chat client `librechat` while the chat
runs, and the clients of the confirmed pairings with `mcp-knowledge-map` that the realm sync
assigned. Each list is read back with the kit's own reader, and the server's configuration
(one audience, `trust: platform`) is built from it as the server builds it.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
import yaml
from papaia_kit.authz import AzpAllowList, ServerConfig

from lib import catalog, knowledge_map_access, me_area
from lib import realm_sync as rs
from tests.test_realm_sync import _pairings, _plan, _studio, _tree, connected  # noqa: F401
from tests.test_realm_sync_policies import _data

REPO = Path(__file__).resolve().parents[2]
ISSUER = "https://auth.papaia.example/realms/papaia"
AUDIENCE = "mcp-knowledge-map"
CHAT_ON = "keycloak,librechat,knowledge-map"


def _root(profiles: str, **extra: str) -> dict[str, str]:
    return {"OIDC_ISSUER": ISSUER, "COMPOSE_PROFILES": profiles, **extra}


def _config(tmp_path: Path, profiles: str, **extra: str) -> Path:
    config_dir = tmp_path / "papaia-config"
    config_dir.mkdir(parents=True, exist_ok=True)
    values = _root(profiles, **extra)
    (config_dir / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    return config_dir


def _plan_with_map(modules, pairings) -> rs.Plan:
    """The plan of an installation whose profile `knowledge-map` is on: the audience
    `mcp-knowledge-map` is served by the profile's own entry (`exposes.yaml`), as
    `rs.core_profile_audiences` reads it, and not by a module."""
    doc = yaml.safe_load((REPO / "src/ai/knowledge-map/exposes.yaml").read_text())
    served = {
        entry["audience"]: frozenset(entry["identity"])
        for entry in doc["exposes"]
        if entry.get("audience") == AUDIENCE
    }
    return rs.build_plan(
        rs.load_register(), list(modules), list(pairings), profile_audiences=served
    )


def _server(doc: dict) -> ServerConfig:
    """The server's own configuration of the chain, built from the list as it builds it."""
    return ServerConfig(
        audience=AUDIENCE,
        issuer=ISSUER,
        trust="platform",
        writer=AUDIENCE,
        allowlist=AzpAllowList.from_dict(doc),
    )


def _path(config_dir: Path) -> Path:
    return knowledge_map_access.allowlist_path(config_dir)


def _rows(config_dir: Path) -> list[dict]:
    path = rs.audit_path(config_dir)
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


# ── what the list releases ───────────────────────────────────────────────────


def test_the_chat_client_is_released_for_reading_while_the_chat_runs():
    doc = knowledge_map_access.allowlist(_root(CHAT_ON))
    assert doc == {"version": 1, "audiences": {AUDIENCE: {"librechat": ["read"]}}}
    config = _server(doc)
    assert {e.value for e in config.allowlist.effects(AUDIENCE, "librechat")} == {"read"}


def test_without_the_chat_the_list_releases_nobody():
    doc = knowledge_map_access.allowlist(_root("keycloak,knowledge-map"))
    assert doc == {"version": 1, "audiences": {AUDIENCE: {}}}
    assert _server(doc).allowlist.clients(AUDIENCE) == {}


def test_an_assigned_pairing_is_released_with_its_effects():
    pairings = _pairings(("papaia-studio-gateway", AUDIENCE, ["r"], "confirmed"))
    plan = _plan_with_map([_studio()], pairings)
    assert rs.exchange_scope(AUDIENCE) in plan.clients["papaia-studio-gateway"].optional_scopes
    doc = knowledge_map_access.allowlist(_root(CHAT_ON), plan, pairings)
    assert doc["audiences"][AUDIENCE] == {
        "librechat": ["read"],
        "papaia-studio-gateway": ["read"],
    }
    _server(doc)


def test_a_pairing_is_released_only_once_the_realm_sync_assigns_it():
    waiting = _pairings(("papaia-studio-gateway", AUDIENCE, ["r"], "pending"))
    plan = _plan_with_map([_studio()], waiting)
    assert knowledge_map_access.released(_root(CHAT_ON), plan, waiting)[0] == {
        "librechat": ["read"]
    }
    # While the profile is off nothing serves the audience, so no pairing with it is
    # assigned and only the chat reaches it.
    confirmed = _pairings(("papaia-studio-gateway", AUDIENCE, ["r"], "confirmed"))
    plan = _plan([_studio()], confirmed)
    assert knowledge_map_access.released(_root(CHAT_ON), plan, confirmed)[0] == {
        "librechat": ["read"]
    }


def test_the_chain_holder_is_left_out_so_the_server_keeps_its_list(capsys):
    pairings = _pairings(("papaia-data", AUDIENCE, ["r"], "confirmed"))
    plan = _plan_with_map([_data()], pairings)
    assert rs.exchange_scope(AUDIENCE) in plan.clients["papaia-data"].optional_scopes
    clients, notes = knowledge_map_access.released(_root(CHAT_ON), plan, pairings)
    assert clients == {"librechat": ["read"]}
    assert notes and "papaia-data" in notes[0]
    # With it the kit refuses the server's configuration: every token would be refused.
    with pytest.raises(ValueError, match="upstream origin"):
        _server({"version": 1, "audiences": {AUDIENCE: {"papaia-data": ["read"]}}})


def test_the_list_is_not_the_one_of_prefs():
    """A list of its own: a fault in one server's list must not lock out the other, and
    each server mounts only its own folder."""
    assert knowledge_map_access.ALLOWLIST_DIR != me_area.ALLOWLIST_DIR
    assert not knowledge_map_access.ALLOWLIST_DIR.startswith(me_area.ALLOWLIST_DIR + "/")
    assert knowledge_map_access.ALLOWLIST_FILE == me_area.ALLOWLIST_FILE


# ── the render (setup, start) ────────────────────────────────────────────────


def test_the_render_prepares_the_mounted_folders_and_the_chat_list(tmp_path):
    config_dir = _config(tmp_path, CHAT_ON)
    assert knowledge_map_access.render(config_dir) is True
    path = _path(config_dir)
    assert json.loads(path.read_text()) == {
        "version": 1,
        "audiences": {AUDIENCE: {"librechat": ["read"]}},
    }
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o755
    # The catalog's folder is mounted too; Compose must not create it as root.
    platform = config_dir / catalog.CATALOG_DIR
    assert platform.is_dir() and stat.S_IMODE(platform.stat().st_mode) == 0o755
    rows = _rows(config_dir)
    assert [r["operation"] for r in rows] == ["knowledge_map.knowledge_map_azp_allowlist.write"]
    assert rows[0]["writer"] == "papaia-ctl/knowledge-map" and rows[0]["result"] == "allowed"
    assert knowledge_map_access.render(config_dir) is False
    assert len(_rows(config_dir)) == 1


def test_the_render_leaves_the_list_of_the_realm_sync_alone(tmp_path):
    config_dir = _config(tmp_path, CHAT_ON)
    knowledge_map_access.render(config_dir)
    path = _path(config_dir)
    written = {"version": 1, "audiences": {AUDIENCE: {
        "librechat": ["read"], "papaia-studio-gateway": ["read"]}}}
    path.write_text(json.dumps(written))
    assert knowledge_map_access.render(config_dir) is False
    assert json.loads(path.read_text()) == written


def test_with_an_external_identity_provider_the_render_keeps_the_list(tmp_path):
    config_dir = _config(tmp_path, "librechat,knowledge-map", AUTH_PROVIDER="external_oidc")
    path = _path(config_dir)
    path.parent.mkdir(parents=True, mode=0o755)
    path.write_text(json.dumps({"version": 1, "audiences": {AUDIENCE: {}}}))
    path.chmod(0o644)
    assert knowledge_map_access.render(config_dir) is True
    assert json.loads(path.read_text())["audiences"][AUDIENCE] == {"librechat": ["read"]}


def test_the_render_removes_the_list_with_the_profile(tmp_path):
    config_dir = _config(tmp_path, CHAT_ON)
    knowledge_map_access.render(config_dir)
    _config(tmp_path, "keycloak,librechat")
    assert knowledge_map_access.render(config_dir) is True
    assert not _path(config_dir).exists()
    assert _rows(config_dir)[-1]["operation"] == "knowledge_map.knowledge_map_azp_allowlist.delete"
    assert knowledge_map_access.render(config_dir) is False


def test_nothing_is_written_without_the_profile(tmp_path):
    config_dir = _config(tmp_path, "keycloak,librechat")
    assert knowledge_map_access.render(config_dir) is False
    assert not (config_dir / knowledge_map_access.ALLOWLIST_DIR).exists()
    assert not (config_dir / catalog.CATALOG_DIR).exists()
    assert not rs.audit_path(config_dir).exists()


def test_a_symbolic_link_in_place_of_the_folder_is_refused(tmp_path):
    config_dir = _config(tmp_path, CHAT_ON)
    (config_dir / "security").mkdir(mode=0o700)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (config_dir / knowledge_map_access.ALLOWLIST_DIR).symlink_to(elsewhere)
    with pytest.raises(rs.RealmSyncError, match="symbolic link"):
        knowledge_map_access.render(config_dir)
    assert list(elsewhere.iterdir()) == []


# ── the realm sync ───────────────────────────────────────────────────────────


def test_the_sync_writes_the_assigned_pairings_and_reports_a_deviation(tmp_path, capsys):
    config_dir = _config(tmp_path, CHAT_ON)
    knowledge_map_access.render(config_dir)
    path = _path(config_dir)
    before = path.stat().st_ino
    pairings = _pairings(("papaia-studio-gateway", AUDIENCE, ["r"], "confirmed"))
    plan = _plan_with_map([_studio()], pairings)
    root = _root(CHAT_ON)

    changes = knowledge_map_access.sync_allowlist(
        plan, pairings, config_dir, root=root, apply=False
    )
    assert [c.operation for c in changes] == ["knowledge_map_azp_allowlist.write"]
    assert "fail: file security/knowledge-map/azp-allowlist.json" in capsys.readouterr().out
    assert "papaia-studio-gateway" not in path.read_text()

    changes = knowledge_map_access.sync_allowlist(
        plan, pairings, config_dir, root=root, apply=True
    )
    assert [c.operation for c in changes] == ["knowledge_map_azp_allowlist.write"]
    doc = json.loads(path.read_text())
    assert doc["audiences"][AUDIENCE] == {
        "librechat": ["read"], "papaia-studio-gateway": ["read"]
    }
    _server(doc)
    assert path.stat().st_ino != before  # replaced by rename
    assert sorted(p.name for p in path.parent.iterdir()) == ["azp-allowlist.json"]
    assert knowledge_map_access.sync_allowlist(
        plan, pairings, config_dir, root=root, apply=True
    ) == []


def test_the_sync_removes_the_list_with_the_profile(tmp_path):
    config_dir = _config(tmp_path, CHAT_ON)
    knowledge_map_access.render(config_dir)
    plan = _plan([_studio()], [])
    changes = knowledge_map_access.sync_allowlist(
        plan, [], config_dir, root=_root("keycloak,librechat"), apply=True
    )
    assert [c.operation for c in changes] == ["knowledge_map_azp_allowlist.delete"]
    assert not _path(config_dir).exists()
    assert knowledge_map_access.sync_allowlist(
        plan, [], config_dir, root=_root("keycloak,librechat"), apply=True
    ) == []


def test_the_realm_sync_command_keeps_the_list(tmp_path, connected, monkeypatch):  # noqa: F811
    config_dir, repo_root = tmp_path / "config", tmp_path / "repo"
    config_dir.mkdir()
    repo_root.mkdir()
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump({"addons": []}))
    tree = _tree()
    tree[""]["COMPOSE_PROFILES"] = CHAT_ON
    assert rs.sync(tree, config_dir, repo_root) == 0
    assert json.loads(_path(config_dir).read_text())["audiences"][AUDIENCE] == {
        "librechat": ["read"]
    }
    assert rs.sync(tree, config_dir, repo_root, check=True) == 0
    rows = [r for r in _rows(config_dir) if "knowledge_map" in r["operation"]]
    assert [r["operation"] for r in rows] == ["realm_sync.knowledge_map_azp_allowlist.write"]

    tree[""]["COMPOSE_PROFILES"] = "keycloak,librechat"
    assert rs.sync(tree, config_dir, repo_root, check=True) == 1
    assert rs.sync(tree, config_dir, repo_root) == 0
    assert not _path(config_dir).exists()

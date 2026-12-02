"""The azp allow lists of the add-ons' servers (lib/addon_azp.py).

A module server checks every token with the platform kit's check chain and releases only
the clients its allow list names for its own audience. The core writes one list per
audience an active add-on declares, at `security/addon-azp/<audience>/azp-allowlist.json`:
the clients of the confirmed pairings with that audience that the realm sync assigned.
Each list is read back with the kit's own reader, and a server's configuration is built
from it as the server builds it.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
import yaml
from papaia_kit.authz import AzpAllowList, ServerConfig

from lib import addon_azp, knowledge_map_access, me_area
from lib import realm_sync as rs
from tests.test_realm_sync import (  # noqa: F401
    TWO_PERSONS,
    _pairings,
    _paperless,
    _plan,
    _studio,
    _tree,
    connected,
)
from tests.test_realm_sync_policies import _data

ISSUER = "https://auth.papaia.example/realms/papaia"
DATA = "papaia-data"
# Data's two entries name the same audience: one list.
DATA_MANIFEST = {
    "name": DATA,
    "exposes": [
        {"id": "data.console", "kind": "ui", "identity": ["person"]},
        {"id": "data.metrics", "kind": "rest", "audience": DATA, "identity": ["person"]},
        {"id": "data.me", "kind": "me", "audience": DATA, "identity": ["person"]},
    ],
}
PAPERLESS_MANIFEST = {
    "name": "paperless",
    "exposes": [{"id": "paperless.mcp", "kind": "mcp", "audience": "mcp-paperless"}],
}


def _server(doc: dict, audience: str = DATA, **extra) -> ServerConfig:
    """The server's own configuration of the chain, built from the list as it builds it."""
    return ServerConfig(
        audience=audience,
        issuer=ISSUER,
        trust="addon",
        writer=audience,
        allowlist=AzpAllowList.from_dict(doc),
        **extra,
    )


def _install(tmp_path: Path, *manifests: dict, active: bool = True) -> tuple[Path, Path]:
    """A configuration directory with the add-ons of `manifests` installed."""
    config_dir, repo_root = tmp_path / "papaia-config", tmp_path / "repo"
    config_dir.mkdir(exist_ok=True)
    repo_root.mkdir(exist_ok=True)
    (config_dir / ".env").write_text("AUTH_PROVIDER=internal_keycloak\n")
    entries = []
    for manifest in manifests:
        folder = tmp_path / "addons-src" / manifest["name"]
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))
        entries.append({"name": manifest["name"], "path": str(folder), "active": active})
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump({"addons": entries}))
    return config_dir, repo_root


def _rows(config_dir: Path) -> list[dict]:
    path = rs.audit_path(config_dir)
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _gateway_pairing(state: str = "confirmed"):
    return _pairings(("papaia-studio-gateway", DATA, ["r", "w", "d"], state, TWO_PERSONS))


# ── what a list releases ─────────────────────────────────────────────────────


def test_an_assigned_pairing_is_released_with_its_effects():
    pairings = _gateway_pairing()
    plan = _plan([_studio(), _data()], pairings)
    assert rs.exchange_scope(DATA) in plan.clients["papaia-studio-gateway"].optional_scopes
    clients = addon_azp.released(plan, pairings, DATA)
    assert clients == {"papaia-studio-gateway": ["read", "write", "delete"]}
    doc = addon_azp.allowlist(DATA, clients)
    assert doc == {"version": 1, "audiences": {DATA: clients}}
    config = _server(doc)
    assert {e.value for e in config.allowlist.effects(DATA, "papaia-studio-gateway")} == {
        "read", "write", "delete"
    }


def test_a_pairing_waiting_for_approval_is_not_released():
    pairings = _pairings(("papaia-studio-gateway", DATA, ["r", "w"], "pending"))
    plan = _plan([_studio(), _data()], pairings)
    assert addon_azp.released(plan, pairings, DATA) == {}


def test_a_pairing_whose_client_is_not_installed_is_not_released():
    pairings = _gateway_pairing()
    plan = _plan([_data()], pairings)
    assert addon_azp.released(plan, pairings, DATA) == {}


def test_a_list_names_only_its_own_audience():
    pairings = _pairings(
        ("papaia-studio-gateway", DATA, ["r"], "confirmed"),
        ("papaia-studio-gateway", "mcp-paperless", ["r"], "confirmed"),
    )
    plan = _plan([_studio(), _data(), _paperless()], pairings)
    assert addon_azp.released(plan, pairings, "mcp-paperless") == {
        "papaia-studio-gateway": ["read"]
    }
    doc = addon_azp.allowlist("mcp-paperless", addon_azp.released(plan, pairings, "mcp-paperless"))
    assert list(doc["audiences"]) == ["mcp-paperless"]


def test_the_chain_holder_is_released_and_the_server_needs_its_origin():
    pairings = _pairings(("papaia-data", "mcp-paperless", ["r"], "confirmed"))
    plan = _plan([_data(), _paperless()], pairings)
    clients = addon_azp.released(plan, pairings, "mcp-paperless")
    assert clients == {"papaia-data": ["read"]}
    doc = addon_azp.allowlist("mcp-paperless", clients)
    # The kit refuses the list without the chain holder's origin from the catalog ...
    with pytest.raises(ValueError, match="upstream origin"):
        _server(doc, "mcp-paperless")
    # ... and accepts it with one.
    _server(doc, "mcp-paperless", upstream_origins={"papaia-data": ["papaia-studio-gateway"]})


def test_an_empty_list_releases_nobody():
    doc = addon_azp.allowlist(DATA)
    assert doc == {"version": 1, "audiences": {DATA: {}}}
    assert _server(doc).allowlist.clients(DATA) == {}


def test_the_lists_lie_apart_from_the_core_s_own():
    """A folder of its own for each audience: a fault in one list must not lock out
    another server, and no server mounts the lists of prefs or of the knowledge map."""
    for other in (me_area.ALLOWLIST_DIR, knowledge_map_access.ALLOWLIST_DIR):
        assert addon_azp.ALLOWLIST_ROOT != other
        assert not addon_azp.ALLOWLIST_ROOT.startswith(other + "/")
        assert not other.startswith(addon_azp.ALLOWLIST_ROOT + "/")
    assert addon_azp.ref(DATA) == "security/addon-azp/papaia-data/azp-allowlist.json"
    assert addon_azp.ALLOWLIST_FILE == me_area.ALLOWLIST_FILE


# ── the audiences of the active add-ons ──────────────────────────────────────


def test_the_audiences_are_those_of_the_active_add_ons(tmp_path):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST, PAPERLESS_MANIFEST)
    assert addon_azp.audiences(config_dir, repo_root) == {
        "mcp-paperless": "paperless",
        DATA: DATA,
    }
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST, active=False)
    assert addon_azp.audiences(config_dir, repo_root) == {}


@pytest.mark.parametrize("audience", ["../escape", "Upper", "a/b", "", 7, "x" * 65])
def test_an_audience_that_cannot_name_a_folder_is_left_out(tmp_path, audience):
    manifest = {"name": "odd", "exposes": [{"id": "odd.api", "kind": "rest", "audience": audience}]}
    config_dir, repo_root = _install(tmp_path, manifest)
    assert addon_azp.audiences(config_dir, repo_root) == {}


# ── the render (setup, start, addon install, addon start) ────────────────────


def test_the_render_prepares_the_folder_and_an_empty_list(tmp_path):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST)
    assert addon_azp.render(config_dir, repo_root) is True
    path = addon_azp.allowlist_path(config_dir, DATA)
    assert json.loads(path.read_text()) == {"version": 1, "audiences": {DATA: {}}}
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o755
    assert sorted(p.name for p in path.parent.iterdir()) == ["azp-allowlist.json"]
    rows = _rows(config_dir)
    assert [r["operation"] for r in rows] == ["addon_azp.addon_azp_allowlist.write"]
    assert rows[0]["writer"] == "papaia-ctl/addon-azp" and rows[0]["result"] == "allowed"
    assert addon_azp.render(config_dir, repo_root) is False
    assert len(_rows(config_dir)) == 1


def test_the_render_leaves_the_list_of_the_realm_sync_alone(tmp_path):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST)
    addon_azp.render(config_dir, repo_root)
    path = addon_azp.allowlist_path(config_dir, DATA)
    written = {"version": 1, "audiences": {DATA: {"papaia-studio-gateway": ["read"]}}}
    path.write_text(json.dumps(written))
    assert addon_azp.render(config_dir, repo_root) is False
    assert json.loads(path.read_text()) == written


def test_the_render_removes_the_list_of_an_add_on_switched_off(tmp_path):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST)
    addon_azp.render(config_dir, repo_root)
    _install(tmp_path, DATA_MANIFEST, active=False)
    assert addon_azp.render(config_dir, repo_root) is True
    assert not (config_dir / addon_azp.ALLOWLIST_ROOT / DATA).exists()
    assert _rows(config_dir)[-1]["operation"] == "addon_azp.addon_azp_allowlist.delete"
    assert addon_azp.render(config_dir, repo_root) is False


def test_a_folder_holding_something_else_stays_when_its_list_goes(tmp_path):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST)
    addon_azp.render(config_dir, repo_root)
    folder = config_dir / addon_azp.ALLOWLIST_ROOT / DATA
    (folder / "note.txt").write_text("kept\n")
    _install(tmp_path, DATA_MANIFEST, active=False)
    assert addon_azp.render(config_dir, repo_root) is True
    assert sorted(p.name for p in folder.iterdir()) == ["note.txt"]


def test_nothing_is_written_without_an_add_on_audience(tmp_path):
    config_dir, repo_root = _install(tmp_path)
    assert addon_azp.render(config_dir, repo_root) is False
    assert not (config_dir / addon_azp.ALLOWLIST_ROOT).exists()
    assert not rs.audit_path(config_dir).exists()


def test_a_symbolic_link_in_place_of_a_folder_is_refused(tmp_path):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST)
    root = config_dir / addon_azp.ALLOWLIST_ROOT
    root.mkdir(parents=True, mode=0o755)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (root / DATA).symlink_to(elsewhere)
    with pytest.raises(rs.RealmSyncError, match="symbolic link"):
        addon_azp.render(config_dir, repo_root)
    assert list(elsewhere.iterdir()) == []


# ── the realm sync ───────────────────────────────────────────────────────────


def test_the_sync_writes_the_assigned_pairings_and_reports_a_deviation(tmp_path, capsys):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST)
    addon_azp.render(config_dir, repo_root)
    path = addon_azp.allowlist_path(config_dir, DATA)
    before = path.stat().st_ino
    pairings = _gateway_pairing()
    plan = _plan([_studio(), _data()], pairings)

    changes = addon_azp.sync_allowlists(plan, pairings, config_dir, repo_root, apply=False)
    assert [c.operation for c in changes] == ["addon_azp_allowlist.write"]
    assert "fail: file security/addon-azp/papaia-data/azp-allowlist.json" in (
        capsys.readouterr().out
    )
    assert "papaia-studio-gateway" not in path.read_text()

    changes = addon_azp.sync_allowlists(plan, pairings, config_dir, repo_root, apply=True)
    assert [c.operation for c in changes] == ["addon_azp_allowlist.write"]
    doc = json.loads(path.read_text())
    assert doc["audiences"][DATA] == {"papaia-studio-gateway": ["read", "write", "delete"]}
    _server(doc)
    assert path.stat().st_ino != before  # replaced by rename
    assert sorted(p.name for p in path.parent.iterdir()) == ["azp-allowlist.json"]
    assert addon_azp.sync_allowlists(plan, pairings, config_dir, repo_root, apply=True) == []


def test_the_sync_withdraws_a_revoked_pairing(tmp_path):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST)
    pairings = _gateway_pairing()
    plan = _plan([_studio(), _data()], pairings)
    addon_azp.sync_allowlists(plan, pairings, config_dir, repo_root, apply=True)
    plan = _plan([_studio(), _data()], [])
    changes = addon_azp.sync_allowlists(plan, [], config_dir, repo_root, apply=True)
    assert [c.operation for c in changes] == ["addon_azp_allowlist.write"]
    path = addon_azp.allowlist_path(config_dir, DATA)
    assert json.loads(path.read_text())["audiences"][DATA] == {}


def test_the_sync_removes_the_list_of_an_add_on_switched_off(tmp_path):
    config_dir, repo_root = _install(tmp_path, DATA_MANIFEST)
    addon_azp.render(config_dir, repo_root)
    _install(tmp_path, DATA_MANIFEST, active=False)
    plan = _plan([_studio()], [])
    changes = addon_azp.sync_allowlists(plan, [], config_dir, repo_root, apply=False)
    assert [c.operation for c in changes] == ["addon_azp_allowlist.delete"]
    assert addon_azp.allowlist_path(config_dir, DATA).exists()
    changes = addon_azp.sync_allowlists(plan, [], config_dir, repo_root, apply=True)
    assert [c.operation for c in changes] == ["addon_azp_allowlist.delete"]
    assert not (config_dir / addon_azp.ALLOWLIST_ROOT / DATA).exists()
    assert addon_azp.sync_allowlists(plan, [], config_dir, repo_root, apply=True) == []


def test_the_realm_sync_command_keeps_the_lists(tmp_path, connected, monkeypatch):  # noqa: F811
    config_dir, repo_root = _install(tmp_path, PAPERLESS_MANIFEST)
    tree = _tree()
    assert rs.sync(tree, config_dir, repo_root) == 0
    path = addon_azp.allowlist_path(config_dir, "mcp-paperless")
    assert json.loads(path.read_text()) == {"version": 1, "audiences": {"mcp-paperless": {}}}
    assert rs.sync(tree, config_dir, repo_root, check=True) == 0
    rows = [r for r in _rows(config_dir) if "addon_azp" in r["operation"]]
    assert [r["operation"] for r in rows] == ["realm_sync.addon_azp_allowlist.write"]

    _install(tmp_path, PAPERLESS_MANIFEST, active=False)
    assert rs.sync(tree, config_dir, repo_root, check=True) == 1
    assert rs.sync(tree, config_dir, repo_root) == 0
    assert not path.exists()

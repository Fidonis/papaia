"""The approved callers of a catalog entry (`azp`, Fidonis/papaia#880) and the client
effects of the search server of the profile `rag`.

`catalog render` names, for every entry with an `audience`, the clients of the pairings
with that audience that the realm sync counts and assigns: confirmed (a self-approved write
pairing only while approvals.four_eyes is off) and both sides installed. Never from a
manifest. `pairing approve`, `pairing revoke` and the realm sync render the catalog again.
The search server reads the same pairings as its client effects, from the list
`security/addon-azp/mcp-qdrant/azp-allowlist.json` (Fidonis/qdrant-mcp-rbac#127).
"""

from __future__ import annotations

import argparse
import copy
import json
import logging
import os
from pathlib import Path

import pytest
import yaml

from lib import addon_azp, catalog, exposes, pairing_approval, schema_check
from lib import realm_sync as rs
from tests.test_catalog import (
    GOLDEN,
    NOW,
    REPO,
    _flow_in_the_suite,
    _install,
    _schema,
    _services,
)

TWO_PERSONS = {"requested_by": "host:anna", "confirmed_by": "host:bert"}
ONE_PERSON = {"requested_by": "host:anna", "confirmed_by": "host:anna"}
FLOW = ("addon-console", "papaia-flow", "running")
ENTRY = "qdrant.collections"


def _write_pairings(config_dir: Path, *rows) -> None:
    path = rs.pairings_path(config_dir)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.parent.chmod(0o700)
    doc = {
        "format": "papaia.pairings/1",
        "pairings": [
            {"client": c, "audience": a, "effects": e, "state": s, **(x[0] if x else {})}
            for c, a, e, s, *x in rows
        ],
    }
    path.write_text(yaml.safe_dump(doc))
    path.chmod(0o600)


def _four_eyes(config_dir: Path, value: str) -> None:
    path = config_dir / catalog.APPROVALS_OVERLAY
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'four_eyes: "{value}"\n')


def _entry(config_dir: Path, entry_id: str = ENTRY) -> dict:
    return next(e for e in _services(config_dir)["services"] if e["id"] == entry_id)


def _render(config_dir: Path) -> dict:
    catalog.render(config_dir, REPO, now=NOW)
    doc = _services(config_dir)
    schema_check.validate(doc, _schema("platform-services.v1.schema.json"))
    for entry in doc["services"]:
        assert entry["content_hash"] == catalog.content_hash(entry)
    return doc


# ── what azp names ───────────────────────────────────────────────────────────


def test_a_confirmed_assigned_pairing_names_its_client(tmp_path, monkeypatch):
    _flow_in_the_suite(monkeypatch)
    config_dir = _install(tmp_path, "rag,work", [FLOW])
    _write_pairings(
        config_dir,
        ("flow-engine", "mcp-qdrant", ["r"], "confirmed"),
        ("papaia-work", "mcp-qdrant", ["r", "w", "d", "x"], "confirmed", TWO_PERSONS),
    )
    _render(config_dir)
    entry = _entry(config_dir)
    assert entry["azp"] == ["flow-engine", "papaia-work"]
    # Beside `audience`, and covered by the hash.
    keys = list(entry)
    assert keys[keys.index("audience") + 1] == "azp"


def test_the_golden_catalog_with_pairings(tmp_path, monkeypatch):
    """`PAPAIA_UPDATE_GOLDEN=1` records the snapshot again."""
    _flow_in_the_suite(monkeypatch)
    config_dir = _install(tmp_path, "rag,work", [FLOW])
    _write_pairings(
        config_dir,
        ("flow-engine", "mcp-qdrant", ["r"], "confirmed"),
        ("papaia-work", "mcp-qdrant", ["r", "w", "d", "x"], "confirmed", TWO_PERSONS),
        ("papaia-work", "flow", ["r"], "pending", {"requested_by": "host:anna"}),
    )
    rendered = _render(config_dir)
    golden = GOLDEN / "core-rag-paired.services.json"
    if os.environ.get("PAPAIA_UPDATE_GOLDEN") == "1":
        golden.write_text(json.dumps(rendered, indent=2, ensure_ascii=False) + "\n")
    assert rendered == json.loads(golden.read_text())


def test_an_audience_without_a_pairing_has_no_azp(tmp_path, monkeypatch):
    _flow_in_the_suite(monkeypatch)
    config_dir = _install(tmp_path, "rag", [FLOW])
    _render(config_dir)
    assert "azp" not in _entry(config_dir)
    assert all("azp" not in e for e in _services(config_dir)["services"])


def test_a_pending_pairing_and_an_uninstalled_client_are_not_named(tmp_path):
    config_dir = _install(tmp_path, "rag", [])
    _write_pairings(
        config_dir,
        ("flow-engine", "mcp-qdrant", ["r"], "confirmed"),  # Flow is not installed
        ("papaia-work", "mcp-qdrant", ["r"], "pending", {"requested_by": "host:anna"}),
    )
    _render(config_dir)
    assert "azp" not in _entry(config_dir)


def test_a_self_approved_write_pairing_counts_only_while_four_eyes_is_off(tmp_path):
    config_dir = _install(tmp_path, "rag,work", [])
    _write_pairings(
        config_dir,
        ("papaia-work", "mcp-qdrant", ["r", "w", "d"], "confirmed", ONE_PERSON),
    )
    _render(config_dir)
    assert _entry(config_dir)["azp"] == ["papaia-work"]
    _four_eyes(config_dir, "on")
    _render(config_dir)
    assert "azp" not in _entry(config_dir)


def test_no_manifest_can_set_azp():
    doc = yaml.safe_load((REPO / "src/ai/rag/exposes.yaml").read_text(encoding="utf-8"))
    section = copy.deepcopy(doc["exposes"])
    section[0]["azp"] = ["flow-engine"]
    with pytest.raises(exposes.ExposesError):
        exposes.check(section, "core:rag")


def test_a_pairings_file_the_realm_sync_refuses_renders_no_azp(tmp_path, caplog):
    config_dir = _install(tmp_path, "rag,work", [])
    _write_pairings(
        config_dir,
        ("papaia-work", "mcp-qdrant", ["r", "w", "d"], "confirmed", TWO_PERSONS),
    )
    rs.pairings_path(config_dir).chmod(0o666)
    with caplog.at_level(logging.WARNING, logger=catalog.logger.name):
        _render(config_dir)
    assert "azp" not in _entry(config_dir)
    assert "approved callers (azp) not rendered" in caplog.text


def test_the_list_is_cut_at_the_schema_limit(tmp_path, monkeypatch, caplog):
    config_dir = _install(tmp_path, "rag", [])
    many = [f"client-{n:03d}" for n in range(120)]
    monkeypatch.setattr(catalog, "approved_callers", lambda *a, **k: {"mcp-qdrant": many})
    with caplog.at_level(logging.WARNING, logger=catalog.logger.name):
        _render(config_dir)
    assert _entry(config_dir)["azp"] == many[: catalog.AZP_MAX]
    assert "120 approved callers" in caplog.text


# ── the catalog follows the pairings ─────────────────────────────────────────


def _args(config_dir: Path, client: str, audience: str, effects: str | None = None):
    return argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(REPO), client=client, audience=audience,
        effects=effects, roles=None,
    )


def test_approve_and_revoke_render_the_catalog_again(tmp_path, monkeypatch):
    _flow_in_the_suite(monkeypatch)
    config_dir = _install(tmp_path, "rag", [FLOW])
    _write_pairings(config_dir)
    _render(config_dir)
    assert "azp" not in _entry(config_dir)
    monkeypatch.setattr(pairing_approval, "acting_person", lambda: "host:anna")

    assert pairing_approval.cmd_approve(_args(config_dir, "flow-engine", "mcp-qdrant", "r")) == 0
    assert _entry(config_dir)["azp"] == ["flow-engine"]

    assert pairing_approval.cmd_revoke(_args(config_dir, "flow-engine", "mcp-qdrant")) == 0
    assert "azp" not in _entry(config_dir)


def test_as_root_the_catalog_waits_for_the_next_start(tmp_path, monkeypatch, capsys):
    called = []
    monkeypatch.setattr(pairing_approval.os, "geteuid", lambda: 0)
    monkeypatch.setattr(rs, "refresh_catalog", lambda *a: called.append(a) or True)
    pairing_approval.refresh_catalog(tmp_path, REPO)
    assert called == []
    assert "next 'papaia-ctl start'" in capsys.readouterr().out


def test_a_catalog_that_cannot_be_rendered_is_a_warning_after_the_sync(
    tmp_path, monkeypatch, capsys
):
    def refuse(*_args, **_kwargs):
        raise catalog.CatalogError("broken declaration")

    monkeypatch.setattr(catalog, "render", refuse)
    assert rs.refresh_catalog(tmp_path, REPO) is False
    assert "platform catalog not rendered again: broken declaration" in capsys.readouterr().err


# ── the client effects of the search server ──────────────────────────────────


def test_the_search_server_reads_the_list_of_mcp_qdrant(tmp_path):
    config_dir = _install(tmp_path, "rag", [])
    assert addon_azp.audiences(config_dir, REPO) == {
        "mcp-qdrant": "papaia-rag", "mcp-qdrant-ingest": "papaia-rag",
    }
    assert addon_azp.render(config_dir, REPO) is True
    path = addon_azp.allowlist_path(config_dir, "mcp-qdrant")
    assert json.loads(path.read_text()) == {"version": 1, "audiences": {"mcp-qdrant": {}}}
    config_dir = _install(tmp_path / "off", "litellm", [])
    assert "mcp-qdrant" not in addon_azp.audiences(config_dir, REPO)


def test_the_client_effects_are_those_of_the_pairings(tmp_path):
    config_dir = _install(tmp_path, "rag,work", [])
    _write_pairings(
        config_dir,
        ("papaia-work", "mcp-qdrant", ["r", "w", "d", "x"], "confirmed", TWO_PERSONS),
    )
    tree = {"": {"COMPOSE_PROFILES": "rag,work"}}
    plan, pairings = rs.installation_plan(tree, config_dir, REPO)
    addon_azp.sync_allowlists(plan, pairings, config_dir, REPO, apply=True)
    doc = json.loads(addon_azp.allowlist_path(config_dir, "mcp-qdrant").read_text())
    # The format of Fidonis/qdrant-mcp-rbac#127: only the server's own audience.
    assert doc == {
        "version": 1,
        "audiences": {"mcp-qdrant": {"papaia-work": ["read", "write", "delete", "check"]}},
    }


def test_the_search_server_mounts_the_folder_and_names_the_chat():
    compose = yaml.safe_load((REPO / "src/ai/rag/docker-compose.yml").read_text())
    server = compose["services"]["qdrant-mcp"]
    env = server["environment"]
    assert env["RBAC_CLIENT_EFFECTS_FILE"] == (
        "/run/papaia/client-effects/" + addon_azp.ALLOWLIST_FILE
    )
    assert env["RBAC_CLIENT_EFFECTS"] == "librechat=rwdm"
    assert "RBAC_CLIENT_EFFECTS_STRICT" not in env
    mount = (
        "${PAPAIA_CONFIG_DIR}/" + addon_azp.ALLOWLIST_ROOT
        + "/mcp-qdrant:/run/papaia/client-effects:ro"
    )
    assert mount in server["volumes"]  # the folder, never the file


def test_with_an_external_provider_the_lists_and_azp_follow_the_pairings(tmp_path):
    config_dir = _install(tmp_path, "rag,work", [])
    root = config_dir / ".env"
    root.write_text(root.read_text() + "AUTH_PROVIDER=external_oidc\n")
    _write_pairings(
        config_dir,
        ("papaia-work", "mcp-qdrant", ["r", "w", "d"], "confirmed", TWO_PERSONS),
    )
    tree = {"": {"AUTH_PROVIDER": "external_oidc", "COMPOSE_PROFILES": "rag,work"}}
    assert rs.sync(tree, config_dir, REPO) == 0
    doc = json.loads(addon_azp.allowlist_path(config_dir, "mcp-qdrant").read_text())
    assert doc["audiences"]["mcp-qdrant"] == {"papaia-work": ["read", "write", "delete"]}
    assert _entry(config_dir)["azp"] == ["papaia-work"]
    assert rs.sync(tree, config_dir, REPO, check=True) == 0

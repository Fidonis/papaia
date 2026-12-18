"""The install checklist for the managed Keycloak clients of an add-on that runs on another
node than the bundled Keycloak. `keycloak-role-sync` runs on Keycloak's node with that node's
bundle, so nothing creates those clients: they are the manual import, and the checklist
says so instead of claiming `papaia-ctl start` creates them. A single host and an add-on on
Keycloak's node keep the text they had (test_reporting.py)."""

from __future__ import annotations

import pytest
import yaml

from lib import reporting


def _wiki(tmp_path, *, node: str | None):
    """The add-on `wiki` with a managed client and a manual one, registered on `node` of an
    installation whose bundled Keycloak runs on `hub` (`node` None: a single host); its
    `.env` as an add-on for an older core ships it."""
    addon_path = tmp_path / "addon"
    addon_path.mkdir()
    config_dir = tmp_path / "config"
    (config_dir / "addons" / "wiki").mkdir(parents=True)
    (config_dir / "addons" / "wiki" / ".env").write_text(
        "KC_WIKI_SECRET=REPLACE_WITH_WIKI_SECRET\nKC_OTHER_SECRET=REPLACE_WITH_OTHER\n",
        encoding="utf-8",
    )
    deployed: dict = {"core": {"profiles": ["keycloak"]}, "addons": [{"name": "wiki"}]}
    if node is not None:
        deployed["addons"][0]["node"] = node
        deployed["topology"] = {
            "mode": "distributed",
            "controller": "hub",
            "nodes": {
                "hub": {"address": "10.0.0.1", "executor": "local"},
                "edge": {"address": "10.0.0.2"},
            },
            "placement": {"keycloak": "hub"},
        }
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed), encoding="utf-8")
    manifest = {
        "integration": {
            "keycloak": {
                "clients": ["kc/wiki.json", "kc/other.json"],
                "client_secrets": {"kc/wiki.json": {"secret_env": "KC_WIKI_SECRET"}},
            }
        }
    }
    return addon_path, config_dir, manifest


@pytest.mark.parametrize("node", [None, "hub"])
def test_the_managed_client_is_created_on_a_single_host_and_on_keycloaks_node(
    tmp_path, capsys, node
):
    addon_path, config_dir, manifest = _wiki(tmp_path, node=node)

    reporting.print_keycloak_checklist("wiki", manifest, addon_path, config_dir)

    out = capsys.readouterr().out
    created, manual = out.split("Import these OIDC clients")
    assert "created by 'papaia-ctl start'" in created and "wiki.json" in created
    assert "wiki.json" not in manual
    assert "KC_WIKI_SECRET" not in manual and "KC_OTHER_SECRET" in manual
    assert "runs on node" not in out


def test_the_managed_client_of_an_addon_on_another_node_is_a_manual_import(tmp_path, capsys):
    addon_path, config_dir, manifest = _wiki(tmp_path, node="edge")

    reporting.print_keycloak_checklist("wiki", manifest, addon_path, config_dir)

    out = capsys.readouterr().out
    # Nothing creates it: no "created by" claim, and its file is a step of the import.
    assert "created by" not in out
    _, steps = out.split("manual steps required")
    imports, secrets = steps.split("After importing, enter the client secrets in:")
    assert "wiki.json" in imports and "other.json" in imports
    assert "Add-on 'wiki' runs on node 'edge', Keycloak on node 'hub'." in imports
    assert "creates the clients of add-ons on Keycloak's node only" in imports
    # The secret to enter is named by its key and where to read it, never by a value.
    assert "KC_WIKI_SECRET" in secrets and "KC_OTHER_SECRET" in secrets
    assert "the secret of the client you imported" in secrets
    assert "REPLACE_WITH" not in out


def test_the_secret_to_enter_is_listed_also_when_the_env_holds_a_generated_one(
    tmp_path, capsys
):
    addon_path, config_dir, manifest = _wiki(tmp_path, node="edge")
    bundle_env = config_dir / "addons" / "wiki" / ".env"
    held = "x" * 32  # what a start generated: no placeholder any more
    bundle_env.write_text(f"KC_WIKI_SECRET={held}\n", encoding="utf-8")

    reporting.print_keycloak_checklist("wiki", manifest, addon_path, config_dir)

    out = capsys.readouterr().out
    secrets = out.split("After importing, enter the client secrets in:")[1]
    assert "KC_WIKI_SECRET" in secrets
    assert "the secret of the client you imported" in secrets
    assert held not in out


def test_an_addon_on_another_node_without_a_managed_client_has_the_checklist_it_had(
    tmp_path, capsys
):
    addon_path, config_dir, manifest = _wiki(tmp_path, node="edge")
    del manifest["integration"]["keycloak"]["client_secrets"]

    reporting.print_keycloak_checklist("wiki", manifest, addon_path, config_dir)

    out = capsys.readouterr().out
    assert "runs on node" not in out and "created by" not in out
    assert "wiki.json" in out and "other.json" in out

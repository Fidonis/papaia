"""An add-on serves only audiences of its own (naming register owner).

The catalog render and `addon install|start` refuse an add-on entry whose audience the
naming register gives the core or another module, and no core service joins an add-on's
network for a pairing with such an audience (lib/addon_azp.py, lib/gen_override.py).
"""

from __future__ import annotations

import json

import pytest
import yaml

from lib import addon_azp, catalog, cli_addon
from lib import realm_sync as rs
from tests.test_addon_install_checks import _err, _manifest_copy
from tests.test_catalog import FIXTURES, NOW, REPO, _install, _install_args, _unchanged_after

REGISTER = rs.load_register()
SUITE = frozenset({"papaia-flow", "papaia-studio", "paperless", "qdrant", "papaia-me"})


@pytest.mark.parametrize(
    ("addon", "audience", "refused"),
    [
        ("probe", "papaia-prefs", "belongs to the core (papaia-me)"),
        ("probe", "papaia-audit", "belongs to the core (papaia)"),
        ("probe", "papaia-people", "belongs to the core (papaia)"),
        ("probe", "papaia-chat-relay", "belongs to the core (papaia)"),
        ("probe", "papaia-work-me", "belongs to the core (papaia-work)"),
        ("probe", "papaia-connect", "belongs to the core (papaia-connect)"),
        ("probe", "flow", "belongs to papaia-flow"),
        ("papaia-flow", "flow", None),
        # A component repository owns it, no module: the Paperless add-ons declare it.
        ("paperless", "mcp-paperless", None),
        ("paperless-connect", "mcp-paperless", None),
        ("probe", "mcp-probe", None),  # not registered: left to the other checks
    ],
)
def test_an_audience_belongs_to_the_module_the_register_names(addon, audience, refused):
    reason = rs.audience_claim_refusal(REGISTER, addon, audience, SUITE - {addon})

    if refused is None:
        assert reason is None
    else:
        assert reason is not None and refused in reason and addon in reason


def test_an_entry_that_names_its_modules_refuses_every_other():
    data = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
    for entry in data["entries"]:
        if entry["name"] == "mcp-paperless" and entry["kind"] == "audience":
            entry["modules"] = ["paperless"]
    register = rs.Register(data)

    assert rs.audience_claim_refusal(register, "paperless", "mcp-paperless", set()) is None
    reason = rs.audience_claim_refusal(register, "probe", "mcp-paperless", set())
    assert reason is not None and "may be declared only by paperless" in reason


def _claiming(tmp_path, audience: str):
    """The probe add-on with its tool server declaring `audience`."""
    path = _manifest_copy(tmp_path / "addons" / "claim", FIXTURES / "addon-probe", name="claim")
    manifest = yaml.safe_load((path / "papaia-app.yaml").read_text())
    manifest["exposes"][0].update(id="claim.echo", audience=audience)
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))
    return path


@pytest.mark.parametrize("audience", ["papaia-prefs", "papaia-audit", "papaia-people"])
def test_install_refuses_an_add_on_that_claims_a_core_audience(tmp_path, capsys, audience):
    config_dir = _install(tmp_path, "rag", [("addon-probe", "probe", "running")])
    catalog.render(config_dir, REPO, now=NOW)
    claim = _claiming(tmp_path, audience)

    def run() -> None:
        assert cli_addon.cmd_addon_install(_install_args(config_dir, "claim", claim)) == 2

    _unchanged_after(config_dir, run)
    assert f"claim: audience '{audience}' belongs to the core" in _err(capsys)


def test_the_render_refuses_an_installed_add_on_that_claims_a_core_audience(tmp_path):
    config_dir = _install(tmp_path, "rag", [("addon-probe", "probe", "running")])
    claim = _claiming(tmp_path, "papaia-prefs")
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text())
    deployed["addons"].append({"name": "claim", "path": str(claim), "active": True})
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed))

    assert any("belongs to the core" in c
               for c in catalog.conflicts(config_dir, REPO, deployed, "claim"))
    with pytest.raises(catalog.CatalogError, match="claim: audience 'papaia-prefs' belongs"):
        catalog.render(config_dir, REPO, now=NOW)


def test_no_network_join_follows_from_a_claimed_audience(tmp_path):
    config_dir = _install(tmp_path, "rag", [("addon-probe", "probe", "running")])
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text())
    for name, audience in (("claim", "papaia-prefs"), ("other", "flow")):
        path = _claiming(tmp_path / name, audience)
        deployed["addons"].append({"name": name, "path": str(path), "active": True})
    (config_dir / "deployment.yaml").write_text(yaml.safe_dump(deployed))

    found = addon_azp.audiences(config_dir, REPO)

    assert "papaia-prefs" not in found
    assert "flow" not in found  # papaia-flow is a module of the suite

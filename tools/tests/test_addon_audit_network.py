"""`networks.audit` (addon_api 29): an internal network of an add-on for its audit rows,
which papaia-audit joins next to the tool server, and nothing else (docs/audit.md)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import cli_addon, compat, deployment, egress, gen_override, module_health, topology

REPO = Path(__file__).resolve().parents[2]

AUDIT = "${PAPAIA_PROJECT:-papaia}-crm-audit"
APP = "${PAPAIA_PROJECT:-papaia}-crm-net"
ENTRY = {"network": AUDIT, "services": ["crm-mcp"]}


def _manifest(audit: object = ENTRY, **networks: object) -> dict:
    body: dict = {"app_network": APP, "attach": ["librechat"], **networks}
    if audit is not None:
        body["audit"] = audit
    return {"name": "crm", "requires": {"addon_api": [29]}, "networks": body}


def _compose(*, internal: bool = True, services: dict | None = None) -> dict:
    return {
        "services": services
        or {
            "crm": {"image": "busybox", "networks": ["app"]},
            "crm-mcp": {"image": "busybox", "networks": ["app", "audit"]},
        },
        "networks": {"app": {"name": APP}, "audit": {"name": AUDIT, "internal": internal}},
    }


def _addon(tmp_path: Path, compose: dict | None = None, manifest: dict | None = None) -> Path:
    path = tmp_path / "addons" / "crm"
    path.mkdir(parents=True)
    (path / "docker-compose.yml").write_text(
        yaml.safe_dump(compose or _compose()), encoding="utf-8"
    )
    (path / "papaia-app.yaml").write_text(
        yaml.safe_dump(manifest or _manifest()), encoding="utf-8"
    )
    return path


def _render(manifest: dict, config_dir: Path, addon_path: Path | None) -> dict:
    (config_dir / "overrides").mkdir(parents=True, exist_ok=True)
    out = gen_override.generate_override(manifest, config_dir, addon_path)
    assert out is not None
    return yaml.safe_load(out.read_text(encoding="utf-8"))


def _core(current: int = 29) -> compat.CoreTarget:
    target = compat.resolve_core_target(REPO)
    return compat.CoreTarget(
        platform_version=target.platform_version,
        addon_api=(1, current),
        services=target.services,
        networks=target.networks,
    )


def _evaluate(manifest: dict, addon_path: Path | None, core=None) -> compat.CompatResult:
    return compat.evaluate_addon("crm", manifest, core or _core(), addon_path=addon_path)


def test_papaia_audit_joins_the_audit_network_and_not_the_app_network(tmp_path):
    override = _render(_manifest(), tmp_path / "config", _addon(tmp_path))

    assert override["services"]["papaia-audit"] == {"networks": ["papaia-crm-audit"]}
    assert override["services"]["librechat"] == {"networks": ["papaia-crm-net"]}
    assert override["networks"] == {
        "papaia-crm-net": {"external": True},
        "papaia-crm-audit": {"external": True},
    }


def test_an_audit_network_without_app_attachments_still_renders(tmp_path):
    manifest = _manifest(attach=[])
    override = _render(manifest, tmp_path / "config", _addon(tmp_path, manifest=manifest))
    assert override["services"] == {"papaia-audit": {"networks": ["papaia-crm-audit"]}}


@pytest.mark.parametrize(
    ("audit", "fragment"),
    [
        ("yes", "must be a mapping"),
        ({"network": AUDIT}, "at least one service"),
        ({"network": AUDIT, "services": []}, "at least one service"),
        ({"network": AUDIT, "services": ["crm-mcp", "crm-mcp"]}, "twice"),
        ({"network": AUDIT, "services": ["crm-mcp"], "attach": ["litellm"]}, "unknown field"),
        ({"network": "${PAPAIA_PROJECT:-papaia}-other-audit", "services": ["a"]}, "scoped"),
        ({"network": APP, "services": ["crm-mcp"]}, "app_network"),
    ],
)
def test_a_malformed_entry_is_refused_by_check_and_render(tmp_path, audit, fragment):
    addon = _addon(tmp_path)
    result = _evaluate(_manifest(audit), addon)
    assert (result.status, result.axis) == (compat.STATUS_ERROR, compat.AUDIT_AXIS)
    assert fragment in result.reason
    with pytest.raises(ValueError, match="networks"):
        _render(_manifest(audit), tmp_path / "config", addon)


@pytest.mark.parametrize("attach", ["papaia-audit", {"papaia-audit": True}])
def test_attach_must_be_a_list_with_an_audit_network(tmp_path, attach):
    """The render reads a mapping as the list of its keys: papaia-audit would be on the
    app network again."""
    addon = _addon(tmp_path)
    manifest = _manifest(attach=attach)
    result = _evaluate(manifest, addon)
    assert result.status == compat.STATUS_ERROR
    assert "networks.attach must be a list" in result.reason
    with pytest.raises(ValueError, match="attach must be a list"):
        _render(manifest, tmp_path / "config", addon)


def test_papaia_audit_cannot_stay_in_attach(tmp_path):
    addon = _addon(tmp_path)
    manifest = _manifest(attach=["librechat", "papaia-audit"])
    result = _evaluate(manifest, addon)
    assert result.status == compat.STATUS_ERROR
    assert "networks.attach must not name 'papaia-audit'" in result.reason
    with pytest.raises(ValueError, match="papaia-audit"):
        _render(manifest, tmp_path / "config", addon)


@pytest.mark.parametrize(
    ("compose", "fragment"),
    [
        (_compose(internal=False), "internal: true"),
        (
            {
                "services": {"crm-mcp": {"image": "busybox"}},
                "networks": {"default": {"name": AUDIT, "internal": True}},
            },
            "compose network `default`",
        ),
        (
            _compose(services={"crm-mcp": {"image": "busybox", "networks": ["app"]}}),
            "does not put on the network",
        ),
        (
            _compose(
                services={
                    "crm": {"image": "busybox", "networks": {"audit": None}},
                    "crm-mcp": {"image": "busybox", "networks": ["audit"]},
                }
            ),
            "'crm'",
        ),
        (
            _compose(
                services={
                    "crm-mcp": {"image": "busybox", "networks": ["audit"]},
                    "side": {"image": "busybox", "network_mode": "service:crm-mcp"},
                }
            ),
            "'side'",
        ),
        (
            _compose(
                services={
                    "crm-mcp": {
                        "image": "busybox",
                        "container_name": "crm-mcp-1",
                        "networks": ["audit"],
                    },
                    "side": {"image": "busybox", "network_mode": "container:crm-mcp-1"},
                }
            ),
            "'side'",
        ),
        (
            {**_compose(), "include": ["more.yml"]},
            "`include` or `extends`",
        ),
        (
            _compose(
                services={
                    "crm-mcp": {"image": "busybox", "networks": ["audit"]},
                    "side": {"extends": {"file": "more.yml", "service": "side"}},
                }
            ),
            "`include` or `extends`",
        ),
    ],
)
def test_the_compose_file_must_put_exactly_the_listed_services_on_an_internal_network(
    tmp_path, compose, fragment
):
    addon = _addon(tmp_path, compose)
    result = _evaluate(_manifest(), addon)
    assert result.status == compat.STATUS_ERROR
    assert fragment in result.reason
    assert compat.gate([result], mode=compat.MODE_WARN, force=True) == 2
    with pytest.raises(ValueError, match="networks.audit"):
        _render(_manifest(), tmp_path / "config", addon)


def test_the_render_needs_the_addon_directory(tmp_path):
    with pytest.raises(ValueError, match="needs the add-on's directory"):
        _render(_manifest(), tmp_path / "config", None)


def test_a_core_below_the_generation_refuses_the_key(tmp_path):
    addon = _addon(tmp_path)
    built_for_it = _evaluate(_manifest(), addon, _core(current=28))
    assert built_for_it.status == compat.STATUS_INCOMPATIBLE
    assert "missing generation 29" in built_for_it.reason

    manifest = _manifest()
    manifest["requires"] = {"addon_api": [7, 16]}
    result = _evaluate(manifest, addon, _core(current=28))
    assert result.status == compat.STATUS_INCOMPATIBLE
    assert "`networks.audit` (addon_api 29)" in result.reason


def test_the_audit_network_cannot_be_offered_to_another_addon(tmp_path):
    join = compat.AddonJoin(addon="crm", services=["x"], network=AUDIT, index=0)
    with pytest.raises(ValueError, match="audit network"):
        compat.check_join_offer(join, _manifest(), _addon(tmp_path))


def _register(config_dir: Path, *addons: Path) -> None:
    config_dir.mkdir(parents=True, exist_ok=True)
    deployment.save(
        config_dir,
        {"addons": [{"name": p.name, "path": str(p), "active": True} for p in addons]},
    )


def test_start_counts_the_audit_network_as_coming(tmp_path, capsys):
    config_dir = tmp_path / "config"
    addon = _addon(tmp_path)
    _register(config_dir, addon)

    args = type("Args", (), {"config_dir": str(config_dir), "repo_root": str(tmp_path)})()
    assert cli_addon.cmd_addon_networks(args) == 0
    assert capsys.readouterr().out.split() == ["papaia-crm-net", "papaia-crm-audit"]
    assert egress.claims_of(_manifest(), "crm", config_dir)[-1] == (
        "papaia-crm-audit",
        "crm",
        "audit network",
    )


def test_an_audit_network_another_addon_names_is_refused(tmp_path):
    config_dir = tmp_path / "config"
    addon = _addon(tmp_path)
    # `crm-audit` scopes its names the same way, so the prefix alone does not keep them apart.
    other = tmp_path / "addons" / "other"
    other.mkdir()
    (other / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": "other", "networks": {"app_network": AUDIT}}), encoding="utf-8"
    )
    _register(config_dir, addon, other)

    with pytest.raises(ValueError, match="networks.audit: 'papaia-crm-audit' is also"):
        gen_override.generate_overrides(config_dir, tmp_path)


def test_doctor_looks_for_papaia_audit_on_the_audit_network(tmp_path):
    config_dir = tmp_path / "config"
    _register(config_dir, _addon(tmp_path))
    (found,) = module_health.active_addons(config_dir, tmp_path)
    assert found.attach == ("librechat", "papaia-audit")
    assert found.network_of("papaia-audit") == "papaia-crm-audit"
    assert found.network_of("librechat") == "papaia-crm-net"


def test_an_addon_with_an_audit_network_is_placed_with_papaia_audit():
    assert topology.attached_services(REPO, _manifest(attach=[])) == ["audit"]

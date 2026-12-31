"""The audience of a personal area (ADR 0045): `addon check` and the install gates refuse a
personal area that shares its audience with tools for services, with the text of the realm
sync; the example in docs/architecture.md passes."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from lib import cli_addon, compat

ARCHITECTURE = Path(__file__).resolve().parents[2] / "docs" / "architecture.md"


def _example() -> dict:
    """The manifest under "The audience of a personal area" in docs/architecture.md."""
    section = ARCHITECTURE.read_text(encoding="utf-8").split(
        "### The audience of a personal area\n", 1
    )[1]
    return yaml.safe_load(re.search(r"```yaml\n(.*?)```", section, re.DOTALL).group(1))


def _shared() -> dict:
    manifest = _example()
    _tools, personal = manifest["exposes"]
    personal["audience"] = "mcp-acme"
    return manifest


def _core() -> compat.CoreTarget:
    """This checkout's contract window."""
    return compat.CoreTarget(
        platform_version="1.17.0",
        addon_api=compat.resolve_addon_api_window(ARCHITECTURE.parents[1]),
    )


def test_the_documented_example_passes():
    result = compat.evaluate_addon("acme", _example(), _core())
    assert (result.status, result.reason, result.warnings) == (compat.STATUS_OK, None, ())


def test_a_shared_audience_is_refused_and_both_entries_are_named():
    result = compat.evaluate_addon("acme", _shared(), _core())

    assert (result.status, result.axis) == (compat.STATUS_ERROR, compat.EXPOSES_AXIS)
    assert "module acme, entry acme.me: mcp-acme is the audience of a personal area" in (
        result.reason
    )
    assert "module acme, entry acme.records declares it for services" in result.reason
    # The realm sync would refuse the whole installation: not even --force lets it in.
    assert compat.gate([result], mode=compat.MODE_WARN, force=True) == 2


def test_an_entry_for_persons_only_may_share_the_audience():
    manifest = _shared()
    manifest["exposes"][0]["identity"] = ["person"]
    assert compat.evaluate_addon("acme", manifest, _core()).status == compat.STATUS_OK


def test_with_an_external_identity_provider_a_shared_audience_is_only_warned_about():
    result = compat.evaluate_addon("acme", _shared(), _core(), person_policies=False)

    assert result.status == compat.STATUS_OK
    assert any("is the audience of a personal area" in w for w in result.warnings)


@pytest.mark.parametrize(
    ("env", "status"),
    [
        ("", compat.STATUS_ERROR),
        ("AUTH_PROVIDER=internal_keycloak\n", compat.STATUS_ERROR),
        ("AUTH_PROVIDER=external_oidc\n", compat.STATUS_OK),
    ],
)
def test_addon_check_follows_the_identity_provider_of_the_installation(tmp_path, env, status):
    addon = tmp_path / "acme"
    addon.mkdir()
    (addon / "papaia-app.yaml").write_text(yaml.safe_dump(_shared()), encoding="utf-8")
    compose = {"services": {"acme-mcp": {"image": "registry.example/acme:1.0.0"}}}
    (addon / "docker-compose.yml").write_text(yaml.safe_dump(compose), encoding="utf-8")
    (tmp_path / ".env").write_text(env, encoding="utf-8")
    deployed = {"addons": [{"name": "acme", "path": str(addon), "active": True}]}

    (result,) = cli_addon.evaluate_active_addons(deployed, tmp_path, _core(), config_dir=tmp_path)

    assert result.status == status, result.reason

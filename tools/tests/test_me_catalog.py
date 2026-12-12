"""Mein Bereich in the platform catalog (Fidonis/papaia#651).

The page frame of papaia-kit links Mein Bereich in its account menu ("My area") and from
the brand when the catalog carries the `ui` item `me`. The core lists that page alone,
from `src/infra/me/catalog.yaml`, while the profile `me` is on and ME_PUBLIC_URL is an
https address. The REST offer `prefs` of `src/infra/me/exposes.yaml`, the realm sync's
declaration, stays out of the catalog.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
import yaml
from papaia_kit.catalog.document import parse_services
from papaia_kit.catalog.visible import visible_modules

from lib import catalog, realm_sync
from tests.test_catalog import NOW, ROOT_ENV, _install, _write_env

REAL_REPO = Path(__file__).resolve().parents[2]
REALM = REAL_REPO / "src/infra/keycloak/realm-import/papaia-realm.json.template"
URL = "https://me.papaia.example"


def _render(tmp_path: Path, profiles: str = "me,work", **root: str) -> bytes:
    config_dir = _install(tmp_path, profiles, [])
    _write_env(config_dir / ".env", {**ROOT_ENV, "COMPOSE_PROFILES": profiles, **root})
    catalog.render(config_dir, REAL_REPO, now=NOW)
    return (config_dir / "platform" / "services.json").read_bytes()


def test_the_kit_finds_mein_bereich_at_its_address(tmp_path):
    surface = parse_services(_render(tmp_path, ME_PUBLIC_URL=URL)).surface("me")
    assert surface is not None
    assert surface.public_url == f"{URL}/"
    assert surface.opens_in == "same_tab"
    assert (surface.icon, surface.order) == ("me", 60)


def test_the_entry_lists_the_page_alone_and_prefs_stays_out(tmp_path):
    services = json.loads(_render(tmp_path, ME_PUBLIC_URL=URL))["services"]
    entries = {e["id"]: e for e in services}
    me = entries["me"]
    assert (me["provider"], me["kind"], me["trust"]) == ("core:me", "ui", "platform")
    assert me["identity"] == ["person"]
    assert not {"address", "audience", "operations", "roles"} & set(me)
    assert [item["id"] for item in me["ui"]] == ["me"]
    assert "prefs" not in entries
    assert all(e.get("audience") != "papaia-prefs" for e in services)


@pytest.mark.parametrize("url", ["", "http://me.papaia.example"])
def test_without_a_public_https_address_the_page_stays_out(tmp_path, caplog, url):
    with caplog.at_level(logging.WARNING, logger=catalog.__name__):
        kit = parse_services(_render(tmp_path, ME_PUBLIC_URL=url))
    assert kit.surface("me") is None
    assert "core:me: left out of the catalog" in caplog.text


def test_without_the_profile_the_page_is_not_listed(tmp_path):
    kit = parse_services(_render(tmp_path, "work", ME_PUBLIC_URL=URL))
    assert kit.surface("me") is None


def test_the_catalog_reads_its_own_file_and_the_realm_sync_keeps_exposes_yaml():
    assert catalog.core_declaration(REAL_REPO, "me").name == "catalog.yaml"
    sources = [s for s in catalog.repository_sources(REAL_REPO) if s.provider == "core:me"]
    assert [e["id"] for e in sources[0].section] == ["me"]
    _, directory = realm_sync.CORE_PROFILE_MODULES["me"]
    declared = yaml.safe_load((REAL_REPO / directory / "exposes.yaml").read_text("utf-8"))
    assert [e["id"] for e in declared["exposes"]] == ["prefs"]


def test_the_role_is_the_one_every_person_holds(tmp_path):
    """The kit schema asks for one role at least; `user` is the core's register role in
    the realm's default roles. No module's token scope carries it (the realm sync reads
    exposes.yaml only), so the switcher leaves the page out; the account menu and the
    brand link look at no role."""
    register = realm_sync.load_register()
    assert register.roles["user"].owner == "papaia"
    realm = json.loads(REALM.read_text("utf-8"))
    assert "user" in realm["defaultRole"]["composites"]["realm"]
    kit = parse_services(_render(tmp_path, ME_PUBLIC_URL=URL))
    assert kit.surface("me").visible_for_roles == ("user",)
    assert "me" not in [s.id for s in visible_modules(kit, ["work-user"])]

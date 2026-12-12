"""Mein Bereich in the platform catalog (Fidonis/papaia#651).

The page frame of papaia-kit links Mein Bereich in its account menu ("My area"), from the
brand and in the switcher when the catalog carries the `ui` item `me`. The core lists that
page itself (CORE_PAGES, `src/infra/me/catalog.yaml`) while the profile `me` is on and
ME_PUBLIC_URL is an https address, visible to every signed-in person. The REST offer
`prefs` of `src/infra/me/exposes.yaml`, the realm sync's declaration, stays out.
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
URL = "https://me.papaia.example"


def _config(tmp_path: Path, profiles: str = "me,work", **root: str) -> Path:
    config_dir = _install(tmp_path, profiles, [])
    _write_env(config_dir / ".env", {**ROOT_ENV, "COMPOSE_PROFILES": profiles, **root})
    return config_dir


def _render(tmp_path: Path, profiles: str = "me,work", **root: str) -> bytes:
    config_dir = _config(tmp_path, profiles, **root)
    catalog.render(config_dir, REAL_REPO, now=NOW)
    return (config_dir / "platform" / "services.json").read_bytes()


def test_the_kit_finds_mein_bereich_at_its_address(tmp_path):
    surface = parse_services(_render(tmp_path, ME_PUBLIC_URL=URL)).surface("me")
    assert surface is not None
    assert surface.public_url == f"{URL}/"
    assert surface.running
    assert surface.opens_in == "same_tab"
    assert (surface.icon, surface.order) == ("me", 60)


def test_every_signed_in_person_sees_it_in_the_switcher(tmp_path):
    kit = parse_services(_render(tmp_path, ME_PUBLIC_URL=URL))
    assert kit.surface("me").visible_for_roles == ()
    for roles in ([], ["work-user"], ["papaia-admin"]):
        assert "me" in [s.id for s in visible_modules(kit, roles)]


def test_the_entry_lists_the_page_alone_and_prefs_stays_out(tmp_path):
    services = json.loads(_render(tmp_path, ME_PUBLIC_URL=URL))["services"]
    entries = {e["id"]: e for e in services}
    me = entries["me"]
    assert (me["provider"], me["kind"], me["trust"]) == ("core:me", "ui", "platform")
    assert me["identity"] == ["person"]
    assert not {"address", "audience", "operations", "roles"} & set(me)
    assert [item["id"] for item in me["ui"]] == ["me"]
    assert me["content_hash"] == catalog.content_hash(me)
    assert [e for e in services if e["provider"] == "core:me"] == [me]
    assert "prefs" not in entries
    assert all(e.get("audience") != "papaia-prefs" for e in services)


def _core_me(data: bytes) -> list[dict]:
    return [e for e in json.loads(data)["services"] if e["provider"] == "core:me"]


@pytest.mark.parametrize("url", ["", "http://me.papaia.example"])
def test_without_a_public_https_address_the_page_stays_out(tmp_path, caplog, url):
    with caplog.at_level(logging.WARNING, logger=catalog.__name__):
        data = _render(tmp_path, ME_PUBLIC_URL=url)
    assert parse_services(data).surface("me") is None
    assert _core_me(data) == []
    assert "core:me: left out of the catalog" in caplog.text


def test_without_the_profile_the_page_is_not_listed(tmp_path):
    data = _render(tmp_path, "work", ME_PUBLIC_URL=URL)
    assert parse_services(data).surface("me") is None
    assert _core_me(data) == []


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "rest"},
        {"address": {"service": "prefs", "port": 8080, "scheme": "http"}},
        {"audience": "papaia-prefs"},
        {"operations": []},
    ],
)
def test_a_page_file_never_carries_an_offer(tmp_path, change):
    """A page is a `ui` entry with exactly its fields: never `kind: rest`, an address, an
    audience or operations, so `prefs` cannot enter the catalog through it."""
    doc = yaml.safe_load((REAL_REPO / catalog.CORE_PAGES["me"]).read_text("utf-8"))
    doc["page"].update(change)
    path = tmp_path / "catalog.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    with pytest.raises(catalog.CatalogError, match="must hold exactly the key page"):
        catalog._page(path, "core:me")


def test_an_add_on_that_declares_the_id_me_conflicts_with_the_page(tmp_path):
    config_dir = _install(tmp_path, "me,work", [("addon-probe", "probe", "running")])
    path = tmp_path / "addons" / "addon-probe" / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text("utf-8"))
    manifest["exposes"][0]["id"] = "me"
    path.write_text(yaml.safe_dump(manifest, sort_keys=False))
    deployed = yaml.safe_load((config_dir / "deployment.yaml").read_text("utf-8"))
    found = catalog.conflicts(config_dir, REAL_REPO, deployed, "probe")
    assert "catalog id 'me' is declared by core:me and probe" in found


def test_the_page_is_no_module_declaration():
    """The realm sync and the records of processing read exposes declarations only: the
    page gives neither a role nor an entry, and Mein Bereich's own declaration keeps
    `prefs` alone."""
    _, directory = realm_sync.CORE_PROFILE_MODULES["me"]
    assert REAL_REPO / catalog.CORE_PAGES["me"] == REAL_REPO / directory / "catalog.yaml"
    declared = yaml.safe_load((REAL_REPO / directory / "exposes.yaml").read_text("utf-8"))
    assert [e["id"] for e in declared["exposes"]] == ["prefs"]
    assert "me" not in catalog.CORE_PROFILES
    providers = {s.provider for s in catalog.repository_sources(REAL_REPO)}
    assert "core:me" not in providers

"""The manager in the platform catalog (Fidonis/papaia#1074).

A module links the manager's pages for modules, accounts and the audit log, and leads back
to it, only when the catalog lists the `ui` item `manager` with these targets
(`src/manager/catalog.yaml`, CORE_PAGES). A switcher shows the manager to the roles it
admits, not to every account."""

from __future__ import annotations

import json
import logging

import pytest
from papaia_kit.catalog.document import parse_services
from papaia_kit.catalog.visible import visible_modules
from papaia_kit.ui.address import target_url

from lib import catalog
from tests.test_me_catalog import _reference, _render

URL = "https://manager.papaia.example"


def _kit(tmp_path, profiles: str = "manager", **root: str):
    return parse_services(_render(tmp_path, profiles, **root))


@pytest.mark.parametrize(
    ("target", "path"),
    [("modules", "/modules"), ("users", "/users"), ("audit", "/audit")],
)
def test_the_links_of_a_module_resolve(tmp_path, target, path):
    kit = _kit(tmp_path, MANAGER_PUBLIC_URL=URL)
    assert target_url(kit, "manager", target) == f"{URL}{path}"


def test_with_an_external_identity_provider_there_is_no_page_for_accounts(tmp_path):
    kit = _kit(tmp_path, MANAGER_PUBLIC_URL=URL, AUTH_PROVIDER="external_oidc")
    assert target_url(kit, "manager", "users") is None
    assert target_url(kit, "manager", "modules") == f"{URL}/modules"
    assert target_url(kit, "manager", "audit") == f"{URL}/audit"


def test_the_way_back_leads_to_the_manager(tmp_path):
    surface = _kit(tmp_path, MANAGER_PUBLIC_URL=URL).surface("manager")
    assert surface.public_url == f"{URL}/"
    assert surface.running
    assert (surface.icon, surface.order, surface.opens_in) == ("manager", 90, "same_tab")


def test_the_page_names_the_targets_of_the_kits_reference_catalog(tmp_path):
    services = json.loads(_render(tmp_path, "manager", MANAGER_PUBLIC_URL=URL))["services"]
    [entry] = [e for e in services if e["provider"] == "core:manager" and e["kind"] == "ui"]
    [item] = entry["ui"]
    assert item["targets"] == _reference()["manager"]["targets"]
    assert entry["content_hash"] == catalog.content_hash(entry)


@pytest.mark.parametrize(
    ("roles", "seen"),
    [
        ([], False),
        # The role every account of the realm holds.
        (["user"], False),
        (["work-user", "flow-use"], False),
        (["manager-admin"], True),
        (["papaia-admin"], True),
        (["papaia-auditor"], True),
        (["papaia-confirm"], True),
        (["memory-editor"], True),
    ],
)
def test_only_a_role_the_manager_admits_sees_it_in_the_switcher(tmp_path, roles, seen):
    kit = _kit(tmp_path, MANAGER_PUBLIC_URL=URL)
    assert ("manager" in [s.id for s in visible_modules(kit, roles)]) is seen


@pytest.mark.parametrize("url", ["", "http://manager.papaia.example"])
def test_without_a_public_https_address_the_page_stays_out(tmp_path, caplog, url):
    with caplog.at_level(logging.WARNING, logger=catalog.__name__):
        kit = _kit(tmp_path, MANAGER_PUBLIC_URL=url)
    assert kit.surface("manager") is None
    assert "core:manager: left out of the catalog" in caplog.text


def test_without_the_profile_the_page_is_not_listed(tmp_path):
    assert _kit(tmp_path, "work", MANAGER_PUBLIC_URL=URL).surface("manager") is None

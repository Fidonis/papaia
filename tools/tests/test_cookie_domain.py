"""PAPAIA_COOKIE_DOMAIN: the domain of the frame cookies pk_ui and pk_sidebar (#716)."""

from __future__ import annotations

import pytest

from lib import resolve

ROOT = {
    "MANAGER_PUBLIC_URL": "https://manager.papaia.example.org",
    "ME_PUBLIC_URL": "https://me.papaia.example.org",
    "WORK_PUBLIC_URL": "https://work.papaia.example.org/",
}


def test_the_common_parent_of_the_modules_is_the_domain():
    assert resolve.cookie_domain(ROOT) == "papaia.example.org"
    assert resolve.cookie_domain({**ROOT, "WORK_PUBLIC_URL": ""}) == "papaia.example.org"
    local = {k: v.replace("example.org", "localhost") for k, v in ROOT.items()}
    assert resolve.cookie_domain(local) == "papaia.localhost"
    upper = {**ROOT, "ME_PUBLIC_URL": "https://ME.Papaia.Example.org:8443"}
    assert resolve.cookie_domain(upper) == "papaia.example.org"


@pytest.mark.parametrize(
    "change",
    [
        {"ME_PUBLIC_URL": "https://me.other.example.org"},
        {"ME_PUBLIC_URL": "", "WORK_PUBLIC_URL": ""},
        {
            "MANAGER_PUBLIC_URL": "https://manager.localhost",
            "ME_PUBLIC_URL": "https://me.localhost",
            "WORK_PUBLIC_URL": "https://work.localhost",
        },
        {
            "MANAGER_PUBLIC_URL": "https://10.0.0.5:8443",
            "ME_PUBLIC_URL": "https://10.0.0.5:8444",
            "WORK_PUBLIC_URL": "",
        },
        {"INGRESS_APP_DOMAIN": "papaia.example.org"},
        {"INGRESS_APP_DOMAIN": "example.org"},
    ],
)
def test_without_one_common_parent_every_module_keeps_its_own_host(change):
    assert resolve.cookie_domain({**ROOT, **change}) == ""


def test_an_app_domain_elsewhere_does_not_matter():
    root = {**ROOT, "INGRESS_APP_DOMAIN": "papaia-apps.example.org"}
    assert resolve.cookie_domain(root) == "papaia.example.org"

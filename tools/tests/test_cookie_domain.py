"""PAPAIA_COOKIE_DOMAIN: the domain of the frame cookies pk_ui and pk_sidebar (#716)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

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
        # One host name on two ports: its parent belongs to other hosts.
        {
            "MANAGER_PUBLIC_URL": "https://papaia.example.org:8120",
            "ME_PUBLIC_URL": "https://papaia.example.org:8130",
            "WORK_PUBLIC_URL": "",
        },
        # A placeholder is no host name.
        {"MANAGER_PUBLIC_URL": "CHANGE_ME", "WORK_PUBLIC_URL": ""},
        {"INGRESS_APP_DOMAIN": "papaia.example.org"},
        {"INGRESS_APP_DOMAIN": "example.org"},
        # The apps on the platform's own site would receive the cookies.
        {"PAPAIA_HOST": "https://papaia.example.org", "INGRESS_APP_SINGLE_SITE": "true"},
        {"PAPAIA_HOST": "https://papaia.example.org", "INGRESS_APP_SINGLE_SITE": "perhaps"},
    ],
)
def test_without_one_common_parent_every_module_keeps_its_own_host(change):
    assert resolve.cookie_domain({**ROOT, **change}) == ""


def test_an_app_domain_elsewhere_does_not_matter():
    root = {**ROOT, "INGRESS_APP_DOMAIN": "papaia-apps.example.org"}
    assert resolve.cookie_domain(root) == "papaia.example.org"


def test_the_workplace_gets_no_domain_without_its_own_address():
    """papaia-work refuses to start with a cookie domain that does not cover the host of
    WORK_PUBLIC_URL."""
    path = Path(__file__).resolve().parents[2] / "src/infra/work/docker-compose.yml"
    bff = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]["papaia-work-bff"]
    assert bff["environment"]["WORK_COOKIE_DOMAIN"] == (
        "${WORK_PUBLIC_URL:+${PAPAIA_COOKIE_DOMAIN:-}}"
    )


def test_a_second_app_domain_keeps_the_shared_domain():
    """The question for one site is answered by the second domain."""
    root = {
        **ROOT,
        "PAPAIA_HOST": "https://papaia.example.org",
        "INGRESS_APP_DOMAIN": "example-apps.org",
        "INGRESS_APP_SINGLE_SITE": "true",
    }
    assert resolve.cookie_domain(root) == "papaia.example.org"


@pytest.mark.parametrize(
    ("parent", "expected"),
    [
        ("co.uk", ""),
        ("or.at", ""),
        ("duckdns.org", ""),
        ("sslip.io", ""),
        ("firma.co.uk", "firma.co.uk"),
        ("home.duckdns.org", "home.duckdns.org"),
        ("10-0-0-5.sslip.io", "10-0-0-5.sslip.io"),
        ("firma.de", "firma.de"),
        ("co.example", "co.example"),
    ],
)
def test_names_below_a_registry_suffix_share_no_cookie(parent, expected):
    """A browser drops a cookie for a public suffix, also on the host that sets it."""
    root = {k: v.replace("papaia.example.org", parent) for k, v in ROOT.items()}
    assert resolve.cookie_domain(root) == expected


def test_a_later_setup_with_an_external_provider_derives_it_too(tmp_path):
    """With an external identity provider set up before, setup keeps the sign-in settings;
    an installation of an earlier release still gets the key with its upgrade."""
    tree = {"": {**ROOT, "AUTH_PROVIDER": "external_oidc", "OIDC_ISSUER": "https://idp.example"}}

    args = resolve.SetupArgs(tmp_path, non_interactive=True)
    resolved = resolve.resolve_hostnames(tree, args)

    assert resolved[""]["PAPAIA_COOKIE_DOMAIN"] == "papaia.example.org"
    assert resolved[""]["OIDC_ISSUER"] == "https://idp.example"

"""TLS to the module services under the `kritis` security profile (PLT-23, FLO-44, ME-24).

Under `kritis` every upstream the core renders for a module service (Flow, the
assistant, Me, the workplace, the connection registry) is https with a certificate of the
platform PKI, checked against the platform CA: the proxy hosts of their interfaces and the
catalog addresses other modules call (Me calls the assistant at the catalog address). A
module service without a server certificate for the name it is reached under is refused
when the configuration is rendered. Under `standard` the render is unchanged.

The golden files under tests/golden/module-tls/ hold the rendered upstreams of one
installation with Flow, the assistant, Me and the registry in both profiles
(`standard.json`, `kritis.json`), and of the same installation with the workplace on as
well (`standard-work.json`, `kritis-work.json`); refresh them with PAPAIA_UPDATE_GOLDEN=1
after a deliberate change.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import (
    catalog,
    cli,
    common,
    deployment,
    gen_override,
    ingress,
    module_tls,
    npm_provision,
    paperless_gate,
    pki,
    security_profile,
    sign_in,
)

REPO = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures" / "module-tls"
GOLDEN = Path(__file__).parent / "golden" / "module-tls"
UPDATE = os.environ.get("PAPAIA_UPDATE_GOLDEN") == "1"
PROFILES = "keycloak,nginx,me,connect"
# The same with the workplace (core profile `work`) on as well.
WORK_PROFILES = f"{PROFILES},work"
EDGE = 57143
# Golden file -> (security profile, active profiles).
GOLDEN_CASES = {
    "standard": ("standard", PROFILES),
    "kritis": ("kritis", PROFILES),
    "standard-work": ("standard", WORK_PROFILES),
    "kritis-work": ("kritis", WORK_PROFILES),
}


def _root(profile: str, **extra: str) -> dict[str, str]:
    root = {
        "PAPAIA_HOST": "http://host.docker.internal",
        "REVERSE_PROXY_PROVIDER": "internal_nginx",
        "COMPOSE_PROJECT_NAME": "papaia-itest",
        "PAPAIA_PROJECT": "papaia-itest",
        "DOCKER_NETWORK": "papaia-itest-net",
        "INGRESS_HTTPS_EXT_PORT": str(EDGE),
        "COMPOSE_PROFILES": PROFILES,
        "AUTH_HOST": f"https://auth.itest.papaia.localhost:{EDGE}",
        "ME_PUBLIC_URL": f"https://me.itest.papaia.localhost:{EDGE}",
        "WORK_PUBLIC_URL": f"https://work.itest.papaia.localhost:{EDGE}",
        "OIDC_ISSUER": f"https://auth.itest.papaia.localhost:{EDGE}/realms/papaia",
        "OIDC_TOKEN_URL": "https://keycloak:8443/realms/papaia/protocol/openid-connect/token",
        "OIDC_JWKS_URL": "https://keycloak:8443/realms/papaia/protocol/openid-connect/certs",
        "PAPAIA_SECURITY_PROFILE": profile,
    }
    root.update(extra)
    return root


def _install(
    tmp_path: Path, profile: str, *names: str, profiles: str = PROFILES
) -> tuple[Path, dict]:
    """A config dir with the fixture add-ons `names` active and the core `profiles` on;
    returns it and the tree."""
    config = tmp_path / "config"
    config.mkdir()
    entries = []
    for name in names:
        target = tmp_path / "addons" / name
        shutil.copytree(FIXTURES / name, target)
        manifest = yaml.safe_load((target / "papaia-app.yaml").read_text(encoding="utf-8"))
        entries.append(
            {"name": manifest["name"], "path": str(target), "active": True, "state": "running"}
        )
    deployment.save(config, {"addons": entries})
    root = _root(profile, COMPOSE_PROFILES=profiles)
    common.atomic_write(config / ".env", "".join(f"{k}={v}\n" for k, v in root.items()))
    return config, {"": root}


def _manifest(name: str) -> dict:
    return yaml.safe_load((FIXTURES / name / "papaia-app.yaml").read_text(encoding="utf-8"))


def _addresses(config: Path) -> dict[str, str]:
    doc = catalog.build(config, REPO)
    assert doc is not None
    return {e["id"]: e["address"] for e in doc["services"] if "address" in e}


def _route(route: ingress.Route) -> dict:
    body = npm_provision.route_body(route)
    return {
        "hostnames": list(route.hostnames),
        "target": route.target,
        "advanced_config": body["advanced_config"],
    }


def _rendered(tmp_path: Path, profile: str, profiles: str = PROFILES) -> dict:
    """Everything the core renders that points at a module service, in one document. With
    the workplace on, also the back-channel addresses the realm sync sets."""
    config, tree = _install(tmp_path, profile, "papaia-flow", "papaia-assist", profiles=profiles)
    routes = ingress.routes(tree, config, REPO)
    gen_override.generate_overrides(config, REPO)
    override = config / "overrides" / module_tls.OVERRIDE
    me_host = npm_provision.core_route_body(tree[""], "me")
    rendered = {
        "profile": profile,
        "routes": {f"{r.module}:{r.host_key}": _route(r) for r in routes},
        "core_hosts": {"me": me_host},
        "catalog": _addresses(config),
        "override": yaml.safe_load(override.read_text()) if override.is_file() else None,
    }
    if "work" in profiles.split(","):
        rendered["backchannel"] = sign_in.backchannel_targets(tree, [])
    return rendered


# ── the profile ──────────────────────────────────────────────────────────────


def test_only_kritis_asks_for_tls_to_the_module_services():
    assert security_profile.PROFILES["kritis"].module_tls is True
    assert security_profile.PROFILES["standard"].module_tls is False
    assert module_tls.required({"PAPAIA_SECURITY_PROFILE": "kritis"}) is True
    assert module_tls.required({}) is False


# ── golden render for both profiles ──────────────────────────────────────────


@pytest.mark.parametrize("golden", sorted(GOLDEN_CASES))
def test_render_matches_the_golden_upstreams(tmp_path, golden):
    rendered = _rendered(tmp_path, *GOLDEN_CASES[golden])
    path = GOLDEN / f"{golden}.json"
    if UPDATE:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rendered, indent=2, sort_keys=True) + "\n")
    assert rendered == json.loads(path.read_text())


def test_no_plain_http_upstream_to_a_module_under_kritis(tmp_path):
    rendered = _rendered(tmp_path, "kritis")
    module_routes = {k: v for k, v in rendered["routes"].items() if k.split(":")[0] != "core"}
    assert set(module_routes) == {"papaia-flow:flow", "papaia-assist:assistant"}
    upstreams = [r["target"] for r in module_routes.values()]
    upstreams.append(
        f"{rendered['core_hosts']['me']['forward_scheme']}://"
        f"{rendered['core_hosts']['me']['forward_host']}"
    )
    upstreams += rendered["catalog"].values()
    assert upstreams and all(u.startswith("https://") for u in upstreams), upstreams
    for route in [*module_routes.values(), rendered["core_hosts"]["me"]]:
        config = route["advanced_config"]
        # Verified against the platform CA under the service's own name, never switched off.
        assert "proxy_ssl_verify on;" in config
        assert "proxy_ssl_verify off" not in config
        assert f"proxy_ssl_trusted_certificate {module_tls.EDGE_TLS_DIR}/ca.crt;" in config
        assert "proxy_ssl_name " in config and "proxy_ssl_server_name on;" in config


def test_standard_keeps_plain_http_on_the_module_networks(tmp_path):
    rendered = _rendered(tmp_path, "standard")
    assert rendered["routes"]["papaia-flow:flow"]["target"] == "http://flow-api:8080"
    assert rendered["core_hosts"]["me"]["forward_scheme"] == "http"
    assert rendered["catalog"]["assist.me"] == "http://assist-api:8080/api/v2/me"
    assert rendered["override"] is None


# ── the workplace (Fidonis/papaia#553) ───────────────────────────────────────


def test_the_workplace_is_reached_over_tls_only_under_kritis(tmp_path):
    rendered = _rendered(tmp_path, *GOLDEN_CASES["kritis-work"])
    route = rendered["routes"]["core:work"]
    assert route["target"] == "https://work-web:8080"
    config = route["advanced_config"]
    assert "proxy_ssl_verify on;" in config and "proxy_ssl_verify off" not in config
    assert f"proxy_ssl_trusted_certificate {module_tls.EDGE_TLS_DIR}/ca.crt;" in config
    assert "proxy_ssl_name work-web;" in config and "proxy_ssl_server_name on;" in config
    # Me calls the module API under the name the certificate of papaia-work-bff covers.
    assert rendered["catalog"]["work.me"] == "https://papaia-work-bff:8000/api/me/settings"
    assert rendered["backchannel"]["papaia-work"] == (
        f"https://work.itest.papaia.localhost:{EDGE}/auth/backchannel-logout"
    )
    services = rendered["override"]["services"]
    assert services["papaia-work-bff"]["environment"]["WORK_TLS_CERT_FILE"]
    assert services["work-web"]["environment"]["WORK_BFF_UPSTREAM"] == (
        "https://papaia-work-bff:8000"
    )


def test_standard_keeps_the_workplace_on_plain_http(tmp_path):
    rendered = _rendered(tmp_path, *GOLDEN_CASES["standard-work"])
    route = rendered["routes"]["core:work"]
    assert route["target"] == "http://work-web:8080"
    assert "proxy_ssl" not in route["advanced_config"]
    assert rendered["catalog"]["work.me"] == "http://papaia-work-bff:8000/api/me/settings"
    assert rendered["backchannel"]["papaia-work"] == (
        "http://papaia-work-bff:8000/auth/backchannel-logout"
    )
    assert rendered["override"] is None


def test_a_workplace_without_its_server_certificate_is_refused_under_kritis(
    tmp_path, monkeypatch
):
    """The catalog never gives the workplace's module API in plain text under kritis: a
    `pki:` request without the name it is reached under stops the render."""
    config, _ = _install(tmp_path, "kritis", profiles=WORK_PROFILES)
    shipped = catalog._core_pki

    def without_bff(path: Path, where: str) -> object:
        block = shipped(path, where)
        if where != "core:work":
            return block
        return {"services": [s for s in block["services"] if s["name"] != "papaia-work-bff"]}

    monkeypatch.setattr(catalog, "_core_pki", without_bff)
    with pytest.raises(catalog.CatalogError, match="papaia-work-bff.*refused"):
        catalog.build(config, REPO)


# ── the proxy ────────────────────────────────────────────────────────────────


def test_the_proxy_checks_the_certificate_of_the_flow_way_in():
    (route,) = ingress.addon_routes(_manifest("papaia-flow"), _root("kritis"))
    assert route.target == "https://flow-api:8080"
    body = npm_provision.route_body(route)
    assert body["forward_scheme"] == "https"
    assert paperless_gate.strip_config() in body["advanced_config"]
    assert "proxy_ssl_name flow-api;" in body["advanced_config"]
    assert "client_max_body_size 2m;" in body["advanced_config"]


def test_a_module_interface_without_a_server_certificate_is_refused_under_kritis():
    manifest = _manifest("papaia-assist-plain")
    with pytest.raises(ingress.IngressError, match="assist-api.*refused"):
        ingress.addon_routes(manifest, _root("kritis"))
    # Under standard the same bundle is forwarded as before.
    (route,) = ingress.addon_routes(manifest, _root("standard"))
    assert route.target == "http://assist-api:8080"


def test_the_messenger_is_reached_over_tls_under_kritis():
    manifest = {
        "name": "papaia-messenger",
        "networks": {"app_network": "${PAPAIA_PROJECT:-papaia}-papaia-messenger-net"},
        "integration": {
            "nginx": [{"host_key": "messenger", "service": "messenger-inlet", "port": 8080}]
        },
        "pki": {
            "services": [
                {"name": "messenger-inlet", "uid": 10001, "server": {"dns": ["messenger-inlet"]}}
            ]
        },
    }
    (route,) = ingress.addon_routes(manifest, _root("kritis"))
    assert route.target == "https://messenger-inlet:8080"
    config = npm_provision.route_body(route)["advanced_config"]
    assert "proxy_ssl_verify on;" in config and "proxy_ssl_name messenger-inlet;" in config
    (route,) = ingress.addon_routes(manifest, _root("standard"))
    assert route.target == "http://messenger-inlet:8080"
    # The catalog gives its module API as https as well.
    assert module_tls.covers_provider("papaia-messenger")
    del manifest["pki"]
    with pytest.raises(ingress.IngressError, match="messenger-inlet.*refused"):
        ingress.addon_routes(manifest, _root("kritis"))


def test_other_add_ons_are_not_touched_by_kritis():
    gen12 = yaml.safe_load(
        (Path(__file__).parent / "fixtures" / "addon-generation-12" / "papaia-app.yaml")
        .read_text(encoding="utf-8")
    )
    (route,) = ingress.addon_routes(gen12, _root("kritis"))
    assert route.target == "http://gen12-web:8080"
    assert "proxy_ssl" not in npm_provision.route_body(route)["advanced_config"]


class _FakeNpm:
    def __init__(self, hosts: list[dict]):
        self.hosts = hosts
        self.calls: list[tuple[str, str, dict | None]] = []

    def __call__(self, base_url, token, path, method, body=None):
        self.calls.append((method, path, body))
        return self.hosts if method == "GET" else None


def _provision(monkeypatch, tree: dict, hosts: list[dict]) -> _FakeNpm:
    fake = _FakeNpm(hosts)
    monkeypatch.setattr(npm_provision, "_wait_for_npm", lambda base_url, timeout=60: None)
    monkeypatch.setattr(npm_provision, "_get_token", lambda base_url, email, password: "t")
    monkeypatch.setattr(npm_provision, "_send", fake)
    tree["infra/nginx"] = {"NPM_ADMIN_PASSWORD": "x" * 32}
    assert npm_provision.provision_npm_hosts(tree) is True
    return fake


def test_a_plain_me_host_is_corrected_to_tls_when_the_profile_becomes_kritis(monkeypatch):
    plain = {**npm_provision.core_route_body(_root("standard"), "me"), "id": 4}
    fake = _provision(monkeypatch, {"": _root("kritis")}, [plain])
    puts = [body for method, path, body in fake.calls if method == "PUT" and path.endswith("/4")]
    assert len(puts) == 1
    assert puts[0]["forward_scheme"] == "https" and puts[0]["forward_host"] == "me-web"
    assert "proxy_ssl_name me-web;" in puts[0]["advanced_config"]


def test_a_matching_me_host_is_left_alone(monkeypatch):
    current = {**npm_provision.core_route_body(_root("kritis"), "me"), "id": 4}
    fake = _provision(monkeypatch, {"": _root("kritis")}, [current])
    me = "me.itest.papaia.localhost"
    writes = [c for c in fake.calls if c[0] in ("PUT", "POST")]
    assert not [c for c in writes if c[1].endswith("/4") or me in c[2].get("domain_names", [])]


WORK_HOST = "work.itest.papaia.localhost"


def _work_root(profile: str) -> dict[str, str]:
    return _root(profile, COMPOSE_PROFILES=WORK_PROFILES)


def _writes_to_work(fake: _FakeNpm) -> list:
    return [
        call
        for call in fake.calls
        if call[0] in ("PUT", "POST")
        and (call[1].endswith("/5") or WORK_HOST in (call[2] or {}).get("domain_names", []))
    ]


def test_a_plain_work_host_is_corrected_to_tls_when_the_profile_becomes_kritis(monkeypatch):
    plain = {**npm_provision.core_route_body(_work_root("standard"), "work"), "id": 5}
    fake = _provision(monkeypatch, {"": _work_root("kritis")}, [plain])
    puts = [body for method, path, body in fake.calls if method == "PUT" and path.endswith("/5")]
    assert len(puts) == 1
    assert puts[0]["forward_scheme"] == "https" and puts[0]["forward_host"] == "work-web"
    assert puts[0]["forward_port"] == 8080
    assert "proxy_ssl_name work-web;" in puts[0]["advanced_config"]


def test_under_standard_the_work_host_is_created_and_kept_as_before(monkeypatch):
    fake = _provision(monkeypatch, {"": _work_root("standard")}, [])
    posts = [c[2] for c in _writes_to_work(fake)]
    assert posts == [npm_provision.core_host_body(WORK_HOST, "work-web", 8080, "http", True, False)]
    # A host that forwards in plain HTTP keeps what the operator added.
    custom = {
        **posts[0],
        "id": 5,
        "advanced_config": posts[0]["advanced_config"] + "client_max_body_size 12m;\n",
    }
    assert not _writes_to_work(_provision(monkeypatch, {"": _work_root("standard")}, [custom]))


def test_a_work_host_left_with_tls_goes_back_to_plain_under_standard(monkeypatch):
    left = {**npm_provision.core_route_body(_work_root("kritis"), "work"), "id": 5}
    fake = _provision(monkeypatch, {"": _work_root("standard")}, [left])
    puts = [body for method, path, body in fake.calls if method == "PUT" and path.endswith("/5")]
    assert len(puts) == 1
    assert puts[0]["forward_scheme"] == "http" and puts[0]["forward_host"] == "work-web"
    assert "proxy_ssl" not in puts[0]["advanced_config"]


def test_the_main_address_redirects_from_a_tls_upstream_under_kritis():
    tree = {"": _root("kritis")}
    body = npm_provision.entry_host_body(sign_in.entry(tree), tree[""])
    assert body["forward_scheme"] == "https" and body["forward_host"] == "me-web"
    advanced = body["advanced_config"]
    assert "proxy_ssl_verify on;" in advanced and "proxy_ssl_verify off" not in advanced
    assert "proxy_ssl_name me-web;" in advanced
    assert advanced.endswith(f"return 302 https://me.itest.papaia.localhost:{EDGE}/;\n")
    plain = npm_provision.entry_host_body(sign_in.entry({"": _root("standard")}), _root("standard"))
    assert plain["forward_scheme"] == "http" and "proxy_ssl" not in plain["advanced_config"]


# ── the identity provider: the back-channel sign-out of Mein Bereich ─────────


def test_mein_bereich_and_the_workplace_hear_of_a_sign_out_through_the_proxy_under_kritis():
    """Under kritis me-web and papaia-work-bff listen with TLS of the platform PKI only,
    which the identity provider does not trust; it calls their public addresses through
    the proxy instead of the plain stack-network addresses."""
    me = f"https://me.itest.papaia.localhost:{EDGE}/auth/backchannel-logout"
    work = f"https://work.itest.papaia.localhost:{EDGE}/auth/backchannel-logout"
    kritis = {"": _root("kritis")}
    assert sign_in.backchannel_targets(kritis, []) == {"papaia-me": me}
    assert sign_in.owned_addresses(kritis) == {"papaia-me": me, "papaia-work": work}
    with_work = {"": _root("kritis", COMPOSE_PROFILES=WORK_PROFILES)}
    assert sign_in.backchannel_targets(with_work, []) == {"papaia-me": me, "papaia-work": work}
    internal_me = "http://me-web:8000/auth/backchannel-logout"
    internal_work = "http://papaia-work-bff:8000/auth/backchannel-logout"
    standard = {"": _root("standard", COMPOSE_PROFILES=WORK_PROFILES)}
    assert sign_in.backchannel_targets(standard, []) == {
        "papaia-me": internal_me,
        "papaia-work": internal_work,
    }
    assert sign_in.owned_addresses(standard) == {
        "papaia-me": internal_me,
        "papaia-work": internal_work,
    }
    assert sign_in.backchannel_targets({"": _root("kritis", ME_PUBLIC_URL="")}, []) == {}
    # Without its public address the workplace gets none under kritis.
    no_work_url = {"": _root("kritis", WORK_PUBLIC_URL="")}
    assert sign_in.owned_addresses(no_work_url) == {"papaia-me": me}


# ── the catalog: what Me and the other modules call ──────────────────────────


def test_me_calls_the_assistant_over_tls_under_kritis(tmp_path):
    config, _ = _install(tmp_path, "kritis", "papaia-assist")
    addresses = _addresses(config)
    assert addresses["assist.me"] == "https://assist-api:8080/api/v2/me"
    assert addresses["connect"] == "https://connect:8080/"


def test_the_flow_relay_is_named_by_the_alias_its_certificate_covers(tmp_path):
    config, _ = _install(tmp_path, "kritis", "papaia-flow")
    addresses = _addresses(config)
    assert addresses["flow.runs"] == "https://papaia-flow-api:8080/"
    assert addresses["flow.me"] == "https://flow-api:8444/api/v1/me/settings"


def test_a_plain_module_address_is_refused_and_the_catalog_stays(tmp_path):
    config, _ = _install(tmp_path, "standard", "papaia-assist-plain")
    assert catalog.render(config, REPO) is True
    before = (config / "platform" / "services.json").read_bytes()
    env = common.parse_env_file(config / ".env")
    env["PAPAIA_SECURITY_PROFILE"] = "kritis"
    common.atomic_write(config / ".env", "".join(f"{k}={v}\n" for k, v in env.items()))
    with pytest.raises(catalog.CatalogError, match="assist-api.*refused"):
        catalog.render(config, REPO)
    assert (config / "platform" / "services.json").read_bytes() == before


# ── the containers: certificates and the override ────────────────────────────


def test_me_web_and_the_proxy_request_their_certificates_with_their_profiles():
    on = {r.label: (r.dns, r.client, r.uid) for r in pki.core_requests(REPO, {"me", "nginx"})}
    assert on["core/me-web"] == (("me-web",), False, 10001)
    assert on["core/nginx-proxy-manager"] == ((), True, None)
    off = {r.label for r in pki.core_requests(REPO, set())}
    assert not off & {"core/me-web", "core/nginx-proxy-manager"}


def test_the_workplace_requests_its_server_certificates_with_its_profile():
    """Each for the name the core reaches it under, readable by the image's user."""
    on = {r.label: (r.dns, r.client, r.uid) for r in pki.core_requests(REPO, {"work"})}
    assert on == {
        "core/papaia-work-bff": (("papaia-work-bff",), False, 999),
        "core/work-web": (("work-web",), False, 101),
    }
    others = {r.label for r in pki.core_requests(REPO, {"me", "nginx", "connect"})}
    assert not others & set(on)


@pytest.mark.parametrize("profile", ["standard", "kritis"])
def test_the_workplace_certificates_are_issued_under_both_profiles(tmp_path, profile):
    """The one effect of the workplace's module TLS under `standard`: the PKI issues its
    two server certificates there as well, as for every `pki:` request (me-web's too);
    only `kritis` mounts them."""
    config, _ = _install(tmp_path, profile, profiles=WORK_PROFILES)
    labels = {r.label for r in pki.collect(config, REPO)}
    assert {"core/papaia-work-bff", "core/work-web"} <= labels
    gen_override.generate_overrides(config, REPO)
    assert (config / "overrides" / module_tls.OVERRIDE).is_file() is (profile == "kritis")


def test_the_override_mounts_the_certificates_and_checks_the_name(tmp_path):
    config, _ = _install(tmp_path, "kritis")
    gen_override.generate_overrides(config, REPO)
    path = config / "overrides" / module_tls.OVERRIDE
    override = yaml.safe_load(path.read_text())
    me = override["services"]["me-web"]
    assert "${PAPAIA_PKI_DIR}/core/me-web:/run/papaia/tls:ro" in me["volumes"]
    assert me["environment"]["UVICORN_SSL_CERTFILE"] == "/run/papaia/tls/tls.crt"
    assert me["environment"]["ME_MODULE_CA_FILE"] == "/run/papaia/tls/ca.crt"
    probe = " ".join(me["healthcheck"]["test"])
    assert "https://me-web:8000/readyz" in probe and "cafile='/run/papaia/tls/ca.crt'" in probe
    assert "CERT_NONE" not in probe and "check_hostname" not in probe
    edge = override["services"]["nginx-proxy-manager"]
    assert edge["volumes"] == ["${PAPAIA_PKI_DIR}/core/nginx-proxy-manager:/run/papaia/tls:ro"]
    # Only names the core compose files define; no new network or volume.
    assert set(override) == {"services"}
    # The workplace only while its profile is on.
    assert not {"papaia-work-bff", "work-web"} & set(override["services"])


def test_the_override_gives_the_workplace_its_certificates(tmp_path):
    config, _ = _install(tmp_path, "kritis", profiles=WORK_PROFILES)
    gen_override.generate_overrides(config, REPO)
    override = yaml.safe_load((config / "overrides" / module_tls.OVERRIDE).read_text())
    server = {
        "WORK_TLS_CERT_FILE": "/run/papaia/tls/tls.crt",
        "WORK_TLS_KEY_FILE": "/run/papaia/tls/tls.key",
    }
    assert override["services"]["papaia-work-bff"] == {
        "environment": server,
        "volumes": ["${PAPAIA_PKI_DIR}/core/papaia-work-bff:/run/papaia/tls:ro"],
    }
    # work-web forwards with https and checks papaia-work-bff against the platform CA.
    assert override["services"]["work-web"] == {
        "environment": {
            **server,
            "WORK_BFF_UPSTREAM": "https://papaia-work-bff:8000",
            "WORK_BFF_CA_FILE": "/run/papaia/tls/ca.crt",
        },
        "volumes": ["${PAPAIA_PKI_DIR}/core/work-web:/run/papaia/tls:ro"],
    }
    # The override replaces the compose file's plain upstream and adds a mount target the
    # compose file does not use.
    compose = yaml.safe_load((REPO / "src" / "infra" / "work" / "docker-compose.yml").read_text())
    services = compose["services"]
    assert services["work-web"]["environment"]["WORK_BFF_UPSTREAM"] == "http://papaia-work-bff:8000"
    for name in ("papaia-work-bff", "work-web"):
        targets = [
            v.split(":")[1] if isinstance(v, str) else v["target"]
            for v in services[name].get("volumes", [])
        ]
        assert module_tls.TLS_DIR not in targets
        assert not set(server) & set(services[name]["environment"])


def test_the_override_follows_the_profile_and_the_active_services(tmp_path):
    config, _ = _install(tmp_path, "kritis")
    path = config / "overrides" / module_tls.OVERRIDE
    env = common.parse_env_file(config / ".env")
    env["COMPOSE_PROFILES"] = "keycloak,nginx"
    common.atomic_write(config / ".env", "".join(f"{k}={v}\n" for k, v in env.items()))
    gen_override.generate_overrides(config, REPO)
    assert set(yaml.safe_load(path.read_text())["services"]) == {"nginx-proxy-manager"}
    env["PAPAIA_SECURITY_PROFILE"] = "standard"
    common.atomic_write(config / ".env", "".join(f"{k}={v}\n" for k, v in env.items()))
    gen_override.generate_overrides(config, REPO)
    assert not path.exists()


# ── the switch back from kritis (Fidonis/papaia#1136) ────────────────────────

HOST_FILES = Path("infra") / "nginx" / "nginx-data" / "nginx" / "proxy_host"


def _set_profile(config: Path, profile: str, **extra: str) -> None:
    env = {**common.parse_env_file(config / ".env"), "PAPAIA_SECURITY_PROFILE": profile, **extra}
    common.atomic_write(config / ".env", "".join(f"{k}={v}\n" for k, v in env.items()))


def _stored_host(config: Path, text: str, name: str = "3.conf") -> Path:
    """A host file as the proxy manager stores it in its data directory."""
    path = config / HOST_FILES / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"server {{\n  listen 80;\n{text}}}\n", encoding="utf-8")
    return path


@pytest.fixture
def back_to_standard(tmp_path):
    """An installation that ran under kritis and is on standard again: the stored host of
    Mein Bereich still names the proxy's client certificate."""
    config, _ = _install(tmp_path, "kritis")
    gen_override.generate_overrides(config, REPO)
    _stored_host(config, module_tls.proxy_config("me-web"))
    _set_profile(config, "standard")
    return config


def test_the_proxy_keeps_its_certificates_while_a_stored_host_names_them(back_to_standard):
    config = back_to_standard
    path = config / "overrides" / module_tls.OVERRIDE
    for _ in range(2):  # also in an installation that failed to start before
        gen_override.generate_overrides(config, REPO)
        # The proxy alone, with its own folder; no other service, no TLS setting.
        assert yaml.safe_load(path.read_text()) == {
            "services": {
                "nginx-proxy-manager": {
                    "volumes": ["${PAPAIA_PKI_DIR}/core/nginx-proxy-manager:/run/papaia/tls:ro"]
                }
            }
        }
        path.unlink()
    # The folder is there under standard too: `start` issues the certificate before `up`.
    assert "core/nginx-proxy-manager" in {r.label for r in pki.collect(config, REPO)}


def test_the_certificates_go_once_the_hosts_are_rewritten(back_to_standard, capsys):
    config = back_to_standard
    args = argparse.Namespace(config_dir=str(config))
    assert cli.cmd_module_tls_release(args) == 0
    assert capsys.readouterr().out == ""
    path = config / "overrides" / module_tls.OVERRIDE
    assert path.is_file()

    _stored_host(config, "  proxy_pass http://me-web:8000;\n")  # as npm-provision has it written
    assert cli.cmd_module_tls_release(args) == 0
    assert capsys.readouterr().out == "released\n"
    assert not path.exists()


def test_a_host_made_by_hand_keeps_the_certificates_and_is_not_altered(tmp_path):
    config, _ = _install(tmp_path, "standard")
    by_hand = _stored_host(
        config, f"  proxy_ssl_certificate {module_tls.TLS_DIR}/client.crt;\n", "9.conf"
    )
    before = by_hand.read_bytes()
    gen_override.generate_overrides(config, REPO)
    assert (config / "overrides" / module_tls.OVERRIDE).is_file()
    assert by_hand.read_bytes() == before


def test_standard_mounts_nothing_for_hosts_that_need_nothing(tmp_path):
    config, _ = _install(tmp_path, "standard")
    path = config / "overrides" / module_tls.OVERRIDE
    _stored_host(config, "  proxy_pass http://me-web:8000;\n")
    # A file the proxy manager set aside is not loaded.
    _stored_host(config, module_tls.proxy_config("me-web"), "4.conf.err")
    gen_override.generate_overrides(config, REPO)
    assert not path.exists()
    # Another proxy serves the hosts: the bundled one does not run.
    _stored_host(config, module_tls.proxy_config("me-web"))
    _set_profile(config, "standard", COMPOSE_PROFILES="keycloak,me")
    gen_override.generate_overrides(config, REPO)
    assert not path.exists()


_RELEASE_HARNESS = """
set -euo pipefail
CONFIG_DIR="@CONFIG@" REPO_ROOT="@CONFIG@/repo" COMPOSE_FILE="@CONFIG@/core.yml"
error() { echo "ERROR: $*" >&2; }
warn() { echo "WARN: $*" >&2; }
info() { :; }
source "@LIFECYCLE@"
_core_overrides() { CORE_OVERRIDES=(); }
py_cli() { [ "$1" != module-tls-release ] || printf '%s' "@ANSWER@"; }
docker() {
    case " $* " in *" ps "*) printf '%s' "@RUNNING@" ;; *) echo "docker $*" ;; esac
}
_edge_release_module_tls
"""


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is not available")
@pytest.mark.parametrize(
    ("override", "answer", "running", "recreated"),
    [
        (True, "released", "c1", True),
        (True, "", "c1", False),  # kritis, or a host still names the folder
        (True, "released", "", False),  # the proxy does not run
        (False, "released", "c1", False),  # nothing was mounted
    ],
    ids=["rewritten", "still-needed", "not-running", "no-override"],
)
def test_start_recreates_the_proxy_without_the_certificates(
    tmp_path, override, answer, running, recreated
):
    if override:
        (tmp_path / "overrides").mkdir()
        (tmp_path / "overrides" / module_tls.OVERRIDE).write_text("services: {}\n")
    script = (
        _RELEASE_HARNESS.replace("@CONFIG@", tmp_path.as_posix())
        .replace("@LIFECYCLE@", (REPO / "tools" / "lib" / "sh" / "lifecycle.sh").as_posix())
        .replace("@ANSWER@", answer)
        .replace("@RUNNING@", running)
    )
    done = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False
    )
    assert done.returncode == 0, done.stderr
    calls = done.stdout.splitlines()
    assert len(calls) == (1 if recreated else 0)
    if recreated:
        assert calls[0].endswith(" up -d --no-deps --wait nginx-proxy-manager")

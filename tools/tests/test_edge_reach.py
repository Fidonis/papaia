"""The services that read the identity provider's configuration at its public address
(lib/edge_reach.py): behind the bundled proxy the name is mapped to the host and the
edge CA is trusted, so the chat can sign people in without direct port access.

The edge CA is made for real with the host's openssl.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from lib import common, edge_pki, edge_reach, gen_override

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not available")

ISSUER = "https://auth.itest.papaia.localhost:52143/realms/papaia"
ALL_PROFILES = "keycloak,nginx,librechat,localai,rag,connect,knowledge-map,work,memory"
PLATFORM_CA = (
    "-----BEGIN CERTIFICATE-----\nUExBVEZPUk0=\n-----END CERTIFICATE-----\n"  # not parsed
)


def _config(tmp_path: Path, **overrides: str) -> Path:
    config = tmp_path / "config"
    (config / "certs").mkdir(parents=True)
    (config / "certs" / "local-ca.crt").write_text(PLATFORM_CA)
    root = {
        "REVERSE_PROXY_PROVIDER": "internal_nginx",
        "AUTH_PROVIDER": "internal_keycloak",
        "PAPAIA_HOST": "https://localhost",
        "COMPOSE_PROJECT_NAME": "papaia-itest",
        "COMPOSE_PROFILES": ALL_PROFILES,
        "INGRESS_HTTPS_EXT_PORT": "52143",
        "OIDC_ISSUER": ISSUER,
    }
    root.update(overrides)
    (config / ".env").write_text("".join(f"{k}={v}\n" for k, v in root.items()))
    return config


def _written(config: Path) -> dict:
    path = config / "overrides" / edge_reach.OVERRIDE
    return yaml.safe_load(path.read_text())["services"]


def test_a_local_issuer_is_mapped_to_the_host_and_the_bundle_is_trusted(tmp_path):
    config = _config(tmp_path)
    path = edge_reach.generate_override(config)
    assert path == config / "overrides" / edge_reach.OVERRIDE
    assert path.read_text(encoding="utf-8").startswith(common.GENERATED_MARKER + "\n")
    services = _written(config)
    assert set(services) == set(edge_reach.SERVICES)
    for name, (_, variable) in edge_reach.SERVICES.items():
        assert services[name] == {
            "extra_hosts": ["auth.itest.papaia.localhost:host-gateway"],
            "environment": {variable: "/certs/edge-trust.crt"},
        }


def test_the_bundle_holds_the_platform_ca_and_the_edge_ca_once_it_exists(tmp_path):
    config = _config(tmp_path)
    edge_reach.generate_override(config)
    bundle = edge_pki.trust_bundle_path(config)
    # No edge CA yet: the services are already told the bundle, which holds the platform CA.
    assert bundle.read_text() == PLATFORM_CA
    assert _written(config)["librechat"]["environment"] == {
        "NODE_EXTRA_CA_CERTS": "/certs/edge-trust.crt"
    }
    edge_pki.issue(config, [], ("papaia.localhost",))  # what `pki-issue` does before `up`
    ca = edge_pki.ca_paths(config)[0].read_text()
    assert bundle.read_text() == PLATFORM_CA + ca
    assert bundle.read_text().count("BEGIN CERTIFICATE") == 2


def test_the_bundle_follows_a_replaced_edge_ca_and_is_not_rewritten_without_change(tmp_path):
    config = _config(tmp_path)
    edge_pki.issue(config, [], ("papaia.localhost",))
    edge_reach.generate_override(config)
    bundle = edge_pki.trust_bundle_path(config)
    before = bundle.stat().st_mtime_ns
    edge_reach.generate_override(config)
    assert bundle.stat().st_mtime_ns == before
    old = edge_pki.ca_paths(config)[0].read_text()
    edge_pki.issue(config, [], ("other.localhost",))  # other domains: a new CA
    new = edge_pki.ca_paths(config)[0].read_text()
    assert new != old
    assert bundle.read_text() == PLATFORM_CA + new


def test_only_the_active_profiles_get_an_entry(tmp_path):
    config = _config(tmp_path, COMPOSE_PROFILES="keycloak,nginx,librechat,work")
    edge_reach.generate_override(config)
    assert set(_written(config)) == {"librechat", "papaia-work-bff"}


def test_a_domain_gets_the_trust_but_no_host_mapping(tmp_path):
    config = _config(
        tmp_path,
        PAPAIA_HOST="https://papaia.example.org",
        OIDC_ISSUER="https://auth.papaia.example.org/realms/papaia",
    )
    edge_reach.generate_override(config)
    entry = _written(config)["librechat"]
    assert "extra_hosts" not in entry
    assert entry["environment"] == {"NODE_EXTRA_CA_CERTS": "/certs/edge-trust.crt"}


DOMAIN = {
    "PAPAIA_HOST": "https://papaia.example.org",
    "OIDC_ISSUER": "https://auth.papaia.example.org/realms/papaia",
}
PUBLIC_A = "-----BEGIN CERTIFICATE-----\nUFVCTElDQQ==\n-----END CERTIFICATE-----"
PUBLIC_B = "-----BEGIN CERTIFICATE-----\nUFVCTElDQg==\n-----END CERTIFICATE-----"


@pytest.fixture
def host_roots(tmp_path, monkeypatch) -> Path:
    """The host's file of public roots, as distributions write it: with comments."""
    path = tmp_path / "ca-certificates.crt"
    path.write_text(f"# Größte CA\n{PUBLIC_A}\n\n# Another\n{PUBLIC_B}\n", encoding="utf-8")
    monkeypatch.setattr(edge_pki, "PUBLIC_ROOTS", (str(tmp_path / "missing"), str(path)))
    return path


def test_with_a_public_issuer_the_bundle_also_holds_the_hosts_public_roots(tmp_path, host_roots):
    # A certificate of a public CA set on the issuer's proxy host (#1146).
    config = _config(tmp_path, **DOMAIN)
    edge_pki.issue(config, [], ("papaia.example.org",))
    edge_reach.generate_override(config)
    ca = edge_pki.ca_paths(config)[0].read_text()
    bundle = edge_pki.trust_bundle_path(config)
    assert bundle.read_text() == f"{PLATFORM_CA}{ca}{PUBLIC_A}\n{PUBLIC_B}\n"
    assert _written(config)["papaia-work-bff"] == {
        "environment": {"WORK_OIDC_CA_FILE": "/certs/edge-trust.crt"}
    }
    before = bundle.stat().st_mtime_ns
    edge_reach.generate_override(config)
    edge_pki.issue(config, [], ("papaia.example.org",))
    assert bundle.stat().st_mtime_ns == before


def test_a_local_issuer_adds_no_public_roots(tmp_path, host_roots):
    config = _config(tmp_path)
    edge_reach.generate_override(config)
    assert edge_pki.trust_bundle_path(config).read_text() == PLATFORM_CA


def test_before_there_is_a_ca_the_public_roots_make_no_bundle(tmp_path, host_roots):
    config = _config(tmp_path, **DOMAIN)
    (config / "certs" / "local-ca.crt").unlink(missing_ok=True)
    assert edge_pki.write_trust_bundle(config) is None
    assert not edge_pki.trust_bundle_path(config).exists()


def test_a_ca_the_host_trusts_itself_is_named_once(tmp_path, host_roots):
    config = _config(tmp_path, **DOMAIN)
    host_roots.write_text(PLATFORM_CA + PUBLIC_A + "\n")
    edge_reach.generate_override(config)
    assert edge_pki.trust_bundle_path(config).read_text() == f"{PLATFORM_CA}{PUBLIC_A}\n"


def test_a_host_without_a_file_of_roots_keeps_the_two_cas(tmp_path, monkeypatch):
    monkeypatch.setattr(edge_pki, "PUBLIC_ROOTS", (str(tmp_path / "missing"),))
    config = _config(tmp_path, **DOMAIN)
    edge_reach.generate_override(config)
    assert edge_pki.trust_bundle_path(config).read_text() == PLATFORM_CA


def test_with_a_certificate_bundle_of_the_operator_the_services_keep_what_they_trust(
    tmp_path, host_roots
):
    # An override of the operator that sorts before the generated one keeps its effect.
    from lib import setup_answers

    config = _config(tmp_path, **DOMAIN)
    (config / setup_answers.RECORD_FILE).write_text("answers:\n  tls: /etc/papaia/edge.pem\n")
    assert edge_reach.generate_override(config) is None
    assert not edge_pki.trust_bundle_path(config).exists()


def test_the_bundle_with_the_hosts_own_roots_can_be_loaded(tmp_path):
    import ssl

    if not edge_pki.public_roots():
        pytest.skip("this host keeps its public roots elsewhere")
    config = _config(tmp_path, **DOMAIN)
    (config / "certs" / "local-ca.crt").unlink()
    edge_pki.issue(config, [], ("papaia.example.org",))
    context = ssl.create_default_context(cafile=str(edge_pki.trust_bundle_path(config)))
    assert len(context.get_ca_certs()) > 10


@pytest.mark.parametrize(
    ("issuer", "public"),
    [
        ("https://auth.example.org/realms/papaia", True),
        ("https://auth.itest.papaia.localhost:52143/realms/papaia", False),
        ("https://localhost:8110/realms/papaia", False),
        ("", False),
        ("https://[broken", False),
    ],
)
def test_which_issuer_a_public_ca_can_certify(issuer, public):
    assert edge_pki.public_issuer({"OIDC_ISSUER": issuer}) is public


def test_a_local_issuer_without_the_edge_ca_only_maps_the_name(tmp_path):
    config = _config(tmp_path)
    (config / "answers.yaml").write_text("answers:\n  tls: acme\n")
    from lib import setup_answers

    (config / setup_answers.RECORD_FILE).write_text("answers:\n  tls: acme\n")
    edge_reach.generate_override(config)
    entry = _written(config)["librechat"]
    assert entry == {"extra_hosts": ["auth.itest.papaia.localhost:host-gateway"]}
    assert not edge_pki.trust_bundle_path(config).exists()


@pytest.mark.parametrize(
    "changes",
    [
        {"OIDC_ISSUER": "https://host.docker.internal:8110/realms/papaia"},
        {"REVERSE_PROXY_PROVIDER": "no_proxy"},
        {"REVERSE_PROXY_PROVIDER": "external"},
        {"AUTH_PROVIDER": "external_oidc", "OIDC_ISSUER": "https://idp.example.org/realms/x"},
        {"OIDC_ISSUER": ""},
        {"COMPOSE_PROFILES": "keycloak,nginx"},
    ],
)
def test_nothing_is_written_where_the_services_reach_the_provider_another_way(
    tmp_path, changes
):
    config = _config(tmp_path, **changes)
    stale = config / "overrides" / edge_reach.OVERRIDE
    stale.parent.mkdir()
    stale.write_text("services: {}\n")
    assert edge_reach.generate_override(config) is None
    assert not stale.exists()


def test_the_override_is_part_of_the_core_overrides_run(tmp_path):
    config = _config(tmp_path)
    written = gen_override.generate_overrides(config, Path(__file__).resolve().parents[2])
    assert config / "overrides" / edge_reach.OVERRIDE in written


def test_the_trust_variables_are_the_ones_the_compose_files_use():
    root = Path(__file__).resolve().parents[2] / "src"
    files = {
        "librechat": "ai/librechat",
        "localai": "ai/localai",
        "qdrant-mcp": "ai/rag",
        "qdrant-ingest": "ai/rag",
        "connect": "infra/connect",
        "knowledge-map-mcp": "ai/knowledge-map",
        "papaia-work-bff": "infra/work",
        "papaia-memory": "infra/memory",
    }
    assert set(files) == set(edge_reach.SERVICES)
    for name, directory in files.items():
        profile, variable = edge_reach.SERVICES[name]
        service = yaml.safe_load((root / directory / "docker-compose.yml").read_text())[
            "services"
        ][name]
        assert profile in service["profiles"]
        assert service["environment"][variable] == "/certs/local-ca.crt"
        assert any("host.docker.internal" in h for h in service["extra_hosts"])


# ── add-ons: the services under `local_ca_env` ───────────────────────────────

CERTS = "${PAPAIA_CONFIG_DIR}/certs:/certs:ro"
HOST = "auth.itest.papaia.localhost:host-gateway"
# As papaia-addons' paperless: the app and its MCP server talk to the identity provider.
PAPERLESS = {
    "services": {
        "paperless": {
            "environment": {"REQUESTS_CA_BUNDLE": "/certs/local-ca.crt", "OTHER": "x"},
            "extra_hosts": ["host.docker.internal:host-gateway"],
            "volumes": [CERTS, "paperless-data:/usr/src/paperless/data"],
        },
        "paperless-mcp": {
            "environment": ["SSL_CERT_FILE=/certs/local-ca.crt", "OIDC_ISSUER_URL=${OIDC_ISSUER}"],
            "volumes": [CERTS],
        },
        "broker": {"image": "redis"},
    }
}
PAPERLESS_CA_ENV = {"paperless": ["REQUESTS_CA_BUNDLE"], "paperless-mcp": ["SSL_CERT_FILE"]}


def _addon(
    tmp_path: Path, config: Path, name: str, compose: dict, local_ca_env=None,
    env: str = "", active: bool = True, **entry,
) -> Path:
    path = tmp_path / "addons" / name
    path.mkdir(parents=True)
    manifest = {"name": name}
    if local_ca_env is not None:
        manifest["local_ca_env"] = local_ca_env
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest))
    (path / "docker-compose.yml").write_text(yaml.safe_dump(compose))
    if env:
        (config / "addons" / name).mkdir(parents=True)
        (config / "addons" / name / ".env").write_text(env)
    deployed = yaml.safe_load((config / "deployment.yaml").read_text()) if (
        config / "deployment.yaml"
    ).exists() else {"addons": []}
    deployed["addons"].append({"name": name, "path": str(path), "active": active, **entry})
    (config / "deployment.yaml").write_text(yaml.safe_dump(deployed))
    return path


def _addon_written(config: Path, name: str) -> dict | None:
    path = edge_reach.addon_override_path(config, name)
    return yaml.safe_load(path.read_text())["services"] if path.exists() else None


def test_an_addon_service_naming_the_local_ca_gets_the_name_and_the_bundle(tmp_path):
    config = _config(tmp_path)
    _addon(tmp_path, config, "paperless", PAPERLESS, PAPERLESS_CA_ENV)

    written = edge_reach.generate_addon_overrides(config, tmp_path)

    path = config / "overrides" / "addons" / "docker-compose.paperless-edge-reach.override.yml"
    assert written == [path]
    assert _addon_written(config, "paperless") == {
        "paperless": {
            "extra_hosts": [HOST],
            "environment": {"REQUESTS_CA_BUNDLE": "/certs/edge-trust.crt"},
        },
        "paperless-mcp": {
            "extra_hosts": [HOST],
            "environment": {"SSL_CERT_FILE": "/certs/edge-trust.crt"},
        },
    }
    assert edge_pki.trust_bundle_path(config).read_text() == PLATFORM_CA


def test_the_addon_override_is_applied_with_the_addon(tmp_path):
    # `addon start` and `start --addons` hand the add-on's files in overrides/addons/ to
    # docker compose after its own compose file.
    from lib import deployment

    config = _config(tmp_path)
    _addon(tmp_path, config, "paperless", PAPERLESS, PAPERLESS_CA_ENV)
    edge_reach.generate_addon_overrides(config, tmp_path)

    assert deployment.addon_override_files(config, "paperless") == [
        edge_reach.addon_override_path(config, "paperless")
    ]


def test_a_variable_left_to_the_systems_roots_is_left_alone(tmp_path):
    # As qdrant-connect: SSL_CERT_FILE stays empty unless the operator sets the local CA.
    compose = {
        "services": {
            "qdrant-mcp": {
                "environment": {"SSL_CERT_FILE": "${QDRANT_MCP_SSL_CERT_FILE:-}"},
                "volumes": [CERTS],
            }
        }
    }
    config = _config(tmp_path)
    _addon(tmp_path, config, "qdrant-connect", compose, {"qdrant-mcp": ["SSL_CERT_FILE"]})
    edge_reach.generate_addon_overrides(config, tmp_path)
    assert _addon_written(config, "qdrant-connect") == {"qdrant-mcp": {"extra_hosts": [HOST]}}


def test_a_variable_the_operator_points_at_the_local_ca_gets_the_bundle(tmp_path):
    compose = {
        "services": {
            "qdrant-mcp": {
                "environment": {"SSL_CERT_FILE": "${QDRANT_MCP_SSL_CERT_FILE:-}"},
                "volumes": [CERTS],
            }
        }
    }
    config = _config(tmp_path)
    _addon(
        tmp_path, config, "qdrant-connect", compose, {"qdrant-mcp": "SSL_CERT_FILE"},
        env="QDRANT_MCP_SSL_CERT_FILE=/certs/local-ca.crt\n",
    )
    edge_reach.generate_addon_overrides(config, tmp_path)
    assert _addon_written(config, "qdrant-connect")["qdrant-mcp"]["environment"] == {
        "SSL_CERT_FILE": "/certs/edge-trust.crt"
    }


@pytest.mark.parametrize(
    "volume",
    [
        "${PAPAIA_CONFIG_DIR:-/srv/papaia}/certs:/etc/papaia-ca:ro",
        {"type": "bind", "source": "${PAPAIA_CONFIG_DIR}/certs", "target": "/etc/papaia-ca"},
    ],
)
def test_the_bundle_is_named_where_the_service_mounts_the_certs(tmp_path, volume):
    compose = {
        "services": {
            "wiki": {
                "environment": {"MW_OIDC_CA_FILE": "/etc/papaia-ca/local-ca.crt"},
                "volumes": [volume],
            }
        }
    }
    config = _config(tmp_path)
    _addon(tmp_path, config, "mediawiki", compose, {"wiki": ["MW_OIDC_CA_FILE"]})
    edge_reach.generate_addon_overrides(config, tmp_path)
    assert _addon_written(config, "mediawiki")["wiki"]["environment"] == {
        "MW_OIDC_CA_FILE": "/etc/papaia-ca/edge-trust.crt"
    }


def test_a_service_without_the_certs_directory_only_gets_the_name(tmp_path):
    # A single mounted file has no bundle beside it in the container.
    compose = {
        "services": {
            "app": {
                "environment": {"SSL_CERT_FILE": "/ca/local-ca.crt"},
                "volumes": ["${PAPAIA_CONFIG_DIR}/certs/local-ca.crt:/ca/local-ca.crt:ro"],
            }
        }
    }
    config = _config(tmp_path)
    _addon(tmp_path, config, "single", compose, {"app": ["SSL_CERT_FILE"], "missing": ["X"]})
    edge_reach.generate_addon_overrides(config, tmp_path)
    assert _addon_written(config, "single") == {"app": {"extra_hosts": [HOST]}}


def test_an_addon_on_a_domain_gets_the_trust_but_no_host_mapping(tmp_path):
    config = _config(
        tmp_path,
        PAPAIA_HOST="https://papaia.example.org",
        OIDC_ISSUER="https://auth.papaia.example.org/realms/papaia",
    )
    _addon(tmp_path, config, "paperless", PAPERLESS, PAPERLESS_CA_ENV)
    edge_reach.generate_addon_overrides(config, tmp_path)
    assert _addon_written(config, "paperless")["paperless"] == {
        "environment": {"REQUESTS_CA_BUNDLE": "/certs/edge-trust.crt"}
    }


@pytest.mark.parametrize(
    "changes",
    [
        {"OIDC_ISSUER": "https://host.docker.internal:8110/realms/papaia"},
        {"REVERSE_PROXY_PROVIDER": "no_proxy"},
        {"AUTH_PROVIDER": "external_oidc", "OIDC_ISSUER": "https://idp.example.org/realms/x"},
        {"OIDC_ISSUER": ""},
    ],
)
def test_no_addon_override_where_the_provider_is_reached_another_way(tmp_path, changes):
    config = _config(tmp_path, **changes)
    _addon(tmp_path, config, "paperless", PAPERLESS, PAPERLESS_CA_ENV)
    stale = edge_reach.addon_override_path(config, "paperless")
    stale.parent.mkdir(parents=True)
    stale.write_text("services: {}\n")
    assert edge_reach.generate_addon_overrides(config, tmp_path) == []
    assert not stale.exists()


def test_an_addon_without_local_ca_env_gets_none(tmp_path):
    config = _config(tmp_path)
    _addon(tmp_path, config, "plain", PAPERLESS)
    assert edge_reach.generate_addon_overrides(config, tmp_path) == []
    assert _addon_written(config, "plain") is None


def test_the_file_of_an_addon_no_longer_registered_goes(tmp_path):
    config = _config(tmp_path)
    _addon(tmp_path, config, "paperless", PAPERLESS, PAPERLESS_CA_ENV)
    folder = config / "overrides" / "addons"
    folder.mkdir(parents=True)
    gone = folder / "docker-compose.n8n-edge-reach.override.yml"
    gone.write_text("services: {}\n")
    own = folder / "docker-compose.n8n-ports.override.yml"  # an operator's own file
    own.write_text("services: {}\n")

    edge_reach.generate_addon_overrides(config, tmp_path)

    assert not gone.exists() and own.exists()
    assert _addon_written(config, "paperless") is not None


def test_the_addon_overrides_are_part_of_the_core_overrides_run(tmp_path):
    config = _config(tmp_path)
    _addon(tmp_path, config, "paperless", PAPERLESS, PAPERLESS_CA_ENV, active=False)
    gen_override.generate_overrides(config, Path(__file__).resolve().parents[2])
    assert _addon_written(config, "paperless") is not None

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

from lib import edge_pki, edge_reach, gen_override

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not available")

ISSUER = "https://auth.itest.papaia.localhost:52143/realms/papaia"
ALL_PROFILES = "keycloak,nginx,librechat,localai,rag,connect,knowledge-map,work"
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

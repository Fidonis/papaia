"""The administration UI of agentgateway and the gateway's own login to its database
(lib/agentgateway_access.py, src/ai/agentgateway): what `render` writes with and without the
signing keys of the realm, who gets the superuser's password, and where the UI is reached."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
import yaml
from install_helpers import REPO, Installation, run_cli
from test_agentgateway import FLAGS, _config, _give_keys, _override, _profiles, _set

from lib import agentgateway, agentgateway_access, audit, common, direct_ports, ingress

SRC = REPO / "src"
COMPOSE = yaml.safe_load(
    (SRC / "ai" / "agentgateway" / "docker-compose.yml").read_text(encoding="utf-8"))


def _jwk(kid: str, **more: str) -> dict:
    """A synthetic public key of 2048 bits."""
    modulus = base64.urlsafe_b64encode(b"\xd1" * 256).rstrip(b"=").decode()
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": modulus,
            "e": "AQAB"} | more


KEY_SET = {"keys": [_jwk("sign", x5t="not-kept"), _jwk("encrypt", use="enc", alg="RSA-OAEP")]}


@pytest.fixture
def installation(tmp_path: Path) -> Installation:
    inst = Installation(tmp_path, list(FLAGS))
    inst.setup(*FLAGS)
    _profiles(inst.config, "agentgateway")
    run_cli(inst.repo, inst.config, "render")
    _give_keys(inst.config)
    run_cli(inst.repo, inst.config, "render")
    return inst


def _render(inst: Installation) -> dict:
    run_cli(inst.repo, inst.config, "render")
    return _config(inst)


def _with_keys(inst: Installation) -> dict:
    agentgateway_access.write_keys(inst.config, KEY_SET)
    return _render(inst)


def _variables(inst: Installation) -> dict:
    return _override(inst)["services"]["agentgateway"]["environment"]


def _read(inst: Installation, rel: Path) -> str:
    return (inst.config / rel).read_text(encoding="ascii").strip()


def test_without_the_signing_keys_the_ui_is_off_and_the_rest_is_complete(installation):
    config = _config(installation)
    assert "ui" not in config and "ui" not in config["gateways"]
    assert config["config"]["storage"] == {"mode": "readOnly"}
    assert agentgateway_access.KEYS_FILE.name in agentgateway_access.off_reason(
        installation.config)
    # Set already: the configuration read again while the gateway runs brings no variables.
    assert {"OIDC_COOKIE_SECRET", "AGENTGATEWAY_CLIENT_SECRET"} <= set(_variables(installation))


def test_with_the_keys_the_ui_signs_in_at_the_realm_for_the_admin_role(installation):
    env = common.parse_env_file(installation.config / ".env")
    config = _with_keys(installation)
    assert agentgateway_access.off_reason(installation.config) is None
    assert config["gateways"]["ui"] == {"port": 15002}
    assert config["ui"]["gateways"] == ["ui"]
    policies = config["ui"]["policies"]
    assert set(policies) == {"oidc", "authorization"}
    assert policies["authorization"] == {"rules": ['"agentgateway-admin" in jwt.roles']}
    url = env["AGENTGATEWAY_PUBLIC_URL"]
    assert url.startswith("https://agentgateway.")
    assert policies["oidc"] == {
        "issuer": env["OIDC_ISSUER"],
        "authorizationEndpoint": env["OIDC_AUTH_URL"],
        "tokenEndpoint": env["OIDC_TOKEN_URL"],
        "jwks": {"file": "/etc/agentgateway/ui-keys.json"},
        "clientId": "agentgateway",
        "clientSecret": "$AGENTGATEWAY_CLIENT_SECRET",
        "redirectURI": f"{url}/api/auth/callback",
        "credentials": "session",
    }
    secret = common.parse_env_file(
        installation.config / "infra/keycloak/.env")["KC_AGENTGATEWAY_CLIENT_SECRET"]
    assert len(secret) >= 32
    assert _variables(installation)["AGENTGATEWAY_CLIENT_SECRET"] == secret
    assert secret not in (installation.config / agentgateway.CONFIG_FILE).read_text("utf-8")
    stored = json.loads((installation.config / agentgateway_access.KEYS_FILE).read_bytes())
    assert [k["kid"] for k in stored["keys"]] == ["sign"] and "x5t" not in stored["keys"][0]


def test_the_gateway_never_gets_the_password_of_the_superuser(installation):
    superuser = _read(installation, agentgateway.DB_PASSWORD_FILE)
    server = _read(installation, agentgateway_access.DB_PASSWORD_FILE)
    assert superuser != server
    override = (installation.config / agentgateway.OVERRIDE).read_text(encoding="utf-8")
    assert superuser not in override
    assert _variables(installation)["AGW_DB_PASSWORD"] == server
    url = _config(installation)["config"]["logging"]["database"]["url"]
    assert url.startswith("postgres://agentgateway_server:$AGW_DB_PASSWORD@agentgateway-db:")
    assert "secrets" not in COMPOSE["services"]["agentgateway"]


@pytest.mark.parametrize(("rel", "values", "named"), [
    (".env", {"AUTH_PROVIDER": "external_oidc"}, "AUTH_PROVIDER"),
    (".env", {"AGENTGATEWAY_PUBLIC_URL": ""}, "AGENTGATEWAY_PUBLIC_URL"),
    (".env", {"OIDC_TOKEN_URL": ""}, "OIDC_TOKEN_URL"),
    ("infra/keycloak/.env",
     {"KC_AGENTGATEWAY_CLIENT_SECRET": "GENERATE_KC_AGENTGATEWAY_CLIENT_SECRET"},
     "KC_AGENTGATEWAY_CLIENT_SECRET"),
])
def test_a_sign_in_that_cannot_work_is_not_configured(installation, rel, values, named):
    agentgateway_access.write_keys(installation.config, KEY_SET)
    _set(installation.config / rel, **values)
    assert named in agentgateway_access.off_reason(installation.config)
    document = {"config": {}, "gateways": {}}
    variables: dict[str, str] = {}
    agentgateway_access.apply(installation.config, document, variables)
    assert "ui" not in document and document["gateways"] == {}
    assert "AGENTGATEWAY_CLIENT_SECRET" in variables


@pytest.mark.parametrize("content", [b"{", b'{"keys": []}', b"[]"])
def test_a_key_file_without_a_signing_key_leaves_the_ui_off(installation, content):
    path = installation.config / agentgateway_access.KEYS_FILE
    path.write_bytes(content)
    assert "ui-keys.json" in agentgateway_access.off_reason(installation.config)
    assert "ui" not in _render(installation)


def test_unchanged_keys_leave_the_file_and_a_set_without_one_is_refused(installation):
    agentgateway_access.write_keys(installation.config, KEY_SET)
    path = installation.config / agentgateway_access.KEYS_FILE
    before = path.stat().st_ino
    agentgateway_access.write_keys(installation.config, KEY_SET)
    assert path.stat().st_ino == before and path.stat().st_mode & 0o777 == 0o644
    with pytest.raises(audit.AuditError):
        agentgateway_access.write_keys(installation.config, {"keys": [_jwk("e", use="enc")]})
    assert path.stat().st_ino == before


def test_the_ui_and_its_api_change_nothing_and_the_gateway_waits_for_its_role():
    gateway = COMPOSE["services"]["agentgateway"]
    assert gateway["environment"] == {
        "UI_READ_ONLY": "true",
        # Public roots of the image and the installation's CA: either alone replaces.
        "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
        "SSL_CERT_DIR": f"{agentgateway_access.MOUNT}/{agentgateway_access.CA_FILE.parent.name}",
    }
    assert gateway["depends_on"]["agentgateway-db-maintenance"] == {
        "condition": "service_healthy"}
    upkeep = COMPOSE["services"]["agentgateway-db-maintenance"]
    assert upkeep["healthcheck"]["test"] == ["CMD", "sh", "/opt/papaia-db/ready.sh"]
    assert "agentgateway_server_password" in upkeep["secrets"]
    assert COMPOSE["secrets"]["agentgateway_server_password"]["file"] == (
        "${PAPAIA_CONFIG_DIR}/" + agentgateway_access.DB_PASSWORD_FILE.as_posix())


def test_the_upkeep_runs_statements_on_the_rows_as_their_owner_alone():
    """A trigger or a view of the owner runs with the rights of who runs the statement."""
    folder = SRC / "ai" / "agentgateway" / "db"
    setup = (folder / "setup.sql").read_text(encoding="utf-8")
    statements = [line for line in setup.splitlines() if not line.startswith("--")]
    assert not [s for s in statements if "request_logs" in s]
    upkeep = (folder / "maintain.sh").read_text(encoding="utf-8")
    assert 'run agentgateway "$superuser" setup.sql' in upkeep
    assert 'run agentgateway_server "$server" maintain.sql' in upkeep
    scrub = (folder / "scrub.sql").read_text(encoding="utf-8")
    assert scrub.count("SET search_path = pg_catalog AS") == 3
    assert "'DROP TRIGGER'" in scrub


def test_the_realm_has_the_role_in_papaia_admin_and_the_client_one_callback(installation):
    realm = json.loads((installation.config
                        / "infra/keycloak/realm-import/papaia-realm.json").read_text("utf-8"))
    roles = {r["name"]: r for r in realm["roles"]["realm"]}
    assert "agentgateway-admin" in roles
    assert "agentgateway-admin" in roles["papaia-admin"]["composites"]["realm"]
    (client,) = [c for c in realm["clients"] if c["clientId"] == "agentgateway"]
    url = common.parse_env_file(installation.config / ".env")["AGENTGATEWAY_PUBLIC_URL"]
    assert client["redirectUris"] == [f"{url}/api/auth/callback"]
    assert not client["publicClient"] and not client["directAccessGrantsEnabled"]


def test_the_proxy_and_the_direct_port_reach_the_ui_and_nothing_else():
    (host,) = [h for h in ingress.CORE_PROXY_HOSTS if h[0] == "agentgateway"]
    assert (host[2], host[4], host[5]) == ("AGENTGATEWAY_PUBLIC_URL", "agentgateway", 15002)
    (port,) = [p for p in direct_ports.CORE_DIRECT_PORTS if p.service == "agentgateway"]
    assert (port.variable, port.default, port.target) == ("AGENTGATEWAY_EXT_PORT", 8201, 15002)


@pytest.mark.parametrize(("flags", "expected"), [
    (("--app-host=http://host.docker.internal", "--reverse-proxy-provider=no_proxy"),
     "http://localhost:8201"),
    (("--app-host=https://papaia.example.org",), "https://agentgateway.papaia.example.org"),
])
def test_setup_derives_the_address_of_the_ui(tmp_path, flags, expected):
    inst = Installation(tmp_path, list(flags))
    inst.setup(*flags)
    assert common.parse_env_file(inst.config / ".env")["AGENTGATEWAY_PUBLIC_URL"] == expected


def test_an_address_the_operator_chose_is_kept(tmp_path):
    inst = Installation(tmp_path, list(FLAGS))
    inst.setup(*FLAGS)
    _set(inst.config / ".env", AGENTGATEWAY_PUBLIC_URL="https://gw.example.net")
    inst.setup(*FLAGS)
    env = common.parse_env_file(inst.config / ".env")
    assert env["AGENTGATEWAY_PUBLIC_URL"] == "https://gw.example.net"


def test_setting_up_again_gives_an_older_installation_the_secret_and_the_address(tmp_path):
    """What `upgrade` does to an installation that has neither yet: the realm import names
    the client's secret, so without it nothing would render."""
    inst = Installation(tmp_path, list(FLAGS))
    inst.setup(*FLAGS)
    for rel, key in ((".env", "AGENTGATEWAY_PUBLIC_URL"),
                     ("infra/keycloak/.env", "KC_AGENTGATEWAY_CLIENT_SECRET")):
        path = inst.config / rel
        path.write_bytes(b"".join(line for line in path.read_bytes().splitlines(keepends=True)
                                  if not line.startswith(f"{key}=".encode())))
    inst.setup()
    secret = common.parse_env_file(inst.config / "infra/keycloak/.env")[
        "KC_AGENTGATEWAY_CLIENT_SECRET"]
    assert secret and not common.is_placeholder(secret)
    assert common.parse_env_file(inst.config / ".env")["AGENTGATEWAY_PUBLIC_URL"]
    run_cli(inst.repo, inst.config, "render")

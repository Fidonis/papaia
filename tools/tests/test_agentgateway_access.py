"""The administration UI of agentgateway and the gateway's own login to its database
(lib/agentgateway_access.py, src/ai/agentgateway): what `render` writes with and without the
signing keys of the realm, who gets the superuser's password, and where the UI is reached."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from install_helpers import REPO, Installation, run_cli
from test_agentgateway import FLAGS, _config, _give_keys, _override, _profiles, _set

from lib import (
    agentgateway,
    agentgateway_access,
    audit,
    common,
    config_owner,
    direct_ports,
    ingress,
    model_file,
    realm_sync,
)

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
    # Over the list: `in` over one string would also find the role inside a longer one.
    assert policies["authorization"] == {
        "rules": ['jwt.roles.exists(r, r == "agentgateway-admin")']}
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
        "SSL_CERT_DIR": agentgateway_access.CA_FOLDER,
    }
    # Waited for, not required: a failing upkeep keeps no model from being served.
    assert gateway["depends_on"]["agentgateway-db-maintenance"] == {
        "condition": "service_healthy", "required": False}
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


def test_the_editor_role_is_given_on_purpose_and_part_of_no_composite(installation):
    realm = json.loads((installation.config
                        / "infra/keycloak/realm-import/papaia-realm.json").read_text("utf-8"))
    roles = {r["name"]: r for r in realm["roles"]["realm"]}
    assert "agentgateway-editor" in roles
    for role in roles.values():
        assert "agentgateway-editor" not in role.get("composites", {}).get("realm", []), role
    # A composite made by hand is taken back with the next realm sync.
    assert "agentgateway-editor" in realm_sync.NOT_IN_ADMIN


def test_the_notice_of_the_ui_names_where_models_are_changed(installation):
    """ADR 0056: the UI stays read-only and says who changes models and where."""
    assert "ui-notice" not in [r["name"] for r in _config(installation)["routes"]]
    (route,) = [r for r in _with_keys(installation)["routes"] if r["name"] == "ui-notice"]

    assert route["gateways"] == ["ui"]
    ((match),) = route["matches"]
    assert match["method"] == "GET"
    pattern = match["path"]["regex"]
    assert re.search(pattern, "/ui/assets/index-CBnCUS7A.js")
    for other in ("/ui/assets/editor.api-DiAoigfM.js", "/ui/assets/index-a.css", "/api/config",
                  "/ui/assets/index-a.js/../../api/config", "/v1/models"):
        assert not re.search(pattern, other), other
    said = route["policies"]["transformations"]["response"]["body"]
    assert agentgateway_access.NOTICE_SHIPPED in said
    assert "papaia-manager" in said and "agentgateway-editor" in said
    assert route["policies"]["buffer"]["response"]["maxBytes"] >= 4 * 1024 * 1024
    assert route["backends"] == [{"internal": "forward"}]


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
    """What `upgrade` does to an installation that has neither yet."""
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
    assert "agentgateway" in _realm_clients(inst)


def _realm_clients(inst: Installation) -> list[str]:
    realm = json.loads((inst.config / "infra/keycloak/realm-import/papaia-realm.json")
                       .read_text(encoding="utf-8"))
    return [client["clientId"] for client in realm["clients"]]


@pytest.mark.parametrize("value", [None, ""])
def test_a_missing_client_secret_leaves_the_client_out_and_renders(tmp_path, value):
    """With an external identity provider `start` adds no new secret of the bundled Keycloak
    to a checkout moved by hand."""
    inst = Installation(tmp_path, list(FLAGS))
    inst.setup(*FLAGS)
    keycloak = inst.config / "infra/keycloak/.env"
    key = agentgateway_access.SECRET_KEY
    keycloak.write_bytes(b"".join(
        line for line in keycloak.read_bytes().splitlines(keepends=True)
        if not line.startswith(f"{key}=".encode()))
        + (b"" if value is None else f"{key}={value}\n".encode()))
    _set(inst.config / ".env", AUTH_PROVIDER="external_oidc")
    run_cli(inst.repo, inst.config, "sync-env")
    assert common.parse_env_file(keycloak).get(key) == value
    run_cli(inst.repo, inst.config, "render")
    clients = _realm_clients(inst)
    assert "agentgateway" not in clients and "oauth2-proxy" in clients


def test_the_upkeep_runs_as_the_owner_of_the_configuration(installation):
    """Also when a setup run as root wrote UID=0: without capabilities root reads no
    password file of another account."""
    _set(installation.config / ".env", UID="0", GID="0")
    run_cli(installation.repo, installation.config, "render")
    owner = installation.config.stat()
    assert _override(installation)["services"]["agentgateway-db-maintenance"] == {
        "user": f"{owner.st_uid}:{owner.st_gid}"}


def _as_root(monkeypatch) -> set[str]:
    """A test does not run as root: the account of the run and the owner are faked for
    lib/config_owner.py alone. Returns the names of what is handed back."""
    handed: set[str] = set()

    def chown(path, uid, gid, *, dir_fd=None, follow_symlinks=True):
        assert (uid, gid, follow_symlinks) == (4242, 4242, False)
        handed.add(Path(path).name)

    def fchown(fd, uid, gid):
        handed.add(Path(os.readlink(f"/proc/self/fd/{fd}")).name)

    as_root = SimpleNamespace(**{n: getattr(os, n) for n in dir(os) if not n.startswith("__")})
    as_root.geteuid, as_root.chown, as_root.fchown = lambda: 0, chown, fchown
    monkeypatch.setattr(config_owner, "os", as_root)
    monkeypatch.setattr(config_owner, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(config_owner, "owner_of", lambda st: (4242, 4242))
    return handed


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="needs Linux")
def test_what_a_run_as_root_renders_goes_back_to_the_owner(installation, monkeypatch):
    handed = _as_root(monkeypatch)

    agentgateway_access.write_keys(installation.config, KEY_SET)
    agentgateway.render(installation.config, installation.repo)

    assert {"db-password", "server-db-password", "replay-db-password", "secrets", "config",
            "config.yaml", "ui-keys.json", "model-keys.json",
            agentgateway.OVERRIDE.name} <= handed, sorted(handed)


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="needs Linux")
@pytest.mark.parametrize("hand_back_fails", [False, True])
def test_what_a_failed_run_as_root_made_goes_back_too(installation, monkeypatch,
                                                      hand_back_fails):
    """The key file of the operator is read after the secrets are written."""
    handed = _as_root(monkeypatch)
    (installation.config / agentgateway.DB_PASSWORD_FILE).unlink()
    target = installation.config / model_file.KEYS_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("keys: [\n", encoding="utf-8")
    if hand_back_fails:
        def refuse(*args, **kwargs):
            raise OSError("not permitted")

        monkeypatch.setattr(config_owner, "give_back", refuse)

    # The failure of the run is the one reported, also when the hand-back fails too.
    with pytest.raises(agentgateway.AgentGatewayError, match="keys.yaml"):
        agentgateway.render(installation.config, installation.repo)

    assert hand_back_fails or "db-password" in handed, sorted(handed)


def _upkeep(tmp_path: Path, passwords: dict[str, str], setup_exit: int = 0):
    """One round of db/maintain.sh with a stand-in for psql; whether the mark that
    db/ready.sh asks for stands, and what psql was called with."""
    script = (SRC / "ai" / "agentgateway" / "db" / "maintain.sh").read_text(encoding="utf-8")
    mark, calls = tmp_path / "ready", tmp_path / "calls"
    mark.write_text("left from before")
    for folder in ("secrets", "bin"):
        (tmp_path / folder).mkdir()
    for name, value in passwords.items():
        (tmp_path / "secrets" / name).write_text(value)
    stand_ins = {
        "psql": f'echo "$@" >> {calls}\ncase "$*" in *setup.sql*) exit {setup_exit} ;; esac\n'
                'echo t\n',
        # The pause after the round ends the script.
        "sleep": 'kill -TERM "$PPID"\n',
    }
    for name, body in stand_ins.items():
        (tmp_path / "bin" / name).write_text("#!/bin/sh\n" + body)
        (tmp_path / "bin" / name).chmod(0o755)
    script = script.replace("/run/secrets", str(tmp_path / "secrets"))
    script = script.replace("/tmp/papaia-roles-ready", str(mark))
    done = subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, timeout=30, check=False,
        env={**os.environ, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"})
    assert done.returncode == 0, done.stderr
    return mark.exists(), calls.read_text() if calls.exists() else ""


PASSWORDS = {"agentgateway_db_password": "one", "agentgateway_server_password": "two",
             "agentgateway_replay_password": "three"}
posix_sh = pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None, reason="needs sh")


@posix_sh
def test_the_mark_of_the_upkeep_stands_after_a_setup_that_succeeded(tmp_path):
    ready, calls = _upkeep(tmp_path, PASSWORDS)
    assert ready and "setup.sql" in calls and "maintain.sql" in calls


@posix_sh
def test_a_setup_that_fails_takes_the_mark_away(tmp_path):
    ready, calls = _upkeep(tmp_path, PASSWORDS, setup_exit=3)
    assert not ready and "setup.sql" in calls and "maintain.sql" not in calls


@posix_sh
@pytest.mark.parametrize("name", list(PASSWORDS))
@pytest.mark.parametrize("value", [None, ""])
def test_a_password_that_cannot_be_read_reaches_no_statement(tmp_path, name, value):
    """setup.sql would set an empty password for a role whose file it cannot read."""
    passwords = {k: v for k, v in PASSWORDS.items() if k != name}
    if value is not None:
        passwords[name] = value
    ready, calls = _upkeep(tmp_path, passwords)
    assert not ready and not calls

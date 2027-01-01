"""The address `keycloak:8443` with an external Keycloak (lib/idp_bridge.py, ADR 0060): when
the bridge runs, what its configuration lets through -- where an `haproxy` binary is at hand
against a provider with a certificate of its own CA -- and whom an add-on trusts."""

from __future__ import annotations

import http.client
import http.server
import json
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

import pytest
import yaml
from hang_guard import seconds as hang_timeout
from stack_helpers import NOW, FakeDocker, ps_line

from lib import (
    addons,
    comm_matrix,
    common,
    compat,
    deployment,
    doctor,
    gen_override,
    idp_bridge,
    images,
    link,
    pki,
    render_core,
    resolve,
    topology,
)
from lib.status import CommandResult

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src" / "infra" / "idp-bridge"
ISSUER = "https://login.example.org/realms/corp"


def _root(**values: str) -> dict[str, str]:
    return {"AUTH_PROVIDER": "external_oidc", "OIDC_ISSUER": ISSUER,
            "COMPOSE_PROFILES": "litellm,idp-bridge", **values}


def _config(tmp_path: Path, **values: str) -> Path:
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    text = "".join(f"{k}={v}\n" for k, v in _root(**values).items())
    (config / ".env").write_text(text, encoding="utf-8")
    return config


# ── when it runs ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("issuer", "expected"),
    [
        (ISSUER, ("login.example.org", 443, "", "corp", "login.example.org")),
        ("https://Login.Example.org:8443/auth/realms/a.b",
         ("login.example.org", 8443, "/auth", "a.b", "login.example.org:8443")),
        (ISSUER + "/", ("login.example.org", 443, "", "corp", "login.example.org")),
    ],
)
def test_the_parts_of_a_realm_address(issuer, expected):
    found = idp_bridge.parse(issuer)
    assert (found.host, found.port, found.prefix, found.realm, found.authority) == expected


@pytest.mark.parametrize(
    ("issuer", "reason"),
    [
        ("https://login.example.org/oauth2/default", "not the address of a Keycloak realm"),
        ("https://login.example.org/tenant/v2.0", "not the address of a Keycloak realm"),
        ("https://login.example.org/realms/", "not the address of a Keycloak realm"),
        ("", "not the address of a Keycloak realm"),
        ("http://login.example.org/realms/corp", "not https"),
        ("https://login.example.org/realms/master", "master realm"),
        ("https://192.0.2.7/realms/corp", "IP address"),
        ("https://localhost:8443/realms/corp", "does not lead out"),
        ("https://auth.papaia.localhost/realms/corp", "does not lead out"),
        ("https://keycloak:8443/realms/corp", "does not lead out"),
        ("https://user@login.example.org/realms/corp", "more than an address"),
        ("https://login.example.org/realms/corp?x=1", "more than an address"),
        ("https://login.example.org/realms/a b", "characters"),
        ("https://login.example.org/realms/a\"b", "characters"),
        ("https://login.example.org/../realms/corp", "characters"),
        ("https://login.example.org/realms/%{x}", "characters"),
    ],
)
def test_an_issuer_the_bridge_cannot_stand_for(issuer, reason):
    with pytest.raises(idp_bridge.IssuerError, match=reason):
        idp_bridge.parse(issuer)
    root = _root(OIDC_ISSUER=issuer)
    assert idp_bridge.target(root) is None and idp_bridge.problem(root)


def test_the_bundled_keycloak_has_no_bridge_and_no_note():
    root = {"AUTH_PROVIDER": "internal_keycloak", "OIDC_ISSUER": ISSUER}
    assert idp_bridge.target(root) is None and idp_bridge.problem(root) is None


@pytest.mark.parametrize(
    ("values", "before", "after"),
    [
        ({}, "librechat,nginx", "librechat,idp-bridge,nginx"),
        ({}, "librechat,idp-bridge,nginx", "librechat,idp-bridge,nginx"),
        ({"OIDC_ISSUER": "https://idp.example.org/oauth2"}, "librechat,idp-bridge", "librechat"),
        ({"AUTH_PROVIDER": "internal_keycloak"}, "keycloak,idp-bridge", "keycloak"),
        ({"AUTH_PROVIDER": "internal_keycloak"}, "keycloak", "keycloak"),
    ],
)
def test_setup_derives_the_profile_from_the_provider(values, before, after):
    tree = {"": _root(COMPOSE_PROFILES=before, **values)}
    assert resolve.derive_idp_bridge_profile(tree)[""]["COMPOSE_PROFILES"] == after


# ── the service ─────────────────────────────────────────────────────────────


def test_the_service_is_hardened_and_has_the_name_of_keycloak():
    service = yaml.safe_load((SRC / "docker-compose.yml").read_text("utf-8"))["services"][
        idp_bridge.SERVICE]
    assert service["profiles"] == [idp_bridge.PROFILE]
    assert service["read_only"] is True and service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["user"] == "${UID:-1000}:${GID:-1000}"
    assert service["networks"] == {"papaia-net": {"aliases": ["keycloak"]}}
    assert "ports" not in service and "environment" not in service
    assert str(idp_bridge.HEALTH_PORT) in " ".join(service["healthcheck"]["test"])
    bridge = images.compose_services(REPO)
    assert bridge[idp_bridge.SERVICE] == bridge["link-gateway"]
    assert idp_bridge.SERVICE not in compat.NEVER_ATTACHABLE


def test_the_platform_pki_issues_the_certificate_for_the_name_keycloak():
    found = pki.core_requests(REPO, {idp_bridge.PROFILE})
    assert [r.dns for r in found if r.name == idp_bridge.SERVICE] == [("keycloak",)]
    assert idp_bridge.SERVICE not in {r.name for r in pki.core_requests(REPO, {"keycloak"})}


def test_the_configuration_follows_the_issuer_and_goes_with_the_profile(tmp_path):
    config = _config(tmp_path)
    path = idp_bridge.render(config)
    assert path == config / idp_bridge.CONFIG_FILE
    assert "login.example.org:443" in path.read_text("utf-8")
    _config(tmp_path, OIDC_ISSUER="https://sso.example.org/realms/corp")
    idp_bridge.render(config)
    assert "login.example.org" not in path.read_text("utf-8")
    _config(tmp_path, AUTH_PROVIDER="internal_keycloak", COMPOSE_PROFILES="keycloak")
    assert idp_bridge.render(config) is None and not path.exists()


def test_an_issuer_changed_by_hand_stops_the_render(tmp_path):
    config = _config(tmp_path, OIDC_ISSUER="https://idp.example.org/oauth2")
    with pytest.raises(idp_bridge.IssuerError, match="papaia-ctl setup"):
        idp_bridge.render(config)


def test_the_refused_paths_reach_haproxy_as_written():
    config = idp_bridge.haproxy_config(idp_bridge.parse(ISSUER))
    line = next(row for row in config.splitlines() if "path_reg" in row)
    word = line.split("path_reg -i ", 1)[1]
    # In single quotes HAProxy changes nothing; unquoted it takes a backslash away.
    assert word[0] == word[-1] == "'" and "'" not in word[1:-1]
    refused = re.compile(word[1:-1], re.IGNORECASE)
    for path in ("/realms/corp/x;y", "/realms/corp/..;/master", "/realms/corp/x\\y",
                 "/realms/corp/..\\master", "/realms/corp/%2E%2E/x", "/realms/corp//x"):
        assert refused.search(path), path
    assert not refused.search("/realms/corp/.well-known/openid-configuration")


# ── the bridge as HAProxy runs it ───────────────────────────────────────────

needs_haproxy = pytest.mark.skipif(
    shutil.which("haproxy") is None or shutil.which("openssl") is None,
    reason="haproxy and openssl are needed",
)


def _certificate(folder: Path, name: str) -> tuple[Path, Path]:
    folder.mkdir(parents=True, exist_ok=True)
    key, crt = folder / "tls.key", folder / "tls.crt"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "1",
         "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}"],
        check=True, capture_output=True, timeout=hang_timeout(),
    )
    return key, crt


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class _Provider(http.server.BaseHTTPRequestHandler):
    seen: list[tuple[str, str, dict[str, str]]] = []

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        headers = {k.lower(): v for k, v in self.headers.items()}
        type(self).seen.append((self.command, self.path, headers))
        body = json.dumps({"issuer": "the provider"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = _answer  # noqa: N815 - the names http.server calls

    def log_message(self, *args) -> None:
        pass


def _configured(tmp_path: Path, issuer: idp_bridge.Issuer, provider_port: int,
                port: int, local: int, roots: Path) -> Path:
    """The rendered configuration with the paths, ports and the resolver of this host."""
    text = idp_bridge.haproxy_config(issuer)
    server = f"    server provider {issuer.host}:{issuer.port} "
    assert server in text and " resolvers docker resolve-prefer ipv4 init-addr none" in text
    for old, new in (
        ("/run/papaia/tls", str(tmp_path / "bridge")),
        (f"ca-file {idp_bridge.ROOTS_DIR} ", f"ca-file {roots} "),
        ("bind :8443", f"bind 127.0.0.1:{port}"),
        (f"127.0.0.1:{idp_bridge.HEALTH_PORT}", f"127.0.0.1:{local}"),
        (server, f"    server provider 127.0.0.1:{provider_port} "),
        (" resolvers docker resolve-prefer ipv4 init-addr none", ""),
    ):
        assert old in text, old
        text = text.replace(old, new)
    path = tmp_path / "haproxy.cfg"
    path.write_text(text, encoding="utf-8")
    return path


@needs_haproxy
@pytest.mark.parametrize("issuer", [ISSUER, "https://login.example.org:8443/auth/realms/a.b"])
def test_the_configuration_is_valid_haproxy(tmp_path, issuer):
    _certificate(tmp_path / "bridge", "keycloak")
    text = idp_bridge.haproxy_config(idp_bridge.parse(issuer))
    path = tmp_path / "haproxy.cfg"
    roots = tmp_path / "roots"
    roots.mkdir()
    shutil.copy(tmp_path / "bridge" / "tls.crt", roots / "one.crt")
    path.write_text(text.replace("/run/papaia/tls", str(tmp_path / "bridge"))
                    .replace(f"ca-file {idp_bridge.ROOTS_DIR} ", f"ca-file {roots} "), "utf-8")
    done = subprocess.run(["haproxy", "-c", "-f", str(path)], capture_output=True, text=True,
                          timeout=hang_timeout())
    assert done.returncode == 0, done.stderr
    assert "WARNING" not in done.stderr, done.stderr


@pytest.fixture
def bridge(tmp_path, request):
    """A running bridge: (ask, provider requests, local port). The parameter is the issuer and
    the name in the provider's certificate."""
    issuer_url, certified = getattr(request, "param", (ISSUER, "login.example.org"))
    issuer = idp_bridge.parse(issuer_url)
    key, crt = _certificate(tmp_path / "provider", certified)
    _certificate(tmp_path / "bridge", "keycloak")
    roots = tmp_path / "roots"
    roots.mkdir()
    shutil.copy(crt, roots / "company.crt")

    handler = type("Provider", (_Provider,), {"seen": []})
    provider = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(crt, key)
    names: list[str | None] = []
    context.sni_callback = lambda _sock, name, _ctx: names.append(name)
    provider.socket = context.wrap_socket(provider.socket, server_side=True)
    provider.handle_error = lambda *args: None  # a refused handshake is what a test wants
    threading.Thread(target=provider.serve_forever, daemon=True).start()

    port, local = _free_port(), _free_port()
    config = _configured(tmp_path, issuer, provider.server_port, port, local, roots)
    process = subprocess.Popen(["haproxy", "-db", "-f", str(config)],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    trust = ssl.create_default_context(cafile=str(tmp_path / "bridge" / "tls.crt"))

    def ask(path: str, method: str = "GET", headers: dict[str, str] | None = None,
            body: bytes | None = None, plain: bool = False) -> tuple[int, dict, bytes]:
        raw = socket.create_connection(("127.0.0.1", local if plain else port), timeout=20)
        # The name an add-on checks the certificate for.
        sock = raw if plain else trust.wrap_socket(raw, server_hostname="keycloak")
        connection = http.client.HTTPConnection("keycloak", 8443)
        connection.sock = sock
        try:
            connection.putrequest(method, path, skip_host=bool(headers and "Host" in headers))
            for name, value in (headers or {}).items():
                connection.putheader(name, value)
            if body is not None:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            answer = connection.getresponse()
            return answer.status, {k.lower(): v for k, v in answer.getheaders()}, answer.read()
        finally:
            connection.close()

    deadline = time.monotonic() + hang_timeout()
    while True:
        try:
            if ask("/healthz", plain=True)[0] == 200:
                break
        except OSError:
            pass
        if process.poll() is not None or time.monotonic() > deadline:
            process.kill()
            pytest.fail(process.communicate()[0].decode(errors="replace"))
        time.sleep(0.1)
    try:
        yield ask, handler.seen, names
    finally:
        process.terminate()
        process.wait(hang_timeout())
        provider.shutdown()
        provider.server_close()


@needs_haproxy
def test_the_paths_of_the_realm_pass_under_the_names_of_the_issuer(bridge):
    ask, seen, names = bridge
    token = "/realms/corp/protocol/openid-connect/token"
    status_, _, body = ask(token, "POST", {"Authorization": "Basic x"}, b"grant_type=x")
    assert status_ == 200 and json.loads(body) == {"issuer": "the provider"}
    assert ask("/admin/realms/corp/users?search=a%20b&first=0")[0] == 200
    assert ask("/realms/corp")[0] == 200
    assert [(m, p) for m, p, _ in seen] == [
        ("POST", token), ("GET", "/admin/realms/corp/users?search=a%20b&first=0"),
        ("GET", "/realms/corp"),
    ]
    assert {h["host"] for _, _, h in seen} == {"login.example.org"}
    assert seen[0][2]["authorization"] == "Basic x"
    assert set(names) == {"login.example.org"}


@needs_haproxy
@pytest.mark.parametrize(
    "bridge", [("https://login.example.org:9443/auth/realms/corp", "login.example.org")],
    indirect=True)
def test_a_path_in_front_of_the_realms_is_added_once(bridge):
    ask, seen, _ = bridge
    for path in ("/realms/corp/x", "/auth/realms/corp/x", "/admin/realms/corp/users",
                 "/auth/admin/realms/corp/users"):
        assert ask(path)[0] == 200
    assert [p for _, p, _ in seen] == [
        "/auth/realms/corp/x", "/auth/realms/corp/x",
        "/auth/admin/realms/corp/users", "/auth/admin/realms/corp/users",
    ]
    assert {h["host"] for _, _, h in seen} == {"login.example.org:9443"}
    assert ask("/auth/auth/realms/corp/x")[0] == 403
    assert ask("/auth/realms/master/x")[0] == 403


@needs_haproxy
def test_nothing_but_the_realm_passes(bridge):
    ask, seen, _ = bridge
    refused = [
        "/", "/realms", "/realms/", "/realms/master", "/admin/realms", "/admin/realms/",
        "/realms/master/protocol/openid-connect/token", "/admin/realms/master/users",
        "/admin/master/console/", "/admin/serverinfo", "/metrics", "/health",
        "/realms/corporate/x", "/realms/corp2", "/REALMS/corp/x",
        "/realms/corp/../master/x", "/realms/corp/./x", "/realms/corp/..",
        "/realms/corp/%2e%2e/master/x", "/realms/corp/%2E./master/x",
        "/realms/corp/..%2fmaster/x", "/realms/corp/%252e%252e/master/x",
        "/realms/corp//x", "//realms/corp/x", "/realms/corp/x;y=/..", "/realms/corp%2f..",
        "/realms/corp/%5c..%5cmaster", "/realms/corp/%3bx",
        "/realms/corp/x;y", "/realms/corp/..;/master/x", "/realms/corp/x\\y",
        "/admin/realms/corp/..\\..\\master/users",
    ]
    assert {path: ask(path)[0] for path in refused} == dict.fromkeys(refused, 403)
    assert ask("/issuer")[0] == 403 and ask("/healthz")[0] == 403
    assert seen == []


@needs_haproxy
def test_a_caller_names_no_address_and_no_certificate(bridge):
    ask, seen, _ = bridge
    forged = {
        "X-Forwarded-For": "192.0.2.1", "X-Forwarded-Host": "evil.example.org",
        "X-Forwarded-Proto": "http", "X-Forwarded-Port": "1", "x-forwarded-client-cert": "x",
        "Forwarded": "for=192.0.2.1", "X-Real-IP": "192.0.2.1", "X-Client-IP": "192.0.2.1",
        "True-Client-IP": "192.0.2.1", "CF-Connecting-IP": "192.0.2.1", "Via": "1.1 x",
        "SSL-Client-Cert": "x", "X-SSL-Client-Cert": "x", "X-Original-URL": "/admin",
        "Client-Cert": "x", "Host": "evil.example.org", "Accept": "application/json",
    }
    assert ask("/realms/corp/x", headers=forged)[0] == 200
    (_, _, headers), = seen
    assert headers["host"] == "login.example.org" and headers["accept"] == "application/json"
    assert not {name.lower() for name in forged} - {"host", "accept"} & set(headers)


@needs_haproxy
@pytest.mark.parametrize("bridge", [(ISSUER, "other.example.org")], indirect=True)
def test_a_provider_with_another_name_in_its_certificate_is_not_talked_to(bridge):
    ask, seen, _ = bridge
    assert ask("/realms/corp/x")[0] == 503
    status_, headers, _ = ask("/issuer", plain=True)
    assert status_ == 503 and seen == []
    assert "certificate" in headers["x-bridge-error"].lower()
    assert "x-bridge-error" not in ask("/realms/corp/x")[1]


@needs_haproxy
def test_the_local_question_reads_the_discovery_document(bridge):
    ask, seen, _ = bridge
    assert ask("/issuer", plain=True)[0] == 200
    assert ask("/realms/corp/x", plain=True)[0] == 403
    assert [p for _, p, _ in seen] == ["/realms/corp/.well-known/openid-configuration"]


# ── add-ons: the network ────────────────────────────────────────────────────

MANIFEST = {
    "name": "flow",
    "networks": {"app_network": "${PAPAIA_PROJECT:-papaia}-flow-net",
                 "attach": ["nginx-proxy-manager", "keycloak"]},
    "local_ca_env": {"control": ["SSL_CERT_FILE"], "api": "SSL_CERT_FILE",
                     "other": ["SSL_CERT_FILE", "REQUIRED_ROLES"]},
}
COMPOSE = """
x-certs: &certs
  type: bind
  source: ${PAPAIA_CONFIG_DIR:?set in .env}/certs
  target: /certs
services:
  control:
    environment:
      SSL_CERT_FILE: ${FLOW_CA:-}
      TOKEN_URL: https://keycloak:8443/realms/${FLOW_REALM:-papaia}/protocol/openid-connect/token
    volumes: [*certs]
  api:
    environment: [SSL_CERT_FILE=/certs/local-ca.crt]
    volumes: ["${PAPAIA_CONFIG_DIR}/certs:/certs:ro"]
  smoke:
    profiles: [actions]
    environment: {SSL_CERT_FILE: "${FLOW_CA:-}"}
    volumes: [*certs]
  other:
    environment: {SSL_CERT_FILE: /own/ca.pem, REQUIRED_ROLES: user}
    volumes: [*certs]
  apart:
    environment: {SSL_CERT_FILE: "${FLOW_CA:-}"}
"""


def _addon(tmp_path: Path, config: Path, *, attach=("nginx-proxy-manager", "keycloak"),
           env: str = "FLOW_CA=/certs/local-ca.crt\n") -> dict:
    manifest = {**MANIFEST, "networks": {**MANIFEST["networks"], "attach": list(attach)}}
    folder = tmp_path / "flow"
    folder.mkdir(exist_ok=True)
    (folder / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), "utf-8")
    (folder / "docker-compose.yml").write_text(COMPOSE, "utf-8")
    bundle = config / "addons" / "flow"
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / ".env").write_text(env, "utf-8")
    deployment.save(config, {"addons": [{"name": "flow", "active": True, "path": str(folder)}]})
    return manifest


def test_the_bridge_joins_the_network_of_an_add_on_under_keycloaks_name(tmp_path):
    config = _config(tmp_path)
    path = gen_override.generate_override(_addon(tmp_path, config), config)
    doc = yaml.safe_load(path.read_text("utf-8"))
    assert doc["services"] == {
        "nginx-proxy-manager": {"networks": ["papaia-flow-net"]},
        "idp-bridge": {"networks": {"papaia-flow-net": {"aliases": ["keycloak"]}}},
    }


@pytest.mark.parametrize("values", [
    {"AUTH_PROVIDER": "internal_keycloak", "COMPOSE_PROFILES": "keycloak"},
    {"OIDC_ISSUER": "https://idp.example.org/oauth2", "COMPOSE_PROFILES": "litellm"},
])
def test_without_the_bridge_the_attachment_stays_as_it_is(tmp_path, values):
    config = _config(tmp_path, **values)
    path = gen_override.generate_override(_addon(tmp_path, config), config)
    services = yaml.safe_load(path.read_text("utf-8"))["services"]
    assert services["keycloak"] == {"networks": ["papaia-flow-net"]}
    assert "idp-bridge" not in services


# ── add-ons: whom they trust ────────────────────────────────────────────────


@pytest.fixture
def ca(tmp_path):
    """Two CAs: (the platform's trust bundle, a file of public roots)."""
    made = []
    for name in ("platform", "public"):
        _, crt = _certificate(tmp_path / f"ca-{name}", name)
        made.append(crt.read_text("utf-8"))
    return made


def _trusting(tmp_path, monkeypatch, ca, *, roots=True, **values) -> Path:
    config = _config(tmp_path, **values)
    bundle = pki.trust_bundle_path(config)
    bundle.parent.mkdir(parents=True, exist_ok=True)
    bundle.write_text(ca[0], "utf-8")
    source = tmp_path / "public-roots.crt"
    if roots:
        source.write_text(f"# a comment, with ümlaut\n{ca[1]}", "utf-8")
    monkeypatch.setattr(idp_bridge, "_ROOT_FILES", (str(source),))
    monkeypatch.setattr(idp_bridge.ssl, "get_default_verify_paths",
                        lambda: type("Paths", (), {"openssl_cafile": None}))
    return config


def _environments(config: Path) -> dict | None:
    gen_override.generate_addon_ssl_cert_overrides(config, "external_oidc", REPO)
    path = config / "overrides" / "addons" / "docker-compose.flow-ssl-cert.override.yml"
    if not path.is_file():
        return None
    return {k: v["environment"] for k, v in yaml.safe_load(path.read_text("utf-8"))[
        "services"].items()}


def test_the_ca_file_holds_the_platform_ca_and_the_public_roots(tmp_path, monkeypatch, ca):
    config = _trusting(tmp_path, monkeypatch, ca)
    path = idp_bridge.write_addon_ca(config)
    context = ssl.create_default_context(cafile=str(path))
    assert len(context.get_ca_certs()) == 2
    assert path.stat().st_mode & 0o777 == 0o644
    # A run that finds no public roots keeps them, and still follows the platform CA.
    (tmp_path / "public-roots.crt").unlink()
    _, other = _certificate(tmp_path / "ca-next", "next")
    pki.trust_bundle_path(config).write_text(ca[0] + other.read_text("utf-8"), "utf-8")
    context = ssl.create_default_context(cafile=str(idp_bridge.write_addon_ca(config)))
    assert len(context.get_ca_certs()) == 3


def test_the_ca_file_follows_the_trust_bundle_and_goes_with_the_bridge(
        tmp_path, monkeypatch, ca):
    config = _trusting(tmp_path, monkeypatch, ca)
    pki._write_trust_bundle(config, ca[0])
    assert (config / idp_bridge.ADDON_CA).is_file()
    _config(tmp_path, AUTH_PROVIDER="internal_keycloak", COMPOSE_PROFILES="keycloak")
    gen_override.generate_addon_ssl_cert_overrides(config, "internal_keycloak", REPO)
    assert not (config / idp_bridge.ADDON_CA).exists()


def test_an_add_on_that_attaches_keycloak_trusts_both_addresses(tmp_path, monkeypatch, ca):
    config = _trusting(tmp_path, monkeypatch, ca)
    _addon(tmp_path, config)
    trusted = {"SSL_CERT_FILE": "/certs/trust/idp-ca.pem"}
    assert _environments(config) == {
        "control": trusted,
        "api": trusted,
        # Not under local_ca_env, but it names a file an external provider never makes.
        "smoke": trusted,
        # A file of its own is cleared as before, and so is what is no CA file.
        "other": {"SSL_CERT_FILE": "", "REQUIRED_ROLES": ""},
    }


def test_a_ca_variable_the_operator_emptied_names_the_file_as_well(tmp_path, monkeypatch, ca):
    config = _trusting(tmp_path, monkeypatch, ca)
    _addon(tmp_path, config, env="FLOW_CA=\n")
    found = _environments(config)
    assert found["control"] == {"SSL_CERT_FILE": "/certs/trust/idp-ca.pem"}
    assert "smoke" not in found


CLEARED = {
    "control": {"SSL_CERT_FILE": ""}, "api": {"SSL_CERT_FILE": ""},
    "other": {"SSL_CERT_FILE": "", "REQUIRED_ROLES": ""},
}


def _core_environments(config: Path) -> dict[str, dict[str, str]]:
    gen_override.generate_ssl_cert_override(config, "external_oidc")
    path = config / "overrides" / "docker-compose.ssl-cert.override.yml"
    services = yaml.safe_load(path.read_text("utf-8"))["services"]
    return {name: body["environment"] for name, body in services.items()}


def test_the_core_trusts_a_provider_with_a_certificate_of_the_company_ca(
        tmp_path, monkeypatch, ca):
    """Without the file the sign-in of Mein Bereich, the workplace and oauth2-proxy fails at
    the provider's certificate, although its root was imported."""
    found = _core_environments(_trusting(tmp_path, monkeypatch, ca))
    file = "/certs/trust/idp-ca.pem"
    assert {name for name, env in found.items() if env.get("SSL_CERT_FILE") == file} == set(
        gen_override._SSL_CERT_SERVICES)
    assert found["papaia-work-bff"]["WORK_OIDC_CA_FILE"] == file
    assert found["librechat"] == {"NODE_EXTRA_CA_CERTS": file}
    # The address of the bundled Keycloak stays cleared.
    assert found["qdrant-mcp"]["OIDC_JWKS_URL"] == ""


def test_the_core_keeps_the_roots_of_its_images_without_the_file(tmp_path, monkeypatch, ca):
    found = _core_environments(_trusting(tmp_path, monkeypatch, ca, roots=False))
    assert {value for env in found.values() for value in env.values()} == {""}
    assert "librechat" not in found


def test_no_core_service_is_left_on_the_missing_local_ca(tmp_path):
    """Every service whose compose file names `local-ca.crt` as its one CA file."""
    named = set()
    for path in (REPO / "src").rglob("docker-compose.yml"):
        for name, body in (yaml.safe_load(path.read_text("utf-8")).get("services") or {}).items():
            env = body.get("environment") or {}
            if isinstance(env, dict) and env.get("SSL_CERT_FILE") == "/certs/local-ca.crt":
                named.add(name)
    assert named <= set(gen_override._SSL_CERT_SERVICES)
    assert {"papaia-memory", "nginx-proxy-manager-auth"} <= named


def test_an_add_on_that_does_not_attach_keycloak_keeps_the_public_roots(
        tmp_path, monkeypatch, ca):
    config = _trusting(tmp_path, monkeypatch, ca)
    _addon(tmp_path, config, attach=("nginx-proxy-manager",))
    assert _environments(config) == CLEARED


def test_with_a_provider_that_is_no_keycloak_nothing_changes(tmp_path, monkeypatch, ca):
    config = _trusting(tmp_path, monkeypatch, ca, COMPOSE_PROFILES="litellm",
                       OIDC_ISSUER="https://idp.example.org/oauth2")
    _addon(tmp_path, config)
    assert _environments(config) == CLEARED
    assert not (config / idp_bridge.ADDON_CA).exists()


def test_without_public_roots_the_variables_are_cleared_and_it_is_said(
        tmp_path, monkeypatch, ca, capsys):
    config = _trusting(tmp_path, monkeypatch, ca, roots=False)
    _addon(tmp_path, config)
    assert _environments(config) == CLEARED
    assert "ca-certificates" in capsys.readouterr().err


# ── add-ons: what they are told ─────────────────────────────────────────────


def test_an_add_on_is_offered_the_endpoints_at_the_bridge(tmp_path):
    config = _config(tmp_path, OIDC_TOKEN_URL="https://login.example.org/t")
    values = addons.core_values(config, _addon(tmp_path, config))
    base = "https://keycloak:8443/realms/corp/protocol/openid-connect"
    assert values["OIDC_TOKEN_URL"] == f"{base}/token"
    assert values["OIDC_JWKS_URL"] == f"{base}/certs"
    assert values["OIDC_ISSUER"] == ISSUER
    apart = _addon(tmp_path, config, attach=("nginx-proxy-manager",))
    assert addons.core_values(config, apart)["OIDC_TOKEN_URL"] == "https://login.example.org/t"


def test_keycloak_is_no_inactive_service_while_the_bridge_runs():
    core = compat.resolve_core_target(REPO)
    found = compat.evaluate_addon("flow", MANIFEST, core, active_profiles=["idp-bridge", "nginx"])
    assert not any("keycloak" in warning for warning in found.warnings)
    found = compat.evaluate_addon("flow", MANIFEST, core, active_profiles=["nginx"])
    assert any("keycloak" in warning for warning in found.warnings)


# ── several machines ────────────────────────────────────────────────────────


def _two_nodes(**placement: str) -> topology.Topology:
    return topology.parse({
        "mode": "distributed", "controller": "internal",
        "nodes": {"internal": {"address": "10.0.2.10", "executor": "local"},
                  "edge": {"address": "10.0.1.10"}},
        "placement": placement,
    })


ACTIVE = ["nginx", "oauth2-proxy", "idp-bridge", "librechat", "litellm", "manager"]


def test_the_edges_to_keycloak_lead_to_the_bridge():
    plan = link.plan(_two_nodes(nginx="edge", litellm="edge"), ACTIVE, _root())
    route, = [r for r in plan.for_node("edge").routes if r.host == "keycloak"]
    assert (route.port, route.target_node, route.target_host) == (8443, "internal", "idp-bridge")
    assert not route.required
    assert plan.for_node("internal").inbound["keycloak"] == ("idp-bridge", 8443, ["edge"])
    moved = link.plan(_two_nodes(**{"idp-bridge": "edge"}), ACTIVE, _root())
    assert moved.for_node("edge").inbound["keycloak"][0] == "idp-bridge"
    without = link.plan(_two_nodes(nginx="edge"), [p for p in ACTIVE if p != "idp-bridge"],
                        _root())
    assert "keycloak" not in without.for_node("edge").aliases


def test_an_add_on_goes_where_the_bridge_is():
    topo = _two_nodes(**{"idp-bridge": "edge"})
    manifest = {"name": "x", "networks": {"app_network": "x-net", "attach": ["keycloak"]}}
    active = topology.active_services(ACTIVE)
    assert topology.default_addon_node(topo, REPO, manifest, active) == "edge"
    problem = topology.placement_problem(topo, REPO, manifest, "internal", active)
    assert problem and "idp-bridge (edge)" in problem
    assert topology.placement_problem(topo, REPO, manifest, "edge", active) is None


# ── doctor and the matrix ───────────────────────────────────────────────────


def _doctor(config: Path, answer: CommandResult, state: str = "running"):
    line = ps_line("papaia-idp-bridge-1", state, "Up 5 minutes (healthy)", "idp-bridge",
                   "papaia-idp-bridge", "tls-bridge")
    docker = FakeDocker([line])

    def run(argv, timeout=None):
        if argv[:2] == ["docker", "exec"]:
            assert tuple(argv[3:]) == idp_bridge.ASK_ISSUER
            return answer
        return docker(argv, timeout)

    ctx = doctor.Context(config, REPO, run=run, probes=doctor.Probes(), now=NOW)
    return doctor.check_idp_bridge(ctx)


def _answers(**document: str) -> CommandResult:
    return CommandResult(0, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n"
                            + json.dumps(document), "")


def test_doctor_reaches_the_provider_through_the_bridge(tmp_path, monkeypatch, ca):
    config = _trusting(tmp_path, monkeypatch, ca)
    _addon(tmp_path, config, env="FLOW_REALM=corp\n")
    idp_bridge.write_addon_ca(config)
    assert _doctor(config, _answers(issuer=ISSUER)).status == doctor.PASS
    found = _doctor(config, _answers(issuer="https://other.example.org/realms/corp"))
    assert found.status == doctor.FAIL and "other.example.org" in found.summary
    head = "HTTP/1.1 503 Service Unavailable\r\n"
    for more, reason in (("x-bridge-error: -; certificate verify failed\r\n",
                          "certificate verify failed"),
                         ("x-bridge-error: ; \r\n", "does not resolve")):
        found = _doctor(config, CommandResult(0, f"{head}{more}\r\n<html>503</html>", ""))
        assert found.status == doctor.FAIL and reason in found.summary
    found = _doctor(config, CommandResult(1, "", "no such container"))
    assert found.status == doctor.FAIL and "no answer" in found.summary
    assert _doctor(config, _answers(issuer=ISSUER), state="exited").status == doctor.FAIL


def test_doctor_names_an_add_on_with_another_realm_and_a_missing_ca_file(tmp_path):
    config = _config(tmp_path)
    _addon(tmp_path, config)
    found = _doctor(config, _answers(issuer=ISSUER))
    assert found.status == doctor.WARN
    assert "add-on flow asks for the realm papaia, not corp" in found.summary
    assert "ca-certificates" in found.summary


def test_doctor_reports_the_check_only_with_the_bridge(tmp_path):
    assert "idp_bridge" not in doctor.CHECK_NAMES
    assert doctor.parse_skip(["idp_bridge"]) == ["idp_bridge"]
    for profiles, reported in (("litellm,idp-bridge", True), ("keycloak", False)):
        config = _config(tmp_path, COMPOSE_PROFILES=profiles)
        report = doctor.run_checks(
            config, REPO, skip=[*doctor.CHECK_NAMES, "idp_bridge"],
            run=FakeDocker([]), now=NOW)
        assert ("idp_bridge" in {c.name for c in report.checks}) is reported


def test_the_matrix_names_the_address_of_the_provider(tmp_path):
    config = _config(tmp_path, OIDC_ISSUER="https://sso.example.org:8443/realms/corp")
    rows = [r for r in comm_matrix.routes(config, REPO) if r["id"] == "K-38"]
    assert [(r["to_address"], r["ports"]) for r in rows] == [("sso.example.org", [8443])]
    _config(tmp_path, AUTH_PROVIDER="internal_keycloak", COMPOSE_PROFILES="keycloak")
    assert "K-38" not in {r["id"] for r in comm_matrix.routes(config, REPO)}


def test_a_render_that_the_issuer_stops_says_so(tmp_path, monkeypatch):
    config = _config(tmp_path, OIDC_ISSUER="https://idp.example.org/oauth2")
    monkeypatch.setattr(render_core, "ensure_relay_sender", lambda *a: None)
    monkeypatch.setattr(render_core, "BASE_RENDER_TARGETS", [])
    monkeypatch.setattr(render_core.memory_profile, "ensure_files", lambda *a, **k: None)
    with pytest.raises(render_core.RenderError, match="idp-bridge"):
        render_core.render(config, REPO)
    assert common.parse_env_file(config / ".env")["COMPOSE_PROFILES"]

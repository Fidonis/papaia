"""Keycloak's calls to an upstream identity provider trust the installation's trust bundle
(docs/pki.md "Company CA certificates", docs/federation.md).

Keycloak runs with the image, the `certs` mount and `KC_TRUSTSTORE_PATHS` of
src/infra/keycloak/docker-compose.yml; its `certs` folder holds a trust bundle with a
platform CA and a company root. Stand-ins for the provider (nginx) serve an OpenID
discovery document over TLS, and Keycloak fetches it as it does for a provider it brokers
to: the admin API's `identity-provider/import-config`, which goes through the same HTTP
client as the code exchange and the keys.

Checked: a provider with a certificate of the company root is read; one of an unknown CA
and one with the company root for another host name are refused; a provider with a
certificate of a public CA is read (skipped without a way out to the internet). After the
company root has left the bundle and Keycloak was restarted, the company provider is
refused and the public one still read.

Needs Docker and openssl; skipped without them. The project name (prefix of every Docker
object) and the address range (a /24) can be set with PAPAIA_KEYCLOAK_TRUST_TEST_PROJECT and
PAPAIA_KEYCLOAK_TRUST_TEST_SUBNET so the test does not collide with other stacks.
"""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import live_names
import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "src" / "infra" / "keycloak" / "docker-compose.yml"
PROJECT = live_names.project("keycloak-trust-test", "PAPAIA_KEYCLOAK_TRUST_TEST_PROJECT")
SUBNET = live_names.subnet("PAPAIA_KEYCLOAK_TRUST_TEST_SUBNET")
NGINX = (
    "nginx:1.31.2-alpine@sha256:54f2a904c251d5a34adf545a72d32515a15e08418dae0266e23be2e18c66fefa"
)
NETWORK = f"{PROJECT}-net"
DOMAIN = "trust-test.example"
# A public provider's discovery document: its certificate chains to a public CA.
PUBLIC_DISCOVERY = "https://accounts.google.com/.well-known/openid-configuration"


def _docker_available() -> bool:
    if shutil.which("docker") is None or shutil.which("openssl") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


pytestmark = pytest.mark.skipif(
    not _docker_available(), reason="Docker or openssl is not available"
)

_PROVIDER = """
events {}
http {
    server {
        listen 8443 ssl;
        ssl_certificate /tls/tls.crt;
        ssl_certificate_key /tls/tls.key;
        location / {
            default_type application/json;
            return 200 '%s';
        }
    }
}
"""


def _docker(*args: str, check: bool = True, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=check
    )


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], capture_output=True, text=True, check=True)


def _root(d: Path, name: str) -> None:
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(d / f"{name}.key"), "-out", str(d / f"{name}.crt"), "-days", "30",
            "-subj", f"/CN={name} root", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # fmt: skip


def _leaf(d: Path, ca: str, host: str, out: Path) -> None:
    out.mkdir(parents=True)
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(out / "tls.key"), "-out", str(out / "tls.csr"),
            "-subj", f"/CN={host}")  # fmt: skip
    (out / "tls.ext").write_text(
        f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n"
        "basicConstraints=critical,CA:FALSE\n",
        encoding="ascii",
    )
    openssl("x509", "-req", "-in", str(out / "tls.csr"), "-CA", str(d / f"{ca}.crt"),
            "-CAkey", str(d / f"{ca}.key"), "-CAcreateserial", "-days", "7",
            "-extfile", str(out / "tls.ext"), "-out", str(out / "tls.crt"))  # fmt: skip
    (out / "tls.key").chmod(0o644)  # read by nginx's master, any uid


def _keycloak_service() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["keycloak"]


class Installation:
    """Keycloak with the stack's truststore settings and three provider stand-ins."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.password = secrets.token_hex(16)
        self.port = live_names.port("PAPAIA_KEYCLOAK_TRUST_TEST_PORT")
        self.containers: list[str] = []
        pki = tmp_path / "pki"
        pki.mkdir()
        for name in ("platform", "company", "unknown"):
            _root(pki, name)
        self.pki = pki
        # The config dir's `certs` folder: the trust bundle as lib/pki.py writes it.
        self.certs = tmp_path / "certs"
        (self.certs / "trust").mkdir(parents=True)
        self.write_bundle(company=True)

    def write_bundle(self, *, company: bool) -> None:
        text = (self.pki / "platform.crt").read_text()
        if company:
            text += (self.pki / "company.crt").read_text()
        (self.certs / "trust" / "ca-bundle.pem").write_text(text, encoding="ascii")

    def _provider(self, alias: str, ca: str, cert_host: str) -> None:
        tls = self.tmp / "providers" / alias
        _leaf(self.pki, ca, cert_host, tls)
        doc = json.dumps({
            "issuer": f"https://{alias}:8443",
            "authorization_endpoint": f"https://{alias}:8443/auth",
            "token_endpoint": f"https://{alias}:8443/token",
            "jwks_uri": f"https://{alias}:8443/keys",
            "userinfo_endpoint": f"https://{alias}:8443/userinfo",
        })  # fmt: skip
        conf = tls / "nginx.conf"
        conf.write_text(_PROVIDER % doc, encoding="utf-8")
        container = f"{PROJECT}-{alias.split('.')[0]}"
        _docker("run", "-d", "--name", container,
                "--label", f"com.docker.compose.project={PROJECT}",
                "--network", NETWORK, "--network-alias", alias,
                "-v", f"{conf}:/etc/nginx/nginx.conf:ro", "-v", f"{tls}:/tls:ro",
                NGINX)  # fmt: skip
        self.containers.append(container)

    def start(self) -> None:
        _docker("network", "create", "--subnet", str(SUBNET),
                "--label", f"com.docker.compose.project={PROJECT}", NETWORK)  # fmt: skip
        self._provider(f"idp-company.{DOMAIN}", "company", f"idp-company.{DOMAIN}")
        self._provider(f"idp-unknown.{DOMAIN}", "unknown", f"idp-unknown.{DOMAIN}")
        self._provider(f"idp-name.{DOMAIN}", "company", f"other.{DOMAIN}")
        service = _keycloak_service()
        [certs] = [
            v for v in service["volumes"]
            if isinstance(v, dict) and v["source"] == "${PAPAIA_CONFIG_DIR}/certs"
        ]  # fmt: skip
        container = f"{PROJECT}-keycloak"
        _docker("run", "-d", "--name", container,
                "--label", f"com.docker.compose.project={PROJECT}",
                "--network", NETWORK, "-p", f"127.0.0.1:{self.port}:8080",
                "-v", f"{self.certs}:{certs['target']}:ro",
                "-e", f"KC_TRUSTSTORE_PATHS={service['environment']['KC_TRUSTSTORE_PATHS']}",
                "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
                "-e", f"KC_BOOTSTRAP_ADMIN_PASSWORD={self.password}",
                "-e", "JAVA_OPTS_KC_HEAP=-Xms64m -Xmx512m",
                service["image"], "start-dev")  # fmt: skip
        self.containers.append(container)
        self.wait()

    def wait(self, timeout: float = 240) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(  # noqa: S310 - loopback
                    f"http://127.0.0.1:{self.port}/realms/master", timeout=5
                ) as response:
                    if response.status == 200:
                        return
            except OSError:
                pass
            time.sleep(2)
        raise AssertionError(f"Keycloak did not start: {self.logs()[-4000:]}")

    def restart(self) -> None:
        _docker("restart", f"{PROJECT}-keycloak")
        self.wait()

    def logs(self) -> str:
        done = _docker("logs", f"{PROJECT}-keycloak", check=False)
        return done.stdout + done.stderr

    def _token(self) -> str:
        form = urllib.parse.urlencode({
            "grant_type": "password", "client_id": "admin-cli",
            "username": "admin", "password": self.password,
        }).encode()  # fmt: skip
        url = f"http://127.0.0.1:{self.port}/realms/master/protocol/openid-connect/token"
        with urllib.request.urlopen(url, data=form, timeout=30) as response:  # noqa: S310
            return json.loads(response.read())["access_token"]

    def fetch(self, discovery: str) -> tuple[int, dict]:
        """Keycloak reads a provider's discovery document: (status, parsed configuration)."""
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/admin/realms/master/identity-provider/import-config",
            data=json.dumps({"providerId": "oidc", "fromUrl": discovery}).encode(),
            headers={"Authorization": f"Bearer {self._token()}",
                     "Content-Type": "application/json"},
        )  # fmt: skip
        try:
            with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
                return response.status, json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as error:
            return error.code, {}

    def stop(self) -> None:
        for container in self.containers:
            _docker("rm", "-f", container, check=False)
        _docker("network", "rm", NETWORK, check=False)


@pytest.fixture
def installation(tmp_path: Path):
    inst = Installation(tmp_path)
    try:
        inst.start()
        yield inst
    finally:
        inst.stop()


def _discovery(alias: str) -> str:
    return f"https://{alias}.{DOMAIN}:8443/.well-known/openid-configuration"


def _online() -> bool:
    """Whether this host reaches the public provider (the containers share its way out)."""
    try:
        with urllib.request.urlopen(PUBLIC_DISCOVERY, timeout=10):  # noqa: S310 - fixed URL
            return True
    except OSError:
        return False


def _assert_public(inst: Installation) -> None:
    status, config = inst.fetch(PUBLIC_DISCOVERY)
    assert status == 200 and config.get("tokenUrl", "").startswith("https://"), status


def test_keycloak_trusts_the_company_roots_of_the_bundle_for_the_provider(installation):
    online = _online()
    status, config = installation.fetch(_discovery("idp-company"))
    assert status == 200, installation.logs()[-4000:]
    assert config["tokenUrl"] == f"https://idp-company.{DOMAIN}:8443/token"
    assert config["jwksUrl"] == f"https://idp-company.{DOMAIN}:8443/keys"

    # A CA in neither the bundle nor the image's store, and the company root for another
    # host name: refused.
    assert installation.fetch(_discovery("idp-unknown"))[0] != 200
    assert installation.fetch(_discovery("idp-name"))[0] != 200

    # A provider of a public CA keeps working with the company root in the bundle and
    # without it. Without it (as before an import, or after the roots were replaced)
    # Keycloak refuses the company provider once it has started again.
    if online:
        _assert_public(installation)
    installation.write_bundle(company=False)
    installation.restart()
    assert installation.fetch(_discovery("idp-company"))[0] != 200
    if not online:
        pytest.skip("no way out to the internet: the provider of a public CA was not checked")
    _assert_public(installation)

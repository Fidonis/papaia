"""The certificates of the platform PKI in real service containers (docs/pki.md, #442).

papaia-ctl issues on the host; the containers mount the directory of their service below
`<config>/pki/<module>/<service>/` read-only, as an add-on's compose file does. Two nginx
containers stand in for the services of an add-on: `probe-db` serves TLS and asks every
peer for a client certificate (`ssl_verify_client on`), `probe-app` forwards a plain
request from the host to it over TLS with its own client certificate and checks the
server certificate against its `ca.crt` (`proxy_ssl_verify on`). A 200 with the client's
subject means both handshakes succeeded; a failed check is a 502 with the reason in the
log of the side that refused.

Checked:
  * issuing and a new CA in two steps with restarts in between, in both orders; a peer
    that skipped step 1 refuses the new certificate;
  * an intermediate of the company PKI: the leaf carries the intermediate, the bundle the
    root, the handshakes succeed;
  * `pki purge` refuses while a container of the installation runs (the real `docker ps`).

Needs Docker and openssl; skipped without them. The project name (prefix of every Docker
object) and the address range (a /24) can be set with PAPAIA_PKI_TEST_PROJECT and
PAPAIA_PKI_TEST_SUBNET so the test does not collide with other stacks.
"""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import live_names
import pytest
import yaml

from lib import cli, pki

PROJECT = live_names.project("pki-test", "PAPAIA_PKI_TEST_PROJECT")
SUBNET = live_names.subnet("PAPAIA_PKI_TEST_SUBNET")
IMAGE = (
    "nginx:1.31.2-alpine@sha256:54f2a904c251d5a34adf545a72d32515a15e08418dae0266e23be2e18c66fefa"
)
NETWORK = f"{PROJECT}-net"
# Fixed addresses: a restarted container keeps its address, so the peer that resolved it
# at its own start still reaches it.
DB_IP = str(SUBNET.network_address + 10)
APP_IP = str(SUBNET.network_address + 11)
OLD_IP = str(SUBNET.network_address + 12)
NGINX_UID = 101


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

_SERVER = """
events {}
http {
    server {
        listen 8443 ssl;
        ssl_certificate /pki/tls.crt;
        ssl_certificate_key /pki/tls.key;
        ssl_client_certificate /pki/ca.crt;
        ssl_verify_client on;
        ssl_verify_depth 3;
        location / {
            default_type text/plain;
            return 200 "probe-db $ssl_client_s_dn\\n";
        }
    }
}
"""

_CLIENT = """
events {}
http {
    server {
        listen 8080;
        location / {
            proxy_pass https://probe-db:8443;
            proxy_ssl_certificate /pki/client.crt;
            proxy_ssl_certificate_key /pki/client.key;
            proxy_ssl_trusted_certificate /pki/ca.crt;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 3;
            proxy_ssl_name probe-db;
            proxy_ssl_server_name on;
            proxy_ssl_session_reuse off;
        }
    }
}
"""


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=120, check=check
    )


def _write_yaml(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Stack:
    """The installation (config dir with one add-on) and its two probe containers."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.repo = tmp_path / "repo"
        (self.repo / "src").mkdir(parents=True)
        addon = tmp_path / "addons" / "probe"
        _write_yaml(addon / "papaia-app.yaml", {"name": "probe", "pki": {"services": [
            {"name": "probe-db", "uid": NGINX_UID, "server": {"dns": ["probe-db"]}},
            {"name": "probe-app", "uid": NGINX_UID, "client": True},
        ]}})  # fmt: skip
        _write_yaml(addon / "docker-compose.yml", {"services": {"probe-db": {}, "probe-app": {}}})
        self.config = tmp_path / "config"
        self.config.mkdir()
        (self.config / ".env").write_text(
            f"COMPOSE_PROJECT_NAME={PROJECT}\nCOMPOSE_PROFILES=keycloak\n"
            "PAPAIA_SECURITY_PROFILE=standard\n",
            encoding="utf-8",
        )
        _write_yaml(
            self.config / "deployment.yaml",
            {"addons": [{"name": "probe", "path": str(addon), "active": True}]},
        )
        self.confs = tmp_path / "nginx"
        self.confs.mkdir()
        (self.confs / "server.conf").write_text(_SERVER, encoding="utf-8")
        (self.confs / "client.conf").write_text(_CLIENT, encoding="utf-8")
        self.db_port = _free_port()
        self.app_port = _free_port()
        self.old_port = _free_port()
        self.containers: list[str] = []

    def dir(self, service: str) -> Path:
        return pki.pki_dir(self.config) / "probe" / service

    def issue(self, **kwargs) -> pki.Result:
        return pki.issue(self.config, pki.collect(self.config, self.repo), **kwargs)

    def _run(self, name: str, ip: str, conf: str, files: Path, port: int, inner: int) -> None:
        container = f"{PROJECT}-{name}"
        _docker(
            "run", "-d", "--name", container,
            "--label", f"com.docker.compose.project={PROJECT}",
            "--network", NETWORK, "--ip", ip, "--network-alias", name,
            "-p", f"127.0.0.1:{port}:{inner}",
            "-v", f"{self.confs / conf}:/etc/nginx/nginx.conf:ro",
            "-v", f"{files}:/pki:ro",
            IMAGE,
        )  # fmt: skip
        self.containers.append(container)
        self._ready(name)

    def _port(self, name: str) -> int:
        return {"probe-db": self.db_port, "probe-app": self.app_port,
                "probe-old": self.old_port}[name]  # fmt: skip

    def _ready(self, name: str, timeout: float = 30) -> None:
        """Waits until nginx in the container answers: a TLS handshake on the server (it
        asks for a client certificate but answers without one), any HTTP status on a
        client. A published port accepts connections before the container listens."""
        port = self._port(name)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if name == "probe-db":
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                        with context.wrap_socket(sock):
                            return
                else:
                    self.request(port)
                    return
            except OSError:
                time.sleep(0.3)
        raise AssertionError(f"{name} does not answer: {self.logs(name)}")

    def start(self) -> None:
        _docker("network", "create", "--subnet", str(SUBNET),
                "--label", f"com.docker.compose.project={PROJECT}", NETWORK)  # fmt: skip
        self._run("probe-db", DB_IP, "server.conf", self.dir("probe-db"), self.db_port, 8443)
        self._run("probe-app", APP_IP, "client.conf", self.dir("probe-app"), self.app_port, 8080)

    def start_old_peer(self, files: Path) -> None:
        """A second client that holds `files`, a copy taken earlier: a peer that never
        loaded the bundles written since."""
        self._run("probe-old", OLD_IP, "client.conf", files, self.old_port, 8080)

    def restart(self, name: str) -> None:
        _docker("restart", "--time", "2", f"{PROJECT}-{name}")
        self._ready(name)

    def request(self, port: int | None = None) -> tuple[int, str]:
        """One request through a client; OSError while nothing answers."""
        url = f"http://127.0.0.1:{port or self.app_port}/"
        try:
            with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310 - loopback
                return response.status, response.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, ""

    def logs(self, name: str) -> str:
        done = _docker("logs", f"{PROJECT}-{name}", check=False)
        return done.stdout + done.stderr

    def stop(self) -> None:
        for container in self.containers:
            _docker("rm", "-f", container, check=False)
        _docker("network", "rm", NETWORK, check=False)


@pytest.fixture
def stack(tmp_path: Path):
    s = Stack(tmp_path)
    try:
        yield s
    finally:
        s.stop()


def _accepted(stack: Stack, port: int | None = None) -> None:
    status, body = stack.request(port)
    assert status == 200, (status, stack.logs("probe-app"), stack.logs("probe-db"))
    # The server names the subject of the client certificate it accepted.
    server, subject = body.strip().split(" ", 1)
    assert server == "probe-db" and "CN=probe-app" in subject.split(","), body


def test_services_keep_talking_through_a_new_ca_in_two_steps(stack: Stack):
    stack.issue()
    stack.start()
    _accepted(stack)
    skipped = stack.tmp / "skipped-step-1"
    shutil.copytree(stack.dir("probe-app"), skipped)

    # Step 1: both bundles gain the new CA, the certificates stay. Each side reads its
    # new bundle at its own restart; the old certificates are still accepted.
    staged = stack.issue(rotate_ca=True)
    assert staged.ca == "staged" and staged.renewed == []
    stack.restart("probe-app")
    _accepted(stack)
    stack.restart("probe-db")
    _accepted(stack)

    # Step 2: the new CA issues every certificate again. The server restarts first and
    # presents its new certificate to a client that still runs with its step-1 files;
    # then the client restarts with its new certificate.
    active = stack.issue(rotate_ca=True)
    assert active.ca == "activated" and len(active.renewed) == 2
    stack.restart("probe-db")
    _accepted(stack)
    stack.restart("probe-app")
    _accepted(stack)

    # A peer that never loaded the step-1 bundle refuses the server's new certificate.
    stack.start_old_peer(skipped)
    status, _ = stack.request(stack.old_port)
    assert status == 502
    assert "certificate verify" in stack.logs("probe-old")


def test_an_intermediate_of_the_company_pki_serves_the_containers(stack: Stack):
    d = stack.tmp / "company"
    d.mkdir()

    def openssl(*args: str) -> None:
        subprocess.run(["openssl", *args], capture_output=True, text=True, check=True)

    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    openssl("req", "-x509", *ec, "-nodes", "-keyout", str(d / "root.key"),
            "-out", str(d / "root.crt"), "-days", "3650", "-subj", "/CN=Example Root/O=Example",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # fmt: skip
    openssl("req", "-new", *ec, "-nodes", "-keyout", str(d / "issuing.key"),
            "-out", str(d / "issuing.csr"),
            "-subj", "/CN=Example Issuing CA/O=Example")  # fmt: skip
    (d / "issuing.ext").write_text(
        "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
    )
    openssl("x509", "-req", "-in", str(d / "issuing.csr"), "-CA", str(d / "root.crt"),
            "-CAkey", str(d / "root.key"), "-CAcreateserial", "-days", "400",
            "-extfile", str(d / "issuing.ext"), "-out", str(d / "issuing.crt"))  # fmt: skip
    stack.issue()
    imported = pki.check_import(d / "issuing.crt", d / "issuing.key", d / "root.crt")
    assert stack.issue(import_ca=imported).ca == "staged"
    assert stack.issue(rotate_ca=True).ca == "activated"

    leaf = (stack.dir("probe-db") / "tls.crt").read_text()
    bundle = (stack.dir("probe-app") / "ca.crt").read_text()
    assert (d / "issuing.crt").read_text() in leaf and (d / "root.crt").read_text() in bundle
    assert (d / "issuing.crt").read_text() not in bundle
    stack.start()
    _accepted(stack)


def test_purge_is_refused_while_a_container_of_the_installation_runs(stack: Stack, capsys):
    args = ["--config-dir", str(stack.config), "--repo-root", str(stack.repo)]
    stack.issue()
    stack.start()

    assert cli.main([*args, "pki-purge"]) == 3
    assert "stop the stack" in capsys.readouterr().err
    assert stack.dir("probe-db").is_dir()

    stack.stop()
    stack.containers.clear()
    assert cli.main([*args, "pki-purge"]) == 0
    assert not stack.dir("probe-db").exists()

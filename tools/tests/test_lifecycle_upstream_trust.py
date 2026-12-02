"""The status sync's TLS to the upstream directory (docs/pki.md "Company CA certificates").

papaia-lifecycle reads the provider's directory with the system's trust store and, on top,
the installation's trust bundle (`--trust-bundle`). A real HTTPS server on 127.0.0.1
answers the discovery request the status sync makes first, with a certificate of

  * a company root that setup imported into the bundle: trusted;
  * a CA in neither the bundle nor the system's store: refused, as a retryable error, so
    the status sync reports it as documented;
  * a public CA: trusted with and without imported roots. The system's store is
    `SSL_CERT_FILE` here, which OpenSSL reads in place of the host's store;
  * the company root, for another host name: refused.

Needs openssl; skipped without it.
"""

from __future__ import annotations

import http.server
import json
import shutil
import ssl
import subprocess
import sys
import threading
import types
import urllib.request
from pathlib import Path

import pytest
import yaml

from lib import federation as fd

REPO = Path(__file__).resolve().parents[2]
MODULE_DIR = REPO / "src" / "infra" / "lifecycle"

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not available")


def _service_module():
    path = MODULE_DIR / "lifecycle.py"
    module = types.ModuleType("papaia_lifecycle_upstream_trust")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), module.__dict__)
    return module


lc = _service_module()


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], capture_output=True, text=True, check=True)


def _root(d: Path, name: str) -> Path:
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(d / f"{name}.key"), "-out", str(d / f"{name}.crt"), "-days", "30",
            "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # fmt: skip
    return d / f"{name}.crt"


def _leaf(d: Path, ca: str, host: str) -> tuple[Path, Path]:
    """A server certificate for `host`, issued by the root `ca`."""
    stem = d / f"{ca}-{host}"
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", f"{stem}.key", "-out", f"{stem}.csr", "-subj", f"/CN={host}")  # fmt: skip
    Path(f"{stem}.ext").write_text(
        f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n"
        "basicConstraints=critical,CA:FALSE\n",
        encoding="ascii",
    )
    openssl("x509", "-req", "-in", f"{stem}.csr", "-CA", str(d / f"{ca}.crt"),
            "-CAkey", str(d / f"{ca}.key"), "-CAcreateserial", "-days", "7",
            "-extfile", f"{stem}.ext", "-out", f"{stem}.crt")  # fmt: skip
    return Path(f"{stem}.crt"), Path(f"{stem}.key")


class _Discovery(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - the handler's name
        body = json.dumps({"issuer": "https://localhost/realms/company"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def pki(tmp_path: Path):
    """The roots, the installation's trust bundle (platform CA and the company root) and a
    function that serves one certificate on 127.0.0.1 and returns its port."""
    for name in ("platform", "company", "unknown", "public"):
        _root(tmp_path, name)
    bundle = tmp_path / "ca-bundle.pem"
    bundle.write_text(
        (tmp_path / "platform.crt").read_text() + (tmp_path / "company.crt").read_text()
    )
    servers: list[http.server.HTTPServer] = []

    def serve(ca: str, host: str = "localhost") -> int:
        cert, key = _leaf(tmp_path, ca, host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server = http.server.HTTPServer(("127.0.0.1", 0), _Discovery)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_address[1]

    try:
        yield types.SimpleNamespace(dir=tmp_path, bundle=bundle, serve=serve)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


def _discover(port: int, bundle: Path | None):
    request = urllib.request.Request(
        f"https://localhost:{port}/realms/company/.well-known/openid-configuration"
    )
    return lc._open_json(request, lc.upstream_context(bundle))


@pytest.fixture
def system_store(pki, monkeypatch):
    """The system's trust store holds the public root only."""
    monkeypatch.setenv("SSL_CERT_FILE", str(pki.dir / "public.crt"))
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)


def test_a_provider_with_a_company_certificate_is_trusted_through_the_bundle(pki, system_store):
    port = pki.serve("company")
    assert _discover(port, pki.bundle)["issuer"].startswith("https://")
    # Without the bundle the same provider is refused: the system's store does not know it.
    with pytest.raises(OSError):
        _discover(port, None)


def test_a_provider_whose_ca_is_in_neither_store_is_refused_as_a_retryable_error(
    pki, system_store
):
    port = pki.serve("unknown")
    with pytest.raises(lc.RETRYABLE) as error:
        _discover(port, pki.bundle)
    assert "CERTIFICATE_VERIFY_FAILED" in str(error.value)


def test_a_provider_with_a_public_certificate_works_with_and_without_imported_roots(
    pki, system_store
):
    port = pki.serve("public")
    assert _discover(port, pki.bundle)["issuer"]
    assert _discover(port, None)["issuer"]
    platform_only = pki.dir / "platform-only.pem"
    platform_only.write_text((pki.dir / "platform.crt").read_text())
    assert _discover(port, platform_only)["issuer"]


def test_the_host_name_is_still_checked(pki, system_store):
    port = pki.serve("company", host="other.example")
    with pytest.raises(OSError) as error:
        _discover(port, pki.bundle)
    assert "CERTIFICATE_VERIFY_FAILED" in str(error.value)


def test_an_unreadable_bundle_leaves_the_system_store(pki, system_store, capsys):
    port = pki.serve("public")
    assert _discover(port, pki.dir / "missing.pem")["issuer"]
    assert "trust bundle not read" in capsys.readouterr().err


def test_the_status_sync_runs_with_the_bundle_of_the_installation():
    compose = yaml.safe_load((MODULE_DIR / "docker-compose.yml").read_text(encoding="utf-8"))
    command = fd.lifecycle_command(compose["services"][fd.LIFECYCLE_SERVICE]["command"], "", "")
    assert f"--trust-bundle={fd.TRUST_BUNDLE}" in command
    assert fd.TRUST_BUNDLE == f"{fd.TRUST_DIR}/ca-bundle.pem"
    args = lc._parser().parse_args([
        "run", "--key-dir=/k", "--state-dir=/s", "--journal-dir=/j", "--journal-local-dir=/l",
        "--erasure-key=/e", "--keycloak-url=https://keycloak:8443", "--account-dir=/a",
        f"--trust-bundle={fd.TRUST_BUNDLE}",
    ])  # fmt: skip
    assert args.trust_bundle == Path(fd.TRUST_BUNDLE)

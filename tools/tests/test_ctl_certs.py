"""Local CA and Keycloak certificate generation in tools/lib/sh/certs.sh (#284, #289).

The certificates are written to `certs/`, which many services mount; the keys to `keys/`
(lib/local_ca.py)."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

SH_LIB = Path(__file__).resolve().parents[1] / "lib" / "sh"
BASH = shutil.which("bash")

pytestmark = [
    pytest.mark.skipif(BASH is None, reason="bash is not available"),
    pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not available"),
]


def _ensure(config_dir: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    assert BASH is not None
    script = (
        f'set -euo pipefail; source "{SH_LIB / "log.sh"}"; source "{SH_LIB / "certs.sh"}"; '
        f'CONFIG_DIR="{config_dir}"; _ensure_keycloak_certs'
    )
    return subprocess.run(
        [BASH, "-c", script], env=env, capture_output=True, text=True, check=False
    )


def openssl(*args: str) -> str:
    return subprocess.run(["openssl", *args], capture_output=True, text=True, check=True).stdout


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _days_left(cert: Path) -> int:
    for days in (826, 825, 824, 30):
        if subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", "-checkend", str(days * 86400)],
            capture_output=True,
            check=False,
        ).returncode == 0:
            return days
    return 0


def _sign_old_style(config: Path, days: int, extensions: str) -> None:
    """Re-sign the Keycloak key the way an earlier release did, or close to its end."""
    certs, keys = config / "certs", config / "keys"
    ext = keys / "old.ext"
    ext.write_text(extensions, encoding="utf-8")
    csr = keys / "old.csr"
    openssl("req", "-new", "-key", str(keys / "keycloak.key"), "-out", str(csr),
            "-subj", "/CN=keycloak/O=papAIa")  # fmt: skip
    openssl("x509", "-req", "-in", str(csr), "-CA", str(certs / "local-ca.crt"),
            "-CAkey", str(keys / "local-ca.key"), "-CAcreateserial",
            "-out", str(certs / "keycloak.crt"), "-days", str(days),
            "-extfile", str(ext))  # fmt: skip
    for leftover in (ext, csr, certs / "local-ca.srl"):
        leftover.unlink(missing_ok=True)


def test_a_new_server_certificate_is_accepted_by_strict_tls_clients(tmp_path):
    done = _ensure(tmp_path)
    assert done.returncode == 0, done.stderr
    certs = tmp_path / "certs"
    crt = certs / "keycloak.crt"
    text = openssl("x509", "-in", str(crt), "-noout", "-text")
    assert "TLS Web Server Authentication" in text
    assert "Digital Signature, Key Encipherment" in text
    assert "CA:FALSE" in text
    assert "DNS:keycloak, DNS:localhost, DNS:host.docker.internal" in text
    assert _days_left(crt) == 824  # valid for 825 days, not 826
    assert openssl("verify", "-CAfile", str(certs / "local-ca.crt"), str(crt)).strip().endswith(
        "OK"
    )
    # certs/ is mounted into many services: certificates only, the keys are in keys/.
    assert sorted(p.name for p in certs.iterdir()) == ["keycloak.crt", "local-ca.crt"]
    keys = tmp_path / "keys"
    assert sorted(p.name for p in keys.iterdir()) == ["keycloak.key", "local-ca.key"]


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.skipif(os.name == "nt", reason="file modes are not POSIX on Windows")
def test_the_keys_are_readable_by_their_owner_only(tmp_path):
    assert _ensure(tmp_path).returncode == 0
    certs, keys = tmp_path / "certs", tmp_path / "keys"
    assert _mode(keys) == 0o700
    assert _mode(keys / "local-ca.key") == 0o600
    assert _mode(certs / "local-ca.crt") == 0o644
    assert _mode(certs / "keycloak.crt") == 0o644
    # `start` gives Keycloak's key the owner or mode its container user needs
    # (lib/local_ca.py); setup writes it for its owner only.
    assert _mode(keys / "keycloak.key") == 0o600


@pytest.mark.skipif(os.name == "nt", reason="file modes are not POSIX on Windows")
def test_a_world_readable_ca_key_from_an_earlier_setup_is_closed(tmp_path):
    assert _ensure(tmp_path).returncode == 0
    key = tmp_path / "keys" / "local-ca.key"
    key.chmod(0o644)
    before = _digest(key)
    done = _ensure(tmp_path)
    assert done.returncode == 0, done.stderr
    assert "already present" in done.stdout
    assert _mode(key) == 0o600
    assert _digest(key) == before


@pytest.mark.skipif(os.name == "nt", reason="file modes are not POSIX on Windows")
def test_the_keys_an_earlier_release_kept_in_certs_are_moved_and_reused(tmp_path):
    # Up to 1.13 both keys sat in certs/, which many services mount. They move to keys/,
    # and the CA and Keycloak's certificate stay what they were.
    assert _ensure(tmp_path).returncode == 0
    certs, keys = tmp_path / "certs", tmp_path / "keys"
    for name in ("local-ca.key", "keycloak.key"):
        (keys / name).rename(certs / name)
    (certs / "keycloak.key").chmod(0o644)
    kept = {name: _digest(certs / name) for name in ("local-ca.key", "keycloak.key")}
    crt = _digest(certs / "keycloak.crt")
    ca = _digest(certs / "local-ca.crt")

    done = _ensure(tmp_path)

    assert done.returncode == 0, done.stderr
    assert "already present" in done.stdout
    assert "Moved certs/local-ca.key to keys/local-ca.key." in done.stdout
    assert not list(certs.glob("*.key"))
    assert {name: _digest(keys / name) for name in kept} == kept
    assert _digest(certs / "keycloak.crt") == crt
    assert _digest(certs / "local-ca.crt") == ca
    assert _mode(keys / "local-ca.key") == 0o600


def test_a_new_ca_signs_for_keycloaks_names_only(tmp_path):
    assert _ensure(tmp_path).returncode == 0
    certs = tmp_path / "certs"
    text = openssl("x509", "-in", str(certs / "local-ca.crt"), "-noout", "-text")
    assert "X509v3 Name Constraints: critical" in text
    for name in ("DNS:keycloak", "DNS:localhost", "DNS:host.docker.internal"):
        assert name in text
    # A certificate the CA key issues for another domain fails verification.
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    openssl("genrsa", "-out", str(foreign / "f.key"), "2048")
    openssl("req", "-new", "-key", str(foreign / "f.key"), "-out", str(foreign / "f.csr"),
            "-subj", "/CN=www.example.com")  # fmt: skip
    (foreign / "f.ext").write_text("subjectAltName=DNS:www.example.com\n", encoding="utf-8")
    openssl("x509", "-req", "-in", str(foreign / "f.csr"), "-CA", str(certs / "local-ca.crt"),
            "-CAkey", str(tmp_path / "keys" / "local-ca.key"), "-CAcreateserial",
            "-out", str(foreign / "f.crt"), "-days", "30",
            "-extfile", str(foreign / "f.ext"))  # fmt: skip
    done = subprocess.run(
        ["openssl", "verify", "-CAfile", str(certs / "local-ca.crt"), str(foreign / "f.crt")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode != 0
    assert "permitted subtree violation" in done.stdout + done.stderr


@pytest.mark.parametrize(
    "days,extensions",
    [
        # What releases up to 1.7.0 issued: ten years, SAN only.
        (3650, "subjectAltName=DNS:keycloak,DNS:localhost,DNS:host.docker.internal\n"),
        # Current shape, but about to run out.
        (10, "subjectAltName=DNS:keycloak\nextendedKeyUsage=serverAuth\n"),
    ],
)
def test_an_outdated_server_certificate_is_renewed_under_the_same_ca(tmp_path, days, extensions):
    assert _ensure(tmp_path).returncode == 0
    _sign_old_style(tmp_path, days, extensions)
    names = ("certs/local-ca.crt", "keys/local-ca.key", "keys/keycloak.key")
    kept = {name: _digest(tmp_path / name) for name in names}

    done = _ensure(tmp_path)

    assert done.returncode == 0, done.stderr
    assert "Renewing the Keycloak TLS certificate" in done.stdout
    assert "papaia-ctl stop" in done.stderr
    assert {name: _digest(tmp_path / name) for name in kept} == kept
    # No intermediate of the signing step is left behind, in either folder.
    assert sorted(p.name for p in (tmp_path / "keys").iterdir()) == [
        "keycloak.key", "local-ca.key"
    ]
    assert sorted(p.name for p in (tmp_path / "certs").iterdir()) == [
        "keycloak.crt", "local-ca.crt"
    ]
    crt = tmp_path / "certs" / "keycloak.crt"
    assert "TLS Web Server Authentication" in openssl("x509", "-in", str(crt), "-noout", "-text")
    assert _days_left(crt) == 824


def test_a_current_certificate_is_left_alone(tmp_path):
    assert _ensure(tmp_path).returncode == 0
    crt = tmp_path / "certs" / "keycloak.crt"
    before = _digest(crt)
    done = _ensure(tmp_path)
    assert done.returncode == 0
    assert "already present" in done.stdout
    assert _digest(crt) == before


def test_a_root_run_leaves_keys_and_their_folder_with_the_account_of_the_configuration(
    tmp_path,
):
    # sudo in the configuration directory of another account: the new keys and keys/ go to
    # that account, as lib/local_ca.py does on every render.
    if os.geteuid() == 0:
        pytest.skip("the configuration directory belongs to root here")
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "id").write_text('#!/bin/sh\necho 0\n', encoding="utf-8")
    log = tmp_path / "chown.log"
    (fake / "chown").write_text(f'#!/bin/sh\necho "$@" >> "{log}"\n', encoding="utf-8")
    for stub in fake.iterdir():
        stub.chmod(0o755)
    config = tmp_path / "cfg"
    config.mkdir()

    done = _ensure(config, {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}"})

    assert done.returncode == 0, done.stderr
    owner = f"{os.getuid()}:{os.getgid()}"
    calls = log.read_text(encoding="utf-8").splitlines()
    for path in ("keys", "keys/local-ca.key", "keys/keycloak.key"):
        assert f"{owner} {config / path}" in calls


def test_a_failing_openssl_step_is_named_with_its_error(tmp_path):
    fake = tmp_path / "bin"
    fake.mkdir()
    stub = fake / "openssl"
    stub.write_text('#!/bin/sh\necho "req: Unknown option -addext" >&2\nexit 1\n', encoding="utf-8")
    stub.chmod(0o755)
    env = {"PATH": f"{fake}:/usr/bin:/bin"}

    done = _ensure(tmp_path / "cfg", env)

    assert done.returncode == 2
    assert "Certificate generation failed: local CA key." in done.stderr
    assert "openssl: req: Unknown option -addext" in done.stderr


# ── a reader that stops early under pipefail ────────────────────────────────

# An openssl that prints the extension first and then keeps writing far more than a pipe
# holds: a reader that stops at the first match leaves it writing into a closed pipe.
_LATE_WRITER = """#!/usr/bin/env bash
case " $* " in
    *" -checkend "*) exit 0 ;;
    *" -text "*)
        [ "${STUB_TEXT:-}" = "unreadable" ] && { echo "unable to load certificate" >&2; exit 1; }
        echo "        X509v3 extensions:"
        [ "${STUB_TEXT:-}" = "no-server-auth" ] || echo "            TLS Web Server Authentication"
        yes "                padding after the extensions" | head -c 4194304
        ;;
    *) exit 1 ;;
esac
"""


def _outdated(tmp_path: Path, text: str = "") -> subprocess.CompletedProcess:
    assert BASH is not None
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    stub = fake / "openssl"
    stub.write_text(_LATE_WRITER, encoding="utf-8")
    stub.chmod(0o755)
    crt = tmp_path / "keycloak.crt"
    crt.write_text("stub\n", encoding="utf-8")
    script = (
        f'set -euo pipefail; source "{SH_LIB / "log.sh"}"; source "{SH_LIB / "certs.sh"}"; '
        f'if _keycloak_cert_outdated "{crt}"; then echo outdated; else echo current; fi'
    )
    env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", "STUB_TEXT": text}
    return subprocess.run(
        [BASH, "-c", script], env=env, capture_output=True, text=True, check=False, timeout=60
    )


def test_the_late_writer_is_killed_by_sigpipe_behind_an_early_reader(tmp_path):
    # The construction the tests below rely on: under pipefail the pipeline fails.
    _outdated(tmp_path)
    assert BASH is not None
    piped = subprocess.run(
        [BASH, "-c", f'set -o pipefail; "{tmp_path / "bin" / "openssl"}" x509 -text '
                     '| grep -q "TLS Web Server Authentication"'],
        capture_output=True, check=False, timeout=60,
    )
    assert piped.returncode == 141


def test_a_current_certificate_is_kept_when_the_reader_stops_early(tmp_path):
    done = _outdated(tmp_path)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "current"


def test_a_certificate_without_server_auth_is_still_outdated(tmp_path):
    done = _outdated(tmp_path, "no-server-auth")
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "outdated"


def test_an_unreadable_certificate_is_still_outdated(tmp_path):
    done = _outdated(tmp_path, "unreadable")
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "outdated"

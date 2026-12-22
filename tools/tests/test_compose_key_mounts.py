"""No core service mounts a private key it does not own.

`$PAPAIA_CONFIG_DIR/certs` is mounted read-only into many services so that they trust the
local CA, the edge CA and the trust bundle; it holds certificates only. The keys of the
bundled Keycloak's TLS live in `$PAPAIA_CONFIG_DIR/keys/` (lib/local_ca.py): the local CA's
key is mounted nowhere, Keycloak's key into Keycloak alone. The keys of the platform PKI
and of the edge CA stay below `pki/ca*` and `pki/edge`, which no service mounts; a service
mounts at most its own folder of the platform PKI (`pki/<module>/<service>`).

Checked over every compose file below `src/`, the bind mounts in short and long syntax.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src"
COMPOSE_FILES = sorted(SRC.rglob("docker-compose*.yml"))

# ${PAPAIA_CONFIG_DIR}, also with a default (${PAPAIA_CONFIG_DIR:-...}), and the rest.
_CONFIG_REF = re.compile(r"^\$\{PAPAIA_CONFIG_DIR(?::-[^}]*)?\}(?P<rest>(/[^:]*)?)$")

# The one private key a service may mount from keys/: Keycloak's own.
KEYCLOAK_KEY = ("keycloak", "keys/keycloak.key")
# papaia-manager runs papaia-ctl with the Docker socket and therefore sees the whole
# configuration directory under its own path (path parity); the socket already gives it
# the host. No other service mounts the directory itself.
WHOLE_CONFIG = {("src/manager/docker-compose.yml", "papaia-manager")}


def _sources(service: dict) -> list[str]:
    found: list[str] = []
    for entry in service.get("volumes") or []:
        if isinstance(entry, dict):
            if entry.get("type", "bind") == "bind":
                found.append(str(entry.get("source") or ""))
        elif isinstance(entry, str):
            found.append(entry.split(":", 1)[0])
    return found


def _config_mounts() -> list[tuple[str, str, str]]:
    """(compose file, service, path relative to the configuration directory)."""
    mounts: list[tuple[str, str, str]] = []
    for path in COMPOSE_FILES:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for name, body in (doc.get("services") or {}).items():
            for source in _sources(body or {}):
                match = _CONFIG_REF.match(source.strip())
                if match:
                    rel = match.group("rest").strip("/")
                    mounts.append((path.relative_to(REPO).as_posix(), name, rel))
    return mounts


MOUNTS = _config_mounts()


def test_the_compose_files_are_found_and_mount_the_configuration():
    assert len(COMPOSE_FILES) > 10
    assert any(rel == "certs" for _, _, rel in MOUNTS)


def _refusal(compose: str, service: str, rel: str) -> str | None:
    parts = rel.split("/") if rel else []
    if not parts:
        if (compose, service) in WHOLE_CONFIG:
            return None
        return "mounts the whole configuration directory, with every private key in it"
    if (service, rel) == KEYCLOAK_KEY:
        return None
    if parts[0] == "keys":
        return "mounts keys/; only Keycloak mounts a key from there, and only its own"
    if parts[-1].endswith(".key"):
        return "mounts a private key"
    if parts[0] == "pki" and (len(parts) == 1 or parts[1] in ("ca", "edge", "external")):
        return "mounts the keys of a CA (pki/, pki/ca, pki/edge or pki/external)"
    if parts[0] == "pki" and len(parts) == 2:
        return "mounts the folders of every service of a module of the platform PKI"
    return None


def test_no_service_mounts_a_private_key_it_does_not_own():
    refused = [
        f"{compose}: {service} -> $PAPAIA_CONFIG_DIR/{rel}: {reason}"
        for compose, service, rel in MOUNTS
        if (reason := _refusal(compose, service, rel)) is not None
    ]
    assert refused == []


def test_keycloak_mounts_its_own_key_from_keys_and_reads_it_there():
    doc = yaml.safe_load((SRC / "infra" / "keycloak" / "docker-compose.yml").read_text())
    keycloak = doc["services"]["keycloak"]
    [key] = [
        v for v in keycloak["volumes"]
        if isinstance(v, dict) and v["source"] == "${PAPAIA_CONFIG_DIR}/keys/keycloak.key"
    ]  # fmt: skip
    assert key["read_only"] is True
    assert keycloak["environment"]["KC_HTTPS_CERTIFICATE_KEY_FILE"] == key["target"]
    # The certificates folder it mounts beside it holds no key to point at.
    assert not keycloak["environment"]["KC_HTTPS_CERTIFICATE_KEY_FILE"].startswith(
        "/opt/keycloak/conf/certs/"
    )


@pytest.mark.parametrize(
    "rel,service",
    [
        ("", "librechat"),
        ("keys", "keycloak"),
        ("keys/local-ca.key", "keycloak"),
        ("keys/keycloak.key", "librechat"),
        ("certs/local-ca.key", "me-web"),
        ("certs/keycloak.key", "keycloak"),
        ("pki", "litellm"),
        ("pki/ca", "litellm"),
        ("pki/edge", "nginx-proxy-manager"),
        ("pki/core", "connect"),
        ("infra/audit/clients/litellm/client.key", "litellm"),
    ],
)
def test_the_check_refuses_a_mount_of_a_key(rel, service):
    assert _refusal("src/x/docker-compose.yml", service, rel) is not None


@pytest.mark.parametrize(
    "rel,service",
    [
        ("certs", "me-web"),
        ("certs/local-ca.crt", "people"),
        ("certs/trust", "papaia-lifecycle"),
        ("keys/keycloak.key", "keycloak"),
        ("pki/core/connect", "connect"),
        ("infra/audit/clients/litellm", "litellm"),
    ],
)
def test_the_check_lets_certificates_and_a_services_own_folder_through(rel, service):
    assert _refusal("src/x/docker-compose.yml", service, rel) is None

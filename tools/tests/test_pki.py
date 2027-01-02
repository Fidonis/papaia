"""The platform PKI (`papaia.platform-pki/1`, ADR 0019, docs/pki.md).

Certificates are issued for real with the host's openssl into a temporary configuration
directory; no container, no network. Time is passed in, so a renewal or an expired
certificate needs no waiting.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from lib import cli, pki, realm_sync

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not available")


def openssl(*args: str, stdin: str | None = None) -> str:
    return subprocess.run(
        ["openssl", *args], input=stdin, capture_output=True, text=True, check=True
    ).stdout


def _write_yaml(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


STUDIO_PKI = {
    "services": [
        {"name": "studio-gateway", "uid": 10001, "server": {"dns": ["studio-gateway"]},
         "client": True},  # fmt: skip
        {"name": "studio-db", "uid": 999, "server": {"dns": ["studio-db"]}},
        {"name": "studio-worker", "uid": 10001, "client": True},
    ]
}


@pytest.fixture
def install(tmp_path: Path) -> dict[str, Path]:
    """A checkout with the lifecycle profile's request, a configuration directory and one
    active add-on with a `pki:` block."""
    repo = tmp_path / "repo"
    _write_yaml(
        repo / "src" / "infra" / "lifecycle" / "pki.yaml",
        {
            "profile": "lifecycle",
            "pki": {
                "services": [
                    {"name": "papaia-lifecycle", "uid": 1000,
                     "server": {"dns": ["papaia-lifecycle"]}, "client": True},  # fmt: skip
                ]
            },
        },
    )
    addon = tmp_path / "addons" / "studio"
    _write_yaml(addon / "papaia-app.yaml", {"name": "studio", "pki": STUDIO_PKI})
    _write_yaml(addon / "docker-compose.yml", {"services": {
        "studio-gateway": {}, "studio-db": {}, "studio-worker": {},
    }})
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(
        "COMPOSE_PROFILES=keycloak,lifecycle\nPAPAIA_SECURITY_PROFILE=standard\n",
        encoding="utf-8",
    )
    _write_yaml(
        config / "deployment.yaml",
        {"addons": [{"name": "studio", "path": str(addon), "active": True}]},
    )
    return {"repo": repo, "config": config, "addon": addon}


def _issue(install, **kwargs) -> pki.Result:
    requests = pki.collect(install["config"], install["repo"])
    return pki.issue(install["config"], requests, **kwargs)


def _text(cert: Path) -> str:
    return openssl("x509", "-in", str(cert), "-noout", "-text")


# ─────────────────────────────────────────────────────────────────────────
# certificates per service
# ─────────────────────────────────────────────────────────────────────────


def test_every_requested_service_gets_its_own_certificates(install):
    result = _issue(install)
    root = pki.pki_dir(install["config"])

    assert sorted(result.issued) == [
        "core/papaia-lifecycle",
        "studio/studio-db",
        "studio/studio-gateway",
        "studio/studio-worker",
    ]
    gateway = root / "studio" / "studio-gateway"
    assert {p.name for p in gateway.iterdir()} == {
        "ca.crt", "tls.crt", "tls.key", "client.crt", "client.key", "generation", "request.json",
    }  # fmt: skip
    assert not (root / "studio" / "studio-worker" / "tls.crt").exists(), "client only"
    assert not (root / "studio" / "studio-db" / "client.crt").exists(), "server only"

    server = _text(gateway / "tls.crt")
    assert "DNS:studio-gateway" in server and "TLS Web Server Authentication" in server
    assert "CA:FALSE" in server
    client = _text(gateway / "client.crt")
    assert "TLS Web Client Authentication" in client
    assert "CN=studio-gateway" in openssl("x509", "-in", str(gateway / "client.crt"),
                                          "-noout", "-subject").replace(" ", "")  # fmt: skip
    for name in ("tls.crt", "client.crt"):
        verified = openssl("verify", "-CAfile", str(gateway / "ca.crt"), str(gateway / name))
        assert verified.strip().endswith("OK")


def test_keys_are_private_and_the_ca_key_is_out_of_every_service_directory(install):
    _issue(install)
    root = pki.pki_dir(install["config"])

    gateway = root / "studio" / "studio-gateway"
    assert stat.S_IMODE(gateway.stat().st_mode) == 0o700
    for key in ("tls.key", "client.key"):
        assert stat.S_IMODE((gateway / key).stat().st_mode) == 0o600
    assert stat.S_IMODE((root / "ca").stat().st_mode) == 0o700
    assert stat.S_IMODE((root / "ca" / "ca.key").stat().st_mode) == 0o600
    keys = sorted(p.relative_to(root).as_posix() for p in root.rglob("ca.key"))
    assert keys == ["ca/ca.key"]


def test_the_platform_ca_may_only_sign_leaves(install):
    _issue(install)
    text = _text(pki.pki_dir(install["config"]) / "ca" / "ca.crt")

    assert "CA:TRUE, pathlen:0" in text
    assert "Certificate Sign" in text


def test_the_inventory_names_the_format_the_ca_and_every_certificate(install):
    _issue(install)
    inventory = pki.read_inventory(install["config"])

    assert inventory["format"] == pki.FORMAT == "papaia.platform-pki/1"
    assert [ca["role"] for ca in inventory["ca"]] == ["active"]
    services = {f"{s['module']}/{s['name']}": s for s in inventory["services"]}
    assert set(services) == {
        "core/papaia-lifecycle", "studio/studio-db", "studio/studio-gateway",
        "studio/studio-worker",
    }  # fmt: skip
    assert services["studio/studio-gateway"]["dns"] == ["studio-gateway"]
    assert set(services["studio/studio-gateway"]) >= {"server_not_after", "client_not_after"}


def test_a_second_run_changes_nothing(install):
    _issue(install)
    gateway = pki.pki_dir(install["config"]) / "studio" / "studio-gateway"
    before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in gateway.iterdir()}

    result = _issue(install)

    assert result.changed == []
    assert {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in gateway.iterdir()} == before


def test_a_profile_that_is_off_requests_nothing(install):
    (install["config"] / ".env").write_text("COMPOSE_PROFILES=keycloak\n", encoding="utf-8")

    names = [f"{r.module}/{r.name}" for r in pki.collect(install["config"], install["repo"])]

    assert "core/papaia-lifecycle" not in names


def test_a_changed_request_is_issued_again_and_a_dropped_one_removed(install):
    _issue(install)
    root = pki.pki_dir(install["config"])
    generation = (root / "studio" / "studio-gateway" / "generation").read_text()
    changed = json.loads(json.dumps(STUDIO_PKI))
    changed["services"][0]["server"]["dns"].append("studio-worker")
    del changed["services"][2]
    _write_yaml(install["addon"] / "papaia-app.yaml", {"name": "studio", "pki": changed})

    result = _issue(install)

    assert result.renewed == ["studio/studio-gateway"]
    assert result.removed == ["studio/studio-worker"]
    assert not (root / "studio" / "studio-worker").exists()
    assert "DNS:studio-worker" in _text(root / "studio" / "studio-gateway" / "tls.crt")
    new_generation = (root / "studio" / "studio-gateway" / "generation").read_text()
    assert int(new_generation) == int(generation) + 1


def test_leaves_are_renewed_once_two_thirds_of_their_lifetime_have_passed(install):
    now = datetime.now(timezone.utc)
    _issue(install, now=now)

    assert _issue(install, now=now + timedelta(days=59)).renewed == []
    later = _issue(install, now=now + timedelta(days=61))

    assert sorted(later.renewed) == sorted(later.changed) and len(later.renewed) == 4


def test_force_renews_every_leaf_with_the_same_ca(install):
    _issue(install)
    root = pki.pki_dir(install["config"])
    ca_before = (root / "ca" / "ca.crt").read_bytes()
    key_before = (root / "studio" / "studio-db" / "tls.key").read_bytes()

    result = _issue(install, force=True)

    assert len(result.renewed) == 4
    assert (root / "ca" / "ca.crt").read_bytes() == ca_before
    assert (root / "studio" / "studio-db" / "tls.key").read_bytes() != key_before


def test_a_new_ca_is_staged_first_and_keeps_the_old_one_trusted_after_it(install):
    now = datetime.now(timezone.utc)
    _issue(install, now=now)
    root = pki.pki_dir(install["config"])
    old_ca = (root / "ca" / "ca.crt").read_text()
    old_leaf = (root / "studio" / "studio-db" / "tls.crt").read_text()

    staged = _issue(install, now=now, rotate_ca=True)

    # Step 1: every bundle trusts the new CA next to the old one; no leaf changes yet.
    new_ca = (root / "ca" / "next.crt").read_text()
    assert staged.ca == "staged" and staged.renewed == [] and len(staged.bundle_updated) == 4
    bundle = (root / "studio" / "studio-db" / "ca.crt").read_text()
    assert old_ca in bundle and new_ca in bundle
    assert (root / "studio" / "studio-db" / "tls.crt").read_text() == old_leaf
    assert [ca["role"] for ca in pki.read_inventory(install["config"])["ca"]] == [
        "active",
        "staged",
    ]

    result = _issue(install, now=now, rotate_ca=True)

    # Step 2: the new CA issues every leaf again; the old one stays trusted.
    assert result.ca == "activated" and len(result.renewed) == 4
    assert (root / "ca" / "ca.crt").read_text() == new_ca
    bundle = (root / "studio" / "studio-db" / "ca.crt").read_text()
    assert old_ca in bundle and new_ca in bundle
    assert [ca["role"] for ca in pki.read_inventory(install["config"])["ca"]] == [
        "active",
        "retired",
    ]
    # After the lifetime of the old leaves (90 days) the old CA leaves the bundle.
    _issue(install, now=now + timedelta(days=pki.LEAF_DAYS + 1))
    assert old_ca not in (root / "studio" / "studio-db" / "ca.crt").read_text()


def _ca_pair(root: Path) -> tuple[bytes, bytes]:
    return (root / "ca" / "ca.key").read_bytes(), (root / "ca" / "ca.crt").read_bytes()


def _ca_matches(root: Path) -> bool:
    key = openssl("pkey", "-pubout", "-in", str(root / "ca" / "ca.key"))
    return key == openssl("x509", "-noout", "-pubkey", "-in", str(root / "ca" / "ca.crt"))


def test_a_new_ca_that_fails_halfway_leaves_the_old_ca_whole(install, monkeypatch):
    _issue(install)
    root = pki.pki_dir(install["config"])
    before = _ca_pair(root)
    real = pki._openssl

    def failing(args, stdin=None):
        if args[0] == "req":  # the self-signed certificate of the new CA
            raise pki.PkiError("openssl req failed: No space left on device")
        return real(args, stdin)

    monkeypatch.setattr(pki, "_openssl", failing)
    with pytest.raises(pki.PkiError, match="No space left"):
        _issue(install, rotate_ca=True)
    monkeypatch.setattr(pki, "_openssl", real)

    assert _ca_pair(root) == before and _ca_matches(root)
    assert not (root / "ca" / "retired.json").exists()
    assert sorted(p.name for p in (root / "ca").iterdir()) == ["ca.crt", "ca.key"]
    assert _issue(install, rotate_ca=True).ca == "staged" and _ca_matches(root)


def test_a_ca_key_that_does_not_match_its_certificate_is_replaced(install):
    _issue(install)
    root = pki.pki_dir(install["config"])
    old_ca = (root / "ca" / "ca.crt").read_text()
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-out", str(root / "ca" / "ca.key"))  # fmt: skip

    result = _issue(install)

    assert result.ca == "recreated" and _ca_matches(root)
    assert len(result.renewed) == 4
    assert old_ca in (root / "studio" / "studio-db" / "ca.crt").read_text()
    operations = [
        json.loads(line)["operation"]
        for line in realm_sync.audit_path(install["config"]).read_text().splitlines()
    ]
    assert "pki.ca_repair" in operations


def test_runs_that_overlap_wait_for_each_other(install, monkeypatch, tmp_path):
    import fcntl

    _issue(install)
    monkeypatch.setattr(pki, "LOCK_WAIT_SECONDS", 0.3)
    with open(pki.lock_path(install["config"]), "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(pki.PkiError, match="another papaia-ctl run"):
            _issue(install, force=True)
        with pytest.raises(pki.PkiError, match="another papaia-ctl run"):
            pki.import_bundle(install["config"], _company_root(tmp_path / "company"))
    assert len(_issue(install, force=True).renewed) == 4


def test_every_write_is_one_audit_row_with_one_correlation_id(install):
    _issue(install)
    rows = [
        json.loads(line)
        for line in realm_sync.audit_path(install["config"]).read_text().splitlines()
    ]

    operations = sorted(row["operation"] for row in rows)
    assert operations == ["pki.ca_create"] + ["pki.issue"] * 4
    assert {row["format"] for row in rows} == {"papaia.audit/1"}
    assert len({row["correlation_id"] for row in rows}) == 1
    assert {row["writer"] for row in rows} == {"papaia-ctl/pki"}
    text = "\n".join(json.dumps(row) for row in rows)
    assert "PRIVATE KEY" not in text and "BEGIN CERTIFICATE" not in text


# ─────────────────────────────────────────────────────────────────────────
# the `pki:` block (contract generation 11)
# ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("block", "message"),
    [
        ("yes", "must be a mapping"),
        ({"services": "all"}, "must be a list"),
        ({"services": [], "ca": "own"}, "unknown keys: ca"),
        ({"services": [{"name": "Gateway", "uid": 1, "client": True}]}, "DNS label"),
        ({"services": [{"name": "a", "uid": -1, "client": True}]}, "uid"),
        ({"services": [{"name": "a", "uid": True, "client": True}]}, "uid"),
        ({"services": [{"name": "a", "uid": 1, "client": True, "key": "x"}]}, "unknown keys: key"),
        ({"services": [{"name": "a", "uid": 1}]}, "server, a client certificate or both"),
        ({"services": [{"name": "a", "uid": 1, "server": {"dns": []}}]}, "at least one"),
        ({"services": [{"name": "a", "uid": 1, "server": {"dns": ["*.x"]}}]}, "not a DNS name"),
        ({"services": [{"name": "a", "uid": 1, "server": {"dns": ["a"], "ip": ["1.2.3.4"]}}]},
         "unknown keys: ip"),  # fmt: skip
        ({"services": [{"name": "a", "uid": 1, "client": "yes"}]}, "true or false"),
        ({"services": [{"name": "a", "uid": 1, "client": True}] * 2}, "twice"),
    ],
)
def test_a_malformed_request_is_refused_with_the_reason(block, message):
    with pytest.raises(pki.PkiError, match=message):
        pki.parse_request(block, "studio", "studio/papaia-app.yaml")


def test_module_names_that_would_collide_with_the_layout_are_refused():
    for module in ("ca", "core", "../x"):
        with pytest.raises(pki.PkiError):
            pki.parse_request({"services": []}, module, "x", addon=True)


def test_the_kritis_profile_refuses_an_add_on_without_a_request():
    assert pki.addon_refusal("studio", {"name": "studio"}, {}) is None
    assert pki.addon_refusal("studio", {"name": "studio"}, {"PAPAIA_SECURITY_PROFILE": "kritis"})
    assert (
        pki.addon_refusal(
            "studio", {"name": "studio", "pki": STUDIO_PKI}, {"PAPAIA_SECURITY_PROFILE": "kritis"}
        )
        is None
    )


def test_start_under_kritis_stops_at_an_active_add_on_without_a_request(install):
    _write_yaml(install["addon"] / "papaia-app.yaml", {"name": "studio"})
    (install["config"] / ".env").write_text(
        "COMPOSE_PROFILES=lifecycle\nPAPAIA_SECURITY_PROFILE=kritis\n", encoding="utf-8"
    )

    with pytest.raises(pki.PkiError, match="kritis"):
        pki.collect(install["config"], install["repo"])


def test_addon_install_under_kritis_refuses_before_anything_is_recorded(install, tmp_path, capsys):
    other = tmp_path / "addons" / "plain"
    _write_yaml(other / "papaia-app.yaml", {"name": "plain", "papaia_compat": ">=0.0.0"})
    (install["repo"] / "VERSION").write_text("1.10.0\n", encoding="utf-8")
    (install["config"] / ".env").write_text("PAPAIA_SECURITY_PROFILE=kritis\n", encoding="utf-8")
    before = (install["config"] / "deployment.yaml").read_text()

    code = cli.main(
        ["--config-dir", str(install["config"]), "--repo-root", str(install["repo"]),
         "addon-install", "--name", "plain", "--path", str(other)]  # fmt: skip
    )

    assert code == 2
    assert "kritis" in capsys.readouterr().err
    assert (install["config"] / "deployment.yaml").read_text() == before


# ─────────────────────────────────────────────────────────────────────────
# enterprise CA bundle
# ─────────────────────────────────────────────────────────────────────────


def _company_root(directory: Path, name: str = "Example Corp Root") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    key, cert = directory / f"{name}.key", directory / f"{name}.pem"
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "30", "-subj", f"/CN={name}",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # fmt: skip
    return cert


def _leaf(directory: Path, subject: str = "/CN=www.example.org") -> Path:
    cert = directory / "leaf.pem"
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(directory / "leaf.key"), "-out", str(cert), "-days", "30",
            "-subj", subject, "-addext", "basicConstraints=critical,CA:FALSE")  # fmt: skip
    return cert


def test_a_bundle_of_ca_certificates_is_accepted(tmp_path):
    first, second = _company_root(tmp_path, "Root A"), _company_root(tmp_path, "Root B")
    bundle = tmp_path / "bundle.pem"
    bundle.write_text(first.read_text() + second.read_text(), encoding="utf-8")

    assert len(pki.check_bundle(bundle)) == 2


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("", "no certificate"),
        ("not a certificate\n", "no certificate"),
        ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "not readable"),
    ],
)
def test_an_unusable_bundle_is_refused_with_the_reason(tmp_path, content, message):
    bundle = tmp_path / "bundle.pem"
    bundle.write_text(content, encoding="utf-8")

    with pytest.raises(pki.PkiError, match=message):
        pki.check_bundle(bundle)


def test_a_bundle_with_a_server_certificate_or_a_private_key_is_refused(tmp_path):
    leaf = _leaf(tmp_path)
    with pytest.raises(pki.PkiError, match="not a CA certificate"):
        pki.check_bundle(leaf)

    root = _company_root(tmp_path)
    mixed = tmp_path / "mixed.pem"
    mixed.write_text(root.read_text() + (tmp_path / "leaf.key").read_text(), encoding="utf-8")
    with pytest.raises(pki.PkiError, match="private key"):
        pki.check_bundle(mixed)

    with pytest.raises(pki.PkiError, match="cannot be read"):
        pki.check_bundle(tmp_path / "missing.pem")


def _self_signed_without_basic_constraints(directory: Path) -> Path:
    """`req -x509` adds CA:TRUE by default; signing a request with an extension file of
    our own does not."""
    key, csr, cert = directory / "plain.key", directory / "plain.csr", directory / "plain.pem"
    ext = directory / "plain.ext"
    ext.write_text("keyUsage=critical,digitalSignature\nnsComment=CA:TRUE\n", encoding="utf-8")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(key), "-out", str(csr), "-subj", "/CN=CA:TRUE/O=CA:TRUE")  # fmt: skip
    openssl("x509", "-req", "-in", str(csr), "-signkey", str(key), "-days", "30",
            "-extfile", str(ext), "-out", str(cert))  # fmt: skip
    return cert


@pytest.mark.parametrize("kind", ["ca-false", "no-basic-constraints"])
def test_ca_true_outside_the_basic_constraints_does_not_make_a_ca(tmp_path, kind):
    if kind == "ca-false":
        leaf = _leaf(tmp_path, "/CN=CA:TRUE/O=CA:TRUE")
    else:
        leaf = _self_signed_without_basic_constraints(tmp_path)
        assert "Basic Constraints" not in openssl("x509", "-noout", "-text", "-in", str(leaf))
    assert "CA:TRUE" in openssl("x509", "-noout", "-text", "-in", str(leaf))

    with pytest.raises(pki.PkiError, match="not a CA certificate"):
        pki.check_bundle(leaf)


def test_the_trust_bundle_is_the_one_place_with_platform_and_company_roots(install, tmp_path):
    _issue(install)
    root = _company_root(tmp_path / "company")

    pki.import_bundle(install["config"], root)

    trust = install["config"] / "certs" / "trust" / "ca-bundle.pem"
    assert trust == pki.trust_bundle_path(install["config"])
    text = trust.read_text()
    assert root.read_text() in text
    assert (pki.pki_dir(install["config"]) / "ca" / "ca.crt").read_text() in text
    rows = realm_sync.audit_path(install["config"]).read_text().splitlines()
    assert json.loads(rows[-1])["operation"] == "pki.trust_import"
    # A run of the issuer keeps the company roots in the bundle.
    _issue(install, rotate_ca=True)
    assert root.read_text() in trust.read_text()


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_folder_of_the_trust_bundle_is_open_under_umask_077(install):
    # Services that run as accounts of their own read the bundle in it.
    previous = os.umask(0o077)
    try:
        _issue(install)
    finally:
        os.umask(previous)
    trust = pki.trust_bundle_path(install["config"])
    assert trust.parent.stat().st_mode & 0o777 == 0o755
    assert trust.stat().st_mode & 0o777 == 0o644


def test_keycloak_reads_the_trust_bundle_as_its_truststore(tmp_path):
    # An upstream identity provider with a certificate of the company PKI: its root is
    # imported into the trust bundle, and Keycloak must read that very file.
    compose = Path(__file__).resolve().parents[2] / "src/infra/keycloak/docker-compose.yml"
    service = yaml.safe_load(compose.read_text(encoding="utf-8"))["services"]["keycloak"]
    certs = next(
        volume["target"]
        for volume in service["volumes"]
        if isinstance(volume, dict) and volume.get("source") == "${PAPAIA_CONFIG_DIR}/certs"
    )
    bundle = pki.trust_bundle_path(tmp_path).relative_to(tmp_path / "certs").as_posix()
    assert service["environment"]["KC_TRUSTSTORE_PATHS"] == f"{certs}/{bundle}"


def test_the_import_names_the_services_to_restart(install, tmp_path, capsys, monkeypatch):
    from lib import cli_pki, status

    _issue(install)
    args = ["--config-dir", str(install["config"]), "--repo-root", str(install["repo"])]
    root = _company_root(tmp_path / "company")
    calls = []

    def docker_ps(cmd, timeout=0):
        calls.append(list(cmd))
        return status.CommandResult(0, (
            "papaia-keycloak-1\tkeycloak\npapaia-nginx-1\tnginx\n"
            "papaia-papaia-lifecycle-1\tpapaia-lifecycle\n"
        ))  # fmt: skip

    monkeypatch.setattr(cli_pki.status, "run_command", docker_ps)
    assert cli.main([*args, "pki-import-bundle", f"--file={root}"]) == 0
    out = capsys.readouterr().out
    assert "Keycloak and papaia-lifecycle read them at their next start." in out
    assert "docker restart papaia-keycloak-1 papaia-papaia-lifecycle-1" in out
    assert "label=com.docker.compose.project=" in " ".join(calls[0])
    # Not running (a first setup), or Docker cannot say: the services are named only.
    no_docker = status.CommandResult(1, "", "no docker")
    monkeypatch.setattr(cli_pki.status, "run_command", lambda cmd, timeout=0: no_docker)
    assert cli.main([*args, "pki-import-bundle", f"--file={root}"]) == 0
    out = capsys.readouterr().out
    assert "read them at their next start" in out and "docker restart" not in out


def test_the_cli_checks_a_bundle_without_writing_anything(install, tmp_path, capsys):
    leaf = _leaf(tmp_path)
    args = ["--config-dir", str(install["config"]), "--repo-root", str(install["repo"])]

    assert cli.main([*args, "pki-check-bundle", "--file", str(leaf)]) == 3
    assert "not a CA certificate" in capsys.readouterr().err
    assert cli.main([*args, "pki-check-bundle", "--file", str(_company_root(tmp_path))]) == 0
    assert not (install["config"] / "certs").exists()


def test_the_cli_issues_and_reports_what_changed(install, capsys):
    args = ["--config-dir", str(install["config"]), "--repo-root", str(install["repo"])]

    assert cli.main([*args, "pki-issue"]) == 0
    assert "issued studio/studio-gateway" in capsys.readouterr().out
    assert cli.main([*args, "pki-issue"]) == 0
    assert "issued" not in capsys.readouterr().out
    assert cli.main([*args, "pki-status", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["format"] == pki.FORMAT and len(report["certificates"]) == 7


def test_the_shipped_core_requests_are_valid_and_follow_their_profiles():
    repo = Path(__file__).resolve().parents[2]

    on = pki.core_requests(repo, {"lifecycle", "audit", "me", "nginx"})
    off = pki.core_requests(repo, set())

    assert {r.label: (r.dns, r.client) for r in on} == {
        "core/papaia-lifecycle": (("papaia-lifecycle",), True),
        "core/me-web": (("me-web",), False),
        "core/nginx-proxy-manager": ((), True),
        "core/papaia-replay": (("papaia-replay",), False),
    }
    assert off == []


# ── an add-on holds certificates for its own names only ─────────────────────


def _asks(*names: str, service: str = "gateway") -> dict:
    return {"services": [{"name": service, "uid": 1, "server": {"dns": list(names)}}]}


@pytest.mark.parametrize(
    "name", ["qdrant-mcp-tls", "flow-ingress", "provider-link", "papaia-audit"]
)
def test_an_add_on_gets_no_server_certificate_for_the_name_of_another_service(name):
    with pytest.raises(pki.PkiError, match="is not a name of add-on 'acme'"):
        pki.parse_request(
            _asks(name), "acme", "acme/papaia-app.yaml", addon=True, compose={"gateway"}
        )


@pytest.mark.parametrize(
    "names",
    [["gateway"], ["acme"], ["acme-api"], ["gateway", "acme-api"]],
)
def test_an_add_on_may_ask_for_its_own_names(names):
    found = pki.parse_request(
        _asks(*names), "acme", "acme/papaia-app.yaml", addon=True,
        compose={"gateway", "acme-api"},
    )
    assert [r.dns for r in found] == [tuple(names)]


def test_the_names_of_another_service_of_the_same_add_on_are_its_own():
    block = {"services": [
        {"name": "web", "uid": 1, "server": {"dns": ["web", "db"]}},
        {"name": "db", "uid": 1, "server": {"dns": ["db"]}},
    ]}
    assert [r.dns for r in pki.parse_request(block, "acme", "x", addon=True)] == [
        ("web", "db"), ("db",)
    ]


def test_the_rule_is_for_add_ons_the_core_asks_for_names_of_its_own():
    found = pki.parse_request(_asks("qdrant-mcp-tls"), "core", "src/x/pki.yaml")
    assert found[0].dns == ("qdrant-mcp-tls",)


def test_the_install_refuses_such_a_request_as_a_manifest_error(tmp_path):
    why = pki.addon_refusal(
        "acme", {"pki": _asks("flow-ingress")}, {}, addon_path=_folder_of(tmp_path, ["gateway"]),
    )
    assert why and "is not a name of add-on 'acme'" in why


def _folder_of(tmp_path: Path, services: list[str]) -> Path:
    folder = tmp_path / "acme"
    _write_yaml(folder / "docker-compose.yml", {"services": {n: {} for n in services}})
    return folder


# ── the names come from the compose file and are never ones another server holds ─


def _folder(install, compose: dict, pki_block: dict, name: str = "paperless") -> Path:
    folder = install["addon"].parent / name
    _write_yaml(folder / "papaia-app.yaml", {"name": name, "pki": pki_block})
    _write_yaml(folder / "docker-compose.yml", {"services": {n: {} for n in compose}})
    return folder


def _refusal(install, folder: Path, name: str = "paperless") -> str | None:
    manifest = yaml.safe_load((folder / "papaia-app.yaml").read_text())
    return pki.addon_refusal(
        name, manifest, {}, addon_path=folder, config_dir=install["config"],
        repo_root=install["repo"],
    )


def _block(name: str, dns: list[str]) -> dict:
    return {"services": [{"name": name, "uid": 1, "server": {"dns": dns}}]}


def test_a_request_for_a_service_the_compose_file_does_not_declare_is_refused(install):
    # The name is the add-on's own choice in the block; the compose file says what it runs.
    folder = _folder(install, ["mcp"], _block("qdrant-mcp-tls", ["qdrant-mcp-tls"]))
    assert "is no service of the add-on's compose file" in _refusal(install, folder)


def test_a_compose_service_named_like_a_core_service_is_refused(install):
    core = install["repo"] / "src" / "docker-compose.yml"
    _write_yaml(core, {"services": {"keycloak": {}, "qdrant-mcp-tls": {}}})
    for name in ("keycloak", "qdrant-mcp-tls"):
        folder = _folder(install, [name], _block(name, [name]))
        assert "name of a service of the core;" in _refusal(install, folder)


def test_the_names_of_the_core_pki_and_of_other_add_ons_are_taken(install):
    # papaia-lifecycle is asked for by the core's own request file; studio-db is a service of
    # another installed add-on.
    for name, who in (("papaia-lifecycle", "the core"), ("studio-db", "add-on 'studio'")):
        folder = _folder(install, [name], _block(name, [name]))
        assert f"name of a service of {who};" in _refusal(install, folder)


def test_a_dns_name_of_another_server_is_refused_although_the_service_is_its_own(install):
    folder = _folder(install, ["mcp"], _block("mcp", ["mcp", "studio-db"]))
    assert "is not a name of add-on 'paperless'" in _refusal(install, folder)


def test_an_add_on_with_its_own_names_passes(install):
    folder = _folder(install, ["mcp", "db", "paperless-api"], {"services": [
        {"name": "mcp", "uid": 1, "server": {"dns": ["mcp", "paperless-api"]}},
        {"name": "db", "uid": 1, "server": {"dns": ["db"]}},
    ]})
    assert _refusal(install, folder) is None


def test_the_issuance_judges_the_request_again_and_leaves_that_add_on_out(install):
    """A manifest that passed the install, whose name is taken afterwards, is not issued; the
    core's request and every other add-on go on."""
    _write_yaml(install["repo"] / "src" / "docker-compose.yml", {"services": {"studio-db": {}}})
    result = _issue(install)
    assert not any(label.startswith("studio/") for label in result.issued)
    assert "core/papaia-lifecycle" in result.issued
    assert any("studio/studio-db: not issued" in w and "name of a service of the core" in w
               for w in result.warnings)
    assert not (pki.pki_dir(install["config"]) / "studio").exists()


def _core_takes_studio_db(install) -> Path:
    path = install["repo"] / "src" / "docker-compose.yml"
    _write_yaml(path, {"services": {"studio-db": {}}})
    return path


def test_a_request_held_back_is_set_aside_not_deleted(install):
    _issue(install)
    root = pki.pki_dir(install["config"])
    directory = root / "studio" / "studio-db"
    key, cert = (directory / "tls.key").read_bytes(), (directory / "tls.crt").read_bytes()
    mode = (directory / "tls.key").stat().st_mode
    ca_before = (root / "ca" / "ca.crt").read_bytes()
    _core_takes_studio_db(install)
    result = _issue(install)
    assert result.removed == [] and result.issued == [] and result.renewed == []
    # Under names the service does not read; same bytes, same mode, nothing of the CA.
    assert not (directory / "tls.key").exists() and not (directory / "tls.crt").exists()
    assert (directory / "tls.key.held").read_bytes() == key
    assert (directory / "tls.crt.held").read_bytes() == cert
    assert (directory / "tls.key.held").stat().st_mode == mode
    assert (root / "ca" / "ca.crt").read_bytes() == ca_before
    assert (root / "studio" / "studio-gateway" / "client.key.held").is_file()
    assert any("studio/studio-gateway: not issued" in w for w in result.warnings)
    # The same run again changes nothing.
    again = _issue(install)
    assert again.removed == [] and again.issued == [] and again.renewed == []
    assert (directory / "tls.key.held").read_bytes() == key
    assert sorted(p.name for p in directory.iterdir() if p.name.endswith(".held")) == [
        "tls.crt.held", "tls.key.held",
    ]


def test_a_request_is_issued_afresh_once_its_name_is_free_again(install):
    _issue(install)
    root = pki.pki_dir(install["config"])
    directory = root / "studio" / "studio-db"
    old = (directory / "tls.crt").read_bytes()
    taken = _core_takes_studio_db(install)
    _issue(install)
    taken.unlink()
    result = _issue(install)
    assert "studio/studio-db" in result.renewed
    assert (directory / "tls.crt").read_bytes() != old
    assert not list(directory.glob("*.held"))
    assert not list((root / "studio" / "studio-gateway").glob("*.held"))


def test_the_inventory_and_the_status_show_a_held_request(install):
    _issue(install)
    _core_takes_studio_db(install)
    _issue(install)
    inventory = pki.read_inventory(install["config"])
    held = [s for s in inventory["services"] if s["module"] == "studio"]
    assert {s["name"] for s in held} == {"studio-gateway", "studio-db", "studio-worker"}
    assert all(s["state"] == "held" and "name of a service of the core" in s["reason"]
               for s in held)
    # The certificate set aside is still valid, and the inventory says until when.
    assert all("server_not_after" in s for s in held if s["name"] != "studio-worker")
    report = pki.status(install["config"])
    assert any(a.startswith("studio/studio-db (held: ") for a in report["attention"])
    assert any(c["certificate"] == "studio/studio-db/tls.crt" for c in report["certificates"])
    names = {p.name for p in pki.doctor_files(install["config"])}
    assert "tls.crt.held" in names


def test_the_strict_profile_stops_on_a_name_of_the_core_the_standard_warns(install):
    _core_takes_studio_db(install)
    assert pki.collect(install["config"], install["repo"])  # standard: held, not an error
    env = install["config"] / ".env"
    env.write_text(env.read_text().replace("standard", "kritis"))
    with pytest.raises(pki.PkiError, match="studio-db"):
        pki.collect(install["config"], install["repo"])


def _install_later(install, name: str, compose: list[str], block: dict) -> Path:
    """An add-on listed after the others in the deployment, as an install puts it."""
    folder = install["addon"].parent / name
    _write_yaml(folder / "papaia-app.yaml", {"name": name, "pki": block})
    _write_yaml(folder / "docker-compose.yml", {"services": {n: {} for n in compose}})
    deployment = install["config"] / "deployment.yaml"
    doc = yaml.safe_load(deployment.read_text())
    doc["addons"].append({"name": name, "path": str(folder), "active": True})
    deployment.write_text(yaml.safe_dump(doc))
    return folder


def test_the_strict_profile_only_holds_a_name_of_another_add_on(install):
    # `other` comes after `studio` and asks for a name of its services: it gives way, with a
    # warning, also under the strict profile; only a name of the core stops the run there.
    _install_later(
        install, "other", ["other", "studio-db"], _block("other", ["other", "studio-db"])
    )
    env = install["config"] / ".env"
    env.write_text(env.read_text().replace("standard", "kritis"))
    held = [r for r in pki.collect(install["config"], install["repo"]) if r.hold]
    assert {r.label for r in held} == {"other/other"}
    assert "add-on 'studio'" in held[0].hold


def test_a_malformed_request_holds_that_add_on_only(install):
    """A block that cannot be read is no reason to stop the core's or another add-on's
    certificates: the add-on's own are set aside, named in a warning."""
    _issue(install)
    manifest = {"name": "studio", "pki": {"services": [{"name": "studio-db", "bogus": 1}]}}
    _write_yaml(install["addon"] / "papaia-app.yaml", manifest)
    result = _issue(install)
    directory = pki.pki_dir(install["config"]) / "studio" / "studio-db"
    assert not (directory / "tls.crt").exists() and (directory / "tls.crt.held").is_file()
    assert any(w.startswith("studio/studio-db: not issued") and "bogus" in w
               for w in result.warnings)
    assert (pki.pki_dir(install["config"]) / "core" / "papaia-lifecycle" / "tls.crt").is_file()


# ── one add-on's request never stops the issuance of the others ─────────────


def test_a_request_for_two_services_of_its_compose_file_is_issued_at_start(install):
    """An entry `api` with `dns: [api, proxy]`, both services of the add-on: the install
    accepts it and so does every run of `start` and `pki renew`, the core's certificates
    included."""
    block = {"services": [{"name": "api", "uid": 1, "server": {"dns": ["api", "proxy"]}}]}
    folder = _install_later(install, "acme", ["api", "proxy"], block)
    manifest = yaml.safe_load((folder / "papaia-app.yaml").read_text())
    assert pki.addon_refusal(
        "acme", manifest, {}, addon_path=folder, config_dir=install["config"],
        repo_root=install["repo"], newcomer=True,
    ) is None
    result = _issue(install)
    assert {"acme/api", "core/papaia-lifecycle"} <= set(result.issued)
    assert not [w for w in result.warnings if "not issued" in w]


def test_a_dns_name_the_rule_refuses_holds_that_add_on_not_the_run(install):
    """A name of the core asked for afterwards: `acme` is left out with a warning, the core
    and `studio` are issued."""
    block = _block("api", ["api", "flow-ingress"])
    _install_later(install, "acme", ["api"], block)
    result = _issue(install)
    assert "core/papaia-lifecycle" in result.issued and "studio/studio-db" in result.issued
    assert not any(label.startswith("acme/") for label in result.issued)
    assert any(w.startswith("acme/api: not issued") and "flow-ingress" in w
               for w in result.warnings)


# ── the catalog add-on qdrant-ingest and the names of the core's clients ────


def _rag_core(install) -> None:
    """The core's request file of the search server as it ships, and its services."""
    real = Path(__file__).resolve().parents[2] / "src" / "ai" / "rag"
    target = install["repo"] / "src" / "ai" / "rag"
    target.mkdir(parents=True)
    (target / "pki.yaml").write_text((real / "pki.yaml").read_text(encoding="utf-8"))
    _write_yaml(target / "docker-compose.yml", {"services": {
        n: {} for n in ("qdrant-mcp", "qdrant-ingest", "qdrant-ingest-tika", "qdrant-ingest-tls")
    }})


def _qdrant_ingest(install, block: dict | None) -> Path:
    """The add-on of the catalog: the services `qdrant-ingest` and `qdrant-ingest-tika`, and no
    request of its own."""
    folder = install["addon"].parent / "qdrant-ingest"
    manifest = {"name": "qdrant-ingest", **({"pki": block} if block else {})}
    _write_yaml(folder / "papaia-app.yaml", manifest)
    _write_yaml(folder / "docker-compose.yml", {"services": {
        "qdrant-ingest": {}, "qdrant-ingest-tika": {},
    }})
    return folder


def test_the_catalog_add_on_named_like_a_client_of_the_core_can_be_installed(install):
    _rag_core(install)
    folder = _qdrant_ingest(install, None)
    why = pki.addon_refusal(
        "qdrant-ingest", {"name": "qdrant-ingest"}, {}, addon_path=folder,
        config_dir=install["config"], repo_root=install["repo"], newcomer=True,
    )
    assert why is None
    assert pki.newcomer_refusal("qdrant-ingest", folder, install["config"], install["repo"]) is None


def test_the_name_of_a_client_of_the_core_is_still_no_name_for_an_add_on_request(install):
    """The core's own `qdrant-ingest` asks for a client certificate with `CN=qdrant-ingest`,
    by which the connection registry knows it; an add-on with a service of that name must not
    obtain one, or it would pass for the core's ingester."""
    _rag_core(install)
    block = {"services": [{"name": "qdrant-ingest", "uid": 1, "client": True}]}
    folder = _qdrant_ingest(install, block)
    why = pki.addon_refusal(
        "qdrant-ingest", {"name": "qdrant-ingest", "pki": block}, {}, addon_path=folder,
        config_dir=install["config"], repo_root=install["repo"], newcomer=True,
    )
    assert why and "name of a service of the core" in why
    servers = pki.holders(install["config"], install["repo"], server_only=True)
    assert "qdrant-ingest-tls" in servers and "qdrant-ingest" not in servers
    assert "qdrant-ingest" in pki.holders(install["config"], install["repo"])


# ── only installed add-ons hold names ───────────────────────────────────────


def test_a_removed_add_on_holds_no_name(install):
    """`paperless-connect` was removed (its entry stays, inactive) and asked for
    `paperless-mcp`: `paperless` is neither held back nor refused because of it."""
    _install_later(install, "paperless-connect", ["paperless-mcp"],
                   _block("paperless-mcp", ["paperless-mcp"]))
    deployment = install["config"] / "deployment.yaml"
    doc = yaml.safe_load(deployment.read_text())
    doc["addons"][-1]["active"] = False
    deployment.write_text(yaml.safe_dump(doc))
    folder = _folder(install, ["paperless-mcp"], _block("paperless-mcp", ["paperless-mcp"]))
    config, repo = install["config"], install["repo"]

    assert "paperless-mcp" not in pki.holders(config, repo)
    assert "paperless-mcp" not in pki.taken_names(config, repo)
    assert _refusal(install, folder) is None
    assert pki.newcomer_refusal("paperless", folder, config, repo) is None
    # Installed next to the removed one, it is collected, not held.
    _install_later(install, "paperless", ["paperless-mcp"],
                   _block("paperless-mcp", ["paperless-mcp"]))
    requests = pki.collect(config, repo)
    assert not [r for r in requests if r.hold]
    assert "paperless/paperless-mcp" in {r.label for r in requests}


def test_the_message_names_who_holds_the_name(install):
    folder = _folder(install, ["studio-db"], _block("studio-db", ["studio-db"]))
    assert "name of a service of add-on 'studio'" in _refusal(install, folder)


# ── of two add-ons with a name in common the later one gives way ────────────


def test_of_two_add_ons_with_a_service_in_common_only_the_later_one_gives_way(install):
    one = {"services": [{"name": "first", "uid": 1, "server": {"dns": ["first", "shared"]}}]}
    two = {"services": [{"name": "second", "uid": 1, "server": {"dns": ["second", "shared"]}}]}
    _install_later(install, "first", ["first", "shared"], one)
    _issue(install)
    root = pki.pki_dir(install["config"])
    before = (root / "first" / "first" / "tls.crt").read_bytes()
    _install_later(install, "second", ["second", "shared"], two)
    result = _issue(install)
    assert (root / "first" / "first" / "tls.crt").read_bytes() == before
    assert not any(label.startswith("first/") for label in [*result.renewed, *result.removed])
    assert not any(w.startswith("first/") for w in result.warnings)
    assert any(w.startswith("second/second: not issued") and "add-on 'first'" in w
               for w in result.warnings)
    assert not (root / "second").exists()


# ── the compose file as the core reads it ───────────────────────────────────


def _compose(install, text: str, extra: dict[str, str] | None = None) -> Path:
    folder = install["addon"].parent / "acme"
    folder.mkdir(parents=True, exist_ok=True)
    _write_yaml(folder / "papaia-app.yaml", {"name": "acme", "pki": _block("api", ["api"])})
    (folder / "docker-compose.yml").write_text(text, encoding="utf-8")
    for name, body in (extra or {}).items():
        (folder / name).write_text(body, encoding="utf-8")
    return folder


def test_a_compose_file_with_a_merge_tag_is_read(install):
    folder = _compose(install, "services:\n  api:\n    ports: !reset []\n    image: x\n")
    assert pki.compose_services(folder) == {"api"}
    assert _refusal(install, folder, "acme") is None


def test_the_services_of_an_included_file_are_the_add_ons_own(install):
    folder = _compose(
        install,
        "include:\n  - path: extra.yml\nservices:\n  web: {}\n",
        {"extra.yml": "services:\n  api: {}\n"},
    )
    assert pki.compose_services(folder) == {"web", "api"}
    assert _refusal(install, folder, "acme") is None


@pytest.mark.parametrize("text", [
    "services: [unterminated\n",
    "include:\n  - missing.yml\nservices:\n  api: {}\n",
    "include: extra.yml\nservices:\n  api: {}\n",
    "include:\n  - path: oci://registry.example/x\nservices:\n  api: {}\n",
])
def test_an_install_refuses_a_compose_file_whose_services_cannot_be_determined(install, text):
    folder = _compose(install, text)
    assert pki.compose_services(folder) is None
    why = _refusal(install, folder, "acme")
    assert why and "cannot be determined" in why


def test_at_start_an_unreadable_compose_file_keeps_the_certificates_it_has(install):
    folder = _install_later(install, "acme", ["api"], _block("api", ["api"]))
    _issue(install)
    directory = pki.pki_dir(install["config"]) / "acme" / "api"
    key, cert = (directory / "tls.key").read_bytes(), (directory / "tls.crt").read_bytes()
    (folder / "docker-compose.yml").write_text("services: [unterminated\n", encoding="utf-8")
    result = _issue(install)
    assert (directory / "tls.key").read_bytes() == key
    assert (directory / "tls.crt").read_bytes() == cert
    assert not list(directory.glob("*.held")) and result.removed == []
    assert any(w.startswith("acme/api: not issued") and "cannot be determined" in w
               for w in result.warnings)
    inventory = pki.read_inventory(install["config"])
    entry = next(s for s in inventory["services"] if s["module"] == "acme")
    assert entry["state"] == "held" and "server_not_after" in entry
    # Readable again: issued as usual, nothing set aside.
    _write_yaml(folder / "docker-compose.yml", {"services": {"api": {}}})
    assert not [w for w in _issue(install).warnings if "not issued" in w]


def test_the_newcomer_gives_way_to_a_certificate_request_already_held(install):
    # `studio` holds a request for studio-db; a later add-on with a service of that name is
    # refused at the install, and the message names both.
    folder = _folder(install, ["studio-db"], {"services": []})
    manifest = yaml.safe_load((folder / "papaia-app.yaml").read_text())
    why = pki.addon_refusal(
        "paperless", manifest, {}, addon_path=folder, config_dir=install["config"],
        repo_root=install["repo"], newcomer=True,
    )
    assert why and "service 'studio-db' of add-on 'paperless'" in why and "add-on 'studio'" in why
    plain = _folder(install, ["api"], {"services": []}, name="other")
    assert pki.newcomer_refusal("other", plain, install["config"], install["repo"]) is None


def test_a_compose_service_of_the_core_request_names_the_core(install):
    folder = _folder(install, ["papaia-lifecycle"], {"services": []}, name="late")
    why = pki.newcomer_refusal("late", folder, install["config"], install["repo"])
    assert why and "of the core" in why


@pytest.mark.parametrize("name", ["papaia", "audit", "connect", "keycloak"])
def test_the_namespace_rules_keep_an_add_on_off_the_names_of_the_core(name):
    """The prefix and label forms rest on this: no add-on is called like the core."""
    from lib import name_layers

    repo = Path(__file__).resolve().parents[2]
    assert name_layers.namespace_failure(
        name, name_layers.platform(), name_layers.core_reserved(repo)
    ) is not None


# ── a certificate of the platform CA is never for a name that could be a public one ─────


@pytest.mark.parametrize(("module", "name"), [
    ("microsoftonline", "login.microsoftonline.com"),
    ("com", "graph.microsoft.com"),
    ("acme", "gateway.acme.internal"),
    ("acme", "acme.internal"),
    ("acme", "acme-api.example.org"),
    ("acme", "127.0.0.1"),
    ("acme", "10.0.0.1"),
    ("acme", "*.acme"),
    ("acme", "acme."),
    ("acme", "Acme"),
    ("acme", "ACME-API"),
    ("acme", "xn--acme-api-x9a"),
    ("xy", "xy--acme"),
    ("acme", "127"),
    ("acme", "localhost"),
    ("acme", "ip6-localhost"),
])
def test_an_add_on_gets_no_certificate_for_a_name_that_could_be_public(module, name):
    with pytest.raises(pki.PkiError):
        pki.parse_request(
            _asks(name, service="gateway"), module, f"{module}/papaia-app.yaml", addon=True,
            compose={"gateway", name},
        )


@pytest.mark.parametrize("service", ["xn--gateway", "1234", "Gateway", "ab--c", "gateway.acme"])
def test_the_name_of_the_certificate_is_a_plain_label_too(service):
    """The CN is the service name: the same rule as for the names in `dns`."""
    block = {"services": [{"name": service, "uid": 1, "client": True}]}
    with pytest.raises(pki.PkiError):
        pki.parse_request(block, "acme", "acme/papaia-app.yaml", addon=True, compose={service})


def test_the_names_a_real_add_on_asks_for_are_still_accepted():
    block = {"services": [
        {"name": "espocrm-mcp", "uid": 1, "server": {"dns": ["espocrm-mcp"]}},
    ]}
    found = pki.parse_request(
        block, "espocrm", "espocrm/papaia-app.yaml", addon=True, compose={"espocrm-mcp"}
    )
    assert found[0].dns == ("espocrm-mcp",)


# ── only regular files inside the add-on's folder are followed ──────────────


def _guard(seconds: int = 10):
    """A read that would block on a FIFO fails the test instead of hanging it."""
    import signal

    def fail(*_):
        raise AssertionError("reading the compose file blocked")

    signal.signal(signal.SIGALRM, fail)
    signal.alarm(seconds)


def _cannot_be_determined(install, text: str, prepare=None) -> str:
    folder = _compose(install, text)
    if prepare:
        prepare(folder)
    assert pki.compose_services(folder) is None
    why = _refusal(install, folder, "acme")
    assert why and "cannot be determined" in why
    return why


def test_an_include_outside_the_folder_is_not_followed(install, tmp_path):
    (tmp_path / "outside.yml").write_text("services:\n  api: {}\n")
    _cannot_be_determined(install, "include:\n  - ../../outside.yml\nservices:\n  web: {}\n")
    _cannot_be_determined(
        install, f"include:\n  - {tmp_path / 'outside.yml'}\nservices:\n  web: {{}}\n"
    )


def test_a_symbolic_link_out_of_the_folder_is_not_followed(install, tmp_path):
    (tmp_path / "outside.yml").write_text("services:\n  api: {}\n")
    _cannot_be_determined(
        install, "include:\n  - link.yml\nservices:\n  web: {}\n",
        lambda folder: (folder / "link.yml").symlink_to(tmp_path / "outside.yml"),
    )


def test_a_fifo_or_a_device_as_include_does_not_block(install):
    import os

    _guard()
    try:
        _cannot_be_determined(
            install, "include:\n  - pipe.yml\nservices:\n  web: {}\n",
            lambda folder: os.mkfifo(folder / "pipe.yml"),
        )
        _cannot_be_determined(install, "include:\n  - /dev/zero\nservices:\n  web: {}\n")
    finally:
        import signal

        signal.alarm(0)


def test_a_compose_file_that_is_too_large_is_not_read(install):
    big = "services:\n  api: {}\n" + "# " + "x" * (pki._COMPOSE_BYTES + 1) + "\n"
    _cannot_be_determined(install, "include:\n  - big.yml\nservices:\n  web: {}\n",
                          lambda folder: (folder / "big.yml").write_text(big))


def test_a_cycle_and_a_chain_that_is_too_deep_end(install):
    folder = _compose(install, "include:\n  - a.yml\nservices:\n  api: {}\n", {
        "a.yml": "include:\n  - docker-compose.yml\nservices:\n  b: {}\n",
    })
    assert pki.compose_services(folder) == {"api", "b"}
    chain = {f"c{i}.yml": f"include:\n  - c{i + 1}.yml\nservices:\n  s{i}: {{}}\n"
             for i in range(pki._INCLUDE_DEPTH + 3)}
    folder = _compose(install, "include:\n  - c0.yml\nservices:\n  api: {}\n", chain)
    assert pki.compose_services(folder) is None


# ── who holds a name does not depend on the order of deployment.yaml ────────


def test_a_name_stays_with_the_add_on_that_has_a_certificate_for_it_whatever_the_order(install):
    """An operator edit or a restore can reorder `deployment.yaml`: the add-on that already has
    a certificate issued for the name keeps it, the other one is held, in either order."""
    one = {"services": [{"name": "first", "uid": 1, "server": {"dns": ["first", "shared"]}}]}
    two = {"services": [{"name": "second", "uid": 1, "server": {"dns": ["second", "shared"]}}]}
    _install_later(install, "second", ["second", "shared"], two)
    _issue(install)
    root = pki.pki_dir(install["config"])
    before = (root / "second" / "second" / "tls.crt").read_bytes()
    _install_later(install, "first", ["first", "shared"], one)
    path = install["config"] / "deployment.yaml"
    doc = yaml.safe_load(path.read_text())
    doc["addons"].sort(key=lambda entry: entry["name"] != "first")  # `first` now comes first
    path.write_text(yaml.safe_dump(doc))
    assert [e["name"] for e in doc["addons"]][0] == "first"

    result = _issue(install)

    assert (root / "second" / "second" / "tls.crt").read_bytes() == before
    assert not any(w.startswith("second/") for w in result.warnings)
    assert any(w.startswith("first/first: not issued") and "add-on 'second'" in w
               for w in result.warnings)
    assert not (root / "first" / "first").exists()
    # The same again, and with the old order back: nothing moves.
    doc["addons"].sort(key=lambda entry: entry["name"] != "second")
    path.write_text(yaml.safe_dump(doc))
    again = _issue(install)
    assert (root / "second" / "second" / "tls.crt").read_bytes() == before
    assert not any(w.startswith("second/") for w in again.warnings)


@pytest.mark.parametrize(("module", "name"), [("foo", "foo-bar-api"), ("mcp", "mcp-future")])
def test_a_prefix_of_the_add_ons_name_is_no_name_of_it(module, name):
    """`foo` must not take `foo-bar-api` before an add-on `foo-bar` comes: only a service of
    its compose file, or its own name, is the add-on's."""
    with pytest.raises(pki.PkiError, match="is not a name of add-on"):
        pki.parse_request(
            _asks(name, service="gateway"), module, f"{module}/papaia-app.yaml", addon=True,
            compose={"gateway"},
        )
    found = pki.parse_request(
        _asks(name, service="gateway"), module, f"{module}/papaia-app.yaml", addon=True,
        compose={"gateway", name},
    )
    assert found[0].dns == (name,)


def test_a_service_under_reset_is_no_service_of_the_add_on(install):
    """Compose drops `evil: !reset {}` (checked with `docker compose config`): the add-on
    cannot ask for a certificate for that name, and `!override` keeps its value."""
    folder = _compose(
        install,
        "services:\n  api:\n    networks: !reset [inner]\n    environment: !override {A: b}\n"
        "  evil: !reset {}\n  ghost: !reset\n    image: x\n",
    )
    assert pki.compose_services(folder) == {"api"}
    manifest = {"name": "acme", "pki": _block("evil", ["evil"])}
    _write_yaml(folder / "papaia-app.yaml", manifest)
    why = _refusal(install, folder, "acme")
    assert why and "is no service of the add-on's compose file" in why


@pytest.mark.parametrize(("alias", "compose"), [
    ("model-gateway", "src/ai/litellm/docker-compose.yml"),
    ("model-guard-check", "src/ai/agentgateway/docker-compose.yml"),
])
def test_a_network_alias_of_a_core_service_is_taken(install, alias, compose):
    """The core's compose files are read as they ship: an alias on a network, with its
    `${VAR:-default}` read as the default, is a name of the core like a service name."""
    real = Path(__file__).resolve().parents[2] / compose
    target = install["repo"] / compose
    target.parent.mkdir(parents=True)
    target.write_text(real.read_text(encoding="utf-8"), encoding="utf-8")
    assert alias in pki.core_names(install["repo"])
    assert alias not in pki.core_names(install["repo"] / "nowhere")
    folder = _folder(install, [alias], _block(alias, [alias]))
    why = _refusal(install, folder)
    assert why and "name of a service of the core" in why


# ── a name a service declares for itself in the compose file is the add-on's ─


RELAY = (
    "services:\n  flow-api:\n    image: x\n  relay:\n    image: x\n    networks:\n"
    "      modules:\n        aliases: ['${PREFIX:-acme}-api']\nnetworks:\n  modules: {}\n"
)


def _relay_block(*names: str) -> dict:
    return {"services": [{"name": "relay", "uid": 1, "server": {"dns": list(names)}}]}


def _relay_addon(install, compose: str = RELAY, name: str = "acme", block=None) -> Path:
    folder = install["addon"].parent / name
    folder.mkdir(parents=True, exist_ok=True)
    _write_yaml(folder / "papaia-app.yaml",
                {"name": name, "pki": block or _relay_block("relay", f"{name}-api")})
    (folder / "docker-compose.yml").write_text(compose, encoding="utf-8")
    return folder


def test_an_alias_a_service_declares_is_a_name_of_the_add_on(install):
    """The released flow add-on asks for a certificate for its relay's alias `papaia-flow-api`."""
    folder = _relay_addon(install)
    assert pki.compose_aliases(folder) == {"acme-api"}  # `${PREFIX:-acme}` read as its default
    assert _refusal(install, folder, "acme") is None


def test_an_alias_is_only_the_add_ons_when_its_compose_file_declares_it(install):
    """`foo` cannot take `foo-bar-api`: nothing in its compose file gives a service that name."""
    folder = _relay_addon(install, name="foo", block=_relay_block("relay", "foo-bar-api"))
    why = _refusal(install, folder, "foo")
    assert why and "is not a name of add-on 'foo'" in why


def test_an_alias_of_a_service_under_reset_is_no_alias(install):
    folder = _relay_addon(install, RELAY.replace("    networks:\n      modules:",
                                                 "    networks: !reset\n      modules:"))
    why = _refusal(install, folder, "acme")
    assert why and "is not a name of add-on 'acme'" in why


@pytest.mark.parametrize(
    "alias", ["model-gateway", "model-guard-check", "keycloak", "papaia-audit"]
)
def test_an_alias_that_is_a_name_of_the_core_stays_refused(install, alias):
    """The real add-on declares such aliases on its relay services to reach the core under
    its names; it may not hold a certificate for one."""
    for compose in ("src/ai/litellm/docker-compose.yml", "src/ai/agentgateway/docker-compose.yml"):
        real = Path(__file__).resolve().parents[2] / compose
        target = install["repo"] / compose
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(real.read_text(encoding="utf-8"), encoding="utf-8")
    core = install["repo"] / "src" / "docker-compose.yml"
    _write_yaml(core, {"services": {"keycloak": {}, "papaia-audit": {}}})
    compose = RELAY.replace("${PREFIX:-acme}-api", alias)
    folder = _relay_addon(install, compose, block=_relay_block("relay", alias))
    why = _refusal(install, folder, "acme")
    assert why and "name of" in why and "the core" in why


def test_an_alias_another_add_on_declares_is_held_like_a_service_name(install):
    """`first` declares the alias `shared-api` and holds it; `second` declares it too and asks
    for a certificate for it: `second` gives way, as for a service name."""
    first = RELAY.replace("${PREFIX:-acme}-api", "shared-api")
    _relay_addon(install, first, name="first", block=_relay_block("relay", "shared-api"))
    deployment = install["config"] / "deployment.yaml"
    doc = yaml.safe_load(deployment.read_text())
    doc["addons"].append({"name": "first", "path": str(install["addon"].parent / "first"),
                          "active": True})
    deployment.write_text(yaml.safe_dump(doc))
    second = _relay_addon(install, first, name="second",
                          block=_relay_block("relay", "shared-api"))
    why = _refusal(install, second, "second")
    assert why and "add-on 'first'" in why


# ── a name is matched to its end, and a number is no name ───────────────────


def test_a_dns_name_is_matched_to_its_end():
    with pytest.raises(pki.PkiError):
        pki.parse_request(
            _asks("api\n"), "acme", "acme/papaia-app.yaml", addon=True,
            compose={"gateway"}, aliases={"api\n"},
        )


def test_a_service_name_is_matched_to_its_end():
    block = {"services": [{"name": "api\n", "uid": 1, "client": True}]}
    with pytest.raises(pki.PkiError):
        pki.parse_request(block, "acme", "acme/papaia-app.yaml", addon=True, compose={"api\n"})


@pytest.mark.parametrize("name", ["0x7f000001", "0xa", "0x"])
def test_a_number_written_in_hexadecimal_is_no_name(name):
    with pytest.raises(pki.PkiError):
        pki.parse_request(
            _asks(name), "acme", "acme/papaia-app.yaml", addon=True,
            compose={"gateway"}, aliases={name},
        )


def test_a_label_that_only_starts_like_a_number_is_a_name():
    (request,) = pki.parse_request(
        _asks("0xg", "0x1-api"), "acme", "acme/papaia-app.yaml", addon=True,
        compose={"gateway"}, aliases={"0xg", "0x1-api"},
    )
    assert request.dns == ("0xg", "0x1-api")


# ── a host name of the installation is no name of an add-on ─────────────────


def _env_line(install, line: str) -> None:
    env = install["config"] / ".env"
    env.write_text(env.read_text(encoding="utf-8") + line + "\n", encoding="utf-8")


@pytest.mark.parametrize(("key", "value"), [
    ("PAPAIA_HOST", "http://srv01"),
    ("PAPAIA_HOST", "srv01"),
    ("LITELLM_PUBLIC_URL", "http://srv01:8200"),
    ("ME_PUBLIC_URL", "https://SRV01"),
])
def test_a_host_name_of_the_installation_is_refused_and_holds_that_add_on(install, key, value):
    folder = _install_later(install, "acme", ["api", "srv01"], _block("api", ["api", "srv01"]))
    manifest = yaml.safe_load((folder / "papaia-app.yaml").read_text())
    why = pki.addon_refusal(
        "acme", manifest, {key: value}, addon_path=folder, config_dir=install["config"],
        repo_root=install["repo"], newcomer=True,
    )
    assert why and "a name of the installation" in why
    _env_line(install, f"{key}={value}")
    result = _issue(install)
    assert {"core/papaia-lifecycle", "studio/studio-db"} <= set(result.issued)
    assert any(w.startswith("acme/api: not issued") and "the installation" in w
               for w in result.warnings)


def test_a_service_named_like_the_installation_host_gets_no_certificate(install):
    block = {"services": [{"name": "srv01", "uid": 1, "client": True}]}
    folder = _install_later(install, "acme", ["srv01"], block)
    why = pki.addon_refusal(
        "acme", {"name": "acme", "pki": block}, {"PAPAIA_HOST": "http://srv01"},
        addon_path=folder, config_dir=install["config"], repo_root=install["repo"],
        newcomer=True,
    )
    assert why and "is a host name of the installation" in why


def test_the_strict_profile_holds_the_add_on_that_asks_for_a_host_name(install):
    _install_later(install, "acme", ["api", "srv01"], _block("api", ["api", "srv01"]))
    _env_line(install, "PAPAIA_HOST=http://srv01")
    env = install["config"] / ".env"
    env.write_text(env.read_text().replace("standard", "kritis"))
    held = [r for r in pki.collect(install["config"], install["repo"]) if r.hold]
    assert {r.label for r in held} == {"acme/api"}


def test_a_host_setting_that_is_no_url_names_no_host(install):
    _env_line(install, "PAPAIA_HOST=http://[srv01")
    assert "studio/studio-db" in _issue(install).issued


# ── a file the parsers fail on stays with its add-on ────────────────────────


_NESTED = "[" * 5000 + "]" * 5000
_BROKEN_COMPOSE = {
    "date": "x-note: 2024-13-45\nservices:\n  api: {}\n",
    "nesting": f"x-deep: {_NESTED}\nservices:\n  api: {{}}\n",
    "include": 'include:\n  - "a\\0b"\nservices:\n  api: {}\n',
    "tagged bool": "x-note: !!bool maybe\nservices:\n  api: {}\n",
    "tagged int": 'x-note: !!int ""\nservices:\n  api: {}\n',
    "tagged time": "x-note: !!timestamp soon\nservices:\n  api: {}\n",
}


@pytest.mark.parametrize("fault", [*_BROKEN_COMPOSE, "link to itself", "include of a loop"])
def test_a_compose_file_the_reader_fails_on_stays_with_its_add_on(install, fault):
    folder = _install_later(install, "acme", ["api"], _block("api", ["api"]))
    compose = folder / "docker-compose.yml"
    if fault == "link to itself":
        compose.unlink()
        compose.symlink_to(compose.name)
    elif fault == "include of a loop":
        (folder / "loop.yml").symlink_to("loop.yml")
        compose.write_text("include:\n  - loop.yml\nservices:\n  api: {}\n", encoding="utf-8")
    else:
        compose.write_text(_BROKEN_COMPOSE[fault], encoding="utf-8")

    assert pki.compose_services(folder) is None
    why = _refusal(install, folder, "acme")
    assert why and "cannot be determined" in why
    result = _issue(install)
    assert {"core/papaia-lifecycle", "studio/studio-db"} <= set(result.issued)
    assert any(w.startswith("acme/api: not issued") and "cannot be determined" in w
               for w in result.warnings)


@pytest.mark.parametrize("content", [
    b"- a\n- b\n",
    b"just text\n",
    b"x-note: 2024-13-45\n",
    f"x-deep: {_NESTED}\n".encode(),
    b"\xff\xfe\x00",
    b"x-note: !!bool maybe\n",
    b'x-note: !!int ""\n',
    b"x-note: !!timestamp soon\n",
], ids=["list", "text", "date", "nesting", "encoding", "tagged bool", "tagged int",
        "tagged time"])
def test_a_manifest_that_cannot_be_read_as_a_mapping_stays_with_its_add_on(install, content):
    folder = _install_later(install, "acme", ["api"], _block("api", ["api"]))
    (folder / "papaia-app.yaml").write_bytes(content)
    result = _issue(install)
    assert {"core/papaia-lifecycle", "studio/studio-db"} <= set(result.issued)
    assert not any(label.startswith("acme/") for label in result.issued)
    other = _folder(install, ["mcp"], _block("mcp", ["mcp"]))
    assert _refusal(install, other) is None


def test_a_manifest_that_is_no_mapping_is_refused():
    why = pki.addon_refusal("acme", ["pki"], {})
    assert why and "is not a mapping" in why


@pytest.mark.parametrize("block", [
    {"services": [], 1: "x", "z": "y"},
    {"services": [{"name": "api", "uid": 1, "client": True, 1: "x", "z": "y"}]},
    {"services": [{"name": ["api"], "uid": 1, "client": True}]},
    {"services": [{"name": {"api": 1}, "uid": 1, "client": True}]},
    {"services": [{"name": "api", "uid": 1, "server": {"dns": [{"api": 1}]}}]},
    {"services": [None]},
], ids=["keys", "entry keys", "list as name", "mapping as name", "mapping in dns", "null"])
def test_a_malformed_block_of_any_shape_holds_that_add_on_only(install, block):
    folder = _install_later(install, "acme", ["api"], block)
    assert _refusal(install, folder, "acme")
    result = _issue(install)
    assert {"core/papaia-lifecycle", "studio/studio-db"} <= set(result.issued)
    assert not any(label.startswith("acme/") for label in result.issued)


# ── the newcomer gives way for the other names of its services too ──────────


@pytest.mark.parametrize("body", [
    {"container_name": "studio-db"},
    {"hostname": "studio-db"},
    {"networks": {"default": {"aliases": ["studio-db"]}}},
], ids=["container_name", "hostname", "alias"])
def test_the_newcomer_gives_way_for_another_name_of_its_service(install, body):
    folder = _folder(install, ["api"], {"services": []})
    _write_yaml(folder / "docker-compose.yml", {"services": {"api": body}})
    why = pki.addon_refusal(
        "paperless", {"name": "paperless", "pki": {"services": []}}, {}, addon_path=folder,
        config_dir=install["config"], repo_root=install["repo"], newcomer=True,
    )
    assert why and "'studio-db'" in why and "add-on 'studio'" in why


@pytest.mark.parametrize("alias", ["papaia-lifecycle", "studio-worker"])
def test_a_name_of_the_core_or_of_a_client_is_no_conflict_as_an_alias(install, alias):
    """A relay declares a name of the core to reach it, and the name of a client certificate
    is none a server is trusted for."""
    folder = _folder(install, ["api"], {"services": []})
    _write_yaml(folder / "docker-compose.yml", {"services": {"api": {"hostname": alias}}})
    assert pki.newcomer_refusal("paperless", folder, install["config"], install["repo"]) is None


# ── a certificate that stays in use keeps its names ─────────────────────────


def _asking_for_shared(name: str) -> dict:
    return _block(name, [name, "shared"])


def _list_first(install, name: str) -> None:
    """As an edit or a restore can leave `deployment.yaml`: `name` before the others."""
    deployment = install["config"] / "deployment.yaml"
    doc = yaml.safe_load(deployment.read_text())
    doc["addons"].sort(key=lambda entry: entry["name"] != name)
    deployment.write_text(yaml.safe_dump(doc))


def _entries(install, module: str) -> list[dict]:
    inventory = pki.read_inventory(install["config"])
    return [s for s in inventory["services"] if s["module"] == module]


@pytest.mark.parametrize("unreadable", ["docker-compose.yml", "papaia-app.yaml"])
def test_a_holder_with_an_unreadable_file_keeps_its_names(install, unreadable):
    first = _install_later(install, "first", ["first", "shared"], _asking_for_shared("first"))
    _issue(install)
    certificate = pki.pki_dir(install["config"]) / "first" / "first" / "tls.crt"
    issued = certificate.read_bytes()
    whole = (first / unreadable).read_text(encoding="utf-8")
    (first / unreadable).write_text("services: [unterminated\n", encoding="utf-8")
    _issue(install)
    second = _install_later(
        install, "second", ["second", "shared"], _asking_for_shared("second")
    )
    _list_first(install, "second")
    manifest = yaml.safe_load((second / "papaia-app.yaml").read_text())
    why = pki.addon_refusal(
        "second", manifest, {}, addon_path=second, config_dir=install["config"],
        repo_root=install["repo"], newcomer=True,
    )
    assert why and "add-on 'first'" in why

    for _ in range(3):
        result = _issue(install)
        assert not any(label.startswith("second/") for label in result.issued)
        assert any(w.startswith("second/second: not issued") and "add-on 'first'" in w
                   for w in result.warnings)
        assert certificate.read_bytes() == issued
        (entry,) = _entries(install, "first")
        assert entry["state"] == "held" and entry["keep"] is True
        assert entry["dns"] == ["first", "shared"]

    (first / unreadable).write_text(whole, encoding="utf-8")
    result = _issue(install)
    assert not [w for w in result.warnings if w.startswith("first/")]
    assert certificate.read_bytes() == issued


def test_a_certificate_set_aside_holds_no_name(install):
    _issue(install)
    _core_takes_studio_db(install)
    _issue(install)
    assert not any("keep" in entry for entry in _entries(install, "studio"))
    (install["addon"] / "docker-compose.yml").write_text(
        "services: [unterminated\n", encoding="utf-8"
    )
    _issue(install)
    assert not any("keep" in entry for entry in _entries(install, "studio"))

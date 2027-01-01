"""Operator functions of the platform PKI (docs/pki.md): a new CA in two steps, a CA of the
company PKI, certificates issued elsewhere (PAPAIA_PKI_MODE=external), purge, the limits of
`pki status` and `doctor certs`, distributed installations and the upgrade of a PKI
directory written by an older core."""

from __future__ import annotations

import json
import shutil
import ssl
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from lib import cli, cli_pki, pki, realm_sync, topology

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not available")


def openssl(*args: str) -> str:
    return subprocess.run(["openssl", *args], capture_output=True, text=True, check=True).stdout


def _write_yaml(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


@pytest.fixture
def install(tmp_path: Path) -> dict[str, Path]:
    """A core request (lifecycle) and one active add-on with three services: four
    requests, four server and three client certificates."""
    repo = tmp_path / "repo"
    _write_yaml(
        repo / "src" / "infra" / "lifecycle" / "pki.yaml",
        {"profile": "lifecycle", "pki": {"services": [
            {"name": "papaia-lifecycle", "uid": 1000, "server": {"dns": ["papaia-lifecycle"]},
             "client": True},
        ]}},
    )  # fmt: skip
    addon = tmp_path / "addons" / "studio"
    _write_yaml(addon / "papaia-app.yaml", {"name": "studio", "pki": {"services": [
        {"name": "studio-gateway", "uid": 10001, "server": {"dns": ["studio-gateway"]},
         "client": True},
        {"name": "studio-db", "uid": 999, "server": {"dns": ["studio-db"]}},
        {"name": "studio-worker", "uid": 10001, "client": True},
    ]}})  # fmt: skip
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
    return pki.issue(install["config"], pki.collect(install["config"], install["repo"]), **kwargs)


def _handshake(server: Path, bundle: str, name: str) -> None:
    """A TLS handshake in memory: the service of directory `server` presents its
    certificate, a peer that trusts `bundle` checks it. SSLError when the peer refuses."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(server / "tls.crt", server / "tls.key")
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.load_verify_locations(cadata=bundle)
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_out, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls_server = server_ctx.wrap_bio(to_server, s_out, server_side=True)
    tls_client = client_ctx.wrap_bio(to_client, c_out, server_hostname=name)
    done = {"client": False, "server": False}
    for _ in range(20):
        for side, conn in (("client", tls_client), ("server", tls_server)):
            if not done[side]:
                try:
                    conn.do_handshake()
                    done[side] = True
                except ssl.SSLWantReadError:
                    pass
        to_server.write(c_out.read())
        to_client.write(s_out.read())
        if all(done.values()):
            return
    raise AssertionError("the handshake did not finish")


def _operations(config: Path) -> list[str]:
    return [
        json.loads(line)["operation"]
        for line in realm_sync.audit_path(config).read_text().splitlines()
    ]


# ─────────────────────────────────────────────────────────────────────────
# a new CA in two steps
# ─────────────────────────────────────────────────────────────────────────


def test_no_service_sees_a_peer_certificate_from_a_ca_it_does_not_trust_yet(install):
    _issue(install)
    db = pki.pki_dir(install["config"]) / "studio" / "studio-db"
    before = (db / "ca.crt").read_text()

    staged = _issue(install, rotate_ca=True)
    staged_bundle = (db / "ca.crt").read_text()
    # Step 1: a peer that loaded the new bundle still accepts the old leaf.
    assert staged.ca == "staged" and staged.renewed == [] and len(staged.bundle_updated) == 4
    _handshake(db, staged_bundle, "studio-db")

    active = _issue(install, rotate_ca=True)
    # Step 2: the new leaf is accepted by a peer that still holds the step-1 bundle and by
    # one with the current bundle; a peer that skipped step 1 would refuse it.
    assert active.ca == "activated" and len(active.renewed) == 4
    _handshake(db, staged_bundle, "studio-db")
    _handshake(db, (db / "ca.crt").read_text(), "studio-db")
    with pytest.raises(ssl.SSLError):
        _handshake(db, before, "studio-db")
    operations = _operations(install["config"])
    assert operations.index("pki.ca_stage") < operations.index("pki.ca_activate")


def test_a_staged_ca_becomes_the_active_one_on_its_own_after_the_stage_days(install):
    now = datetime.now(timezone.utc)
    _issue(install, now=now)
    assert _issue(install, now=now, rotate_ca=True).ca == "staged"

    assert _issue(install, now=now + timedelta(days=pki.STAGE_DAYS - 1)).ca is None
    later = _issue(install, now=now + timedelta(days=pki.STAGE_DAYS))
    assert later.ca == "activated" and len(later.renewed) == 4
    assert not (pki.pki_dir(install["config"]) / "ca" / "next.crt").exists()


def test_a_year_before_the_ca_ends_a_new_one_is_staged_on_its_own(install):
    now = datetime.now(timezone.utc)
    _issue(install, now=now)
    roles = lambda: [ca["role"] for ca in pki.read_inventory(install["config"])["ca"]]  # noqa: E731

    near_end = now + timedelta(days=pki.CA_DAYS - pki.CA_RENEW_LEFT_DAYS + 1)
    assert _issue(install, now=near_end).ca == "staged"
    assert roles() == ["active", "staged"]
    assert _issue(install, now=near_end + timedelta(days=pki.STAGE_DAYS)).ca == "activated"
    assert roles() == ["active", "retired"]


def test_an_activation_cut_off_after_the_key_is_finished_by_the_next_run(install):
    _issue(install)
    _issue(install, rotate_ca=True)
    ca = pki.pki_dir(install["config"]) / "ca"
    shutil.copyfile(ca / "next.key", ca / "ca.key")  # the key moved, the certificate not yet

    result = _issue(install)

    assert result.ca == "activated" and len(result.renewed) == 4
    assert not (ca / "next.key").exists()
    key = openssl("pkey", "-pubout", "-in", str(ca / "ca.key"))
    assert key == openssl("x509", "-noout", "-pubkey", "-in", str(ca / "ca.crt"))


# ─────────────────────────────────────────────────────────────────────────
# a CA of the company PKI
# ─────────────────────────────────────────────────────────────────────────


def _company(tmp_path: Path, *, days: int = 400, rsa_bits: int = 0) -> dict[str, Path]:
    """A company root and an issuing intermediate below it."""
    d = tmp_path / "company"
    d.mkdir(parents=True, exist_ok=True)
    keyopt = (["-newkey", f"rsa:{rsa_bits}"] if rsa_bits else
              ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"])  # fmt: skip
    openssl("req", "-x509", *keyopt, "-nodes", "-keyout", str(d / "root.key"),
            "-out", str(d / "root.crt"), "-days", "3650", "-subj", "/CN=Example Root/O=Example",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # fmt: skip
    openssl("req", "-new", *keyopt, "-nodes", "-keyout", str(d / "issuing.key"),
            "-out", str(d / "issuing.csr"),
            "-subj", "/CN=Example Issuing CA/O=Example")  # fmt: skip
    (d / "issuing.ext").write_text(
        "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
    )
    openssl("x509", "-req", "-in", str(d / "issuing.csr"), "-CA", str(d / "root.crt"),
            "-CAkey", str(d / "root.key"), "-CAcreateserial", "-days", str(days),
            "-extfile", str(d / "issuing.ext"), "-out", str(d / "issuing.crt"))  # fmt: skip
    return {"cert": d / "issuing.crt", "key": d / "issuing.key", "chain": d / "root.crt",
            "root": d / "root.crt", "root_key": d / "root.key"}  # fmt: skip


def test_an_intermediate_of_the_company_pki_issues_the_leaves_after_two_steps(install, tmp_path):
    company = _company(tmp_path)
    _issue(install)
    imported = pki.check_import(company["cert"], company["key"], company["chain"])

    assert _issue(install, import_ca=imported).ca == "staged"
    assert _issue(install, rotate_ca=True).ca == "activated"

    db = pki.pki_dir(install["config"]) / "studio" / "studio-db"
    leaf = (db / "tls.crt").read_text()
    root = company["root"].read_text()
    # The leaf carries the issuing CA; the bundles carry the company root, not the
    # intermediate; a peer that trusts the bundle accepts the leaf.
    assert leaf.count("BEGIN CERTIFICATE") == 2 and company["cert"].read_text() in leaf
    assert root in (db / "ca.crt").read_text()
    assert company["cert"].read_text() not in (db / "ca.crt").read_text()
    _handshake(db, (db / "ca.crt").read_text(), "studio-db")
    assert pki.read_inventory(install["config"])["source"] == "company"
    assert "pki.ca_import" in _operations(install["config"])


def test_a_company_ca_near_its_end_is_not_replaced_by_one_of_papaia_ctl(install, tmp_path):
    company = _company(tmp_path, days=400)
    now = datetime.now(timezone.utc)
    _issue(install, now=now)
    _issue(install, now=now, import_ca=pki.check_import(company["cert"], company["key"],
                                                        company["chain"]))  # fmt: skip
    _issue(install, now=now, rotate_ca=True)

    later = _issue(install, now=now + timedelta(days=100))

    assert later.ca is None
    assert any("company CA" in w and "rotate-ca" in w for w in later.warnings)
    assert not (pki.pki_dir(install["config"]) / "ca" / "next.crt").exists()


def test_an_unusable_company_ca_is_refused_with_the_reason(tmp_path):
    company = _company(tmp_path)
    other = _company(tmp_path / "other")
    weak = _company(tmp_path / "weak", rsa_bits=2048)
    short = _company(tmp_path / "short", days=60)

    cases = [
        ((company["cert"], company["key"], None), "not self-signed; give its issuers"),
        ((company["cert"], other["key"], company["chain"]), "is not the key of"),
        ((company["cert"], company["key"], other["chain"]), "does not lead"),
        ((weak["cert"], weak["key"], weak["chain"]), "at least 3072 bits"),
        ((short["cert"], short["key"], short["chain"]), "must outlive the leaves"),
        ((company["root"], company["root_key"], company["chain"]), "only for a CA that is not"),
    ]
    for args, message in cases:
        with pytest.raises(pki.PkiError, match=message):
            pki.check_import(*args)
    leaf = tmp_path / "leaf.crt"
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(tmp_path / "leaf.key"), "-out", str(leaf), "-days", "200",
            "-subj", "/CN=leaf", "-addext", "basicConstraints=critical,CA:FALSE")  # fmt: skip
    with pytest.raises(pki.PkiError, match="not a CA certificate"):
        pki.check_import(leaf, tmp_path / "leaf.key", None)


def test_the_cli_stages_an_imported_ca_and_says_what_comes_next(install, tmp_path, capsys):
    company = _company(tmp_path)
    args = ["--config-dir", str(install["config"]), "--repo-root", str(install["repo"])]
    assert cli.main([*args, "pki-issue"]) == 0
    capsys.readouterr()

    assert cli.main([*args, "pki-issue", "--rotate-ca", "--ca-cert", str(company["cert"])]) == 3
    assert "--cert and --key go together" in capsys.readouterr().err
    assert cli.main([*args, "pki-issue", "--rotate-ca", "--ca-cert", str(company["cert"]),
                     "--ca-key", str(company["key"]), "--ca-chain", str(company["chain"])]) == 0
    out = capsys.readouterr().out
    assert "platform CA staged" in out and "Step 1 of 2" in out


# ─────────────────────────────────────────────────────────────────────────
# certificates issued elsewhere
# ─────────────────────────────────────────────────────────────────────────


def _external_set(install, tmp_path: Path) -> Path:
    """A CA outside papAIa and, below `external/`, the certificates of every request."""
    ca_dir = tmp_path / "outside"
    ca_dir.mkdir()
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(ca_dir / "ca.key"), "-out", str(ca_dir / "ca.crt"), "-days", "365",
            "-subj", "/CN=Outside CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # fmt: skip
    external = pki.pki_dir(install["config"]) / pki.EXTERNAL_DIR
    external.mkdir(parents=True)
    shutil.copyfile(ca_dir / "ca.crt", external / "ca-bundle.crt")
    for request in pki.collect(install["config"], install["repo"]):
        target = external / request.module / request.name
        target.mkdir(parents=True)
        for kind, wanted in (("tls", bool(request.dns)), ("client", request.client)):
            if not wanted:
                continue
            usage = "serverAuth" if kind == "tls" else "clientAuth"
            ext = f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage={usage}\n"
            if kind == "tls":
                ext += "subjectAltName=" + ",".join(f"DNS:{n}" for n in request.dns) + "\n"
            (ca_dir / "leaf.ext").write_text(ext)
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", str(target / f"{kind}.key"), "-out",
                    str(ca_dir / "leaf.csr"), "-subj", f"/CN={request.name}")  # fmt: skip
            openssl("x509", "-req", "-in", str(ca_dir / "leaf.csr"), "-CA",
                    str(ca_dir / "ca.crt"), "-CAkey", str(ca_dir / "ca.key"), "-CAcreateserial",
                    "-days", "90", "-extfile", str(ca_dir / "leaf.ext"),
                    "-out", str(target / f"{kind}.crt"))  # fmt: skip
    with (install["config"] / ".env").open("a", encoding="utf-8") as env:
        env.write("PAPAIA_PKI_MODE=external\n")
    return external


def test_an_incomplete_external_set_is_refused_as_a_whole_naming_every_problem(install, tmp_path):
    external = _external_set(install, tmp_path)
    (external / "studio" / "studio-db" / "tls.key").unlink()
    shutil.copyfile(external / "studio" / "studio-gateway" / "tls.crt",
                    external / "core" / "papaia-lifecycle" / "tls.crt")  # fmt: skip

    with pytest.raises(pki.PkiError) as refused:
        _issue(install)

    message = str(refused.value)
    assert "studio/studio-db: tls.key missing" in message
    assert "core/papaia-lifecycle/tls.crt: does not match tls.key" in message
    assert "subjectAltName lacks papaia-lifecycle" in message
    assert not (pki.pki_dir(install["config"]) / "studio").exists()


def test_a_complete_external_set_is_installed_like_an_issued_one(install, tmp_path):
    external = _external_set(install, tmp_path)

    first = _issue(install)

    root = pki.pki_dir(install["config"])
    db = root / "studio" / "studio-db"
    assert len(first.issued) == 4 and not (root / "ca" / "ca.key").exists()
    source = external / "studio" / "studio-db"
    assert (db / "tls.crt").read_bytes() == (source / "tls.crt").read_bytes()
    assert (db / "ca.crt").read_text() == (external / "ca-bundle.crt").read_text()
    assert (db / "generation").read_text() == "1\n"
    _handshake(db, (db / "ca.crt").read_text(), "studio-db")
    assert pki.status(install["config"])["source"] == "external"
    assert _issue(install).changed == []
    with pytest.raises(pki.PkiError, match="issues no certificates"):
        _issue(install, rotate_ca=True)


# ─────────────────────────────────────────────────────────────────────────
# purge, status, doctor
# ─────────────────────────────────────────────────────────────────────────


def test_purge_deletes_what_the_pki_wrote_and_with_ca_the_ca(install):
    _issue(install)
    root = pki.pki_dir(install["config"])
    (root / "notes.txt").write_text("the operator's own file\n")

    removed = pki.purge(install["config"])

    assert "studio/studio-db" in removed and "inventory.json" in removed
    assert not (root / "studio").exists() and (root / "ca" / "ca.key").is_file()
    assert (root / "notes.txt").is_file()
    assert pki.purge(install["config"], ca=True) == ["ca"]
    assert not (root / "ca").exists()
    assert "BEGIN CERTIFICATE" not in pki.trust_bundle_path(install["config"]).read_text()
    assert "pki.ca_purge" in _operations(install["config"])


def test_the_cli_purges_only_with_the_stack_stopped(install, capsys, monkeypatch):
    args = ["--config-dir", str(install["config"]), "--repo-root", str(install["repo"])]
    _issue(install)
    monkeypatch.setattr(cli_pki, "_running_containers", lambda config_dir: ["abc"])
    assert cli.main([*args, "pki-purge"]) == 3
    assert "stop the stack" in capsys.readouterr().err
    assert (pki.pki_dir(install["config"]) / "studio").is_dir()
    monkeypatch.setattr(cli_pki, "_running_containers", lambda config_dir: [])
    assert cli.main([*args, "pki-purge"]) == 0


def test_status_needs_a_look_at_a_leaf_under_14_days_and_a_ca_under_90(install, capsys):
    now = datetime.now(timezone.utc)
    args = ["--config-dir", str(install["config"]), "--repo-root", str(install["repo"])]
    assert cli.main([*args, "pki-status"]) == 1  # nothing issued yet
    _issue(install, now=now)
    assert cli.main([*args, "pki-status"]) == 0

    report = pki.status(install["config"], now=now + timedelta(days=80))
    assert len(report["attention"]) == 6
    assert not any(a.startswith("ca ") for a in report["attention"])
    report = pki.status(install["config"], now=now + timedelta(days=pki.CA_DAYS - 80))
    assert any(a.startswith("ca ") for a in report["attention"])

    root = pki.pki_dir(install["config"])
    assert pki.warn_days(install["config"], root / "studio" / "studio-db" / "tls.crt") == 14
    assert pki.warn_days(install["config"], root / "ca" / "ca.crt") == 90
    assert pki.warn_days(install["config"], root / "edge" / "leaves" / "tls.crt") is None
    assert pki.warn_days(install["config"], install["config"] / "certs" / "keycloak.crt") is None


# ─────────────────────────────────────────────────────────────────────────
# distributed installations, upgrade
# ─────────────────────────────────────────────────────────────────────────


def test_services_on_another_node_are_named_for_a_restart(install, monkeypatch):
    topo = SimpleNamespace(controller="main", node_of=lambda service: "main")
    monkeypatch.setattr(topology, "is_distributed", lambda config_dir: True)
    monkeypatch.setattr(topology, "load_config", lambda config_dir: topo)
    deployment = yaml.safe_load((install["config"] / "deployment.yaml").read_text())
    deployment["addons"][0]["node"] = "gpu-1"
    _write_yaml(install["config"] / "deployment.yaml", deployment)

    remote = cli_pki._remote_services(
        install["config"], ["studio/studio-db", "core/papaia-lifecycle"]
    )

    assert remote == {"gpu-1": ["studio/studio-db"]}


def test_an_upgrade_keeps_the_ca_and_the_leaves_of_an_older_core(install):
    _issue(install)
    root = pki.pki_dir(install["config"])
    inventory = json.loads((root / "inventory.json").read_text())
    inventory.pop("source")  # as written by core 1.10
    (root / "inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
    before = {
        p: p.read_bytes()
        for p in root.rglob("*")
        if p.is_file() and p.name != "inventory.json"
    }

    result = _issue(install)

    assert result.changed == [] and result.bundle_updated == [] and result.ca is None
    assert {p: p.read_bytes() for p in before} == before

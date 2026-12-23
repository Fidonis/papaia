"""Attached catalogs as core state (lib/catalog_state.py, lib/cli_catalog.py, ADR 0049),
driven through `papaia-ctl`'s Python CLI. Catalogs are directories below tmp_path, and Git
repositories reached through a `url.insteadOf` rewrite of an https address.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import shutil
import stat
import subprocess
import types
from pathlib import Path

import pytest
import yaml

from lib import catalog_fetch as cf
from lib import catalog_state as cs
from lib import cli
from lib import name_layers as nl

REPO_ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX links, modes and locks")
DIGEST = "sha256:" + "a" * 64


def register(namespace: str = "acme", serial: int = 1, **changes) -> dict:
    document = {
        "format": nl.CATALOG_FORMAT,
        "publisher": "Acme",
        "contact": "security@example.org",
        "serial": serial,
        "namespaces": [namespace],
        "entries": [{"name": f"{namespace}-user", "kind": "role", "owner": namespace}],
    }
    document.update(changes)
    return document


def catalog(folder: Path, names: dict | None = None, key: Path | None = None) -> Path:
    (folder / "app").mkdir(parents=True, exist_ok=True)
    (folder / "app" / "papaia-app.yaml").write_text("name: app\n")
    if names is not None:
        (folder / "names.yaml").write_text(yaml.safe_dump(names))
    if key is not None:
        sign(folder, key)
    return folder


def keypair(folder: Path, name: str = "key") -> tuple[Path, Path]:
    private, public = folder / f"{name}.pem", folder / f"{name}.pub"
    for command in (
        ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(private)],
        ["ec", "-in", str(private), "-pubout", "-out", str(public)],
    ):
        subprocess.run(["openssl", *command], check=True, capture_output=True)
    return private, public


def sign(folder: Path, private: Path) -> None:
    der = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(private), str(folder / "names.yaml")],
        check=True, capture_output=True,
    ).stdout  # fmt: skip
    (folder / "names.yaml.sig").write_bytes(base64.b64encode(der) + b"\n")


class Installation:
    def __init__(self, folder: Path, capsys: pytest.CaptureFixture[str]):
        self.config = folder / "config"
        self.config.mkdir(parents=True)
        (self.config / ".env").write_text("COMPOSE_PROJECT_NAME=papaia\n")
        self.capsys = capsys
        self.deploy([])

    def deploy(self, addons: list[dict]) -> None:
        (self.config / "deployment.yaml").write_text(yaml.safe_dump({"addons": addons}))

    def run(self, *args: str) -> tuple[int, str, str]:
        self.capsys.readouterr()
        code = cli.main(
            ["--repo-root", str(REPO_ROOT), "--config-dir", str(self.config), *args]
        )
        out, err = self.capsys.readouterr()
        return code, out, err

    def document(self, *args: str) -> tuple[int, dict]:
        code, out, _err = self.run(*args, "--json")
        return code, json.loads(out)

    def add(self, source: object, *options: str) -> tuple[int, dict]:
        """`catalog add` with the hash it names, as an operator confirms it."""
        code, document = self.document("catalog-add", str(source), *options)
        if code != cs.EXIT_CONFIRMATION_REQUIRED:
            return code, document
        return self.document(
            "catalog-add", str(source), *options, f"--accept={document['confirmation']}"
        )

    def attached(self, source: object, *options: str) -> dict:
        code, document = self.add(source, *options)
        assert (code, document["status"]) == (0, "added"), document
        return document

    def confirm(self, handle: str, *options: str) -> tuple[int, dict]:
        code, document = self.document("catalog-confirm", handle, *options)
        if code != cs.EXIT_CONFIRMATION_REQUIRED:
            return code, document
        return self.document(
            "catalog-confirm", handle, *options, f"--accept={document['confirmation']}"
        )

    def refresh(self, handle: str) -> tuple[int, dict]:
        code, document = self.document("catalog-refresh", handle)
        return code, document["catalogs"][0]

    def state(self, handle: str) -> cs.CatalogState | None:
        return cs.load(self.config, handle)

    def snapshot(self) -> dict[str, bytes]:
        """Every file of the state and the copies."""
        found = {}
        for folder in ("security", "catalogs"):
            for path in sorted((self.config / folder).rglob("*")):
                if path.is_file() and path.name != "names.lock":
                    found[str(path.relative_to(self.config))] = path.read_bytes()
        return found

    def rows(self) -> list[dict]:
        outbox = self.config / "audit" / "outbox" / "papaia-ctl.jsonl"
        if not outbox.exists():
            return []
        return [json.loads(line) for line in outbox.read_text().splitlines()]


@pytest.fixture
def installation(tmp_path, capsys) -> Installation:
    return Installation(tmp_path, capsys)


def tombstone(installation: Installation, module: str, identity: str, **fields) -> None:
    records = {module: nl.Tombstone(identity, 1_700_000_000, **fields)}
    with nl.lock(installation.config):
        nl.write_state(
            installation.config,
            nl.tombstones_path(installation.config),
            nl.tombstones_document(records),
        )


def provenance(installation: Installation, module: str, identity: str) -> None:
    records = {module: nl.Provenance(identity, "main", DIGEST, "1.0.0")}
    with nl.lock(installation.config):
        nl.write_state(
            installation.config,
            nl.provenance_path(installation.config),
            nl.provenance_document(records),
        )


def installed_name(installation: Installation, module: str, identity: str) -> None:
    entry = nl.InstalledName(
        f"{module}-user", "role", module, module, "catalog", identity, "main", DIGEST, DIGEST
    )
    with nl.lock(installation.config):
        nl.write_state(
            installation.config,
            nl.installation_register_path(installation.config),
            nl.InstallationRegister((entry,)).document(),
            mode=0o644,
        )


# ─── attaching ───────────────────────────────────────────────────────────


def test_attaching_records_the_catalog_and_copies_it_for_the_core(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    code, document = installation.document("catalog-add", str(source))
    assert code == cs.EXIT_CONFIRMATION_REQUIRED
    assert document["status"] == "confirmation_required"
    assert document["namespaces"] == ["acme"] and document["publisher"] == "Acme"
    assert f"--accept={document['confirmation']}" in document["command"]
    assert not (installation.config / "security").exists()
    assert not (installation.config / "catalogs").exists()

    document = installation.attached(source)
    state = installation.state("acme")
    assert state.identity == f"local:{os.path.realpath(source)}#unsigned"
    assert not state.platform and state.fingerprint is None
    assert state.confirmation == document["confirmation"]
    assert cs.confirmed_namespaces(installation.config) == {"acme": "acme"}

    copy = cs.content_root(installation.config, "acme", state.content)
    assert ":" not in copy.name and (copy / "app" / "papaia-app.yaml").is_file()
    assert stat.S_IMODE(copy.stat().st_mode) == 0o755
    assert stat.S_IMODE((installation.config / "security" / "catalogs").stat().st_mode) == 0o700
    assert stat.S_IMODE(cs.state_path(installation.config, "acme").stat().st_mode) == 0o600
    assert not list(copy.parent.glob(".staging-*"))

    rows = installation.rows()
    assert {r["operation"] for r in rows} == {
        "catalog.files_write", "catalog.serials_write", "catalog.state_write", "catalog.add"
    }  # fmt: skip
    assert rows[-1]["object_ref"] == {"type": "catalog", "id": "acme"}
    assert rows[-1]["detail"] == {"statement_hash": state.confirmation}


def test_a_hash_that_is_not_the_current_one_changes_nothing(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    code, document = installation.document("catalog-add", str(source))
    catalog(source, register(entries=[]))
    code, again = installation.document(
        "catalog-add", str(source), f"--accept={document['confirmation']}"
    )
    assert code == cs.EXIT_CONFIRMATION_REQUIRED and again["confirmation"] != document[
        "confirmation"
    ]
    assert installation.state("acme") is None


def test_without_a_terminal_the_command_names_the_hash_and_stops(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    code, out, err = installation.run("catalog-add", str(source))
    assert code == cs.EXIT_CONFIRMATION_REQUIRED
    assert "acme-user" in out and "--accept=sha256:" in err
    assert installation.state("acme") is None


def test_a_terminal_asks_and_takes_yes_only(installation, tmp_path, monkeypatch):
    source = catalog(tmp_path / "acme", register())
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _q: "y")
    assert installation.run("catalog-add", str(source))[0] == 1
    assert installation.state("acme") is None
    monkeypatch.setattr("builtins.input", lambda _q: "yes")
    assert installation.run("catalog-add", str(source))[0] == 0
    assert installation.state("acme") is not None


def test_a_catalog_without_names_claims_nothing(installation, tmp_path):
    installation.attached(catalog(tmp_path / "plain"))
    assert installation.state("plain").namespaces == frozenset()
    assert installation.state("plain").register() is None


# ─── acceptance criteria of #901 ─────────────────────────────────────────


@pytest.mark.parametrize("second", ["acme", "acme-crm"])
def test_two_catalogs_claiming_overlapping_namespaces_the_second_is_refused(
    installation, tmp_path, second
):
    installation.attached(catalog(tmp_path / "one", register("acme")))
    before = installation.snapshot()
    code, document = installation.add(catalog(tmp_path / "two", register(second)))
    assert code == 1
    assert "claimed by the catalog 'one'" in document["error"]
    assert installation.snapshot() == before
    assert installation.rows()[-1]["result"] == "denied"


def test_a_register_naming_a_declarer_in_another_catalogs_namespace_is_refused(
    installation, tmp_path
):
    installation.attached(catalog(tmp_path / "one", register("acme")))
    entries = [
        {"name": "svc-zeta-sync", "kind": "service-account", "owner": "zeta", "modules": ["acme"]}
    ]
    code, document = installation.add(
        catalog(tmp_path / "two", register("zeta", entries=entries))
    )
    assert code == 1 and "no module in this register's namespaces" in document["error"]
    assert installation.state("two") is None


def test_a_signed_register_with_a_lower_serial_is_refused(installation, tmp_path):
    private, public = keypair(tmp_path)
    source = catalog(tmp_path / "acme", register(serial=5), private)
    installation.attached(source, f"--key={public}")
    before = installation.snapshot()
    catalog(source, register(serial=4), private)
    code, document = installation.refresh("acme")
    assert code == 1 and "serial 4 is lower than the accepted 5" in document["error"]
    assert installation.confirm("acme")[0] == 1
    assert installation.snapshot() == before


def test_renaming_a_catalog_does_not_change_its_identity(installation, tmp_path, monkeypatch):
    git_catalog(tmp_path, monkeypatch, register())
    first = installation.attached(ADDRESS, "--name=one")
    code, document = installation.add(ADDRESS, "--name=two")
    assert code == 1 and "attached already, as 'one'" in document["error"]
    assert installation.run("catalog-detach", "one")[0] == 0
    assert installation.attached(ADDRESS, "--name=two")["identity"] == first["identity"]


# ─── what may be claimed ─────────────────────────────────────────────────


@pytest.mark.parametrize("namespace", ["flow", "paperless", "rag", "manager-x", "papaia", "mcp"])
def test_a_reserved_namespace_is_refused(installation, tmp_path, namespace):
    code, document = installation.add(
        catalog(tmp_path / "x", register(namespace, entries=[]))
    )
    assert code == 1 and namespace in document["error"]


def test_a_namespace_the_core_takes_later_stops_the_refresh(
    installation, tmp_path, monkeypatch
):
    source = catalog(tmp_path / "acme", register())
    installation.attached(source)
    reserved = nl.core_reserved(REPO_ROOT)
    monkeypatch.setattr(nl, "core_reserved", lambda _root: reserved | {"acme"})
    catalog(source, register(serial=2))
    code, document = installation.refresh("acme")
    assert code == 1 and "acme" in document["error"]
    assert installation.state("acme").serial == 1
    assert installation.run("catalog-detach", "acme")[0] == 0


def test_a_namespace_the_platform_takes_later_blocks_no_other_command(
    installation, tmp_path, monkeypatch
):
    source = catalog(tmp_path / "acme", register())
    installation.attached(source)
    known = nl.platform()
    grown = dataclasses.replace(known, modules=known.modules | {"acme"})
    monkeypatch.setattr(nl, "platform", lambda *_: grown)
    catalog(source, register(serial=2))
    assert installation.refresh("acme")[0] == 1
    code, document = installation.document("catalog-list")
    row = document["catalogs"][0]
    assert (code, row.get("publisher"), row.get("namespaces")) == (0, "Acme", ["acme"]), row
    installation.attached(catalog(tmp_path / "zeta", register("zeta")))
    assert installation.run("catalog-detach", "acme")[0] == 0


@pytest.mark.parametrize("module", ["acme", "acme-crm"])
def test_the_namespace_of_an_installed_add_on_is_refused(installation, tmp_path, module):
    installation.deploy([{"name": module, "path": str(tmp_path / "elsewhere")}])
    code, document = installation.add(catalog(tmp_path / "acme", register()))
    assert code == 1 and "an installed add-on" in document["error"]


def test_a_name_held_for_another_identity_is_refused(installation, tmp_path):
    tombstone(installation, "acme-sync", "catalog:https://git.example.org/x#unsigned")
    source = catalog(tmp_path / "acme", register())
    code, document = installation.add(source)
    assert code == 1 and "forget acme-sync" in document["error"]
    tombstone(installation, "acme-sync", "path", lifted=True)
    installation.attached(source)


def test_an_add_on_of_the_catalog_does_not_stand_in_its_way(installation, tmp_path):
    """A catalog that gets names later: its installed add-on is not another one's, and the
    record left from an earlier install of it holds nothing."""
    source = catalog(tmp_path / "acme")
    installation.attached(source)
    state = installation.state("acme")
    inside = cs.content_root(installation.config, "acme", state.content) / "app"
    installation.deploy([{"name": "app", "path": str(inside)}])
    tombstone(installation, "app", "path")
    catalog(source, register("app", entries=[]))
    assert installation.confirm("acme")[0] == 0
    assert installation.state("acme").namespaces == {"app"}


def test_short_and_broad_claims_are_named(installation, tmp_path):
    entries = [{"name": "ab-crm-user", "kind": "role", "owner": "ab-crm"}]
    document = installation.attached(catalog(tmp_path / "ab", register("ab", entries=entries)))
    assert any("short namespace 'ab'" in w for w in document["warnings"])
    assert any("broad claim" in w for w in document["warnings"])


@pytest.mark.parametrize("name", ["A", "../x", "a.b", "-a", "a" * 41, "_serials"])
def test_a_catalog_name_that_is_no_file_name_is_refused(installation, tmp_path, name):
    code, _out, err = installation.run(
        "catalog-add", str(catalog(tmp_path / "x")), f"--name={name}"
    )
    assert code == 1 and "not a catalog name" in err


@pytest.mark.parametrize("where", ["copy", "security", "configuration", "parent"])
def test_a_directory_of_the_installation_is_no_source(installation, tmp_path, where):
    installation.attached(catalog(tmp_path / "acme", register()))
    state = installation.state("acme")
    folder = {
        "copy": cs.content_root(installation.config, "acme", state.content),
        "security": installation.config / "security",
        "configuration": installation.config,
        "parent": tmp_path,
    }[where]
    code, document = installation.add(folder, "--name=again")
    assert code == 1 and "it is no catalog" in document["error"]


@pytest.mark.parametrize(
    "names",
    [
        "format: papaia.catalog-names/1\nformat: x\n",
        "a: &x [1]\nb: *x\n",
        yaml.safe_dump(register(publisher="Acme‮")),
        yaml.safe_dump({**register(), "token_exchange": True}),
    ],
)
def test_a_register_that_is_not_acceptable_is_refused(installation, tmp_path, names):
    source = catalog(tmp_path / "acme")
    (source / "names.yaml").write_text(names)
    assert installation.add(source)[0] == 1
    assert installation.state("acme") is None


# ─── signatures ──────────────────────────────────────────────────────────


def test_a_signed_catalog_stays_signed(installation, tmp_path):
    private, public = keypair(tmp_path)
    stranger, _ = keypair(tmp_path, "stranger")
    source = catalog(tmp_path / "acme", register(), private)
    document = installation.attached(source, f"--key={public}")
    state = installation.state("acme")
    assert document["key"] == state.fingerprint
    assert state.identity.endswith(f"#{state.fingerprint}")
    before = installation.snapshot()

    catalog(source, register(serial=2))  # changed, signature of the old bytes
    assert installation.refresh("acme")[0] == 1
    sign(source, stranger)
    assert installation.refresh("acme")[0] == 1
    (source / "names.yaml.sig").unlink()
    assert installation.refresh("acme")[0] == 1
    (source / "names.yaml").unlink()
    code, refused = installation.refresh("acme")
    assert code == 1 and "ships no names.yaml" in refused["error"]
    assert installation.snapshot() == before

    catalog(source, register(serial=2), private)
    assert installation.refresh("acme")[1]["status"] == "updated"


def test_a_catalog_signed_with_another_key_than_registered_is_not_attached(
    installation, tmp_path
):
    private, _ = keypair(tmp_path)
    _, other = keypair(tmp_path, "other")
    code, document = installation.add(
        catalog(tmp_path / "acme", register(), private), f"--key={other}"
    )
    assert code == 1 and "verification failed" in document["error"]


def test_a_new_key_needs_a_confirmation_and_takes_the_records_along(installation, tmp_path):
    old_private, old_public = keypair(tmp_path, "old")
    new_private, new_public = keypair(tmp_path, "new")
    source = catalog(tmp_path / "acme", register(serial=3), old_private)
    installation.attached(source, f"--key={old_public}")
    old = installation.state("acme").identity
    installation.deploy([{"name": "acme", "path": str(tmp_path / "elsewhere")}])
    provenance(installation, "acme", old)
    installed_name(installation, "acme", old)
    tombstone(installation, "acme-gone", old, roles=("acme-gone-user",))

    catalog(source, register(serial=3), new_private)
    assert installation.refresh("acme")[0] == 1  # the registered key does not verify it
    code, document = installation.document("catalog-confirm", "acme", f"--key={new_public}")
    assert code == cs.EXIT_CONFIRMATION_REQUIRED and "publisher key" in document["reasons"]
    assert installation.state("acme").identity == old

    assert installation.confirm("acme", f"--key={new_public}")[0] == 0
    new = installation.state("acme").identity
    assert new != old
    assert cs._provenance(installation.config)["acme"].identity == new
    assert cs._installation(installation.config).of("acme")[0].catalog == new
    record = cs._tombstones(installation.config)["acme-gone"]
    assert record.identity == new and record.roles == ("acme-gone-user",)
    assert cs.accepted_serials(installation.config)[new] == 3
    mode = nl.installation_register_path(installation.config).stat().st_mode
    assert stat.S_IMODE(mode) == 0o644


# ─── refresh and confirm ─────────────────────────────────────────────────


def test_refresh_shows_changed_entries_and_applies_them(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    installation.attached(source)
    first = installation.state("acme").content
    assert installation.refresh("acme")[1]["status"] == "unchanged"

    entries = [{"name": "acme-admin", "kind": "role", "owner": "acme"}]
    catalog(source, register(serial=2, entries=entries))
    code, document = installation.refresh("acme")
    assert (code, document["status"]) == (0, "updated")
    assert any(line.startswith("+ role acme-admin") for line in document["changes"])
    assert any(line.startswith("- role acme-user") for line in document["changes"])
    assert installation.state("acme").content != first
    # The copy an add-on may run from stays.
    assert cs.content_root(installation.config, "acme", first).is_dir()


def test_a_register_that_changes_without_a_higher_serial_is_refused(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    installation.attached(source)
    catalog(source, register(entries=[]))
    code, document = installation.refresh("acme")
    assert code == 1 and "kept serial 1" in document["error"]


@pytest.mark.parametrize(
    "change, reason",
    [
        ({"publisher": "Other"}, "publisher"),
        ({"contact": "x@example.org"}, "contact"),
        ({"namespaces": ["acme", "zeta"]}, "namespaces"),
    ],
)
def test_a_changed_claim_needs_a_confirmation(installation, tmp_path, change, reason):
    source = catalog(tmp_path / "acme", register())
    installation.attached(source)
    before = installation.snapshot()
    catalog(source, register(serial=2, **change))
    code, document = installation.refresh("acme")
    assert code == cs.EXIT_CONFIRMATION_REQUIRED and reason in document["reasons"]
    assert document["command"] == "papaia-ctl catalog confirm acme"
    assert installation.snapshot() == before
    assert installation.confirm("acme")[0] == 0
    assert installation.state("acme").serial == 2


def test_a_namespace_an_installed_add_on_uses_cannot_be_dropped(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    installation.attached(source)
    identity = installation.state("acme").identity
    installed_name(installation, "acme", identity)
    catalog(source, register("zeta", serial=2))
    code, document = installation.confirm("acme")
    assert code == 1 and "uninstall them first" in document["error"]


def test_the_own_add_ons_of_a_catalog_do_not_stop_its_refresh(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    installation.attached(source)
    identity = installation.state("acme").identity
    installation.deploy([{"name": "acme", "path": str(tmp_path / "elsewhere")}])
    installed_name(installation, "acme", identity)
    tombstone(installation, "acme-gone", identity)
    catalog(source, register(serial=2))
    assert installation.refresh("acme")[1]["status"] == "updated"


def test_an_accepted_serial_survives_detaching(installation, tmp_path, monkeypatch):
    """A Git catalog is a strong identity: it may be attached again, but not with an older
    register."""
    repo = git_catalog(tmp_path, monkeypatch, register(serial=5))
    installation.attached(ADDRESS)
    assert installation.run("catalog-detach", "acme")[0] == 0
    assert installation.state("acme") is None
    commit(repo, register(serial=4))
    code, document = installation.add(ADDRESS)
    assert code == 1 and "lower than the accepted 5" in document["error"]
    commit(repo, register(serial=5))
    installation.attached(ADDRESS)


def test_a_restore_raises_the_serials_and_never_lowers_them(installation, tmp_path):
    source = catalog(tmp_path / "acme", register(serial=2))
    installation.attached(source)
    identity = installation.state("acme").identity
    with nl.lock(installation.config):
        cs.raise_serials(installation.config, {identity: 1, "path": 7})
    assert cs.accepted_serials(installation.config) == {identity: 2, "path": 7}


def test_another_command_holding_the_lock_stops_the_change(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    with nl.lock(installation.config):
        code, document = installation.add(source)
    assert code == 1 and "another papaia-ctl command" in document["error"]
    assert installation.state("acme") is None


def test_a_state_file_others_may_write_is_refused(installation, tmp_path):
    installation.attached(catalog(tmp_path / "acme", register()))
    cs.state_path(installation.config, "acme").chmod(0o666)
    code, document = installation.document("catalog-list")
    assert code == 1 and "writable by group or others" in document["catalogs"][0]["error"]
    assert installation.add(catalog(tmp_path / "two", register("zeta")))[0] == 1


def test_a_group_writable_installation_stays_usable_for_its_owner(installation, tmp_path):
    """A `setup` under umask 002 leaves such folders. The commands work for their owner
    and add nothing that group or others may write (a run as root refuses those)."""
    (installation.config / "security").mkdir()
    for folder in (installation.config, installation.config / "security"):
        folder.chmod(0o775)
    previous = os.umask(0o002)
    try:
        installation.attached(catalog(tmp_path / "acme", register()))
        assert installation.refresh("acme")[1]["status"] == "unchanged"
    finally:
        os.umask(previous)
    made = [
        path
        for name in ("security/catalogs", "catalogs")
        for path in (installation.config / name, *(installation.config / name).rglob("*"))
    ]
    made += [installation.config / "security" / "names.lock"]
    assert not [p for p in made if p.stat().st_mode & 0o022]


# ─── detaching ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("recorded", ["provenance", "path", "previous"])
def test_detach_is_refused_while_an_add_on_of_the_catalog_is_installed(
    installation, tmp_path, recorded
):
    installation.attached(catalog(tmp_path / "acme", register()))
    state = installation.state("acme")
    inside = str(cs.content_root(installation.config, "acme", state.content) / "app")
    if recorded == "provenance":
        provenance(installation, "app", state.identity)
    elif recorded == "path":
        installation.deploy([{"name": "app", "path": inside}])
    else:
        installation.deploy(
            [{"name": "app", "path": str(tmp_path), "previous": {"path": inside}}]
        )
    code, _out, err = installation.run("catalog-detach", "acme")
    assert code == 1 and "app" in err and "uninstall them first" in err
    assert installation.state("acme") is not None


def test_detach_holds_the_namespaces_and_keeps_what_is_held_already(installation, tmp_path):
    source = catalog(
        tmp_path / "acme",
        register(namespaces=["acme", "zeta"], entries=[]),
    )
    installation.attached(source)
    identity = installation.state("acme").identity
    tombstone(installation, "acme", identity, roles=("acme-user",))
    assert installation.run("catalog-detach", "acme")[0] == 0
    records = cs._tombstones(installation.config)
    assert records["acme"].roles == ("acme-user",)
    assert records["zeta"] == nl.Tombstone(identity, records["zeta"].changed_at)
    assert installation.rows()[-1]["operation"] == "catalog.detach"
    # A directory is a weak identity: attaching it again needs `addon forget`.
    code, document = installation.add(source)
    assert code == 1 and "addon forget" in document["error"]


def test_the_name_of_a_detached_catalog_is_not_taken_over_by_another_source(
    installation, tmp_path
):
    installation.attached(catalog(tmp_path / "acme", register()))
    assert installation.run("catalog-detach", "acme")[0] == 0
    other = catalog(tmp_path / "other" / "acme", register("zeta"))
    code, document = installation.add(other)
    assert code == 1 and "copies of another catalog" in document["error"]
    installation.attached(other, "--name=zeta")


def test_listing_names_what_is_installed(installation, tmp_path):
    assert installation.document("catalog-list") == (0, {"catalogs": []})
    installation.attached(catalog(tmp_path / "acme", register()))
    provenance(installation, "app", installation.state("acme").identity)
    code, document = installation.document("catalog-list")
    row = document["catalogs"][0]
    assert code == 0 and row["installed"] == ["app"] and row["namespaces"] == ["acme"]
    assert Path(row["path"]).is_dir()


# ─── the copies, for the add-on commands ─────────────────────────────────


def test_an_add_on_directory_names_its_catalog_and_its_files_are_checked(
    installation, tmp_path
):
    source = catalog(tmp_path / "acme", register())
    (source / "app" / "docker-compose.yml").write_text("services: {}\n")
    installation.attached(source)
    state = installation.state("acme")
    root = cs.content_root(installation.config, "acme", state.content)

    origin = cs.origin_of(installation.config, root / "app")
    assert (origin.state, origin.content, origin.relative) == (state, state.content, "app")
    assert cs.origin_of(installation.config, source / "app") is None

    (root / "app" / ".env").write_text("SECRET=1\n")
    (root / "app" / "data").mkdir()
    (root / "app" / "data" / "stored").write_text("x")
    assert cs.verify(installation.config, "acme", state.content, "app") == cs.Verification()

    (root / "app" / "extra.yml").write_text("x")
    (root / "app" / "docker-compose.yml").write_text("services: {x: {}}\n")
    (root / "app" / "papaia-app.yaml").unlink()
    found = cs.verify(installation.config, "acme", state.content, "app")
    assert found.changed == ("app/docker-compose.yml",) and not found.intact
    assert found.missing == ("app/papaia-app.yaml",) and found.extra == ("app/extra.yml",)

    # The same content fetched again: the copy an add-on runs from is not replaced.
    code, document = installation.confirm("acme")
    assert code == 0 and document["status"] == "unchanged"
    assert (root / "app" / "extra.yml").exists()


# ─── Git catalogs ────────────────────────────────────────────────────────


ADDRESS = "https://git.example.org/acme.git"


def commit(repo: Path, names: dict) -> None:
    catalog(repo, names)
    environment = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.org",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.org",
    }  # fmt: skip
    for command in (["add", "-A"], ["commit", "--quiet", "--allow-empty", "-m", "state"]):
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-C", str(repo), *command],
            check=True, capture_output=True, env=environment,
        )  # fmt: skip


def git_catalog(tmp_path: Path, monkeypatch, names: dict) -> Path:
    repo = tmp_path / "served" / "acme.git"
    repo.mkdir(parents=True)
    subprocess.run(
        ["git", "init", "--quiet", "--initial-branch=main", str(repo)],
        check=True, capture_output=True,
    )  # fmt: skip
    commit(repo, names)
    monkeypatch.setattr(cf, "PROTOCOLS", ("https", "ssh", "file"))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv(
        "GIT_CONFIG_KEY_0", f"url.{(tmp_path / 'served').as_uri()}/.insteadOf"
    )
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "https://git.example.org/")
    return repo


def test_a_git_catalog_is_recorded_by_url_and_commit(installation, tmp_path, monkeypatch):
    repo = git_catalog(tmp_path, monkeypatch, register())
    document = installation.attached(ADDRESS)
    state = installation.state("acme")
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    assert state.content == head and document["source"] == ADDRESS
    assert state.identity == f"catalog:{ADDRESS}#unsigned"
    assert not nl.is_weak(state.identity) and not state.platform
    commit(repo, register())
    assert installation.refresh("acme")[1]["status"] == "updated"
    assert installation.state("acme").content != head


def test_another_ref_needs_a_confirmation(installation, tmp_path, monkeypatch):
    repo = git_catalog(tmp_path, monkeypatch, register())
    subprocess.run(
        ["git", "-C", str(repo), "branch", "releases/1.0.0"], check=True, capture_output=True
    )
    installation.attached(ADDRESS)
    code, document = installation.document(
        "catalog-confirm", "acme", "--ref=releases/1.0.0"
    )
    assert code == cs.EXIT_CONFIRMATION_REQUIRED and document["reasons"] == ["ref"]
    assert installation.confirm("acme", "--ref=releases/1.0.0")[0] == 0
    assert installation.state("acme").ref == "releases/1.0.0"


@pytest.mark.parametrize(
    "url", ["https://github.com/Fidonis/papaia-addons.git",
            "https://github.com/Fidonis/papaia-addons"]
)  # fmt: skip
def test_the_platform_catalog_is_recognised_by_its_address(url):
    state = cs.CatalogState(
        "x", nl.catalog_identity(url, None), url, False, None, None, None, "a" * 40, None, DIGEST
    )
    assert state.platform
    assert not cs.CatalogState(
        "x", state.identity, url, True, None, None, None, "a" * 40, None, DIGEST
    ).platform


@pytest.mark.parametrize(
    "ref, platform",
    [
        (None, True), ("main", True), ("v1.7.0", True), ("releases/1.8.0", True),
        ("refs/tags/v1.7.0", True), ("a" * 40, False), ("A" * 40, False), ("b" * 64, False),
        ("pull/7/head", False), ("refs/pull/7/head", False), ("refs//pull/7/head", False),
    ],
)  # fmt: skip
def test_only_a_ref_of_its_publisher_is_the_platform_catalog(ref, platform):
    url = "https://github.com/Fidonis/papaia-addons"
    state = cs.CatalogState(
        "x", nl.catalog_identity(url, None), url, False, ref, None, None, "a" * 40, None, DIGEST
    )
    assert state.platform is platform


def _head(repo: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_a_copy_keeps_the_standing_it_was_accepted_with(installation, tmp_path, monkeypatch):
    """A commit named by its hash stays a foreign copy when the catalog is attached by a
    branch later; a copy of the platform catalog stays one after a refresh."""
    repo = git_catalog(tmp_path, monkeypatch, register())
    monkeypatch.setattr(cs, "PLATFORM_CATALOG_URLS", frozenset({ADDRESS}))

    def origin(content: str) -> cs.Origin:
        root = cs.content_root(installation.config, "acme", content)
        return cs.origin_of(installation.config, root / "app")

    pinned = _head(repo)
    installation.attached(ADDRESS, f"--ref={pinned}")
    assert not origin(pinned).platform
    (repo / "app" / "README.md").write_text("second\n")
    commit(repo, register())
    second = _head(repo)
    assert installation.confirm("acme", "--ref=main")[0] == 0
    assert origin(second).platform and not origin(pinned).platform
    (repo / "app" / "README.md").write_text("third\n")
    commit(repo, register(serial=2))
    installation.refresh("acme")
    old = origin(second)
    assert old.platform and old.ref == "main" and old.register().serial == 1
    third = _head(repo)
    assert origin(third).register().serial == 2
    assert not origin(pinned).platform
    # The same commit named by its hash keeps what it was accepted as.
    assert installation.confirm("acme", f"--ref={third}")[0] == 0
    assert not installation.state("acme").platform and origin(third).platform


# ─── a directory that changes under the core ─────────────────────────────


def test_a_directory_catalog_that_became_a_link_is_not_read(installation, tmp_path):
    source = catalog(tmp_path / "acme")
    installation.attached(source)
    keys = installation.config / "security" / "service-accounts"
    keys.mkdir(parents=True)
    (keys / "private.pem").write_text("private key\n")
    source.rename(tmp_path / "moved")
    os.symlink(installation.config / "security", source)
    before = installation.snapshot()
    code, document = installation.refresh("acme")
    assert (code, document["status"]) == (1, "refused"), document
    assert installation.snapshot() == before


def test_a_directory_catalog_that_holds_the_configuration_by_now_is_not_read(
    installation, tmp_path
):
    source = catalog(tmp_path / "acme")
    installation.attached(source)
    installation.config = installation.config.rename(source / "config")
    before = installation.snapshot()
    code, document = installation.refresh("acme")
    assert (code, document["status"]) == (1, "refused"), document
    assert installation.snapshot() == before


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root reads everything")
def test_an_unreadable_state_folder_is_not_taken_for_no_catalog(installation, tmp_path):
    installation.attached(catalog(tmp_path / "acme", register()))
    folder = installation.config / "security" / "catalogs"
    folder.chmod(0)
    try:
        with pytest.raises(cs.CatalogError, match="cannot be read"):
            cs.confirmed_namespaces(installation.config)
    finally:
        folder.chmod(0o700)


def test_the_end_of_input_at_the_question_confirms_nothing(installation, tmp_path, monkeypatch):
    source = catalog(tmp_path / "acme", register())

    def closed(_prompt: str) -> str:
        raise EOFError

    monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", closed)
    code, _out, err = installation.run("catalog-add", str(source))
    assert code == 1 and "Not confirmed" in err
    assert installation.state("acme") is None


# ─── the shell front end ─────────────────────────────────────────────────


def papaia_ctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(REPO_ROOT / "tools" / "papaia-ctl"), *args],
        capture_output=True, text=True, check=False,
    )  # fmt: skip


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_papaia_ctl_runs_the_catalog_commands_and_takes_no_yes(installation, tmp_path):
    source = catalog(tmp_path / "acme", register())
    refused = papaia_ctl("catalog", "add", str(source), "-y", f"--config-dir={installation.config}")
    assert refused.returncode == 2 and "takes no -y" in refused.stdout + refused.stderr
    pending = papaia_ctl("catalog", "add", str(source), f"--config-dir={installation.config}")
    assert pending.returncode == cs.EXIT_CONFIRMATION_REQUIRED, pending.stderr
    listed = papaia_ctl("catalog", "list", f"--config-dir={installation.config}")
    assert listed.returncode == 0 and "No catalog is attached." in listed.stdout, listed.stderr

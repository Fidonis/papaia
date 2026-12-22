"""Names outside the platform register (lib/name_layers.py, ADR 0049): the rules, the two
formats of the kit, the identities, tombstones, provenance and the state files.

The last tests compare the core's reader with `papaia_kit.names.layers`; they are skipped
while the vendored kit release does not carry that module.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from lib import name_layers as nl

REPO_ROOT = Path(__file__).resolve().parents[2]
PLATFORM = nl.platform()
needs_kit = pytest.mark.skipif(sys.version_info < (3, 12), reason="papaia-kit needs Python 3.12")
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX modes, links and locks")

DIGEST = "sha256:" + "a" * 64
COMMIT = "b" * 40
CATALOG = nl.catalog_identity("https://git.example.org/acme/catalog", DIGEST)
OTHER = nl.catalog_identity("https://git.example.org/other/catalog", None)

# (name, kind, namespace): accepted outside the platform register.
ACCEPTED = [
    ("acme-user", "role", "acme"),
    ("acme-admin", "role", "acme"),
    ("svc-acme-sync", "service-account", "acme"),
    ("mcp-acme", "audience", "acme"),
    ("mcp-acme-files", "audience", "acme"),
    ("acme-crm-reader", "role", "acme-crm"),
    ("acmecrm-user", "role", "acmecrm"),
]
# (name, kind, namespace): refused.
REFUSED = [
    ("flow-admin", "role", "flow"),
    ("svc-flow-x", "service-account", "flow"),
    ("papaia-x", "role", "papaia"),
    ("papaia-admin", "role", "acme"),
    ("mcp-paperless", "audience", "acme"),
    ("paperless-user", "role", "paperless"),
    ("svc-acme-prefs", "service-account", "acme"),
    ("prefs-read", "role", "acme"),
    ("acme-user", "client", "acme"),
    ("acme-user", "scope", "acme"),
    ("other-user", "role", "acme"),
    ("acme", "role", "acme"),
    ("Acme-user", "role", "acme"),
    ("acme--user", "role", "acme"),
    ("svc-acme", "service-account", "acme"),
    ("mcp-acme_x", "audience", "acme"),
    ("mcp-" + "a" * 57, "audience", "a" * 57),
    ("svc-x-sync", "service-account", "svc"),
    ("aud-x-user", "role", "aud-x"),
    ("wiki-user", "role", "wiki"),
    ("mediawiki-user", "role", "mediawiki"),
    ("qdrant-extra-user", "role", "qdrant-extra"),
]


def register(**changes) -> dict:
    document = {
        "format": nl.CATALOG_FORMAT,
        "publisher": "Acme",
        "contact": "security@example.org",
        "serial": 3,
        "namespaces": ["acme"],
        "entries": [
            {"name": "acme-user", "kind": "role", "owner": "acme"},
            {"name": "svc-acme-sync", "kind": "service-account", "owner": "acme-sync",
             "modules": ["acme-sync"]},
            {"name": "mcp-acme", "kind": "audience", "owner": "acme", "purpose": "Acme tools"},
        ],
    }
    document.update(changes)
    return document


def installed(**changes) -> dict:
    row = {
        "name": "acme-user", "kind": "role", "owner": "acme", "namespace": "acme",
        "layer": "addon", "catalog": CATALOG, "ref": "main", "content": COMMIT,
        "confirmation": DIGEST,
    }  # fmt: skip
    row.update(changes)
    return row


def installation(*rows: dict) -> dict:
    return {"format": nl.INSTALLATION_FORMAT, "entries": list(rows)}


# ─── rules ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name, kind, namespace", ACCEPTED)
def test_name_in_its_namespace_is_accepted(name, kind, namespace):
    assert nl.validate_installation(name, kind, namespace, PLATFORM) == name


@pytest.mark.parametrize("name, kind, namespace", REFUSED)
def test_name_outside_the_rules_is_refused(name, kind, namespace):
    with pytest.raises(nl.InvalidName):
        nl.validate_installation(name, kind, namespace, PLATFORM)


def test_namespaces_overlap_at_a_hyphen_boundary_only():
    assert nl.overlaps("acme", "acme-crm") and nl.overlaps("acme-crm", "acme")
    assert not nl.overlaps("acme", "acmecrm")
    assert nl.namespace_failure("acme-crm", PLATFORM, {"acme"})
    assert nl.namespace_failure("acmecrm", PLATFORM, {"acme"}) is None


def test_module_prefixes_are_those_of_the_vendored_kit():
    if sys.version_info < (3, 12):
        pytest.skip("papaia-kit needs Python 3.12")
    from papaia_kit.names import ROLE_MODULES

    assert nl.ROLE_MODULES == frozenset(ROLE_MODULES)


def test_the_platform_holds_every_name_of_the_snapshot():
    snapshot = json.loads(nl.REGISTER_PATH.read_text(encoding="utf-8"))
    for entry in snapshot["entries"]:
        assert PLATFORM.lists(entry["name"], entry["kind"])
    assert {"paperless", "qdrant", "espocrm", "papaia-flow", "flow", "wiki"} <= PLATFORM.modules


def test_the_core_reserves_matrix_components_serving_add_ons_and_its_services():
    reserved = nl.core_reserved(REPO_ROOT)
    assert {"paperless-connect", "qdrant-ingest", "manager", "connect", "rag"} <= reserved


def test_a_service_account_holds_only_its_modules_roles_and_shared_ones():
    assert nl.may_hold("acme", "acme-user", "acme")
    assert nl.may_hold("acme", "prefs-read", "papaia-me")
    assert not nl.may_hold("acme", "other-user", "other")
    assert not nl.may_hold("acme", "flow-admin", None)


# ─── catalog registers ───────────────────────────────────────────────────


def test_a_catalog_register_is_read():
    found = nl.load_catalog_register(register(), PLATFORM)
    assert found.namespaces == {"acme"}
    assert found.lookup("mcp-acme", "audience").purpose == "Acme tools"
    assert found.namespace_of("acme-sync") == "acme"


@pytest.mark.parametrize(
    "changes",
    [
        {"format": "papaia.catalog-names/2"},
        {"serial": 0},
        {"serial": True},
        {"publisher": "Ac\u202eme"},
        {"contact": ""},
        {"namespaces": []},
        {"namespaces": ["acme", "acme-crm"]},
        {"namespaces": ["paperless"]},
        {"extra": 1},
        {"entries": [{"name": "other-user", "kind": "role", "owner": "other"}]},
        {"entries": [{"name": "acme-user", "kind": "role", "owner": "acme",
                      "modules": ["other"]}]},
        {"entries": [{"name": "acme-user", "kind": "role", "owner": "acme",
                      "token_exchange": True}]},
        {"entries": [{"name": "acme-user", "kind": "role", "owner": "acme"}] * 2},
        {"entries": [{"name": "papaia-acme", "kind": "client", "owner": "acme"}]},
    ],
)
def test_a_catalog_register_is_refused_as_a_whole(changes):
    with pytest.raises(nl.InvalidRegister):
        nl.load_catalog_register(register(**changes), PLATFORM)


def test_a_namespace_taken_elsewhere_refuses_the_register():
    with pytest.raises(nl.InvalidRegister, match="taken"):
        nl.load_catalog_register(register(), PLATFORM, reserved={"acme-crm"})


@pytest.mark.parametrize(
    "raw",
    [
        b"serial: 1\nserial: 2\n",
        b"a: &x [1]\nb: *x\n",
        b"<<: {serial: 1}\n",
        b"1: one\n",
        b"\xff\xfe",
        b"[" * 100_000,
        b"#" * (nl.MAX_CATALOG_BYTES + 1),
        b"a: !!python/name:os.system\n",
        b"a: !!bool foo\n",
        b"a: !!timestamp foo\n",
        b'a: !!int ""\n',
        b"!!map [a]\n",
    ],
)
def test_a_register_file_is_parsed_strictly(raw):
    with pytest.raises(nl.InvalidRegister):
        nl.parse_yaml(raw)


def test_what_a_foreign_file_says_is_quoted_without_control_characters():
    hostile = "\x1b[2J\u202eevil"
    with pytest.raises(nl.InvalidRegister) as unknown:
        nl.load_catalog_register(register(**{hostile: 1}), PLATFORM)
    with pytest.raises(nl.InvalidRegister) as unreadable:
        nl.parse_yaml("a: !\u202eevil x\n".encode())
    for raised in (unknown, unreadable):
        assert "\x1b" not in str(raised.value) and "\u202e" not in str(raised.value)


def test_a_register_file_is_read_as_yaml():
    assert nl.parse_yaml(b"format: papaia.catalog-names/1\nserial: 2\n")["serial"] == 2


def test_the_serial_never_goes_back():
    current = nl.load_catalog_register(register(), PLATFORM)
    assert nl.check_update(None, current).confirm
    assert nl.check_update(current, current) == nl.Update()
    assert "lower" in nl.check_update(current, replace(current, serial=2)).refusal
    assert "kept serial" in nl.check_update(current, replace(current, publisher="B")).refusal
    newer = nl.check_update(current, replace(current, serial=4, publisher="B"))
    assert newer.refusal is None and newer.confirm == ("publisher",)
    assert nl.check_update(current, replace(current, serial=4)) == nl.Update()


# ─── installation register ───────────────────────────────────────────────


def test_the_installation_register_is_read_and_written_back():
    rows = (installed(), installed(name="mcp-acme", kind="audience"))
    found = nl.load_installation_register(installation(*rows), PLATFORM)
    assert found.modules() == {"acme"} and len(found.of("acme")) == 2
    assert nl.load_installation_register(found.document(), PLATFORM) == nl.InstallationRegister(
        tuple(sorted(found.entries, key=lambda e: (e.owner, e.kind, e.name)))
    )


@pytest.mark.parametrize(
    "rows",
    [
        [installed(layer="platform")],
        [installed(owner="acme-sync")],
        [installed(content="main")],
        [installed(confirmation=COMMIT)],
        [installed(token_exchange=True)],
        [installed(name="flow-admin", owner="flow", namespace="flow")],
        [installed(name="papaia-admin")],
        [installed(), installed()],
        [installed(), installed(name="acme-admin", catalog=OTHER)],
        [installed(), installed(name="acme-crm-user", owner="acme-crm", namespace="acme-crm")],
    ],
)
def test_an_installation_register_is_refused_as_a_whole(rows):
    with pytest.raises(nl.InvalidRegister):
        nl.load_installation_register(installation(*rows), PLATFORM)


def test_a_register_the_reader_refuses_is_not_written():
    entry = nl.InstalledName(**installed(ref="x" * 600))
    with pytest.raises(nl.InvalidRegister):
        nl.InstallationRegister((entry,)).document()


def test_a_json_key_given_twice_is_refused():
    with pytest.raises(nl.InvalidRegister, match="repeated"):
        nl.parse_json(b'{"format": "a", "format": "b"}', "test")


# ─── identities and tombstones ───────────────────────────────────────────


def test_identity_of_an_installation():
    assert nl.install_identity(own_names=False) == nl.PLATFORM_IDENTITY
    assert nl.install_identity(own_names=True) == nl.PATH_IDENTITY
    first_party = nl.install_identity(own_names=False, catalog=CATALOG, platform_catalog=True)
    assert first_party == nl.PLATFORM_IDENTITY
    assert nl.install_identity(own_names=False, catalog=CATALOG) == CATALOG
    assert nl.install_identity(own_names=True, catalog=CATALOG, platform_catalog=True) == CATALOG
    local = nl.catalog_identity("/srv/catalog", None, local=True)
    assert nl.is_weak(local) and nl.is_weak(nl.PATH_IDENTITY) and not nl.is_weak(CATALOG)


def held(identity: str, at: int = 10, lifted: bool = False) -> nl.Tombstone:
    return nl.Tombstone(identity, at, lifted, ("acme-user",))


def test_the_same_identity_installs_again_and_another_is_refused():
    records = {"acme": held(CATALOG)}
    assert nl.tombstone_refusal(records, "acme", CATALOG) is None
    assert "forget" in nl.tombstone_refusal(records, "acme", OTHER)
    assert "forget" in nl.tombstone_refusal(records, "acme", nl.PATH_IDENTITY)
    assert "forget" in nl.tombstone_refusal(records, "acme", nl.PLATFORM_IDENTITY)
    assert nl.tombstone_refusal(records, "beta", OTHER) is None
    assert nl.tombstone_refusal({"acme": held(CATALOG, lifted=True)}, "acme", OTHER) is None


def test_a_local_source_cannot_prove_to_be_the_same():
    records = {"acme": held(nl.PATH_IDENTITY)}
    assert "local source" in nl.tombstone_refusal(records, "acme", nl.PATH_IDENTITY)
    platform = {"paperless": held(nl.PLATFORM_IDENTITY)}
    assert nl.tombstone_refusal(platform, "paperless", nl.PLATFORM_IDENTITY) is None


def test_held_names_of_other_identities_are_taken():
    records = {"acme": held(CATALOG), "beta": held(OTHER), "gone": held(OTHER, lifted=True)}
    assert nl.tombstoned_modules(records, CATALOG) == {"beta"}
    assert nl.tombstoned_modules(records, nl.PATH_IDENTITY) == {"acme", "beta"}


def test_a_merge_after_a_restore_keeps_what_changed_last():
    current = {"acme": held(CATALOG, 20), "beta": held(OTHER, 30, lifted=True)}
    restored = {"beta": held(OTHER, 10), "gamma": held(CATALOG, 5)}
    merged = nl.merge_tombstones(current, restored)
    assert merged["acme"].changed_at == 20 and merged["gamma"].changed_at == 5
    released = {"acme": held(CATALOG, 20, lifted=True)}
    assert nl.merge_tombstones(released, {"acme": held(CATALOG, 10, lifted=True)}) == released
    older = {"acme": held(CATALOG, 10)}
    released_later = {"acme": held(CATALOG, 30, lifted=True)}
    assert nl.merge_tombstones(older, released_later) == released_later
    newer = {"acme": held(CATALOG, 40)}
    assert nl.merge_tombstones(newer, {"acme": held(CATALOG, 30, lifted=True)}) == newer


def test_a_restore_holds_again_what_the_restore_point_held():
    # Released since, or held by somebody else since: the realm of the point comes back.
    point = {"acme": replace(held(CATALOG, 10), audiences=("mcp-acme",))}
    released = {"acme": nl.Tombstone(CATALOG, 20, True)}
    taken_over = {"acme": nl.Tombstone(OTHER, 30, False, ("acme-admin",))}
    for current, roles in ((released, ("acme-user",)), (taken_over, ("acme-user", "acme-admin"))):
        found = nl.merge_tombstones(current, point)["acme"]
        assert (found.identity, found.lifted, found.roles) == (CATALOG, False, roles)
        assert found.audiences == ("mcp-acme",) and found.changed_at == current["acme"].changed_at


def test_tombstones_and_provenance_are_read_back():
    full = replace(held(CATALOG), service_accounts=("svc-acme-sync",), audiences=("mcp-acme",))
    records = {"acme": full, "beta": nl.Tombstone(OTHER, 1)}
    assert nl.load_tombstones(nl.tombstones_document(records)) == records
    origin = {"acme": nl.Provenance(CATALOG, "main", COMMIT, "1.0.0", roles=("acme-user",))}
    assert nl.load_provenance(nl.provenance_document(origin)) == origin


@pytest.mark.parametrize("name", ["acme_tools", "Acme.tools"])
def test_an_add_on_that_is_no_module_name_is_recorded_and_held(name):
    records = {name: nl.Tombstone(nl.PATH_IDENTITY, 1)}
    assert nl.load_tombstones(nl.tombstones_document(records)) == records
    origin = {name: nl.Provenance(nl.PATH_IDENTITY, "path:/srv/x", DIGEST, "")}
    assert nl.load_provenance(nl.provenance_document(origin)) == origin


@pytest.mark.parametrize("name", ["..", "../acme", "a/b", "a\\b", ".hidden", ""])
def test_a_record_never_names_a_path(name):
    with pytest.raises(nl.InvalidRegister):
        nl.tombstones_document({name: nl.Tombstone(nl.PATH_IDENTITY, 1)})


@pytest.mark.parametrize(
    "load, document",
    [
        (nl.load_tombstones, {"format": "x", "modules": {}}),
        (nl.load_tombstones, {"format": nl.TOMBSTONES_FORMAT, "modules": {
            "acme": {**asdict(nl.Tombstone("somebody", 1)), "roles": []}}}),
        (nl.load_provenance, {"format": nl.PROVENANCE_FORMAT, "modules": {"acme": {}}}),
    ],
)
def test_a_wrong_state_document_is_refused(load, document):
    with pytest.raises(nl.InvalidRegister):
        load(document)


# ─── state files ─────────────────────────────────────────────────────────


def test_only_the_installation_register_lies_in_the_folder_others_mount(tmp_path):
    folder = nl.installation_register_path(tmp_path).parent
    for other in (nl.tombstones_path, nl.provenance_path, nl.catalogs_state_dir):
        assert folder not in (other(tmp_path), *other(tmp_path).parents)


@pytest.fixture(params=["own account", "root"])
def config_dir(request, tmp_path, monkeypatch):
    """A configuration directory, written once as its owner and once through the branch of
    a root run (which then hands the files to that owner, here the caller itself)."""
    if os.name != "posix":
        pytest.skip("POSIX modes, links and locks")
    tmp_path.chmod(0o700)
    if request.param == "root":
        monkeypatch.setattr(os, "geteuid", lambda: 0)
    old = os.umask(0o077)
    yield tmp_path
    os.umask(old)


def mode_of(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_a_state_file_is_written_and_read(config_dir):
    path = nl.tombstones_path(config_dir)
    assert nl.read_state(config_dir, path) is None
    digest = nl.write_state(config_dir, path, nl.tombstones_document({"acme": held(CATALOG)}))
    assert digest.startswith("sha256:") and mode_of(path) == 0o600
    assert "acme" in nl.load_tombstones(nl.parse_json(nl.read_state(config_dir, path), "t"))
    nl.write_state(config_dir, path, nl.tombstones_document({}))
    assert [p.name for p in path.parent.iterdir()] == [path.name]


def test_the_shared_folder_and_register_are_readable_whatever_the_umask(config_dir):
    path = nl.installation_register_path(config_dir)
    nl.ensure_shared_folder(config_dir)
    assert mode_of(path.parent) == 0o755 and mode_of(path.parent.parent) == 0o700
    path.parent.chmod(0o700)
    nl.write_state(config_dir, path, installation(), mode=0o644)
    assert mode_of(path.parent) == 0o755 and mode_of(path) == 0o644


def test_a_state_file_others_may_write_or_a_link_is_refused(config_dir):
    path = nl.provenance_path(config_dir)
    nl.write_state(config_dir, path, nl.provenance_document({}))
    path.chmod(0o620)
    with pytest.raises(nl.StateError, match="writable"):
        nl.read_state(config_dir, path)
    link = config_dir / "security" / "link.json"
    link.symlink_to(path)
    with pytest.raises(nl.StateError, match="link"):
        nl.read_state(config_dir, link)


def test_a_second_command_is_refused_while_one_holds_the_lock(config_dir):
    with nl.lock(config_dir):
        with pytest.raises(nl.StateError, match="another"):
            with nl.lock(config_dir):
                pass
    with nl.lock(config_dir):
        pass


@posix
def test_a_root_run_refuses_a_linked_folder(tmp_path, monkeypatch):
    config = tmp_path / "config"
    (tmp_path / "elsewhere").mkdir()
    config.mkdir(mode=0o700)
    (config / "security").symlink_to(tmp_path / "elsewhere")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(nl.StateError):
        with nl.lock(config):
            pass
    assert list((tmp_path / "elsewhere").iterdir()) == []


# ─── the kit's reader ────────────────────────────────────────────────────


@needs_kit
def test_the_kit_judges_names_and_registers_alike():
    layers = pytest.importorskip("papaia_kit.names.layers")
    for name, kind, namespace in ACCEPTED:
        assert layers.validate_installation(name, kind, namespace) == name
    for name, kind, namespace in REFUSED:
        with pytest.raises(ValueError):
            layers.validate_installation(name, kind, namespace)
    ours = nl.load_catalog_register(register(), PLATFORM)
    theirs = layers.load_catalog_register(register())
    assert (ours.namespaces, ours.serial) == (theirs.namespaces, theirs.serial)
    assert [(e.name, e.kind, e.owner) for e in ours.entries] == [
        (e.name, e.kind.value, e.owner) for e in theirs.entries
    ]
    # The serial rule: both take the same updates without asking or refusing.
    base = register()
    for changes in (
        {},
        {"serial": 2},
        {"serial": 4},
        {"entries": base["entries"][::-1]},
        {"entries": base["entries"][::-1], "serial": 4},
        {"publisher": "B"},
        {"publisher": "B", "serial": 4},
        {"contact": "b@example.org", "serial": 4},
        {"namespaces": ["acme", "beta"], "serial": 4},
    ):
        update = nl.check_update(ours, nl.load_catalog_register(register(**changes), PLATFORM))
        verdict = layers.accepts_update(theirs, layers.load_catalog_register(register(**changes)))
        assert (update == nl.Update()) == (verdict is None), changes
    document = nl.load_installation_register(installation(installed()), PLATFORM).document()
    assert [e.name for e in layers.load_installation_register(document).entries] == ["acme-user"]

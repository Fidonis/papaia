"""The naming register with the installation layer (lib/realm_sync.py, ADR 0049): what
loads it, what the realm sync does with the confirmed names of an installed add-on and
what a layer that cannot be used does.

The sync runs against the in-memory Admin API (tests/realm_fake.py).
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import stat
import sys
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from install_helpers import Installation

from lib import addon_names, audit, cli_addon, common, deployment, envtree, render_core
from lib import name_layers as nl
from lib import pairing_approval as pa
from lib import realm_sync as rs
from tests import test_chat_optin as chat
from tests.realm_fake import FakeRealm
from tests.test_name_layers import CATALOG, COMMIT, DIGEST, installation
from tests.test_realm_sync import _pairings, _studio

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX modes and links")
REPO = Path(__file__).resolve().parents[2]
needs_kit = pytest.mark.skipif(sys.version_info < (3, 12), reason="papaia-kit needs Python 3.12")

ROLES = ("acme-user", "acme-admin")
ACCOUNT = "svc-acme-sync"
AUDIENCE = "mcp-acme"


def _row(name: str, kind: str, module: str = "acme") -> dict:
    return {
        "name": name, "kind": kind, "owner": module, "namespace": module, "layer": "addon",
        "catalog": CATALOG, "ref": "main", "content": COMMIT, "confirmation": DIGEST,
    }  # fmt: skip


def _rows(module: str = "acme") -> list[dict]:
    return [
        _row(f"{module}-user", "role", module),
        _row(f"{module}-admin", "role", module),
        _row(f"svc-{module}-sync", "service-account", module),
        _row(f"mcp-{module}", "audience", module),
    ]


def _write_register(config_dir: Path, *rows: dict) -> Path:
    path = nl.installation_register_path(config_dir)
    nl.write_state(config_dir, path, installation(*rows), mode=0o644)
    return path


def _write_provenance(config_dir: Path, **changes) -> Path:
    record = nl.Provenance(
        identity=CATALOG,
        ref="main",
        content=COMMIT,
        version="1.0.0",
        roles=ROLES,
        service_accounts=(ACCOUNT,),
        audiences=(AUDIENCE,),
        confirmation=DIGEST,
    )
    path = nl.provenance_path(config_dir)
    nl.write_state(config_dir, path, nl.provenance_document({"acme": replace(record, **changes)}))
    return path


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    path = tmp_path / "config"
    path.mkdir(mode=0o700)
    return path


def _view(register: rs.Register) -> tuple:
    return (
        register.clients, register.roles, register.service_accounts, register.audiences,
        register.owners, register.declarers, register.installed, register.layered,
    )  # fmt: skip


# ─── loading ─────────────────────────────────────────────────────────────


def test_without_an_installation_register_the_platform_register_is_all(config_dir):
    assert _view(rs.load_register(config_dir=config_dir)) == _view(rs.load_register())
    assert _view(rs.reading_register(config_dir)) == _view(rs.load_register())
    assert not list(config_dir.iterdir())


def test_the_confirmed_names_of_an_installed_add_on_are_registered(config_dir):
    _write_register(config_dir, *_rows())
    register = rs.load_register(config_dir=config_dir)

    assert set(ROLES) <= set(register.roles)
    assert ACCOUNT in register.service_accounts
    assert AUDIENCE in register.audiences
    client = register.clients[AUDIENCE]
    assert (client.owner, client.token_exchange) == ("acme", False)
    assert rs.client_kind(register, AUDIENCE) == "bearer"
    for name, kind in ((ROLES[0], "role"), (AUDIENCE, "audience")):
        assert register.is_installed(name, kind)
        assert register.check(name, kind, "x") == name
    assert register.roles[ROLES[0]].declared_by("acme")
    assert not register.roles[ROLES[0]].declared_by("other")
    assert "acme" in register.declarers
    # The platform register itself holds none of it.
    assert AUDIENCE not in rs.load_register().audiences


def test_the_platform_layer_wins_over_a_row_of_the_same_name(config_dir):
    platform = rs.load_register()
    rows = nl.InstallationRegister(
        (nl.InstalledName(**_row("mcp-paperless", "audience")),)
    )
    merged = platform.with_installation(rows)

    assert merged.audience("mcp-paperless") == platform.audience("mcp-paperless")
    assert merged.clients == platform.clients
    assert not merged.installed


@needs_kit
def test_the_exchange_scope_of_an_installed_audience_is_built_by_the_kit(config_dir):
    _write_register(config_dir, *_rows())
    register = rs.load_register(config_dir=config_dir)

    assert register.exchange_scope(AUDIENCE) == f"aud-{AUDIENCE}"
    assert register.exchange_scope("flow") == rs.exchange_scope("flow")
    with pytest.raises(ValueError, match="not a registered audience"):
        rs.exchange_scope(AUDIENCE)
    with pytest.raises(ValueError, match="not a registered audience"):
        register.exchange_scope("mcp-other")


def _break_not_json(path: Path) -> None:
    path.write_text("{", encoding="utf-8")


def _break_platform_name(path: Path) -> None:
    path.write_text(
        path.read_text(encoding="utf-8").replace("acme-admin", "papaia-admin"), encoding="utf-8"
    )


def _break_group_writable(path: Path) -> None:
    path.chmod(0o664)


def _break_link(path: Path) -> None:
    target = path.with_name("elsewhere.json")
    path.rename(target)
    path.symlink_to(target)


def _break_dangling_link(path: Path) -> None:
    path.unlink()
    path.symlink_to(path.with_name("gone.json"))


def _break_folder(path: Path) -> None:
    path.unlink()
    path.mkdir()


BROKEN = [
    _break_not_json,
    _break_platform_name,
    _break_group_writable,
    _break_link,
    _break_dangling_link,
    _break_folder,
]


@pytest.mark.parametrize("damage", BROKEN, ids=lambda f: f.__name__[7:])
def test_a_register_that_cannot_be_used_is_refused_and_named(config_dir, damage, capsys):
    path = _write_register(config_dir, *_rows())
    damage(path)

    with pytest.raises(rs.RealmSyncError, match="names-installation.json"):
        rs.load_register(config_dir=config_dir)
    reader = rs.reading_register(config_dir)

    # Readers go on with the platform layer alone and say so once.
    assert reader.degraded and not reader.installed and reader.roles == rs.load_register().roles
    assert reader.dormant_audience(AUDIENCE)
    rs.reading_register(config_dir)
    warned = capsys.readouterr().err
    assert warned.count("WARNING: the names of installed add-ons cannot be used") == 1
    assert "names-installation.json" in warned


def test_a_missing_register_is_an_error_while_confirmed_names_are_recorded(config_dir):
    _write_provenance(config_dir)

    with pytest.raises(rs.RealmSyncError, match="missing although .* confirmed names of acme"):
        rs.load_register(config_dir=config_dir)


@pytest.mark.parametrize(
    "changes",
    [
        {"confirmation": None},
        {"roles": ("paperless-user",), "service_accounts": (), "audiences": ("mcp-paperless",)},
        {"roles": (), "service_accounts": (), "audiences": ()},
    ],
    ids=["unconfirmed", "platform-names", "no-names"],
)
def test_provenance_without_confirmed_outside_names_needs_no_register(config_dir, changes):
    _write_provenance(config_dir, **changes)

    assert not rs.load_register(config_dir=config_dir).installed


def test_damaged_provenance_counts_while_there_is_no_register(config_dir):
    path = _write_provenance(config_dir)
    path.write_text("[]", encoding="utf-8")

    with pytest.raises(rs.RealmSyncError, match="provenance"):
        rs.load_register(config_dir=config_dir)


# ─── pairings ────────────────────────────────────────────────────────────


def test_a_pairing_of_a_removed_add_on_does_not_refuse_the_file(config_dir):
    pairing = ("papaia-studio-gateway", AUDIENCE, ["r"], "confirmed")
    with pytest.raises(rs.RealmSyncError, match="is not a registered audience"):
        _pairings(pairing)

    _write_register(config_dir)  # everything was removed again
    register = rs.load_register(config_dir=config_dir)
    rows = [{"client": pairing[0], "audience": AUDIENCE, "effects": ["r"], "state": "confirmed"}]
    parsed = rs.parse_pairings({"format": rs.PAIRINGS_FORMAT, "pairings": rows}, register)

    assert [p.audience for p in parsed] == [AUDIENCE]


@pytest.mark.parametrize("audience", ["flow-engine", "aud-mcp-acme", "Mcp-acme", "mcp-" + "a" * 57])
def test_only_the_form_of_an_add_on_audience_may_be_dormant(config_dir, audience):
    _write_register(config_dir)
    register = rs.load_register(config_dir=config_dir)

    assert not register.dormant_audience(audience)


# ─── the realm ───────────────────────────────────────────────────────────


def _account(**changes) -> dict:
    account = {
        "id": ACCOUNT,
        "purpose": {"de": "Abgleich", "en": "Synchronisation"},
        "owner_sub": "dora",
        "deputy_sub": "anna",
        "roles": ["acme-user"],
        "audiences": [AUDIENCE],
        "effects": ["read"],
        "realm_management_roles": [],
        "credential": "private_key_jwt",
    }
    account.update(changes)
    return account


def _acme(**changes) -> rs.Module:
    entry = {
        "id": "acme.mcp",
        "kind": "mcp",
        "audience": AUDIENCE,
        "identity": ["person", "service"],
        "roles": [{"name": role} for role in ROLES],
        "ui": [{"id": "acme", "visible_for_roles": ["acme-user"]}],
        "service_accounts": [_account()],
    }
    entry.update(changes)
    return rs.Module("acme", [{k: v for k, v in entry.items() if v is not None}], {})


def _paperless() -> rs.Module:
    entry = {"id": "paperless.mcp", "audience": "mcp-paperless", "identity": ["person"]}
    return rs.Module("paperless", [entry], {})


def _row_pairing(audience: str) -> dict:
    row = {
        "client": "papaia-studio-gateway", "audience": audience, "effects": ["r"],
        "state": "confirmed",
    }  # fmt: skip
    return {"format": rs.PAIRINGS_FORMAT, "pairings": [row]}


@pytest.fixture
def register(config_dir) -> rs.Register:
    _write_register(config_dir, *_rows())
    return rs.load_register(config_dir=config_dir)


def _gateway(register: rs.Register) -> list[rs.Pairing]:
    row = {
        "client": "papaia-studio-gateway", "audience": AUDIENCE, "effects": ["r"],
        "state": "confirmed",
    }  # fmt: skip
    return rs.parse_pairings({"format": rs.PAIRINGS_FORMAT, "pairings": [row]}, register)


@pytest.fixture
def run(tmp_path):
    """The reconcile with the key folder and the master admin service accounts need."""
    keys = rs.keystore(tmp_path / "keys")

    def reconcile(realm: FakeRealm, plan: rs.Plan) -> list[rs.Change]:
        return rs.reconcile(realm.call, plan, apply=True, keys=keys, master=realm.call)

    return reconcile


@pytest.fixture
def synced(run):
    def first(plan: rs.Plan) -> FakeRealm:
        realm = FakeRealm()
        run(realm, plan)
        assert run(realm, plan) == []
        return realm

    return first


def _deletes(changes: list[rs.Change]) -> list[str]:
    return [f"{c.kind} {c.name}" for c in changes if c.effect == "delete"]


@needs_kit
def test_the_sync_creates_the_confirmed_names_of_an_installed_add_on(register, synced):
    plan = rs.build_plan(register, [_studio(), _acme()], _gateway(register))
    realm = synced(plan)

    assert not plan.warnings and not plan.held_accounts
    assert set(ROLES) <= set(realm.roles)
    assert plan.admin_members >= {"acme-admin"}
    assert plan.clients[AUDIENCE].kind == "bearer"
    assert not plan.clients[AUDIENCE].token_exchange
    scope = f"aud-{AUDIENCE}"
    assert plan.exchange_scopes[scope] == AUDIENCE
    assert plan.clients[ACCOUNT].optional_scopes == {scope}
    assert plan.clients[ACCOUNT].role_scope == {"acme-user"}
    assert scope in plan.clients["papaia-studio-gateway"].optional_scopes


@needs_kit
def test_an_account_of_an_installed_add_on_keeps_its_own_roles_and_audiences(register):
    wanted = _account(
        roles=["acme-user", "prefs-read", "studio-member"],
        audiences=[AUDIENCE, "papaia-prefs", "mcp-paperless"],
    )
    plan = rs.build_plan(register, [_studio(), _acme(service_accounts=[wanted])], [])

    assert plan.clients[ACCOUNT].role_scope == {"acme-user", "prefs-read"}
    assert plan.clients[ACCOUNT].optional_scopes == {f"aud-{AUDIENCE}"}
    notes = "\n".join(plan.notes)
    assert "role 'studio-member' is not assigned" in notes
    assert "audience 'papaia-prefs' is not assigned" in notes
    assert "audience 'mcp-paperless' is not assigned" in notes


def test_a_platform_add_on_does_not_serve_the_audience_of_an_installed_one(register):
    flow = rs.Module("papaia-flow", [{"id": "x", "audience": AUDIENCE}], {})
    plan = rs.build_plan(register, [flow], [])

    assert AUDIENCE not in plan.clients
    assert any("belongs to the add-on acme" in note for note in plan.notes)


@needs_kit
def test_an_installed_add_on_does_not_serve_a_platform_audience(register):
    acme = _acme()
    acme.exposes.append({"id": "acme.gate", "audience": "mcp-paperless"})
    plan = rs.build_plan(register, [acme], [])

    assert plan.paperless_roles is None
    assert any("mcp-paperless" in n and n.endswith("ignored") for n in plan.notes)


@needs_kit
def test_an_installed_add_on_puts_only_its_own_roles_into_the_token_scope(register):
    ui = [{"id": "acme", "visible_for_roles": ["acme-user", "studio-member", "nowhere-user"]}]
    plan = rs.build_plan(register, [_studio(), _acme(ui=ui)], _gateway(register))

    scope = plan.clients["papaia-studio-gateway"].role_scope
    assert "acme-user" in scope
    assert "nowhere-user" not in scope
    assert sum("visible_for_roles" in note for note in plan.notes) == 2


DRIFT = {
    "new-role": lambda: {"roles": [{"name": r} for r in (*ROLES, "acme-boss")]},
    "new-account": lambda: {"service_accounts": [_account(), _account(id="svc-acme-more")]},
    "lost-account": lambda: {"service_accounts": []},
    "lost-audience": lambda: {"audience": None, "identity": None},
    "lost-everything": lambda: {
        "audience": None, "identity": None, "roles": [], "service_accounts": [],
    },
    "platform-only": lambda: {
        "audience": "mcp-paperless", "roles": [], "service_accounts": [],
    },
    "other-audience": lambda: {"audience": "mcp-acme-new"},
    "broken-identity": lambda: {"identity": "everyone", "service_accounts": []},
}  # fmt: skip


@needs_kit
@pytest.mark.parametrize("paired", [True, False], ids=["paired", "unpaired"])
@pytest.mark.parametrize("change", sorted(DRIFT))
def test_an_add_on_that_drifted_keeps_its_realm_objects_and_gets_nothing_new(
    register, change, paired, run, synced
):
    pairings = _gateway(register) if paired else []
    realm = synced(rs.build_plan(register, [_studio(), _acme()], pairings))
    before = set(realm.roles)

    plan = rs.build_plan(register, [_studio(), _acme(**DRIFT[change]())], pairings)
    changes = run(realm, plan)

    assert len(plan.warnings) == 1 and plan.warnings[0].startswith("add-on acme differs")
    assert plan.held_accounts == {ACCOUNT}
    assert _deletes(changes) == []
    assert not [c for c in changes if c.action.startswith("create")]
    assert set(realm.roles) == before
    assert ACCOUNT not in plan.clients and "svc-acme-more" not in plan.clients
    assert run(realm, plan) == []


def _changed() -> rs.Module:
    """acme as `load_modules` hands it over once its files are not what was confirmed."""
    return rs.Module(
        "acme", [], {}, changed="it was changed after it was confirmed",
        recorded_accounts=(ACCOUNT,), recorded_audiences=(AUDIENCE,),
    )  # fmt: skip


@needs_kit
@pytest.mark.parametrize("paired", [True, False], ids=["paired", "unpaired"])
def test_a_changed_add_on_keeps_its_realm_objects(register, paired, run, synced):
    pairings = _gateway(register) if paired else []
    realm = synced(rs.build_plan(register, [_studio(), _acme()], pairings))

    # One without a name in the register, so not an installed one, changes nothing either.
    other = rs.Module("bravo", [], {}, changed="it was changed after it was confirmed")
    plan = rs.build_plan(register, [_studio(), _changed(), other], pairings)

    assert run(realm, plan) == []


@needs_kit
def test_a_drifted_add_on_leaves_the_others_to_the_sync(register, run, synced):
    realm = synced(rs.build_plan(register, [_acme()], []))
    changes = run(realm, rs.build_plan(register, [_studio(), _acme(service_accounts=[])], []))

    assert "studio-member" in realm.roles
    assert _deletes(changes) == []


@needs_kit
def test_a_person_policy_of_a_drifted_audience_stays(register, run, synced):
    person = _acme(identity=["person"], service_accounts=[])
    realm = synced(rs.build_plan(register, [_studio(), person], _gateway(register)))
    policies = {p["name"] for p in realm.policies}
    assert any(AUDIENCE in name for name in policies)

    # Drifted and relaxed: the manifest now admits services for the audience.
    relaxed = _acme(identity=["person", "service"], service_accounts=[], roles=[])
    changes = run(realm, rs.build_plan(register, [_studio(), relaxed], _gateway(register)))

    assert _deletes(changes) == []
    assert {p["name"] for p in realm.policies} == policies


def test_an_add_on_with_confirmed_names_is_loaded_without_a_declaration(config_dir, monkeypatch):
    addon = {"name": "acme", "path": "acme"}
    monkeypatch.setattr(rs.deployment, "load", lambda _: {"addons": [addon]})
    monkeypatch.setattr(rs.deployment, "active_addons", lambda doc: doc["addons"])
    monkeypatch.setattr(rs.deployment, "resolve_addon_path", lambda *a: config_dir)
    monkeypatch.setattr(rs.deployment, "load_addon_manifest", lambda _: ({"name": "acme"}, ""))
    monkeypatch.setattr(rs, "core_profile_modules", lambda *a: [])

    assert rs.load_modules(config_dir, config_dir) == []
    loaded = rs.load_modules(config_dir, config_dir, None, frozenset({"acme"}))
    assert [(m.name, m.exposes) for m in loaded] == [("acme", [])]


@pytest.mark.parametrize("damage", BROKEN, ids=lambda f: f.__name__[7:])
def test_the_realm_sync_changes_nothing_with_a_register_it_cannot_use(
    config_dir, damage, monkeypatch, capsys
):
    damage(_write_register(config_dir, *_rows()))
    monkeypatch.setattr(
        rs.kcs, "_admin_connection", lambda *a: pytest.fail("the realm was reached")
    )

    assert rs.sync({"": {}}, config_dir, config_dir) == 2
    error = capsys.readouterr().err
    assert "Realm sync refused" in error and "names-installation.json" in error
    assert "Nothing was changed" in error


# ─── audit sources ───────────────────────────────────────────────────────


@pytest.fixture
def manifests(monkeypatch) -> dict[str, dict]:
    """The active add-ons and their manifests, as the certificate steps read them."""
    found: dict[str, dict] = {}
    monkeypatch.setattr(
        cli_addon,
        "_source_manifests",
        lambda config_dir, repo_root, without=None: [
            (name, doc) for name, doc in found.items() if name != without
        ],
    )
    return found


def test_the_audience_of_an_installed_add_on_is_an_audit_source_of_the_installation(config_dir):
    assert audit.installed_audience_sources(config_dir) == ()
    assert audit.audience_sources(config_dir) == audit.AUDIENCE_SOURCES

    _write_register(config_dir, *_rows())

    assert audit.installed_audience_sources(config_dir) == (AUDIENCE,)
    assert audit.addon_sources(config_dir) == (*audit.ADDON_SOURCES, AUDIENCE)
    assert AUDIENCE not in audit.SOURCES


def test_its_certificate_is_issued_and_still_revocable_once_the_names_are_gone(config_dir):
    audit.prepare(config_dir)
    with pytest.raises(audit.AuditError, match="not an audit source"):
        audit.issue_source_certificate(config_dir, AUDIENCE)
    _write_register(config_dir, *_rows())

    issued = audit.ensure_source_certificates(
        config_dir, [], known_profiles=(), addons=[AUDIENCE]
    ).issued
    assert [entry.source for entry in issued] == [AUDIENCE]

    _write_register(config_dir)
    assert audit.revoke_source_certificate(config_dir, AUDIENCE)
    assert AUDIENCE not in audit.load_sources(config_dir)


def test_only_the_add_on_that_confirmed_an_audience_delivers_as_it(config_dir, manifests):
    _write_register(config_dir, *_rows())
    claim = {"exposes": [{"audience": AUDIENCE}]}
    manifests.update({"other": claim, "acme": {"name": "acme", "exposes": []}})

    owners = cli_addon.addon_source_owners(config_dir, config_dir)

    assert owners == {AUDIENCE: "acme"}


def test_a_certificate_of_names_that_are_gone_is_taken_back(config_dir, manifests):
    audit.prepare(config_dir)
    _write_register(config_dir, *_rows())
    audit.issue_source_certificate(config_dir, AUDIENCE)
    manifests["acme"] = {"name": "acme"}

    assert cli_addon.prune_audience_sources(config_dir, config_dir) == 0
    assert AUDIENCE in audit.load_sources(config_dir)

    # A register that cannot be used takes nothing back.
    path = _write_register(config_dir)
    _break_not_json(path)
    manifests.clear()
    assert cli_addon.prune_audience_sources(config_dir, config_dir) == 0
    assert AUDIENCE in audit.load_sources(config_dir)

    _write_register(config_dir)
    assert cli_addon.prune_audience_sources(config_dir, config_dir) == 0
    assert AUDIENCE not in audit.load_sources(config_dir)


@pytest.mark.parametrize("damaged", [False, True])
def test_an_add_on_with_names_of_its_own_is_no_source_of_a_platform_audience(
    config_dir, manifests, damaged
):
    path = _write_register(config_dir, *_rows())
    if damaged:
        _break_not_json(path)
    claim = {"exposes": [{"audience": "mcp-wiki"}, {"audience": AUDIENCE}]}
    manifests["acme"] = claim

    assert "mcp-wiki" not in cli_addon.audit_addon_sources(config_dir, config_dir)

    manifests["wiki"] = {"exposes": [{"audience": "mcp-wiki"}]}
    owners = cli_addon.addon_source_owners(config_dir, config_dir)
    # With an unusable register nobody knows whose the second claim is: two serve it.
    assert owners.get("mcp-wiki") == (None if damaged else "wiki")


@pytest.mark.parametrize("damaged, kept", [(False, False), (True, True)])
def test_a_damaged_register_takes_no_platform_certificate_back(
    config_dir, manifests, damaged, kept
):
    """An add-on with names of its own loses the certificate of a platform audience it
    claims; while the register cannot be used, nothing is revoked for that reason."""
    audit.prepare(config_dir)
    audit.issue_source_certificate(config_dir, "mcp-wiki")
    path = _write_register(config_dir, *_rows())
    if damaged:
        _break_not_json(path)
    manifests["acme"] = {"exposes": [{"audience": "mcp-wiki"}, {"audience": AUDIENCE}]}

    assert cli_addon.prune_audience_sources(config_dir, config_dir) == 0

    assert ("mcp-wiki" in audit.load_sources(config_dir)) is kept


# ─── chat and pairings ───────────────────────────────────────────────────


def _acme_tool_server(tmp_path: Path) -> Path:
    """The probe fixture as the add-on `acme`: a tool server with names of its own."""
    addon = tmp_path / "addons" / "acme"
    shutil.copytree(chat.FIXTURES / "addon-probe", addon)
    manifest_path = addon / "papaia-app.yaml"
    text = manifest_path.read_text(encoding="utf-8")
    for old, new in (
        ("name: probe\n", "name: acme\n"),
        ("id: probe.echo", "id: acme.echo"),
        ("mcp-probe", "mcp-acme"),
        ("svc-probe-sync", "svc-acme-sync"),
        ("probe-user", "acme-user"),
    ):
        text = text.replace(old, new)
    manifest = yaml.safe_load(text)
    manifest["networks"] = {"app_network": "${PAPAIA_PROJECT:-papaia}-acme-net"}
    manifest["requires"] = {"addon_api": [30]}  # it brings names of its own
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return addon


@needs_kit
def test_chat_opt_in_and_pairing_work_for_the_audience_of_an_installed_add_on(tmp_path):
    inst = chat._installation(tmp_path)
    register_path = _write_register(
        inst.config,
        _row("acme-user", "role"),
        _row(ACCOUNT, "service-account"),
        _row(AUDIENCE, "audience"),
    )
    verb = {"config_dir": str(inst.config), "repo_root": str(inst.repo), "name": "acme"}
    folder = _acme_tool_server(tmp_path)
    manifest, _ = deployment.load_addon_manifest(folder)
    names = addon_names.review(inst.config, inst.repo, "acme", folder, manifest)
    install = argparse.Namespace(
        **verb, path=str(folder), version=None, force=False, node=None,
        accept_names=names.offer.confirmation,
    )  # fmt: skip
    assert cli_addon.cmd_addon_install(install) == 0
    env = inst.config / "addons" / "acme" / ".env"
    env.write_text(env.read_text(encoding="utf-8").replace("CHANGE_ME", "test-value"), "utf-8")
    running = argparse.Namespace(**verb, all=False, state="running")
    assert cli_addon.cmd_addon_state(running) == 0

    assert chat._allow(inst, chat.ANNA, addon="acme", approve=AUDIENCE) == "allowed"
    outcome = pa.approve(
        inst.config, rs.reading_register(inst.config), "papaia-studio-gateway", AUDIENCE,
        ["r"], person=chat.ANNA,
    )  # fmt: skip
    assert outcome == "confirmed"
    chat._render(inst)

    assert chat._chat_entries(inst)[AUDIENCE]["url"].endswith(f"/servers/{AUDIENCE}/mcp")
    assert chat._listed(inst)[AUDIENCE].scope == f"aud-{AUDIENCE}"
    tree = envtree.load_config_dir_tree(inst.config, inst.repo)
    plan, _ = rs.installation_plan(tree, inst.config, inst.repo, person_policies=False)
    assert plan.exchange_scopes[f"aud-{AUDIENCE}"] == AUDIENCE
    assert f"aud-{AUDIENCE}" in plan.clients[chat.RELAY].optional_scopes
    assert not plan.warnings

    # A damaged register stops no render: the add-on leaves the chat, the pairings stay.
    _break_not_json(register_path)
    chat._render(inst)

    assert AUDIENCE not in chat._chat_entries(inst)
    assert chat._listed(inst) is None
    recorded = rs.load_pairings(
        rs.pairings_path(inst.config), rs.reading_register(inst.config)
    )
    assert {p.client for p in recorded if p.audience == AUDIENCE} == {
        chat.RELAY, "papaia-studio-gateway",
    }  # fmt: skip


def test_a_fifo_in_place_of_the_register_blocks_no_command(config_dir):
    nl.ensure_shared_folder(config_dir)
    os.mkfifo(nl.installation_register_path(config_dir), 0o600)

    def blocked(*_):
        raise TimeoutError("still waiting for a writer")

    previous = signal.signal(signal.SIGALRM, blocked)
    signal.alarm(20)
    try:
        with pytest.raises(rs.RealmSyncError, match="not a regular file"):
            rs.load_register(config_dir=config_dir)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


@needs_kit
def test_a_drifted_account_without_its_row_stays(config_dir, register, run, synced):
    """A row the register lost while the manifest still declares the account: the account
    and its key are left as they are. One the manifest no longer declares is removed."""
    realm = synced(rs.build_plan(register, [_studio(), _acme()], []))
    _write_register(config_dir, *[r for r in _rows() if r["name"] != ACCOUNT])
    partial = rs.load_register(config_dir=config_dir)

    drifted = rs.build_plan(partial, [_studio(), _acme()], [])

    assert drifted.warnings
    assert f"service-account {ACCOUNT}" not in _deletes(run(realm, drifted))

    dropped = rs.build_plan(partial, [_studio(), _acme(service_accounts=[])], [])

    assert f"service-account {ACCOUNT}" in _deletes(run(realm, dropped))


# ─── papaia-connect ──────────────────────────────────────────────────────


def test_connect_mounts_the_folder_of_the_register_read_only_and_nothing_else_of_security():
    compose = yaml.safe_load(
        (REPO / "src" / "infra" / "connect" / "docker-compose.yml").read_text(encoding="utf-8")
    )
    mounts = [
        volume
        for service in compose["services"].values()
        for volume in service.get("volumes") or []
        if "/security" in volume
    ]

    assert mounts == ["${PAPAIA_CONFIG_DIR}/security/names:/etc/papaia/names:ro"]


def test_the_render_creates_the_folder_of_the_register_before_compose_would(tmp_path):
    installation = Installation(tmp_path, [])
    installation.setup("--app-host=https://papaia.example.org", "--enable-connect=true")
    folder = installation.config / "security" / "names"
    profiles = common.parse_env_file(installation.config / ".env")["COMPOSE_PROFILES"]

    assert "connect" in profiles.split(",")
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755
    assert not list(folder.iterdir())

    folder.rmdir()
    folder.symlink_to(tmp_path)
    with pytest.raises(render_core.RenderError, match="names of installed add-ons"):
        render_core.render(installation.config, installation.repo)


def test_a_folder_of_another_account_is_used_as_it_is(config_dir, monkeypatch):
    """Compose makes a missing folder as root; changing the mode of it is refused then."""
    folder = config_dir / "security" / "names"
    folder.mkdir(parents=True)
    folder.chmod(0o755)

    def refused(*_):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "fchmod", refused)
    render_core.ensure_names_folder(config_dir)

    folder.chmod(0o700)  # not readable for the service that mounts it
    with pytest.raises(render_core.RenderError, match="names of installed add-ons"):
        render_core.ensure_names_folder(config_dir)


# ─── what the layers never give ──────────────────────────────────────────


@pytest.mark.parametrize("audience", ["flow", "papaia-studio", "papaia-data", "mcp-wiki"])
@pytest.mark.parametrize("installed", [False, True], ids=["alone", "beside-the-module"])
def test_an_installed_add_on_claims_no_platform_audience(register, audience, installed):
    others = []
    if installed:
        entry = {"id": "studio.x", "audience": audience, "identity": ["person"]}
        owner = register.audience(audience).owner
        others = [rs.Module(owner, [entry], {})] if owner.startswith("papaia-") else []
    acme = _acme()
    acme.exposes.append({"id": "acme.claim", "audience": audience, "identity": ["person"]})

    plan = rs.build_plan(register, [*others, acme], [])

    assert audience not in plan.clients or plan.clients[audience].owner != "acme"
    assert any(audience in note and note.endswith("ignored") for note in plan.notes)
    assert rs.audience_claim_refusal(register, "acme", audience, frozenset()) is not None


def test_an_add_on_without_installed_names_is_judged_as_before(register):
    platform = rs.load_register()
    for audience in ("flow", "mcp-wiki", "mcp-paperless", "mcp-unknown"):
        assert rs.audience_claim_refusal(register, "other", audience, frozenset()) == (
            rs.audience_claim_refusal(platform, "other", audience, frozenset())
        )


@pytest.mark.parametrize("state", ["names-gone", "degraded"])
def test_a_pairing_of_an_unknown_audience_joins_no_network(config_dir, state, monkeypatch):
    from lib import addon_azp, gen_override

    path = _write_register(config_dir)
    if state == "degraded":
        _break_not_json(path)
    pairing = rs.Pairing("papaia-studio-gateway", AUDIENCE, ("r",), True)
    monkeypatch.setattr(gen_override, "_paired_client_services", lambda _: {
        "papaia-studio-gateway": "gateway",
    })  # fmt: skip
    monkeypatch.setattr(rs, "counted_pairings", lambda *a, **k: ([pairing], []))
    monkeypatch.setattr(addon_azp, "audiences", lambda *a: {AUDIENCE: "other"})

    assert gen_override.paired_services(config_dir, config_dir) == {}


@needs_kit
def test_a_drifted_add_on_holds_only_the_policies_of_its_own_scopes(config_dir, run, synced):
    _write_register(config_dir, *_rows(), _row("mcp-acme-b", "audience"))
    register = rs.load_register(config_dir=config_dir)
    other = _row_pairing("mcp-paperless")

    def modules(**changes):
        acme = _acme(**changes)
        entry = {"id": "acme.b", "audience": "mcp-acme-b", "identity": ["person"]}
        acme.exposes.append(entry)
        return [_studio(), acme, _paperless()]

    kept = [*_gateway(register), *rs.parse_pairings(_row_pairing("mcp-acme-b"), register)]
    both = [*kept, *rs.parse_pairings(other, register)]
    realm = synced(rs.build_plan(register, modules(), both))
    assert any("mcp-paperless" in p["name"] and AUDIENCE in p["name"] for p in realm.policies)

    drifted = modules(roles=[])
    changes = run(realm, rs.build_plan(register, drifted, kept))

    assert "aud-mcp-paperless" not in {s["name"] for s in realm.scopes.values()}
    assert not [p for p in realm.policies if "mcp-paperless" in p["name"]]
    assert any("mcp-acme-b" in p["name"] for p in realm.policies)
    assert changes
    assert run(realm, rs.build_plan(register, drifted, kept)) == []


def test_without_an_installation_register_no_certificate_is_taken_back_anew(config_dir, manifests):
    audit.prepare(config_dir)
    folder = audit.audit_dir(config_dir) / "clients" / "mcp-gone"
    folder.mkdir(parents=True)

    assert cli_addon.prune_audience_sources(config_dir, config_dir) == 0

    assert folder.is_dir()


@pytest.mark.parametrize("audience, refused", [(AUDIENCE, True), ("mcp-wiki", False)])
def test_with_a_broken_register_no_add_on_takes_an_unregistered_audience(
    config_dir, tmp_path, audience, refused, monkeypatch
):
    from lib import catalog, deployment

    _break_not_json(_write_register(config_dir, *_rows()))
    addon = {"name": "other", "path": "other", "enabled": True}
    monkeypatch.setattr(deployment, "active_addons", lambda _: [addon])
    monkeypatch.setattr(deployment, "resolve_addon_path", lambda *a: tmp_path)
    manifest = {"name": "other", "exposes": [{"id": "other.mcp", "audience": audience}]}
    monkeypatch.setattr(deployment, "load_addon_manifest", lambda _: (manifest, ""))

    found = catalog.conflicts(config_dir, tmp_path, {"addons": [addon]}, "other")

    assert any("names-installation.json" in line for line in found) is refused


# ─── a root run below folders that the group may write ────────────────────
# `setup` under umask 002 leaves the configuration directory and security/ so.


def test_without_a_register_a_root_run_below_group_folders_behaves_as_before(
    config_dir, monkeypatch
):
    _write_provenance(
        config_dir, roles=("paperless-user",), service_accounts=(), audiences=("mcp-paperless",)
    )
    for folder in (config_dir, config_dir / "security"):
        folder.chmod(0o775)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    assert _view(rs.load_register(config_dir=config_dir)) == _view(rs.load_register())
    assert rs.reading_register(config_dir).degraded is None


def test_a_root_run_below_group_folders_still_sees_a_lost_register(config_dir, monkeypatch):
    _write_provenance(config_dir)
    for folder in (config_dir, config_dir / "security"):
        folder.chmod(0o775)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    with pytest.raises(rs.RealmSyncError, match="missing although .* confirmed names of acme"):
        rs.load_register(config_dir=config_dir)


def test_a_root_run_below_group_folders_refuses_a_register_that_is_there(
    config_dir, monkeypatch
):
    _write_register(config_dir, *_rows())
    for folder in (config_dir, config_dir / "security"):
        folder.chmod(0o775)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    with pytest.raises(rs.RealmSyncError, match="writable by group or others"):
        rs.load_register(config_dir=config_dir)


def test_a_root_run_below_group_folders_still_makes_the_folder_for_connect(
    config_dir, monkeypatch
):
    config_dir.chmod(0o775)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    render_core.ensure_names_folder(config_dir)

    folder = nl.installation_register_path(config_dir).parent
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755


@pytest.fixture
def chowns(monkeypatch) -> list[tuple[str, int, int]]:
    """papaia-ctl run through `sudo`, simulated as in test_pairing_approval_root.py: the
    effective uid is 0 and `fchown` is recorded instead of called."""
    given: list[tuple[str, int, int]] = []

    def fchown(fd: int, uid: int, gid: int) -> None:
        given.append((Path(os.readlink(f"/proc/self/fd/{fd}")).name, uid, gid))

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", fchown)
    return given


def test_the_folder_for_connect_hands_what_a_root_run_creates_to_the_owner(config_dir, chowns):
    config_dir.chmod(0o775)
    owner = config_dir.stat()

    render_core.ensure_names_folder(config_dir)

    security = config_dir / "security"
    assert stat.S_IMODE(security.stat().st_mode) == 0o700
    assert stat.S_IMODE((security / "names").stat().st_mode) == 0o755
    assert chowns == [
        ("security", owner.st_uid, owner.st_gid),
        ("names", owner.st_uid, owner.st_gid),
    ]


def test_a_root_run_follows_no_link_in_place_of_security(config_dir, tmp_path, chowns):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    (config_dir / "security").symlink_to(elsewhere)
    config_dir.chmod(0o775)

    with pytest.raises(render_core.RenderError, match="names of installed add-ons"):
        render_core.ensure_names_folder(config_dir)

    assert stat.S_IMODE(elsewhere.stat().st_mode) == 0o700
    assert not list(elsewhere.iterdir())
    assert chowns == []


def test_a_root_run_through_a_linked_configuration_directory_behaves_as_before(
    config_dir, tmp_path, chowns
):
    _write_provenance(
        config_dir, roles=("paperless-user",), service_accounts=(), audiences=("mcp-paperless",)
    )
    linked = tmp_path / "linked"
    linked.symlink_to(config_dir)

    assert _view(rs.load_register(config_dir=linked)) == _view(rs.load_register())
    render_core.ensure_names_folder(linked)

    assert stat.S_IMODE((config_dir / "security" / "names").stat().st_mode) == 0o755

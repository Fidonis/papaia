"""The right to decide approvals from the manifest key `decision_clients` (#989).

An add-on names the sign-in clients that may ask for the scope of its approvals:

    decision_clients: [flow-console]

The realm sync creates `flow:approval.decide` without a mapper or role and gives it to these
clients as an optional scope, to no other one, and removes it with the declaration. A client
the add-on does not own or that signs nobody in is refused before anything is written.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from lib import cli_addon, compat
from lib import decision_clients as dc
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_client_addresses import CONSOLE, HOSTS, _core, _flow, _installed, _manifest, _plan
from tests.test_realm_sync import _run, _studio, _tree, connected  # noqa: F401  (fixture)

SCOPE = "flow:approval.decide"


def _deciding(clients: object = None) -> rs.Module:
    module = _flow([CONSOLE])
    module.decision_clients = ["flow-console"] if clients is None else clients
    return module


def _names(realm: FakeRealm) -> set[str]:
    return {s["name"] for s in realm.call("GET", "/client-scopes")}


def test_the_named_client_may_ask_for_the_scope_and_no_other_client_has_it():
    realm = FakeRealm()
    _run(realm, _plan(_deciding(), _studio()))
    scope = realm.scope_by_name(SCOPE)
    assert scope["protocol"] == "openid-connect"
    assert scope["attributes"]["include.in.token.scope"] == "true"
    assert scope["attributes"][rs.MANAGED] == "true"
    assert not scope.get("protocolMappers")
    # Optional: the client asks for it per decision, its session carries it not.
    assert SCOPE in realm.scope_names("flow-console", "optional")
    assert SCOPE not in realm.scope_names("flow-console", "default")
    for client in realm.clients.values():
        if client["clientId"] == "flow-console":
            continue
        for kind in ("default", "optional"):
            assert SCOPE not in realm.scope_names(client["clientId"], kind), client["clientId"]


def test_a_second_sync_changes_nothing():
    realm = FakeRealm()
    _run(realm, _plan(_deciding()))
    assert _run(realm, _plan(_deciding())) == []


def test_a_manifest_without_the_key_gets_no_scope():
    realm = FakeRealm()
    _run(realm, _plan(_flow([CONSOLE])))
    assert SCOPE not in _names(realm)


def test_the_scope_goes_with_the_declaration_and_with_the_addon():
    for later in ([_flow([CONSOLE])], [_deciding([])], [_studio()]):
        realm = FakeRealm()
        _run(realm, _plan(_deciding()))
        _run(realm, _plan(*later))
        assert SCOPE not in _names(realm)
        assert SCOPE not in realm.scope_names("flow-console", "optional")


def test_a_scope_made_by_hand_is_adopted_and_stripped():
    """The workaround of an installation before this key: it keeps working, but a mapper,
    a role mapping or a default assignment an administrator added goes."""
    realm = FakeRealm()
    _run(realm, _plan(_flow([CONSOLE]), _studio()))
    realm.call("POST", "/client-scopes", {
        "name": SCOPE, "protocol": "openid-connect", "attributes": {},
        "protocolMappers": [{
            "name": "extra", "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {"included.client.audience": "papaia-studio"},
        }],
    })
    scope_id = realm.scope_by_name(SCOPE)["id"]
    foreign = realm.by_client_id("admin-cli")["id"]
    realm.call("PUT", f"/clients/{foreign}/optional-client-scopes/{scope_id}")
    realm.default_optional.append(scope_id)
    role = realm.call("GET", "/roles/flow-admin")
    realm.call("POST", f"/client-scopes/{scope_id}/scope-mappings/realm", [role])
    _run(realm, _plan(_deciding(), _studio()))
    assert not realm.call("GET", f"/client-scopes/{scope_id}/scope-mappings").get("realmMappings")
    scope = realm.scope_by_name(SCOPE)
    assert scope["attributes"][rs.MANAGED] == "true"
    assert not scope.get("protocolMappers")
    assert SCOPE in realm.scope_names("flow-console", "optional")
    assert SCOPE not in realm.scope_names("admin-cli", "optional")
    defaults = realm.call("GET", "/default-optional-client-scopes")
    assert SCOPE not in {s["name"] for s in defaults}


def test_a_changed_addon_loses_the_scope():
    """ADR 0049: the manifest of an add-on that is not what was confirmed is not read, so
    nothing it asks for counts."""
    realm = FakeRealm()
    _run(realm, _plan(_deciding()))
    changed = _deciding()
    changed.changed = "its files differ from the confirmed ones"
    _run(realm, _plan(changed))
    assert SCOPE not in _names(realm)
    assert SCOPE not in realm.scope_names("flow-console", "optional")


def test_a_scope_of_that_form_no_addon_declares_stays_where_it_is():
    """An operator's own scope: not declared, never managed, so not the sync's to remove."""
    realm = FakeRealm()
    _run(realm, _plan(_deciding()))
    realm.call("POST", "/client-scopes", {
        "name": "crm:approval.decide", "protocol": "openid-connect", "attributes": {},
    })
    scope_id = realm.scope_by_name("crm:approval.decide")["id"]
    own = realm.by_client_id("admin-cli")["id"]
    realm.call("PUT", f"/clients/{own}/optional-client-scopes/{scope_id}")
    realm.default_optional.append(scope_id)
    assert _run(realm, _plan(_deciding())) == []
    assert "crm:approval.decide" in realm.scope_names("admin-cli", "optional")
    assert scope_id in realm.default_optional


def test_the_check_reports_a_foreign_mapper_of_the_scope_once():
    realm = FakeRealm()
    _run(realm, _plan(_deciding(), _studio()))
    scope_id = realm.scope_by_name(SCOPE)["id"]
    realm.call("POST", f"/client-scopes/{scope_id}/protocol-mappers/models", {
        "name": "extra", "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {"included.client.audience": "papaia-studio-gateway"},
    })
    changes = _run(realm, _plan(_deciding(), _studio()), apply=False)
    assert [c.name for c in changes] == [SCOPE]


def test_every_right_is_audited(tmp_path):
    realm = FakeRealm()
    with rs.AuditLog(tmp_path / "audit.jsonl", "run-1") as audit:
        _run(realm, _plan(_deciding()), audit=audit)
    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert len(rows) == len(realm.writes)
    (created,) = [r for r in rows if r["object_ref"]["id"] == SCOPE]
    assert created["operation"].endswith(".create_scope")


REFUSALS = [
    (["papaia-studio-gateway"], r"decision_clients\[0\].*belongs to papaia-studio"),
    (["librechat"], "client of the core"),
    (["flow-hand-made"], "not a registered client"),
    (["flow-cli"], "public client"),
    (["flow"], "bearer-only"),
    (["flow-engine"], "holds delegations"),
    (["flow-console", "flow-console"], "declared twice"),
    ([{"client": "flow-console"}], r"decision_clients\[0\] must be a client name"),
    ("flow-console", "must be a list"),
    ([f"c{i}" for i in range(9)], "at most 8"),
]


@pytest.mark.parametrize(("clients", "message"), REFUSALS)
def test_a_wrong_declaration_is_refused_at_the_check_and_before_any_write(clients, message):
    result = compat.evaluate_addon("papaia-flow", _manifest(decision_clients=clients), _core())
    assert result.status == compat.STATUS_ERROR
    assert result.axis == compat.DECISION_CLIENTS_AXIS
    assert re.search(message, result.reason), result.reason
    with pytest.raises(rs.RealmSyncError, match=message):
        _plan(_deciding(clients))


def test_a_valid_declaration_passes_and_an_older_core_is_no_obstacle():
    for core in (_core(), _core(31)):
        manifest = _manifest(decision_clients=["flow-console"])
        result = compat.evaluate_addon("papaia-flow", manifest, core)
        assert result.status == compat.STATUS_OK, result.reason
        assert result.warnings == ()


def test_the_scope_carries_the_short_name_of_the_module():
    assert dc.scope_name("papaia-flow") == SCOPE
    assert dc.is_decision_scope(SCOPE)
    assert not dc.is_decision_scope("aud-flow")


def test_the_sync_command_takes_the_key_from_the_installed_manifest(
    tmp_path, connected, capsys  # noqa: F811
):
    config_dir, repo_root = _installed(tmp_path)
    path = repo_root / "papaia-flow" / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text())
    path.write_text(yaml.safe_dump(dict(manifest, decision_clients=["flow-console"])))
    tree = _tree()
    tree[""].update(HOSTS)
    assert rs.sync(tree, config_dir, repo_root) == 0
    assert SCOPE in connected.scope_names("flow-console", "optional")
    capsys.readouterr()
    assert rs.sync(tree, config_dir, repo_root, check=True) == 0
    assert "Realm check: ok (0 deviation(s))" in capsys.readouterr().out


def test_a_key_the_core_does_not_read_is_named():
    result = compat.evaluate_addon(
        "papaia-flow", _manifest(decision_client=["flow-console"], shiny={}), _core()
    )
    assert result.status == compat.STATUS_OK
    assert any("`decision_client`, `shiny`" in w for w in result.warnings), result.warnings


def test_addon_install_prints_the_key_the_core_does_not_read(capsys):
    """The gate `addon install` runs before it changes anything: a warning, no refusal."""
    repo_root = Path(__file__).resolve().parents[2]
    code = cli_addon._compat_gate_addon(
        "papaia-flow", _manifest(shiny={}), {}, repo_root, force=False
    )
    assert code == 0
    assert "this core does not read `shiny`" in capsys.readouterr().err


def test_a_key_with_control_characters_is_printed_escaped():
    result = compat.evaluate_addon("papaia-flow", _manifest(**{"a\x1b[2J\nb": 1}), _core())
    (warning,) = result.warnings
    assert warning.isprintable(), repr(warning)
    assert "a\\x1b[2J\\nb" in warning

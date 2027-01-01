"""papaia-ctl realm sync: the preferences reader of a tool server (ADR 0046).

`mcp-paperless` and `mcp-espocrm` carry `prefs_reader` in the naming register: each stays
the audience of its tool server and exchanges the token it receives for one of `prefs`,
and nothing else, only while its pairing is confirmed and its add-on's public key is
there. The sync runs against an in-memory Admin API (tests/realm_fake.py), and the realm
it writes is checked with the kit's realm suite. What the identity provider then refuses
is checked against a real Keycloak in tests/test_realm_sync_prefs_reader_live.py.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
import yaml

from lib import me_area, reporting
from lib import pairing_approval as pa
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync import DELEGATION, REGISTER, _flow, _pairings, _run, _tree
from tests.test_realm_sync_client_keys import _write, ec_jwk

ROOT = Path(__file__).resolve().parents[2]
PAPERLESS, ESPOCRM, PREFS = "mcp-paperless", "mcp-espocrm", "papaia-prefs"
SCOPE = "aud-papaia-prefs"
PAIRED = (PAPERLESS, PREFS, ["r"], "confirmed")
CALLER = ("flow-engine", PAPERLESS, ["r"], "confirmed")
POLICY = f"{rs.PREFS_READ_POLICY_PREFIX}{PAPERLESS}"
DECLARED = [{"client": PAPERLESS, "jwks_file": "reader.jwks.json"}]


def _me() -> rs.Module:
    """The core profile `me`, whose `prefs` is the audience `papaia-prefs`."""
    doc = yaml.safe_load((ROOT / "src/infra/me/exposes.yaml").read_text(encoding="utf-8"))
    return rs.Module("papaia-me", doc["exposes"], {})


def _tool_server(name: str, audience: str, folder=None, declared=None) -> rs.Module:
    module = rs.Module(
        name,
        [{"id": f"{name}.mcp", "kind": "mcp", "audience": audience,
          "identity": ["person", "service"]}],
        {},
    )
    module.folder = folder
    module.client_keys = declared
    return module


@pytest.fixture
def key(tmp_path):
    """The add-on folder of paperless with its public key."""
    jwk = ec_jwk()
    _write(tmp_path / "paperless", [jwk], "reader.jwks.json")
    return tmp_path / "paperless", jwk


def _modules(folder, declared=DECLARED) -> list[rs.Module]:
    return [
        _me(),
        _tool_server("paperless", PAPERLESS, folder, declared),
        _flow(delegation=DELEGATION),
    ]


def _plan(modules, *pairings, **options) -> rs.Plan:
    return rs.build_plan(REGISTER, list(modules), _pairings(*pairings), **options)


def _assert_not_a_reader(plan: rs.Plan, client_id: str = PAPERLESS) -> None:
    spec = plan.clients[client_id]
    assert (spec.kind, spec.token_exchange, spec.key_file) == ("bearer", False, None)
    assert not spec.optional_scopes and not spec.default_scopes and not spec.role_scope
    rep = spec.representation()
    assert rep["bearerOnly"] is True
    assert rep["attributes"][rs.TOKEN_EXCHANGE] == "false"
    assert rs.PREFS_READER_MARK not in rep["attributes"]
    assert not [n for n in plan.policies if n.startswith(rs.PREFS_READ_POLICY_PREFIX)]
    assert client_id not in _released(plan)


def _released(plan: rs.Plan, *pairings) -> dict:
    """The allow list of `prefs` as the sync writes it from the plan."""
    rows = _pairings(*pairings) if pairings else _pairings(PAIRED)
    return me_area.allowlist(plan, rows)["audiences"][PREFS]


def _allowed(plan: rs.Plan, claim: str) -> str:
    executors = plan.profiles[POLICY]["executors"]
    return next(
        e["configuration"]["allowed-value"]
        for e in executors
        if e["configuration"].get("claim-name") == claim
    )


# ─────────────────────────────────────────────────────────────────────────
# register and pairings.yaml
# ─────────────────────────────────────────────────────────────────────────


def test_the_register_marks_the_two_readers_which_stay_audiences():
    assert REGISTER.prefs_readers() == {PAPERLESS, ESPOCRM}
    for client_id in (PAPERLESS, ESPOCRM):
        assert client_id in REGISTER.audiences
        assert client_id not in REGISTER.exchange_clients()


@pytest.mark.parametrize(
    "entry",
    [
        {"name": "mcp-x", "kind": "audience", "prefs_reader": True},
        {"name": "x-engine", "kind": "client", "prefs_reader": True},
        {"name": "mcp-alone", "kind": "client", "prefs_reader": True},
        {"name": "mcp-x", "kind": "client", "prefs_reader": True, "token_exchange": True},
        {"name": "mcp-x", "kind": "client", "prefs_reader": "yes"},
    ],
    ids=["an audience", "no mcp- client", "no audience", "an exchange client", "not a bool"],
)
def test_the_property_is_refused_on_any_other_entry(entry):
    data = json.loads(rs.REGISTER_PATH.read_text(encoding="utf-8"))
    rows = [{"name": "mcp-x", "kind": "audience", "owner": "x"},
            {"name": "x-engine", "kind": "audience", "owner": "x"}]
    data["entries"] = [
        r for r in rows if (r["name"], r["kind"]) != (entry["name"], entry["kind"])
    ] + [{**entry, "owner": "x"}]
    with pytest.raises(rs.RealmSyncError, match="prefs_reader"):
        rs.Register(data)


@pytest.mark.parametrize("state", ["confirmed", "pending"])
def test_the_one_pairing_of_a_reader_is_accepted(state):
    (pairing,) = _pairings((PAPERLESS, PREFS, ["r"], state))
    assert (pairing.client, pairing.audience, pairing.effects) == (PAPERLESS, PREFS, ("r",))


@pytest.mark.parametrize(
    ("row", "message"),
    [
        ((PAPERLESS, "mcp-qdrant", ["r"], "confirmed"), "only reads"),
        ((PAPERLESS, "mcp-gone-addon", ["r"], "confirmed"), "only reads"),
        ((PAPERLESS, PREFS, ["r", "w"], "pending"), "only reads"),
        ((PAPERLESS, PREFS, ["w"], "pending"), "only reads"),
        ((PAPERLESS, PREFS, ["x"], "confirmed"), "only reads"),
        ((PAPERLESS, PREFS, ["r"], "confirmed", {"roles": ["paperless-user"]}), "only reads"),
        (("mcp-qdrant", PREFS, ["r"], "confirmed"), "no token exchange"),
    ],
    ids=["another audience", "a dormant audience", "read and write", "write", "use",
         "with roles", "another audience client"],
)
def test_every_other_pairing_of_a_resource_client_is_refused(row, message):
    with pytest.raises(rs.RealmSyncError, match=message):
        _pairings(row)


def test_pairing_approve_records_the_one_pairing_and_refuses_the_others(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    refused = [
        (PREFS, ["r", "w"], None),
        ("mcp-qdrant", ["r"], None),
        (PREFS, ["r"], ["paperless-user"]),
    ]
    for audience, effects, roles in refused:
        with pytest.raises(pa.PairingError, match="only reads"):
            pa.approve(config, REGISTER, PAPERLESS, audience, effects, person="host:anna",
                       roles=roles)
    assert not rs.pairings_path(config).exists()
    outcome = pa.approve(config, REGISTER, PAPERLESS, PREFS, ["r"], person="host:anna")
    assert outcome == "confirmed"
    (pairing,) = rs.counted_pairings(config, REGISTER)[0]
    assert pairing.confirmed and (pairing.client, pairing.audience) == (PAPERLESS, PREFS)


# ─────────────────────────────────────────────────────────────────────────
# without the approved pairing or the key: the exchange is off
# ─────────────────────────────────────────────────────────────────────────


def test_without_a_pairing_the_client_stays_bearer_only(key):
    folder, _ = key
    plan = _plan(_modules(folder), CALLER)
    _assert_not_a_reader(plan)
    assert any(f"{PAPERLESS} -> {PREFS} (r) is approved" in n for n in plan.notes)
    realm = FakeRealm()
    _run(realm, plan)
    client = realm.by_client_id(PAPERLESS)
    assert client["bearerOnly"] is True
    assert client["attributes"][rs.TOKEN_EXCHANGE] == "false"
    assert "jwks.string" not in client["attributes"]
    assert realm.scope_names(PAPERLESS, "optional") == set()


def test_a_pairing_that_waits_for_approval_assigns_nothing(key):
    folder, _ = key
    plan = _plan(_modules(folder), (PAPERLESS, PREFS, ["r"], "pending"))
    _assert_not_a_reader(plan)
    assert any("waiting for approval" in n and PAPERLESS in n for n in plan.notes)
    assert SCOPE not in plan.exchange_scopes


@pytest.mark.parametrize("declared", [None, DECLARED], ids=["not declared", "no key file"])
def test_without_a_public_key_the_pairing_stays_unassigned(tmp_path, declared):
    plan = _plan(_modules(tmp_path / "empty", declared), PAIRED)
    _assert_not_a_reader(plan)
    assert any("waiting for the public key" in n and PAPERLESS in n for n in plan.notes)
    assert SCOPE not in plan.exchange_scopes


def test_without_the_profile_of_prefs_the_pairing_is_inactive(key):
    folder, _ = key
    plan = _plan([m for m in _modules(folder) if m.name != "papaia-me"], PAIRED)
    _assert_not_a_reader(plan)
    assert any("inactive until both sides are installed" in n for n in plan.notes)


def test_the_key_of_a_reader_is_checked_also_without_its_pairing(tmp_path):
    _write(tmp_path, [dict(ec_jwk(), d="AAAA")], "reader.jwks.json")
    plan = _plan(_modules(tmp_path))
    assert any("private key member d" in w and PAPERLESS in w for w in plan.warnings)


# Key files the check refuses, the last two by failing itself.
BROKEN_KEY_FILES = {
    "a private key": json.dumps({"keys": [dict(ec_jwk(), d="AAAA")]}),
    "not json": "not json",
    "a key type that is a list": '{"keys": [{"kty": []}]}',
    "nested too deeply": "[" * 60000,
}


@pytest.mark.parametrize("broken", sorted(BROKEN_KEY_FILES))
@pytest.mark.parametrize("state", ["confirmed", "revoked"])
def test_a_refused_key_file_of_a_reader_takes_its_exchange_back(key, broken, state):
    """The sync warns, uses nothing from the file, takes the exchange back and applies the
    rest."""
    folder, _ = key
    realm = FakeRealm()
    _run(realm, _plan(_modules(folder), PAIRED, CALLER))
    assert f"aud-{PAPERLESS}" in realm.scope_names("flow-engine", "optional")
    (folder / "reader.jwks.json").write_text(BROKEN_KEY_FILES[broken], encoding="utf-8")
    plan = _plan(_modules(folder), *([PAIRED] if state == "confirmed" else []))
    _assert_not_a_reader(plan)
    assert any(PAPERLESS in w and "not used" in w for w in plan.warnings)
    _run(realm, plan)
    _assert_taken_back(realm)
    assert not realm.scope_names("flow-engine", "optional") & {f"aud-{PAPERLESS}"}


@pytest.mark.parametrize("name", ["papaia-flow", "espocrm"])
def test_only_the_add_on_that_serves_the_audience_declares_the_key(key, name):
    folder, _ = key
    modules = [_me(), _tool_server("paperless", PAPERLESS),
               _tool_server(name, f"mcp-{name.removeprefix('papaia-')}", folder, DECLARED)]
    with pytest.raises(rs.RealmSyncError, match="belongs to paperless-mcp-rbac"):
        _plan(modules, PAIRED)


# ─────────────────────────────────────────────────────────────────────────
# with the approved pairing
# ─────────────────────────────────────────────────────────────────────────


def test_the_approved_pairing_sets_the_client_up_for_this_exchange_only(key):
    folder, jwk = key
    plan = _plan(_modules(folder), PAIRED, CALLER)
    spec = plan.clients[PAPERLESS]
    assert (spec.kind, spec.token_exchange) == (rs.PREFS_READER, True)
    assert spec.optional_scopes == {SCOPE}
    assert spec.default_scopes == set(rs.DEFAULT_SCOPES)
    assert spec.role_scope == set()
    realm = FakeRealm()
    _run(realm, plan)
    client = realm.by_client_id(PAPERLESS)
    assert client["clientAuthenticatorType"] == "client-jwt"
    for switch in ("bearerOnly", "publicClient", "standardFlowEnabled", "implicitFlowEnabled",
                   "directAccessGrantsEnabled", "serviceAccountsEnabled", "fullScopeAllowed"):
        assert client[switch] is False, switch
    assert client["redirectUris"] == [] and client["webOrigins"] == []
    attributes = client["attributes"]
    assert attributes[rs.TOKEN_EXCHANGE] == "true"
    assert attributes[rs.PREFS_READER_MARK] == "true"
    assert attributes[rs.PREFS_READ_CLIENT_MARK] == PAPERLESS
    assert attributes["standard.token.exchange.enableRefreshRequestedTokenType"] == "NO"
    assert attributes["oauth2.device.authorization.grant.enabled"] == "false"
    assert attributes["oidc.ciba.grant.enabled"] == "false"
    assert json.loads(attributes["jwks.string"])["keys"] == [jwk]
    assert realm.scope_names(PAPERLESS, "optional") == {SCOPE}
    assert not {n for n in realm.scope_names(PAPERLESS, "default") if n.startswith("aud-")}
    assert "offline_access" not in realm.scope_names(PAPERLESS, "default")
    assert client["_role_scope"] == set()
    assert _run(realm, plan) == []
    assert _run(realm, plan, apply=False) == []


def test_the_reader_stays_the_audience_of_its_own_callers(key):
    folder, _ = key
    plan = _plan(_modules(folder), PAIRED, CALLER)
    assert PAPERLESS not in plan.never_audiences
    assert "aud-mcp-paperless" in plan.clients["flow-engine"].optional_scopes
    assert plan.exchange_scopes["aud-mcp-paperless"] == PAPERLESS
    realm = FakeRealm()
    _run(realm, plan)
    assert "aud-mcp-paperless" in realm.scope_names("flow-engine", "optional")


def test_the_allow_list_of_prefs_releases_the_reader_for_reading(key):
    folder, _ = key
    plan = _plan(_modules(folder), PAIRED)
    assert _released(plan)[PAPERLESS] == ["read"]


def test_the_policy_admits_a_persons_token_of_a_known_caller_only(key):
    folder, _ = key
    plan = _plan(_modules(folder), PAIRED, CALLER, chat_clients=("librechat",))
    policy = plan.policies[POLICY]
    assert policy["conditions"] == [
        rs._grant(rs.TOKEN_EXCHANGE_GRANT),
        rs._attribute_condition(rs.PREFS_READ_CLIENT_MARK, PAPERLESS),
    ]
    assert policy["profiles"] == [POLICY]
    azp = re.compile(_allowed(plan, "azp"))
    assert azp.fullmatch("flow-engine") and azp.fullmatch("librechat")
    for stranger in (PAPERLESS, "flow-console", "papaia-manager", "librechat2", ""):
        assert not azp.fullmatch(stranger), stranger
    assert _allowed(plan, "sid") == ""


@pytest.mark.parametrize(
    ("chats", "admitted"), [(("librechat",), "librechat"), ((), None)], ids=["chat", "no chat"]
)
def test_without_a_caller_pairing_only_a_running_chat_is_admitted(key, chats, admitted):
    folder, _ = key
    plan = _plan(_modules(folder), PAIRED, chat_clients=chats)
    azp = re.compile(_allowed(plan, "azp"))
    for name in ("librechat", "flow-engine", PAPERLESS, ""):
        assert bool(azp.fullmatch(name)) is (name == admitted), name


def test_a_request_without_the_scope_of_the_preferences_is_rejected(key):
    folder, _ = key
    plan = _plan(_modules(folder), PAIRED)
    policy = plan.policies[f"{POLICY}-scope"]
    assert policy["profiles"] == [rs.REJECT_PROFILE]
    assert policy["mode"] == "STRICT"
    assert policy["conditions"][-1] == {
        "condition": "client-scopes",
        "configuration": {"type": "Optional", "scopes": [SCOPE], "is-negative-logic": True},
    }


def test_both_readers_have_policies_and_marks_of_their_own(key, tmp_path):
    folder, _ = key
    _write(tmp_path / "espocrm", [ec_jwk()], "reader.jwks.json")
    modules = _modules(folder) + [
        _tool_server("espocrm", ESPOCRM, tmp_path / "espocrm",
                     [{"client": ESPOCRM, "jwks_file": "reader.jwks.json"}])
    ]
    plan = _plan(modules, PAIRED, (ESPOCRM, PREFS, ["r"], "confirmed"))
    for client_id in (PAPERLESS, ESPOCRM):
        name = f"{rs.PREFS_READ_POLICY_PREFIX}{client_id}"
        assert plan.clients[client_id].kind == rs.PREFS_READER
        assert plan.policies[name]["conditions"][-1] == rs._attribute_condition(
            rs.PREFS_READ_CLIENT_MARK, client_id
        )
    realm = FakeRealm()
    _run(realm, plan)
    assert realm.by_client_id(ESPOCRM)["attributes"][rs.PREFS_READ_CLIENT_MARK] == ESPOCRM


def test_the_policies_exist_before_the_exchange_is_switched_on(key):
    folder, _ = key
    realm = FakeRealm()
    _run(realm, _plan(_modules(folder)))  # the client exists, bearer-only
    seen: list[set[str]] = []

    def call(method, path, body=None):
        if isinstance(body, dict) and (body.get("attributes") or {}).get(
            rs.PREFS_READER_MARK
        ) == "true":
            seen.append({p["name"] for p in realm.policies})
        return realm.call(method, path, body)

    rs.reconcile(call, _plan(_modules(folder), PAIRED), apply=True, audit=None)
    assert seen and all({POLICY, f"{POLICY}-scope"} <= names for names in seen)


# ─────────────────────────────────────────────────────────────────────────
# taking it back
# ─────────────────────────────────────────────────────────────────────────


def _assert_taken_back(realm: FakeRealm) -> None:
    client = realm.by_client_id(PAPERLESS)
    attributes = client["attributes"]
    assert attributes[rs.TOKEN_EXCHANGE] == "false"
    for name in (rs.PREFS_READER_MARK, rs.PREFS_READ_CLIENT_MARK, "jwks.string",
                 "use.jwks.string"):
        assert name not in attributes, name
    assert realm.scope_names(PAPERLESS, "optional") == set()
    assert SCOPE not in {s["name"] for s in realm.scopes.values()}
    names = {p["name"] for p in realm.policies} | {p["name"] for p in realm.profiles}
    assert not [n for n in names if n.startswith(rs.PREFS_READ_POLICY_PREFIX)]


@pytest.mark.parametrize("cause", ["revoked", "pending", "key gone", "prefs off"])
def test_the_exchange_is_taken_back(key, cause):
    folder, _ = key
    realm = FakeRealm()
    _run(realm, _plan(_modules(folder), PAIRED))
    pairings = {"revoked": [], "pending": [(PAPERLESS, PREFS, ["r"], "pending")]}
    modules = _modules(folder)
    if cause == "key gone":
        (folder / "reader.jwks.json").unlink()
    if cause == "prefs off":
        modules = [m for m in modules if m.name != "papaia-me"]
    plan = _plan(modules, *pairings.get(cause, [PAIRED]))
    assert _run(realm, plan, apply=False)  # --check reports it before anything changes
    assert realm.by_client_id(PAPERLESS)["attributes"][rs.TOKEN_EXCHANGE] == "true"
    _run(realm, plan)
    assert realm.by_client_id(PAPERLESS)["bearerOnly"] is True
    _assert_taken_back(realm)
    assert _run(realm, plan) == []


def test_a_reader_whose_add_on_left_loses_the_exchange_and_its_keys(key):
    folder, _ = key
    realm = FakeRealm()
    _run(realm, _plan(_modules(folder), PAIRED))
    plan = _plan([_me(), _flow(delegation=DELEGATION)], PAIRED)
    assert PAPERLESS not in plan.clients
    _run(realm, plan)
    _assert_taken_back(realm)


def test_the_marks_are_removed_from_any_other_client(key):
    folder, _ = key
    realm = FakeRealm()
    plan = _plan(_modules(folder), PAIRED)
    _run(realm, plan)
    engine = realm.by_client_id("flow-engine")
    engine["attributes"][rs.PREFS_READER_MARK] = "true"
    engine["attributes"][rs.PREFS_READ_CLIENT_MARK] = PAPERLESS
    assert [c for c in _run(realm, plan, apply=False) if c.name == "flow-engine"]
    _run(realm, plan)
    attributes = realm.by_client_id("flow-engine")["attributes"]
    assert rs.PREFS_READER_MARK not in attributes
    assert rs.PREFS_READ_CLIENT_MARK not in attributes
    assert attributes[rs.TOKEN_EXCHANGE] == "true"  # no reader: its exchange stays


# ─────────────────────────────────────────────────────────────────────────
# the kit's realm suite on the realm the sync writes
# ─────────────────────────────────────────────────────────────────────────


def _export(realm: FakeRealm) -> dict:
    """The fake realm in the form of a realm export."""
    clients = []
    for client in realm.clients.values():
        rep = realm.client_rep(client)
        rep.pop("secret", None)
        clients.append(rep)
    return {
        "realm": "papaia",
        "clients": clients,
        "clientScopes": [
            {"name": s["name"], "protocolMappers": s["protocolMappers"]}
            for s in realm.scopes.values()
        ],
        "clientPolicies": {"policies": realm.policies},
    }


def _suite(realm: FakeRealm) -> dict[str, tuple[str, ...]]:
    from papaia_kit.conformance.realm import check_realm, realm_from_export

    result = check_realm(realm_from_export(_export(realm)), source="fake")
    return {c.name: c.failures for c in result.cases}


def test_the_kit_realm_suite_admits_the_reader_the_sync_sets_up(key):
    folder, _ = key
    realm = FakeRealm()
    _run(realm, _plan(_modules(folder), PAIRED, CALLER))
    found = _suite(realm)
    assert found["prefs-reader"] == ()
    assert found["client-policies"] == ()
    assert not [line for line in found["separation"] if PAPERLESS in line]
    # The suite reads what it is given: without the policy the same client is refused.
    realm.policies = [p for p in realm.policies if p["name"] != POLICY]
    found = _suite(realm)
    assert any(POLICY in line for line in found["prefs-reader"])
    assert any(PAPERLESS in line for line in found["separation"])


# ─────────────────────────────────────────────────────────────────────────
# papaia-ctl realm keys apply
# ─────────────────────────────────────────────────────────────────────────


@pytest.fixture
def connected(monkeypatch):
    realm = FakeRealm()

    def sign_in(base_url, ctx, secret):
        return "sync-token"

    monkeypatch.setattr(rs.kcs, "_wait_for_keycloak", lambda *a, **k: None)
    monkeypatch.setattr(rs.kcs, "_get_admin_token", lambda *a: "master-token")
    monkeypatch.setattr(rs.kcs, "_admin_connection", lambda *a: ("http://kc.invalid", None))
    monkeypatch.setattr(rs, "_client_credentials", sign_in)
    monkeypatch.setattr(rs.AdminApi, "call", lambda self, *a: realm.call(*a))
    return realm


def _installation(tmp_path: Path, pairings) -> tuple[Path, Path]:
    """An installation with the profile `me` and the add-on paperless."""
    config_dir, addon = tmp_path / "config", tmp_path / "paperless-addon"
    addon.mkdir()
    (addon / "papaia-app.yaml").write_text(
        yaml.safe_dump(
            {
                "name": "paperless",
                "exposes": _tool_server("paperless", PAPERLESS).exposes,
                "client_keys": DECLARED,
            }
        )
    )
    config_dir.mkdir()
    (config_dir / ".env").write_text("COMPOSE_PROFILES=me\n")
    (config_dir / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": [{"name": "paperless", "path": str(addon), "active": True}]})
    )
    (config_dir / "security").mkdir()
    rs.pairings_path(config_dir).write_text(
        yaml.safe_dump(
            {
                "format": "papaia.pairings/1",
                "pairings": [
                    {"client": c, "audience": a, "effects": e, "state": s}
                    for c, a, e, s in pairings
                ],
            }
        )
    )
    rs.pairings_path(config_dir).chmod(0o600)
    _write(config_dir / "addons" / "paperless", [ec_jwk()], "reader.jwks.json")
    return config_dir, ROOT


def test_keys_apply_has_nothing_to_do_before_the_pairing(tmp_path, connected, capsys):
    config_dir, repo_root = _installation(tmp_path, [])
    _run(connected, _plan([_me(), _tool_server("paperless", PAPERLESS)]))  # bearer-only
    reader = copy.deepcopy(connected.by_client_id(PAPERLESS))
    assert rs.apply_keys(_tree(), config_dir, repo_root, "paperless") == 0
    assert "nothing to apply" in capsys.readouterr().out
    assert connected.by_client_id(PAPERLESS) == reader


def test_keys_apply_says_that_the_file_of_a_waiting_reader_is_not_used(
    tmp_path, connected, capsys
):
    config_dir, repo_root = _installation(tmp_path, [])
    _run(connected, _plan([_me(), _tool_server("paperless", PAPERLESS)]))  # bearer-only
    reader = copy.deepcopy(connected.by_client_id(PAPERLESS))
    (config_dir / "addons" / "paperless" / "reader.jwks.json").write_text("not json")
    assert rs.apply_keys(_tree(), config_dir, repo_root, "paperless") == 1
    said = capsys.readouterr()
    assert f"the key file of {PAPERLESS} is not used" in said.err
    assert "fix it and run 'papaia-ctl realm sync'" in said.err
    assert "nothing to apply" not in said.out
    assert connected.by_client_id(PAPERLESS) == reader


@pytest.mark.parametrize("cause", ["revoked", "key gone", "key refused"])
def test_keys_apply_says_when_a_reader_has_to_be_taken_back(tmp_path, connected, capsys, cause):
    config_dir, repo_root = _installation(tmp_path, [] if cause == "revoked" else [PAIRED])
    folder = config_dir / "addons" / "paperless"
    _run(connected, _plan(_modules(folder), PAIRED))
    reader = copy.deepcopy(connected.by_client_id(PAPERLESS))
    if cause == "key gone":
        (folder / "reader.jwks.json").unlink()
    if cause == "key refused":
        (folder / "reader.jwks.json").write_text("not json", encoding="utf-8")
    assert rs.apply_keys(_tree(), config_dir, repo_root, "paperless") == 1
    said = capsys.readouterr().err
    assert "still set up to read preferences" in said and "realm sync" in said
    assert ("not used" in said) == (cause == "key refused")
    assert connected.by_client_id(PAPERLESS) == reader  # only `realm sync` takes it back


def test_the_checklist_for_an_external_provider_states_the_limits_of_a_reader(tmp_path):
    config_dir, repo_root = _installation(tmp_path, [PAIRED])
    head, *limits = reporting._prefs_pairing_lines(config_dir, repo_root)
    assert head == f"token exchange '{PAPERLESS}' -> 'papaia-prefs' (r)"
    text = " ".join(line.strip() for line in limits)
    for limit in ("private_key_jwt", "service account or refresh token", "'sid'",
                  "names the server", "paired with the server", "'papaia-prefs'"):
        assert limit in text


def test_keys_apply_rotates_only_a_client_the_sync_has_set_up(tmp_path, connected, capsys):
    config_dir, repo_root = _installation(tmp_path, [PAIRED])
    _run(connected, _plan([_me(), _tool_server("paperless", PAPERLESS)]))  # bearer-only
    writes = len(connected.writes)
    reader = copy.deepcopy(connected.by_client_id(PAPERLESS))
    assert rs.apply_keys(_tree(), config_dir, repo_root, "paperless") == 1
    assert "realm sync" in capsys.readouterr().err
    # The sync account is aligned first; the reader's client is not written.
    assert not [path for _, path in connected.writes[writes:] if reader["id"] in path]
    assert connected.by_client_id(PAPERLESS) == reader

    folder = config_dir / "addons" / "paperless"
    plan = _plan(_modules(folder), PAIRED)
    _run(connected, plan)
    new = ec_jwk()
    _write(folder, [new], "reader.jwks.json")
    assert rs.apply_keys(_tree(), config_dir, repo_root, "paperless") == 0
    attributes = connected.by_client_id(PAPERLESS)["attributes"]
    assert json.loads(attributes["jwks.string"])["keys"] == [new]


def test_only_an_external_identity_provider_releases_a_reader_without_a_key(tmp_path):
    """The catalog asks for the plan without client policies also on a bundled Keycloak
    (`catalog.approved_callers`): the public key is required there all the same."""
    config_dir, repo_root = _installation(tmp_path, [PAIRED])

    def released(provider: str) -> dict:
        tree = _tree()
        tree[""].update({"AUTH_PROVIDER": provider, "COMPOSE_PROFILES": "me"})
        plan, pairings = rs.installation_plan(tree, config_dir, repo_root, person_policies=False)
        return me_area.allowlist(plan, pairings)["audiences"][PREFS]

    assert released("internal_keycloak") == {PAPERLESS: ["read"]}
    (config_dir / "addons" / "paperless" / "reader.jwks.json").unlink()
    assert released("internal_keycloak") == {}
    assert released("external_oidc") == {PAPERLESS: ["read"]}

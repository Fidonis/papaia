"""papaia-ctl realm external: the objects papaia needs in the Keycloak realm of an external
identity provider (lib/external_realm.py).

The realm belongs to an organisation and serves other systems, so most of these tests are
about what must not happen: nothing is deleted, narrowed or overwritten, an object somebody
else made keeps every setting, and an interrupted run is completed by the next one. The
Admin API is the in-memory one of the realm sync's tests (tests/realm_fake.py); the same
flows run against a real Keycloak in tests/test_external_realm_live.py.
"""

from __future__ import annotations

import copy
import io
import json
import re
import urllib.error
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from lib import backup_crypt, catalog, common, doctor, memory_profile, reporting
from lib import external_realm as er
from lib import external_realm_access as era
from lib import keycloak_role_sync as kcs
from lib import provenance as pv
from lib import realm_hardening as rh
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_ctl_standalone_commands import _call, _seeded, needs_bash
from tests.test_realm_sync_client_keys import _write, ec_jwk

REPO = Path(__file__).resolve().parents[2]
ISSUER = "https://login.example.org/realms/company"
PROFILES = "librechat,litellm,manager,oauth2-proxy,me,work,memory"
MEMORY_SCOPE = rs.exchange_scope("papaia-memory")
PLACEHOLDER = "REPLACE_WITH_VALID_SECRET"

TEXT = {"de": "Abläufe", "en": "Workflows"}
FLOW = {
    "name": "papaia-flow",
    "exposes": [
        {
            "id": "flow.runs",
            "kind": "rest",
            "title": TEXT,
            "description": TEXT,
            "address": {"service": "flow-api", "port": 8080, "scheme": "http", "path": "/"},
            "audience": "flow",
            "identity": ["person"],
            "operations": [
                {
                    "name": "list_runs",
                    "version": 1,
                    "title": TEXT,
                    "description": TEXT,
                    "via": "rest",
                    "method": "GET",
                    "path": "/api/v1/runs",
                    "effect": "read",
                    "retry": "safe",
                    "input_schema": {"type": "object", "additionalProperties": False},
                    "output_schema": {"type": "object"},
                    "data_class_max": "internal",
                    "rights_check": "server",
                }
            ],
            "roles": [{"name": n, "title": TEXT} for n in ("flow-member", "flow-admin")],
            "delegation": {"purposes": ["flow.run"], "max_idle_days": 90, "max_age_days": 180},
            "service_accounts": [
                {
                    "id": "svc-flow-notify",
                    "purpose": {"de": "Vorlieben lesen", "en": "Read preferences"},
                    "owner_sub": "person-1",
                    "deputy_sub": "person-2",
                    "roles": ["prefs-read"],
                    "audiences": ["papaia-prefs"],
                    "effects": ["read"],
                    "realm_management_roles": [],
                    "credential": "private_key_jwt",
                }
            ],
        }
    ],
    "client_keys": [
        {"client": "flow-console", "jwks_file": "keys/console.json"},
        {"client": "flow-engine", "jwks_file": "keys/engine.json"},
    ],
    "client_addresses": [
        {
            "client": "flow-console",
            "host_key": "flow",
            "redirects": ["/auth/callback"],
            "post_logout": ["/"],
            "backchannel_logout": "/auth/backchannel-logout",
            "web_origin": True,
        }
    ],
    "decision_clients": ["flow-console"],
    "networks": {"app_network": "flow-net"},
    "integration": {"nginx": [{"host_key": "flow", "service": "flow-api", "port": 8080}]},
}


class Installation:
    """A configuration directory with an external provider, and the fake realm behind it."""

    def __init__(self, tmp_path: Path, profiles: str, *, flow: bool = False) -> None:
        self.config = tmp_path / "config"
        self.config.mkdir()
        self.root = {
            "AUTH_PROVIDER": "external_oidc",
            "OIDC_ISSUER": ISSUER,
            "OIDC_TOKEN_URL": f"{ISSUER}/protocol/openid-connect/token",
            "OIDC_JWKS_URL": f"{ISSUER}/protocol/openid-connect/certs",
            "COMPOSE_PROFILES": profiles,
            "PAPAIA_HOST": "https://papaia.example.org",
            "MANAGER_PUBLIC_URL": "https://manager.example.org",
            "LITELLM_PUBLIC_URL": "https://litellm.example.org",
            "OAUTH2_PROXY_PUBLIC_URL": "https://auth-proxy.example.org",
            "OAUTH2_PROXY_CLIENT_SECRET": "set-by-the-operator",
            "ME_PUBLIC_URL": "https://me.example.org",
            "WORK_PUBLIC_URL": "https://work.example.org",
            "PAPAIA_BASE_DOMAIN": "example.org",
            pv.TEST_KEY: "papaia-flow",
        }
        self.tree = {
            "": self.root,
            "ai/librechat": {
                "DOMAIN_CLIENT": "https://chat.example.org",
                "DOMAIN_SERVER": "https://chat.example.org",
                "OPENID_CLIENT_SECRET": PLACEHOLDER,
            },
            "ai/litellm": {"GENERIC_CLIENT_SECRET": PLACEHOLDER},
            "manager": {"MANAGER_OIDC_CLIENT_SECRET": PLACEHOLDER},
            "infra/me": {"ME_OIDC_CLIENT_SECRET": PLACEHOLDER},
            "infra/work": {"WORK_OIDC_CLIENT_SECRET": PLACEHOLDER},
        }
        for node, values in self.tree.items():
            folder = self.config / node
            folder.mkdir(parents=True, exist_ok=True)
            (folder / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
        addons = []
        if flow:
            path = tmp_path / "papaia-flow"
            path.mkdir()
            (path / "papaia-app.yaml").write_text(yaml.safe_dump(FLOW))
            service = {"image": "flow:1", "networks": ["flow-net"]}
            (path / "docker-compose.yml").write_text(
                yaml.safe_dump({"services": {"flow-api": service}, "networks": {"flow-net": {}}})
            )
            addons = [{"name": "papaia-flow", "path": str(path), "active": True}]
            self.keys = self.config / "addons" / "papaia-flow"
            (self.keys / "keys").mkdir(parents=True)
            for folder in (self.keys, self.keys / "keys"):
                folder.chmod(0o755)  # what others may write is refused (lib/client_keys.py)
            (self.keys / ".env").write_text("FLOW_HOST=https://flow.example.org\n")
            _write(self.keys, [ec_jwk()], "keys/console.json")
            _write(self.keys, [ec_jwk()], "keys/engine.json")
        (self.config / "deployment.yaml").write_text(yaml.safe_dump({"addons": addons}))
        self.realm = FakeRealm()

    def target(self) -> er.Target:
        return er.build(self.tree, self.config, REPO)

    def run(self, mode: str = "apply", *, adopt: str = "", call=None) -> tuple[er._Applier, int]:
        """The command against the fake realm, without the network."""
        way = FakeAccess(call or self.realm.call)
        found: list[er._Applier] = []
        real = er._Applier

        class Kept(real):
            def __init__(self, *args, **kw):
                super().__init__(*args, **kw)
                found.append(self)

        er._Applier = Kept
        try:
            code = er._run(self.tree, self.config, REPO, mode, lambda realm: way,
                           [adopt] if adopt else [], None)  # fmt: skip
        finally:
            er._Applier = real
        return found[0], code

    def rows(self) -> list[dict]:
        path = rs.audit_path(self.config)
        return [json.loads(line) for line in path.read_text().splitlines()]

    def secret(self, node: str, key: str) -> str:
        return common.parse_env_file(self.config / node / ".env")[key]


class FakeAccess:
    azp = "papaia-setup"

    def __init__(self, call) -> None:
        self.call = call

    def sign_in(self) -> None:
        pass


@pytest.fixture
def inst(tmp_path) -> Installation:
    return Installation(tmp_path, PROFILES)


@pytest.fixture
def flow(tmp_path) -> Installation:
    return Installation(tmp_path, PROFILES, flow=True)


def _state(realm: FakeRealm) -> dict:
    return copy.deepcopy(
        {k: getattr(realm, k) for k in ("roles", "scopes", "clients", "users", "groups", "realm",
                                        "policies", "profiles", "events_config",
                                        "default_default", "default_optional")}
    )  # fmt: skip


def _mappers(client: dict) -> dict[str, dict]:
    return {m["name"]: m for m in client["protocolMappers"]}


# ─────────────────────────────────────────────────────────────────────────
# the plan
# ─────────────────────────────────────────────────────────────────────────


def test_the_plan_writes_nothing_and_names_what_the_memory_needs(inst, capsys):
    before = _state(inst.realm)
    _, code = inst.run("plan")
    out = capsys.readouterr().out
    assert code == 1
    assert inst.realm.writes == [] and _state(inst.realm) == before
    assert not rs.audit_path(inst.config).exists()
    assert not (inst.config / backup_crypt.INSTALLATION_ID_FILE).exists()
    assert inst.secret("infra/me", "ME_OIDC_CLIENT_SECRET") == PLACEHOLDER
    assert "fail: client papaia-memory: created" in out
    assert f"fail: client-scope {MEMORY_SCOPE}: created" in out
    assert "fail: role memory-editor: created" in out
    assert "Nothing was changed" in out


def test_without_an_access_the_plan_is_everything_the_realm_needs(inst, capsys):
    code = er.main(inst.tree, inst.config, REPO, "plan")
    out = capsys.readouterr().out
    assert code == 1
    assert "Nothing is compared" in out and "realm external export" in out
    for name in inst.target().clients:
        assert f"fail: client {name}: created" in out
    assert "sign-out: https://me.example.org/auth/backchannel-logout" in out


def test_the_roles_and_clients_of_the_template_follow_the_template():
    """A role or client added to the realm template needs a decision here."""
    template = json.loads((REPO / er.TEMPLATE).read_text())
    left_out = {rs.ADMIN_ROLE, "user", "viewer", "finance", "agentgateway-admin"}
    assert {r for names in er.TEMPLATE_ROLES.values() for r in names} | left_out == {
        r["name"] for r in template["roles"]["realm"]
    }
    signing_in = {c["clientId"] for c in template["clients"] if "secret" in c}
    assert set(er.TEMPLATE_CLIENTS.values()) | {"localai", "agentgateway"} == signing_in
    for client in template["clients"]:
        if client["clientId"] in er.TEMPLATE_CLIENTS.values():
            assert er._template_secret(client) is not None


# ─────────────────────────────────────────────────────────────────────────
# apply
# ─────────────────────────────────────────────────────────────────────────


def test_apply_creates_what_the_memory_needs(inst):
    applier, code = inst.run()
    assert code == 0, (applier.conflicts, applier.waiting, applier.refused, applier.held)
    realm = inst.realm
    memory = realm.by_client_id("papaia-memory")
    assert memory["bearerOnly"] and not memory["standardFlowEnabled"]
    scope = {m["name"]: m for m in realm.scope_by_name(MEMORY_SCOPE)["protocolMappers"]}
    assert set(scope) == {"audience", "roles", "papaia-memory-groups"}
    assert scope["papaia-memory-groups"]["config"]["claim.name"] == memory_profile.GROUPS_CLAIM
    for client_id in ("papaia-me", "papaia-manager", "papaia-work"):
        client = realm.by_client_id(client_id)
        assert client["attributes"][rs.TOKEN_EXCHANGE] == "true"
        assert MEMORY_SCOPE in realm.scope_names(client_id, "optional")
    assert set(memory_profile.CHAT_MAPPERS) <= set(_mappers(realm.by_client_id("librechat")))
    assert "memory-editor" in realm.roles
    # The realm-management rights of the bundled realm's papaia-admin stay out.
    assert realm.roles[rs.ADMIN_ROLE]["_client_composites"] == set()
    assert "work-admin" in realm.roles[rs.ADMIN_ROLE]["_composites"]


def test_apply_touches_nothing_but_roles_scopes_and_clients(inst):
    before = _state(inst.realm)
    inst.run()
    after = _state(inst.realm)
    for part in ("realm", "policies", "profiles", "events_config", "default_default",
                 "default_optional", "groups", "users"):  # fmt: skip
        assert after[part] == before[part], part
    for part in ("roles", "scopes", "clients"):
        assert {k: after[part][k] for k in before[part]} == before[part], part
    assert not [m for m, _ in inst.realm.writes if m == "DELETE"]


def test_the_resource_servers_of_rag_inherit_nothing_from_the_realm(tmp_path):
    inst = Installation(tmp_path, f"{PROFILES},rag")
    applier, code = inst.run()
    assert code == 0, applier.conflicts
    for kind in ("default", "optional"):
        assert inst.realm.scope_names("mcp-qdrant", kind) == set()


def test_a_second_run_changes_nothing(flow):
    _, code = flow.run()
    assert code == 0
    rows, state = flow.rows(), _state(flow.realm)
    flow.realm.writes.clear()
    applier, code = flow.run()
    assert code == 0 and applier.changes == []
    assert flow.realm.writes == [] and _state(flow.realm) == state and flow.rows() == rows
    _, code = flow.run("plan")
    assert code == 0


def test_a_modules_clients_get_keys_addresses_scopes_and_roles(flow):
    flow.run()
    realm = flow.realm
    console = realm.by_client_id("flow-console")
    assert console["clientAuthenticatorType"] == "client-jwt"
    registered = json.loads(console["attributes"]["jwks.string"])["keys"]
    assert registered == json.loads((flow.keys / "keys/console.json").read_text())["keys"]
    assert "secret" not in console or console["secret"] == "generated-by-keycloak"
    [redirect] = console["redirectUris"]
    assert redirect.endswith("/auth/callback") and redirect.startswith("https://flow.")
    assert console["attributes"][rh.BACKCHANNEL_URL].endswith("/auth/backchannel-logout")
    assert {"flow:approval.decide", rs.exchange_scope("flow")} <= realm.scope_names(
        "flow-console", "optional"
    )
    assert rs.OFFLINE in realm.scope_names("flow-engine", "optional")
    assert {"flow-member", "flow-admin", "papaia-confirm"} <= console["_role_scope"]
    account = realm.by_client_id("svc-flow-notify")
    key = rs.keystore(flow.config).public_jwk("svc-flow-notify")
    assert json.loads(account["attributes"]["jwks.string"])["keys"] == [key]
    assert "prefs-read" in realm.service_account_user("svc-flow-notify")["_realm"]


def test_a_rotated_module_key_follows_its_file(flow):
    flow.run()
    _write(flow.keys, [ec_jwk()], "keys/console.json")
    applier, code = flow.run()
    assert code == 0
    assert [(c.name, c.operation) for c in applier.changes] == [
        ("flow-console", "rotate_client_key")
    ]
    registered = json.loads(flow.realm.by_client_id("flow-console")["attributes"]["jwks.string"])
    assert registered == json.loads((flow.keys / "keys/console.json").read_text())


def test_generated_secrets_go_to_the_services_env_and_a_set_one_is_used(inst, capsys):
    inst.run()
    out = capsys.readouterr().out
    for client_id, node, key in (
        ("papaia-me", "infra/me", "ME_OIDC_CLIENT_SECRET"),
        ("librechat", "ai/librechat", "OPENID_CLIENT_SECRET"),
        ("papaia-manager", "manager", "MANAGER_OIDC_CLIENT_SECRET"),
    ):
        value = inst.secret(node, key)
        assert value != PLACEHOLDER and len(value) >= 32
        assert inst.realm.by_client_id(client_id)["secret"] == value
        assert value not in out and value not in rs.audit_path(inst.config).read_text()
    assert inst.realm.by_client_id("oauth2-proxy")["secret"] == "set-by-the-operator"
    assert "papaia-ctl setup -y && papaia-ctl start" in out


def test_every_write_is_one_audit_row_of_the_access_and_the_host_account(flow):
    flow.run()
    rows = [r for r in flow.rows() if r["object_ref"]["type"] != "file"]
    assert len(rows) == len(flow.realm.writes)
    assert {r["azp"] for r in rows} == {"papaia-setup"}
    assert {r["writer"] for r in rows} == {er.WRITER}
    assert {r["result"] for r in rows} == {"allowed"}
    assert all(r["sub"].startswith("host:") for r in rows)
    assert all(r["operation"].startswith("external_realm.") for r in rows)
    assert len({r["correlation_id"] for r in rows}) == 1


def test_the_group_list_is_filled_with_the_technical_mark(inst, monkeypatch):
    gid = inst.realm.add_group("sales")
    real = inst.realm.call

    def call(method, path, body=None):
        found = real(method, path, body)
        if path.startswith("/groups?"):
            found = [dict(g, attributes={"papaia.technical": ["true"]}) for g in found]
        return found

    inst.run(call=call)
    [row] = catalog.current_groups(inst.config)
    assert (row["id"], row["path"], row["technical"]) == (gid, "/sales", True)


# ─────────────────────────────────────────────────────────────────────────
# objects of somebody else
# ─────────────────────────────────────────────────────────────────────────


def _foreign_client(realm: FakeRealm, client_id: str, **extra) -> dict:
    realm.call("POST", "/clients", {"clientId": client_id, "publicClient": False, **extra})
    return realm.by_client_id(client_id)


def test_foreign_objects_with_papaias_names_survive_untouched(flow, capsys):
    realm = flow.realm
    _foreign_client(realm, "flow", standardFlowEnabled=True, redirectUris=["https://erp/*"])
    _foreign_client(realm, "papaia-me", redirectUris=["https://old.example.org/cb"],
                    attributes={rs.TOKEN_EXCHANGE: "false", "theme": "company"})  # fmt: skip
    realm.call("POST", "/client-scopes", {"name": MEMORY_SCOPE, "protocol": "openid-connect",
                                          "attributes": {"note": "ours"}})  # fmt: skip
    realm.add_realm_role("flow-admin", {"uma_authorization"})
    realm.add_realm_role(rs.ADMIN_ROLE)
    before = _state(realm)
    applier, code = flow.run()
    assert code == 1
    after = _state(realm)
    for part in ("roles", "scopes", "clients"):
        assert {k: after[part][k] for k in before[part]} == before[part], part
    out = capsys.readouterr().out
    assert "conflict: client flow: standardFlowEnabled is on, planned off" in out
    assert "conflict: client papaia-me: standard token exchange is switched off" in out
    lacks = "redirectUris lacks https://me.example.org/auth/callback"
    assert f"conflict: client papaia-me: {lacks}" in out
    assert "client:papaia-me" in applier.held and f"scope:{MEMORY_SCOPE}" in applier.held
    assert {"role:flow-admin", f"role:{rs.ADMIN_ROLE}"} <= applier.held
    assert "--adopt=" in out
    # A scope of somebody else that is not as planned reaches no client of papaia.
    assert MEMORY_SCOPE not in realm.scope_names("papaia-work", "optional")
    assert any("papaia-work" in w and MEMORY_SCOPE in w for w in applier.waiting)


def _counting(realm: FakeRealm, role: str) -> list[str]:
    """Where a role counts for papaia: composites, token scopes and service accounts."""
    found = [f"in {n}" for n, r in realm.roles.items() if role in r["_composites"]]
    found += [f"client {c['clientId']}" for c in realm.clients.values() if role in c["_role_scope"]]
    found += [f"scope {s['name']}" for s in realm.scopes.values() if role in s["_role_scope"]]
    found += [u["username"] for u in realm.users.values() if role in u["_realm"]]
    return found


def test_a_role_of_somebody_else_counts_nowhere_until_it_is_named(flow, capsys):
    realm = flow.realm
    for name in ("work-admin", "prefs-read"):
        realm.add_realm_role(name)
    before = copy.deepcopy(realm.roles)
    applier, code = flow.run()
    out = capsys.readouterr().out
    assert code == 1
    assert "conflict: role work-admin: exists and was not made by this installation" in out
    assert "would get its rights in papaia" in out
    for name in ("work-admin", "prefs-read"):
        assert realm.roles[name] == before[name]
        assert _counting(realm, name) == []
    assert "held: role papaia-admin: work-admin added to the composite" in out
    assert "held: client papaia-work: role work-admin in token scope" in out
    assert "held: service-account svc-flow-notify: realm role prefs-read granted" in out
    # The tokens of these carry every role of a person, so the clients wait as well.
    made = {c["clientId"] for c in realm.clients.values()}
    assert "held: client librechat: created" in out
    assert not made & {"librechat", "litellm", "oauth2-proxy", "papaia-manager"}
    assert {"papaia-me", "papaia-work", "papaia-memory", "flow-console"} <= made
    assert flow.secret("ai/librechat", "OPENID_CLIENT_SECRET") == PLACEHOLDER
    assert applier.held == {"role:work-admin", "role:prefs-read"}

    adopted = "role:work-admin,role:prefs-read"
    applier, code = flow.run(adopt=adopted)
    assert code == 0, (applier.conflicts, applier.on_hold)
    assert realm.roles["work-admin"] == before["work-admin"]  # no mark, nothing added to it
    assert {"in papaia-admin", "client papaia-work"} <= set(_counting(realm, "work-admin"))
    assert "service-account-svc-flow-notify" in _counting(realm, "prefs-read")

    # Without the option again: reported, nothing added, nothing undone.
    state = _state(realm)
    realm.writes.clear()
    applier, code = flow.run()
    assert code == 1 and len(applier.conflicts) == 2 and applier.on_hold == []
    assert realm.writes == [] and _state(realm) == state
    assert flow.run(adopt=adopted)[1] == 0
    assert realm.writes == []


def test_a_composite_of_somebody_else_gets_no_member(flow):
    flow.realm.add_realm_role(rs.ADMIN_ROLE)
    applier, _ = flow.run()
    assert flow.realm.roles[rs.ADMIN_ROLE]["_composites"] == set()
    assert any("flow-admin added to the composite" in t for t in applier.on_hold)
    flow.run(adopt=f"role:{rs.ADMIN_ROLE}")
    assert "flow-admin" in flow.realm.roles[rs.ADMIN_ROLE]["_composites"]
    assert flow.realm.roles[rs.ADMIN_ROLE]["attributes"] == {}


def test_an_own_role_that_includes_one_of_somebody_else_is_held_too(flow):
    flow.run()
    realm = flow.realm
    realm.roles.pop("work-user")
    realm.add_realm_role("work-user")
    realm.roles["work-admin"].update(_composites={"work-user"}, composite=True)
    me = realm.by_client_id("papaia-work")
    me["_role_scope"] -= {"work-admin", "work-user"}
    flow.run()
    assert not me["_role_scope"] & {"work-admin", "work-user"}


def test_the_memory_where_clients_and_roles_were_made_by_hand(inst):
    """The clients and roles come from the checklist, so they are the operator's; a client
    made in the console has the full scope."""
    realm = inst.realm
    hand_made = ("papaia-me", "papaia-work", "papaia-manager", "librechat")
    for client_id in hand_made:
        _foreign_client(realm, client_id, fullScopeAllowed=True)
    roles = ("papaia-admin", "librechat-user", "librechat-admin", "manager-admin", "work-user",
             "work-admin", "prefs-read")  # fmt: skip
    for name in roles:
        realm.add_realm_role(name)
    state = _state(realm)
    clients = ",".join(f"client:{c}" for c in hand_made)

    # The clients alone: their tokens would carry the roles nobody has looked at yet.
    applier, code = inst.run(adopt=clients)
    assert code == 1
    after = _state(realm)
    for part in ("roles", "clients"):
        assert {k: after[part][k] for k in state[part]} == state[part], part
    assert "papaia-memory" in {c["clientId"] for c in realm.clients.values()}
    assert "memory-editor" in realm.roles and MEMORY_SCOPE in {
        s["name"] for s in realm.scopes.values()
    }
    assert applier.held == {f"role:{r}" for r in roles}

    names = ",".join(f"role:{r}" for r in roles)
    applier, _ = inst.run(adopt=f"{clients},{names}")
    assert applier.on_hold == [] and applier.refused == [] and applier.waiting == []
    for client_id in hand_made[:3]:
        assert MEMORY_SCOPE in realm.scope_names(client_id, "optional")
    assert set(memory_profile.CHAT_MAPPERS) <= set(_mappers(realm.by_client_id("librechat")))
    assert all(rs.MANAGED not in realm.roles[r]["attributes"] for r in roles)
    realm.writes.clear()
    inst.run()
    assert realm.writes == []


def test_a_client_somebody_changes_during_the_run_is_not_sent_back(inst):
    me = _foreign_client(inst.realm, "papaia-me", description="old")
    reads = 0

    def call(method, path, body=None):
        nonlocal reads
        if method == "GET" and path == "/clients?clientId=papaia-me":
            reads += 1
            if reads == 2:
                me["description"] = "new"
        return inst.realm.call(method, path, body)

    applier, code = inst.run(adopt="client:papaia-me", call=call)
    assert code == 1 and any("token exchange" in r for r in applier.refused)
    assert me["description"] == "new" and rs.TOKEN_EXCHANGE not in me["attributes"]
    inst.run(adopt="client:papaia-me")
    assert me["description"] == "new" and me["attributes"][rs.TOKEN_EXCHANGE] == "true"


def test_a_scope_that_adds_a_role_to_every_token_reaches_no_client(inst):
    """The mappers are as planned, the role mapping of the scope is not."""
    realm = inst.realm
    realm.call("POST", "/client-scopes", {
        "name": MEMORY_SCOPE, "protocol": "openid-connect",
        "protocolMappers": rs._exchange_mappers("papaia-memory"),
    })  # fmt: skip
    applier, code = inst.run()
    assert code == 0 and MEMORY_SCOPE in realm.scope_names("papaia-me", "optional")
    realm.add_realm_role("payroll-admin")
    realm.scope_by_name(MEMORY_SCOPE)["_role_scope"].add("payroll-admin")
    realm.by_client_id("papaia-me")["_optional"].clear()
    applier, code = inst.run()
    assert code == 1
    assert any("payroll-admin into every token" in c for c in applier.conflicts)
    assert MEMORY_SCOPE not in realm.scope_names("papaia-me", "optional")
    assert realm.scope_by_name(MEMORY_SCOPE)["_role_scope"] == {"payroll-admin"}


def test_adopt_adds_the_missing_parts_and_changes_nothing_that_is_set(inst):
    """The case of an operator who registered the clients by hand: the memory's parts were
    missing at papaia-me and librechat."""
    realm = inst.realm
    me = _foreign_client(
        realm, "papaia-me", redirectUris=["https://me.example.org/*"], description="by hand",
        attributes={rh.PKCE: "S256", "company.cost-center": "42"},
    )  # fmt: skip
    chat = _foreign_client(realm, "librechat", redirectUris=["https://chat.example.org/*"])
    before = copy.deepcopy(me), copy.deepcopy(chat)
    applier, code = inst.run(adopt="client:papaia-me,client:librechat")
    assert code == 1  # fullScopeAllowed and the password grant differ and stay reported
    assert not applier.held and applier.refused == [] and applier.waiting == []
    me, chat = realm.by_client_id("papaia-me"), realm.by_client_id("librechat")
    assert MEMORY_SCOPE in realm.scope_names("papaia-me", "optional")
    assert set(memory_profile.CHAT_MAPPERS) <= set(_mappers(chat))
    assert me["attributes"] == {**before[0]["attributes"], rs.TOKEN_EXCHANGE: "true"}
    for old, new in zip(before, (me, chat), strict=True):
        for key in old:
            if key in ("attributes", "protocolMappers", "_default", "_optional", "_role_scope"):
                continue
            assert new[key] == old[key], key
        assert set(old["_optional"]) <= set(new["_optional"])
        assert set(old["_default"]) <= set(new["_default"])
    # It stays the operator's: no mark, and a later run without the option holds back again.
    assert rs.MANAGED not in me["attributes"]
    changed = inst.run(adopt="client:papaia-me,client:librechat")[0].changes
    assert changed == []


def test_the_secret_of_a_client_made_by_hand_is_asked_for_and_never_overwritten(inst):
    _foreign_client(inst.realm, "papaia-me", secret="theirs")
    applier, _ = inst.run(adopt="client:papaia-me")
    assert inst.realm.by_client_id("papaia-me")["secret"] == "theirs"
    assert inst.secret("infra/me", "ME_OIDC_CLIENT_SECRET") == PLACEHOLDER
    assert any("copy the client's secret" in c for c in applier.conflicts)


def test_the_objects_of_another_papaia_installation_are_foreign(flow, tmp_path):
    """Two installations in one realm use the same names: neither takes the other's keys."""
    flow.run()
    state = _state(flow.realm)
    (tmp_path / "x").mkdir()
    other = Installation(tmp_path / "x", PROFILES, flow=True)
    other.realm = flow.realm
    applier, code = other.run()
    assert code == 1
    assert _state(flow.realm) == state
    assert any("flow-console: does not hold the public key" in c for c in applier.conflicts)


def test_a_setting_an_administrator_changed_is_reported_and_kept(flow):
    flow.run()
    client = flow.realm.by_client_id("flow-console")
    client["redirectUris"] = ["https://elsewhere.example.org/cb"]
    client["enabled"] = False
    flow.realm.writes.clear()
    applier, code = flow.run()
    assert code == 1 and flow.realm.writes == []
    assert client["redirectUris"] == ["https://elsewhere.example.org/cb"]
    assert any("enabled is off" in c for c in applier.conflicts)
    assert any("redirectUris lacks" in c for c in applier.conflicts)


def test_a_member_taken_out_of_papaia_admin_by_hand_stays_out(flow, capsys):
    flow.run()
    flow.realm.roles[rs.ADMIN_ROLE]["_composites"].discard("flow-admin")
    _, code = flow.run()
    assert code == 0
    assert "flow-admin" not in flow.realm.roles[rs.ADMIN_ROLE]["_composites"]
    assert "stays out" in capsys.readouterr().out


def test_a_right_that_is_no_longer_planned_is_named_and_kept(inst):
    inst.run()
    # The profile memory goes off: the realm sync would take the scope away.
    inst.root["COMPOSE_PROFILES"] = PROFILES.replace(",memory", "")
    (inst.config / ".env").write_text("".join(f"{k}={v}\n" for k, v in inst.root.items()))
    inst.realm.writes.clear()
    applier, code = inst.run()
    assert code == 1 and inst.realm.writes == []
    assert any(f"papaia-me: has the scope {MEMORY_SCOPE}" in c for c in applier.conflicts)
    assert MEMORY_SCOPE in inst.realm.scope_names("papaia-me", "optional")


# ─────────────────────────────────────────────────────────────────────────
# failures
# ─────────────────────────────────────────────────────────────────────────


def _http(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://login.example.org/x", code, "no", {}, io.BytesIO(b""))


def _write_count(tmp_path: Path) -> int:
    """How many writes a whole run against an empty realm makes."""
    (tmp_path / "count").mkdir()
    whole = Installation(tmp_path / "count", PROFILES, flow=True)
    whole.run()
    return len(whole.realm.writes)


def test_a_run_that_stops_anywhere_is_completed_by_the_next(tmp_path):
    total = _write_count(tmp_path)
    for stop in range(0, total, 7):
        folder = tmp_path / f"stop-{stop}"
        folder.mkdir()
        inst = Installation(folder, PROFILES, flow=True)
        done = 0

        def call(method, path, body=None, inst=inst, stop=stop):
            nonlocal done
            if method != "GET":
                if done == stop:
                    raise _http(500)
                done += 1
            return inst.realm.call(method, path, body)

        with pytest.raises(urllib.error.HTTPError):
            inst.run(call=call)
        assert inst.rows()[-1]["result"] == "error"
        applier, code = inst.run()
        assert code == 0, (stop, applier.conflicts, applier.waiting)
        assert inst.run("plan")[1] == 0, stop


def test_an_access_without_the_right_to_roles_does_the_rest_and_says_so(flow, capsys):
    """manage-clients without manage-realm: Keycloak refuses roles and role mappings."""

    def narrow(method, path, body=None):
        if method != "GET" and (path.startswith("/roles") or "scope-mappings" in path):
            raise _http(403)
        return flow.realm.call(method, path, body)

    applier, code = flow.run(call=narrow)
    assert code == 1
    assert MEMORY_SCOPE in flow.realm.scope_names("papaia-me", "optional")
    assert any("role memory-editor" in r for r in applier.refused)
    assert "the access has no right to it" in capsys.readouterr().out
    assert {r["error_code"] for r in flow.rows() if r["result"] == "error"} == {"http_403"}
    assert flow.run()[1] == 0


def test_an_access_that_may_not_read_groups_leaves_the_list(inst, capsys):
    def call(method, path, body=None):
        if path.startswith("/groups"):
            raise _http(403)
        return inst.realm.call(method, path, body)

    assert inst.run(call=call)[1] == 0
    assert "view-users" in capsys.readouterr().out


def test_a_missing_key_file_waits_for_the_module(flow):
    (flow.keys / "keys" / "engine.json").unlink()
    applier, code = flow.run()
    assert code == 1
    assert any("flow-engine" in w and "keys/engine.json" in w for w in applier.waiting)
    _write(flow.keys, [ec_jwk()], "keys/engine.json")
    applier, code = flow.run()
    assert code == 0 and [c.operation for c in applier.changes] == ["set_client_key"]


def test_the_applier_refuses_anything_that_is_no_addition(inst):
    applier = er._Applier(inst.realm.call, inst.target(), True, installation="x",
                          config_dir=inst.config)  # fmt: skip
    change = rs.Change("realm", "x", "y", "z")
    for method, path in (
        ("DELETE", "/clients/1"),
        ("PUT", ""),
        ("PUT", "/client-policies/policies"),
        ("PUT", "/default-default-client-scopes/1"),
    ):
        with pytest.raises(AssertionError):
            applier.do(change, method, path)
    assert inst.realm.writes == []


@pytest.mark.parametrize("name", ["papaia-me", "client:unknown", "client:*", "user:anna"])
def test_adopt_names_only_objects_of_the_plan(inst, name, capsys):
    assert er.main(inst.tree, inst.config, REPO, "plan", adopt=[name]) == 2
    assert "Nothing was changed" in capsys.readouterr().err


# ─────────────────────────────────────────────────────────────────────────
# mappers
# ─────────────────────────────────────────────────────────────────────────


def test_a_mapper_made_by_hand_that_does_the_same_counts():
    wanted = [memory_profile.groups_mapper(access=True)]
    have = copy.deepcopy(wanted[0])
    have.update(name="groups of the memory")
    have["config"]["lightweight.claim"] = "false"
    assert er.missing_mappers(wanted, [have]) == ([], [])


def test_a_mapper_that_writes_the_claim_differently_is_a_conflict():
    wanted = [memory_profile.groups_mapper(access=True)]
    have = copy.deepcopy(wanted[0])
    have.update(name="other")
    have["config"]["full.path"] = "false"
    missing, [conflict] = er.missing_mappers(wanted, [have])
    assert missing == [] and "mapper other" in conflict
    # One token more than planned is a difference as well.
    wide = copy.deepcopy(wanted[0])
    wide["config"]["id.token.claim"] = "true"
    assert er.missing_mappers(wanted, [wide])[1]


# ─────────────────────────────────────────────────────────────────────────
# files instead of an access
# ─────────────────────────────────────────────────────────────────────────


def test_the_export_holds_the_plan_and_no_secret(flow, tmp_path, capsys):
    out = tmp_path / "files"
    assert er.main(flow.tree, flow.config, REPO, "export", out=out) == 0
    doc = json.loads((out / "partial-import.json").read_text())
    later = json.loads((out / "clients-with-every-role.json").read_text())
    target = flow.target()
    assert doc["ifResourceExists"] == later["ifResourceExists"] == "SKIP"
    full = {c["clientId"] for c in later["clients"]}
    assert full == {"librechat", "litellm", "oauth2-proxy", "papaia-manager"}
    assert {c["clientId"] for c in doc["clients"]} == set(target.clients) - full
    assert {r["name"] for r in doc["roles"]["realm"]} == set(target.roles)
    scopes = [json.loads(p.read_text()) for p in (out / "client-scopes").iterdir()]
    assert {s["name"] for s in scopes} == set(target.scopes)
    text = "".join(p.read_text() for p in out.rglob("*") if p.is_file())
    assert not any("secret" in c for c in doc["clients"] + later["clients"])
    # A member may be a role of somebody else: the composites are a step by hand, after the
    # check that names every role.
    assert not any("composites" in r for r in doc["roles"]["realm"])
    assert "PRIVATE KEY" not in text and "set-by-the-operator" not in text
    steps = (out / "STEPS.txt").read_text()
    first, rest = steps.split("\n2. ", 1)
    assert all(f"     {name}\n" in first for name in target.roles)
    assert "leave the role out of" in first and "Associated roles" in rest
    for name in (MEMORY_SCOPE, "ME_OIDC_CLIENT_SECRET", "svc-flow-notify: prefs-read"):
        assert name in steps
    assert all(p.stat().st_mode & 0o077 == 0 for p in [out, *out.rglob("*")])
    assert er.main(flow.tree, flow.config, REPO, "export", out=out) == 2


def test_imported_objects_are_recognised_as_its_own(flow, tmp_path):
    out = tmp_path / "files"
    er.main(flow.tree, flow.config, REPO, "export", out=out)
    doc, realm = json.loads((out / "partial-import.json").read_text()), flow.realm
    for path in (out / "client-scopes").iterdir():
        realm.call("POST", "/client-scopes", json.loads(path.read_text()))
    for role in doc["roles"]["realm"]:
        realm.call("POST", "/roles", role)
    later = json.loads((out / "clients-with-every-role.json").read_text())
    for client in doc["clients"] + later["clients"]:
        realm.call("POST", "/clients", client)
    applier, _ = flow.run()
    assert not applier.held and applier.waiting == [] and applier.refused == []
    assert not [c for c in applier.changes if c.operation.startswith("create")]
    # Only the secrets are left: Keycloak made its own for the imported clients.
    assert all("copy the client's secret" in c for c in applier.conflicts), applier.conflicts


# ─────────────────────────────────────────────────────────────────────────
# the way in
# ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("issuer", ["https://login.example.org/oauth2", "", "https://x/realms/",
                                    "https://x/realms/a/b", "https://x/realms/a?b=c"])  # fmt: skip
def test_an_issuer_that_is_no_realm_is_left_alone(inst, issuer, capsys):
    inst.root["OIDC_ISSUER"] = issuer
    assert er.main(inst.tree, inst.config, REPO, "apply", client="x") == 2
    assert "Realm not managed" in capsys.readouterr().err


def test_the_bundled_keycloak_is_left_to_the_realm_sync(inst, capsys):
    inst.root["AUTH_PROVIDER"] = "internal_keycloak"
    assert er.main(inst.tree, inst.config, REPO, "plan") == 2
    assert "realm sync" in capsys.readouterr().err


def test_an_address_without_tls_is_refused():
    with pytest.raises(era.AccessError, match="https is required"):
        era.realm_of("http://login.example.org/realms/a")
    assert era.realm_of("https://x.example.org/auth/realms/a").base_url == (
        "https://x.example.org/auth"
    )
    with pytest.raises(era.AccessError, match="https is required"):
        era.Access(era.realm_of(ISSUER), None, client="a", secret="b",
                   admin_url="http://login.example.org")  # fmt: skip


def test_the_secret_comes_from_a_private_file_or_standard_input(tmp_path):
    path = tmp_path / "secret"
    path.write_text("s3cret with space \n")
    path.chmod(0o644)
    with pytest.raises(era.AccessError, match="0600"):
        era.read_secret(str(path), "x")
    path.chmod(0o600)
    assert era.read_secret(str(path), "x") == "s3cret with space "
    assert era.read_secret("-", "x", stdin=io.StringIO("abc\n")) == "abc"
    for bad in ("", "\n", "a\nb\n"):
        with pytest.raises(era.AccessError):
            era.read_secret("-", "x", stdin=io.StringIO(bad))


class _Answer(io.BytesIO):
    status = 200


def test_the_access_signs_in_at_the_realm_and_never_at_master(monkeypatch):
    seen = []

    def opened(req, ctx):
        seen.append(req)
        if req.full_url.endswith("/token"):
            return _Answer(b'{"access_token": "t"}')
        return _Answer(b"[]")

    monkeypatch.setattr(era, "_open", opened)
    way = era.Access(era.realm_of(ISSUER), None, client="papaia-setup", secret="s3cret",
                     admin_url="https://admin.example.org/")  # fmt: skip
    assert way.call("GET", "/roles") == []
    assert [r.full_url for r in seen] == [
        f"{ISSUER}/protocol/openid-connect/token",
        "https://admin.example.org/admin/realms/company/roles",
    ]
    assert "s3cret" not in seen[1].full_url and seen[1].get_header("Authorization") == "Bearer t"


def test_a_redirect_is_not_followed():
    handler = era._NoRedirect()
    assert handler.redirect_request(None, None, 302, "", {}, "https://evil.example.org") is None


# ─────────────────────────────────────────────────────────────────────────
# doctor and the checklist
# ─────────────────────────────────────────────────────────────────────────


def _provider(realm: FakeRealm):
    """Keycloak's authorization endpoint for `prompt=none` without a session: the client and
    its address first, then the scopes, then `login_required`."""

    def fetch(url: str) -> tuple[int, str]:
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        assert query["prompt"] == "none" and query["code_challenge_method"] == "S256"
        client = next(
            (c for c in realm.clients.values() if c["clientId"] == query["client_id"]), None
        )
        target = query["redirect_uri"]
        if client is None or not er._covers(client.get("redirectUris") or [], target):
            return 400, ""
        given = realm.scope_names(client["clientId"], "default") | realm.scope_names(
            client["clientId"], "optional"
        )
        asked = set(query["scope"].split()) - {"openid"}
        code = "login_required" if asked <= given else "invalid_scope"
        return 302, f"{target}?error={code}&state={query['state']}"

    return fetch


def _found(inst: Installation) -> era.Findings:
    return era.sign_in_findings(
        era.realm_of(ISSUER), er.sign_ins(inst.target()), _provider(inst.realm)
    )


def test_without_an_access_a_missing_scope_and_a_missing_client_are_told(flow):
    flow.run()
    found = _found(flow)
    assert found.asked >= 6 and not (found.clients or found.scopes or found.unclear)
    me = flow.realm.by_client_id("papaia-me")
    me["_optional"].remove(flow.realm.scope_by_name(MEMORY_SCOPE)["id"])
    flow.realm.clients.pop(flow.realm.by_client_id("flow-console")["id"])
    found = _found(flow)
    assert found.clients == ["flow-console"] and found.scopes == [("papaia-me", MEMORY_SCOPE)]


def _doctor(inst: Installation, answer) -> doctor.CheckResult:
    def probe(config_dir, repo_root):
        if isinstance(answer, Exception):
            raise answer
        return answer

    probes = doctor.Probes(external_realm=probe)
    ctx = doctor.Context(inst.config, REPO, run=lambda *a: pytest.fail("ran"), probes=probes,
                         now=datetime.now(UTC))  # fmt: skip
    return doctor.check_realm(ctx)


def test_doctor_reports_what_the_provider_refuses(inst):
    found = era.Findings(asked=4, scopes=[("papaia-me", MEMORY_SCOPE)])
    check = _doctor(inst, found)
    assert check.status == doctor.WARN
    assert MEMORY_SCOPE in check.summary and "realm external plan" in check.summary
    line = check.details["deviations"][0]
    assert re.fullmatch(rf"fail: client papaia-me: optional scope {MEMORY_SCOPE} added", line)


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (era.NotKeycloak("x"), doctor.SKIP),
        (era.AccessError("no answer"), doctor.WARN),
        (er.ExternalRealmError("bad"), doctor.WARN),
        (era.Findings(asked=1, unclear=["a: http_503"]), doctor.WARN),
        (era.Findings(asked=1), doctor.WARN),  # the group list was never filled
    ],
)
def test_doctor_says_what_it_cannot_tell(inst, answer, status):
    assert _doctor(inst, answer).status == status


def test_doctor_passes_with_a_filled_group_list(inst):
    inst.realm.add_group("sales")
    inst.run()
    check = _doctor(inst, era.Findings(asked=4))
    assert check.status == doctor.PASS and "cannot be told" in check.summary


@pytest.mark.parametrize(
    ("issuer", "named"), [(ISSUER, True), ("https://login.example.org/oauth2", False)]
)
def test_the_checklist_points_to_the_command_for_a_keycloak_realm(inst, issuer, named, capsys):
    inst.root["OIDC_ISSUER"] = issuer
    reporting.print_external_oidc_checklist(inst.config, inst.tree)
    out = capsys.readouterr().out
    assert ("papaia-ctl realm external plan" in out) is named
    assert ("--adopt=role:" in out) is named
    assert "1. Register these OIDC clients" in out


# ─────────────────────────────────────────────────────────────────────────
# the shell command
# ─────────────────────────────────────────────────────────────────────────


@needs_bash
def test_the_command_hands_its_options_to_py_cli(tmp_path):
    config = _seeded(tmp_path / "c")
    result = _call("cmd_realm_external", "apply", "--client=papaia-setup", "--secret-file=-",
                   "--adopt=client:papaia-me", f"--config-dir={config}")  # fmt: skip
    assert result.returncode == 0, result.stderr
    assert (
        "py_cli realm-external apply --client papaia-setup --secret-file - "
        "--adopt client:papaia-me" in result.stdout
    )


@needs_bash
@pytest.mark.parametrize(
    "args",
    [
        ("apply",),
        ("apply", "--client=a", "--user=b"),
        ("apply", "--client=a", "--secret=hunter2"),
        ("export",),
        ("export", "--out=x", "--client=a"),
        ("export", "--out=x", "--adopt=role:work-user"),
        ("plan", "--out=x"),
        ("sync",),
    ],
)
def test_the_command_refuses_a_wrong_call_and_never_repeats_a_value(tmp_path, args):
    result = _call("cmd_realm_external", *args, default=_seeded(tmp_path / "c"))
    assert result.returncode == 2
    assert "hunter2" not in result.stderr + result.stdout


def test_the_bundled_realms_secret_slots_are_used_for_core_profiles(inst):
    clients = inst.target().clients
    for client_id, node, key in kcs.CORE_PROFILE_SIGN_IN.values():
        assert clients[client_id].secret == (node, key)

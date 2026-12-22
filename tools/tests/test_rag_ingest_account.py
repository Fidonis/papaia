"""The RAG ingester's account at the connection registry, `svc-rag-ingest` (#879).

Kept by the realm sync while the profiles `rag` and `connect` are on and the naming register
lists the account: client credentials with a client secret from `ai/rag/.env`, exactly the
audience `papaia-connect`, no role and no group. Runs against the in-memory Admin API of
tests/realm_fake.py.
"""

from __future__ import annotations

import stat

from lib import common
from lib import rag_ingest_account as ria
from lib import realm_sync as rs
from tests.realm_fake import FakeRealm

ON = {"": {"COMPOSE_PROFILES": "keycloak,rag,connect"}}


def _config(tmp_path):
    config_dir = tmp_path / "config"
    (config_dir / "ai" / "rag").mkdir(parents=True)
    return config_dir


def _align(fake, config_dir, *, enabled=True, apply=True):
    return ria.align(fake.call, config_dir, enabled=enabled, apply=apply)


def _env(config_dir) -> dict:
    return common.parse_env_file(config_dir / "ai" / "rag" / ".env")


def test_the_account_is_a_client_secret_account_for_the_registry_alone(tmp_path):
    fake, config_dir = FakeRealm(), _config(tmp_path)
    assert _align(fake, config_dir)
    client = fake.by_client_id(ria.CLIENT_ID)
    assert client["serviceAccountsEnabled"] is True
    assert client["clientAuthenticatorType"] == "client-secret"
    for flag in ("standardFlowEnabled", "directAccessGrantsEnabled", "implicitFlowEnabled",
                 "publicClient", "fullScopeAllowed", "bearerOnly"):
        assert client[flag] is False, flag
    assert client["attributes"][rs.TOKEN_EXCHANGE] == "false"
    # No kind attribute: the sync's rules for declared private_key_jwt accounts stay off it.
    assert rs.KIND not in client["attributes"]
    value = _env(config_dir)[ria.SECRET_KEY]
    assert len(value) >= 32 and client["secret"] == value
    path = config_dir / "ai" / "rag" / ".env"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    mappers = fake.by_client_id(ria.CLIENT_ID)["protocolMappers"]
    assert [(m["protocolMapper"], m["config"]["included.client.audience"]) for m in mappers] == [
        ("oidc-audience-mapper", "papaia-connect")
    ]
    user = fake.service_account_user(ria.CLIENT_ID)
    assert set(user["_realm"]) <= {"default-roles-papaia"}
    assert not any(user["_clients"].values())
    assert _align(fake, config_dir, apply=False) == []


def test_the_secret_is_sticky_and_set_again_on_the_client(tmp_path):
    fake, config_dir = FakeRealm(), _config(tmp_path)
    _align(fake, config_dir)
    value = _env(config_dir)[ria.SECRET_KEY]
    client = fake.by_client_id(ria.CLIENT_ID)
    client["secret"] = "changed-by-hand"
    found = _align(fake, config_dir, apply=False)
    assert any("secret" in c.action for c in found)
    _align(fake, config_dir)
    assert fake.by_client_id(ria.CLIENT_ID)["secret"] == value
    assert _env(config_dir)[ria.SECRET_KEY] == value


def test_a_further_mapper_and_a_role_are_removed(tmp_path):
    fake, config_dir = FakeRealm(), _config(tmp_path)
    _align(fake, config_dir)
    client = fake.by_client_id(ria.CLIENT_ID)
    fake.call(
        "POST",
        f"/clients/{client['id']}/protocol-mappers/models",
        rs._audience_mapper("mcp-qdrant"),
    )
    fake.service_account_user(ria.CLIENT_ID)["_realm"] |= {"offline_access"}
    found = _align(fake, config_dir, apply=False)
    assert any("mapper" in c.action for c in found)
    assert any("offline_access" in c.action for c in found)
    _align(fake, config_dir)
    mappers = fake.by_client_id(ria.CLIENT_ID)["protocolMappers"]
    assert [m["config"]["included.client.audience"] for m in mappers] == ["papaia-connect"]
    assert _align(fake, config_dir, apply=False) == []


def test_without_a_profile_or_the_register_entry_the_client_goes(tmp_path):
    fake, config_dir = FakeRealm(), _config(tmp_path)
    _align(fake, config_dir)
    found = _align(fake, config_dir, enabled=False, apply=False)
    assert [c.operation for c in found] == ["rag_ingest_client"]
    _align(fake, config_dir, enabled=False)
    assert not [c for c in fake.clients.values() if c["clientId"] == ria.CLIENT_ID]
    # The value stays for the next time the account comes back.
    assert _env(config_dir)[ria.SECRET_KEY]
    assert _align(fake, config_dir, enabled=False, apply=False) == []


def test_the_switch_needs_both_profiles_and_the_register_entry():
    assert ria.enabled(ON, registered=True)
    assert not ria.enabled(ON, registered=False)
    assert not ria.enabled({"": {"COMPOSE_PROFILES": "rag"}}, registered=True)
    assert not ria.enabled({"": {"COMPOSE_PROFILES": "connect"}}, registered=True)
    # The core's snapshot of kit 0.4.1 does not list the account yet.
    assert not ria.enabled(ON)


def test_the_realm_sync_keeps_the_account_outside_the_declarations():
    assert ria.CLIENT_ID in rs.CORE_ACCOUNTS

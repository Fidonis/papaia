"""The manager's read access to the RAG search server (lib/rag_manager_access.py).

The manager's search test, gold-set runs, tuning wizard and knowledge-map drafts exchange the
signed-in person's token for `mcp-qdrant`. Without an exchange right Keycloak refused every
one of them; the realm sync now sets it itself while the profile rag is on: a platform
pairing `papaia-manager -> mcp-qdrant` (effect r) and the optional scope `aud-mcp-qdrant` of
the manager's template client.
"""

from __future__ import annotations

from pathlib import Path

from lib import audit_report_account, me_area, rag_manager_access
from lib import realm_sync as rs

REPO = Path(__file__).resolve().parents[2]
ROOT = {"OIDC_ISSUER": "https://auth.papaia.example/realms/papaia"}


def _tree(profiles: str) -> dict:
    return {"": {**ROOT, "COMPOSE_PROFILES": profiles}}


def _config(tmp_path: Path, profiles: str) -> Path:
    config_dir = tmp_path / "papaia-config"
    config_dir.mkdir(parents=True, exist_ok=True)
    values = {**ROOT, "COMPOSE_PROFILES": profiles}
    (config_dir / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    return config_dir


def _plan(config_dir: Path, tree: dict) -> rs.Plan:
    register = rs.load_register()
    return rs.build_plan(
        register,
        rs.load_modules(config_dir, REPO),
        [],
        core_audiences=audit_report_account.core_audiences(tree),
        profile_audiences=rs.core_profile_audiences(config_dir, REPO, register),
        platform_pairings=audit_report_account.platform_pairings(tree)
        + me_area.platform_pairings(tree)
        + rag_manager_access.platform_pairings(tree),
    )


def test_the_manager_reads_the_search_server_by_a_platform_pairing_while_rag_is_on():
    (pairing,) = rag_manager_access.platform_pairings(_tree("keycloak,rag"))
    assert (pairing.client, pairing.audience, pairing.effects) == (
        "papaia-manager", "mcp-qdrant", ("r",)
    )
    assert pairing.confirmed and pairing.requested_by == pairing.confirmed_by == rs.PLATFORM_PERSON
    assert rag_manager_access.platform_pairings(_tree("keycloak")) == []


def test_the_plan_gives_the_template_manager_the_scope_of_the_search_server(tmp_path):
    plan = _plan(_config(tmp_path, "keycloak,rag"), _tree("keycloak,rag"))
    assert "aud-mcp-qdrant" in plan.template_scopes["papaia-manager"]
    assert plan.exchange_scopes["aud-mcp-qdrant"] == "mcp-qdrant"
    assert "papaia-manager" not in plan.clients
    # Without the profile the audience is not served: no scope.
    plan = _plan(_config(tmp_path / "off", "keycloak"), _tree("keycloak"))
    assert "aud-mcp-qdrant" not in plan.template_scopes.get("papaia-manager", set())


def test_the_sync_assigns_the_scope_and_keeps_it(tmp_path):
    from tests.realm_fake import FakeRealm

    fake = FakeRealm()
    fake._add_client(
        {"clientId": "papaia-manager", "publicClient": False, "directAccessGrantsEnabled": False}
    )
    plan = _plan(_config(tmp_path, "keycloak,rag"), _tree("keycloak,rag"))
    rs.reconcile(fake.call, plan, apply=True)
    assert "aud-mcp-qdrant" in fake.scope_names("papaia-manager", "optional")
    assert rs.reconcile(fake.call, plan, apply=False) == []

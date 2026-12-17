from __future__ import annotations

from pathlib import Path

import yaml

from lib import common, envtree, secrets

REAL_REPO = Path(__file__).resolve().parents[2]


def test_generate_missing_secrets_is_sticky(repo_root):
    # JWT_SECRET has no cross-file alias, so it's a clean stickiness check.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree["ai/librechat"]["JWT_SECRET"] = "already-customized"

    secrets.generate_missing_secrets(tree, seed)

    assert tree["ai/librechat"]["JWT_SECRET"] == "already-customized"
    assert not common.is_placeholder(tree["infra/keycloak"]["KC_LIBRECHAT_CLIENT_SECRET"])


def test_generate_missing_secrets_alias_overwrites_drifted_value(repo_root):
    # A canonical secret's aliases are force-synced even if they'd drifted
    # to a different value -- this is what prevents the "stale copy
    # silently breaks OIDC" failure mode.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree[""]["OAUTH2_PROXY_CLIENT_SECRET"] = "stale-drifted-value"

    secrets.generate_missing_secrets(tree, seed)

    assert (
        tree[""]["OAUTH2_PROXY_CLIENT_SECRET"]
        == tree["infra/keycloak"]["KC_OAUTH2_PROXY_CLIENT_SECRET"]
    )
    assert tree[""]["OAUTH2_PROXY_CLIENT_SECRET"] != "stale-drifted-value"


def test_generate_missing_secrets_force_regenerates(repo_root):
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree[""]["OAUTH2_PROXY_CLIENT_SECRET"] = "already-customized"

    secrets.generate_missing_secrets(tree, seed, force=True)

    assert tree[""]["OAUTH2_PROXY_CLIENT_SECRET"] != "already-customized"


def test_generate_missing_secrets_fans_out_aliases(repo_root):
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    secrets.generate_missing_secrets(tree, seed)

    assert (
        tree["infra/keycloak"]["KC_LIBRECHAT_CLIENT_SECRET"]
        == tree["ai/librechat"]["OPENID_CLIENT_SECRET"]
    )
    assert (
        tree["infra/keycloak"]["KC_LITELLM_CLIENT_SECRET"]
        == tree["ai/litellm"]["GENERIC_CLIENT_SECRET"]
    )
    assert (
        tree["infra/keycloak"]["KC_OAUTH2_PROXY_CLIENT_SECRET"]
        == tree[""]["OAUTH2_PROXY_CLIENT_SECRET"]
    )
    # LITELLM_MASTER_KEY fans out to two different files that both happen to
    # be named LITELLM_API_KEY -- this is exactly the case that rules out a
    # single flat key->value dict for the whole tree.
    assert tree["ai/litellm"]["LITELLM_MASTER_KEY"] == tree["ai/librechat"]["LITELLM_API_KEY"]
    assert tree["ai/litellm"]["LITELLM_MASTER_KEY"] == tree["ai/jinaai"]["LITELLM_API_KEY"]
    assert tree["ai/jinaai"]["JINAAI_RERANKER_API_KEY"] == tree["ai/librechat"]["JINA_API_KEY"]


def test_generate_missing_secrets_skips_keycloak_dir_for_external_oidc(repo_root):
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree[""]["AUTH_PROVIDER"] = "external_oidc"

    secrets.generate_missing_secrets(tree, seed, auth_provider="external_oidc")

    # infra/keycloak's own GENERATE_* placeholders are left untouched --
    # nothing consumes them once the bundled Keycloak isn't started.
    assert (
        tree["infra/keycloak"]["KC_LIBRECHAT_CLIENT_SECRET"]
        == "GENERATE_KC_LIBRECHAT_CLIENT_SECRET"
    )
    assert tree["infra/keycloak"]["KC_LITELLM_CLIENT_SECRET"] == "GENERATE_KC_LITELLM_CLIENT_SECRET"
    assert (
        tree["infra/keycloak"]["KC_OAUTH2_PROXY_CLIENT_SECRET"]
        == "GENERATE_KC_OAUTH2_PROXY_CLIENT_SECRET"
    )
    # Other services' own secrets are still generated as normal.
    assert not common.is_placeholder(tree["ai/librechat"]["JWT_SECRET"])


def test_generate_missing_secrets_external_oidc_placeholder_for_kc_aliases(repo_root):
    # When the bundled Keycloak is skipped, every consumer variable whose
    # canonical is a KC_* secret must get the explicit placeholder rather than
    # a random generated value that silently breaks OIDC.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)

    secrets.generate_missing_secrets(tree, seed, auth_provider="external_oidc")

    placeholder = secrets._EXTERNAL_SECRET_PLACEHOLDER
    assert tree["ai/librechat"]["OPENID_CLIENT_SECRET"] == placeholder
    assert tree["ai/litellm"]["GENERIC_CLIENT_SECRET"] == placeholder
    assert tree[""]["OAUTH2_PROXY_CLIENT_SECRET"] == placeholder
    # Non-KC-aliased secrets (JWT_SECRET, LITELLM_MASTER_KEY, …) are still
    # generated normally.
    assert not common.is_placeholder(tree["ai/librechat"]["JWT_SECRET"])
    assert not common.is_placeholder(tree["ai/litellm"]["LITELLM_MASTER_KEY"])


def test_generate_missing_secrets_external_oidc_preserves_operator_set_value(repo_root):
    # An operator who has already replaced the placeholder with a real secret
    # must not have that value overwritten on a subsequent sticky re-run.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree["ai/librechat"]["OPENID_CLIENT_SECRET"] = "real-operator-supplied-secret"

    secrets.generate_missing_secrets(tree, seed, auth_provider="external_oidc")

    assert tree["ai/librechat"]["OPENID_CLIENT_SECRET"] == "real-operator-supplied-secret"


def test_generate_missing_secrets_external_oidc_force_resets_to_placeholder(repo_root):
    # --force on an external OIDC setup must reset KC-aliased consumer secrets
    # back to the placeholder (not to a random generated value, since the
    # operator must supply the real secret from their IdP).
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree["ai/librechat"]["OPENID_CLIENT_SECRET"] = "real-operator-supplied-secret"

    secrets.generate_missing_secrets(tree, seed, auth_provider="external_oidc", force=True)

    assert tree["ai/librechat"]["OPENID_CLIENT_SECRET"] == secrets._EXTERNAL_SECRET_PLACEHOLDER


def test_generate_missing_secrets_reads_auth_provider_from_tree_when_arg_omitted(repo_root):
    # Direct callers that don't pass auth_provider= explicitly still get
    # correct skip behavior purely from the tree's own on-disk AUTH_PROVIDER
    # value.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree[""]["AUTH_PROVIDER"] = "external_oidc"

    secrets.generate_missing_secrets(tree, seed)

    assert (
        tree["infra/keycloak"]["KC_LIBRECHAT_CLIENT_SECRET"]
        == "GENERATE_KC_LIBRECHAT_CLIENT_SECRET"
    )


def test_generate_missing_secrets_generates_keycloak_secrets_by_default(repo_root):
    # internal_keycloak (default / absent AUTH_PROVIDER) must remain
    # byte-for-byte unchanged from today.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    secrets.generate_missing_secrets(tree, seed)
    assert not common.is_placeholder(tree["infra/keycloak"]["KC_LIBRECHAT_CLIENT_SECRET"])


def test_generate_missing_secrets_fills_creds_iv(repo_root):
    # CREDS_IV carries no SECRET/KEY/... substring, so the old key-name
    # heuristic skipped it entirely; the GENERATE_ marker now selects it and
    # its exact-length generator fills 16 bytes (32 hex chars).
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    assert tree["ai/librechat"]["CREDS_IV"] == "GENERATE_CREDS_IV"  # sanity

    secrets.generate_missing_secrets(tree, seed)

    iv = tree["ai/librechat"]["CREDS_IV"]
    assert not common.is_placeholder(iv)
    assert len(bytes.fromhex(iv)) == 16


def test_generate_missing_secrets_fills_key_absent_from_the_bundle(repo_root):
    # An existing config bundle predates every secret a newer release adds, so
    # the key is missing from the tree entirely -- not present as a GENERATE_
    # placeholder. It must still be filled on the first setup run after the
    # upgrade, otherwise the service starts with an empty credential.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    del tree["ai/litellm"]["LITELLM_SALT_KEY"]

    secrets.generate_missing_secrets(tree, seed)

    assert not common.is_placeholder(tree["ai/litellm"]["LITELLM_SALT_KEY"])


def test_generate_missing_secrets_fills_directory_absent_from_the_bundle(repo_root):
    # Same case one level up: a whole service directory added by a newer
    # release has no .env in the bundle yet.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    del tree["ai/jinaai"]

    secrets.generate_missing_secrets(tree, seed)

    assert not common.is_placeholder(tree["ai/jinaai"]["JINAAI_RERANKER_API_KEY"])


def test_generate_missing_secrets_fills_kc_admin_password(repo_root):
    # Regression (Fidonis/papaia#175): the Keycloak master-realm bootstrap admin
    # password ships with the GENERATE_ marker, so a fresh setup never boots
    # Keycloak with a known default. It also must carry no inline-comment or
    # whitespace cruft the way the old `KC_ADMIN_PASSWORD=password  # ...` line did.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    assert tree["infra/keycloak"]["KC_ADMIN_PASSWORD"] == "GENERATE_KC_ADMIN_PASSWORD"  # sanity

    secrets.generate_missing_secrets(tree, seed)

    admin_pw = tree["infra/keycloak"]["KC_ADMIN_PASSWORD"]
    assert not common.is_placeholder(admin_pw)
    assert admin_pw not in ("password", "")
    assert admin_pw == admin_pw.strip()
    assert "#" not in admin_pw


def test_generate_missing_secrets_kc_admin_password_is_sticky(repo_root):
    # The bootstrap password only takes effect on Keycloak's first start, so a
    # value already in the .env (operator-chosen, or from an earlier run) must
    # survive a sticky re-run -- regenerating it would desync the .env from the
    # account Keycloak already created.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree["infra/keycloak"]["KC_ADMIN_PASSWORD"] = "operator-chosen-value"

    secrets.generate_missing_secrets(tree, seed)

    assert tree["infra/keycloak"]["KC_ADMIN_PASSWORD"] == "operator-chosen-value"


def test_generate_missing_secrets_ignores_keys_without_generate_marker(repo_root):
    # A secret-*named* key whose seed value lacks the GENERATE_ marker is never
    # generated -- not even when empty (which is_placeholder would otherwise
    # flag) -- so shipped literals / third-party keys are left as delivered.
    tree = envtree.load_seed_tree(repo_root)
    seed = envtree.load_seed_tree(repo_root)
    tree["ai/librechat"]["EXTERNAL_API_KEY"] = ""
    seed["ai/librechat"]["EXTERNAL_API_KEY"] = ""
    tree["ai/librechat"]["STATIC_TOKEN"] = "keep-me"
    seed["ai/librechat"]["STATIC_TOKEN"] = "keep-me"

    secrets.generate_missing_secrets(tree, seed, force=True)

    assert tree["ai/librechat"]["EXTERNAL_API_KEY"] == ""
    assert tree["ai/librechat"]["STATIC_TOKEN"] == "keep-me"


def test_generate_missing_secrets_shares_the_localai_key_with_litellm(repo_root):
    """LiteLLM sends LocalAI's key; the shipped seeds mark it on the LocalAI side only."""
    real = REAL_REPO / "src"
    assert "LOCALAI_API_KEY=GENERATE_LOCALAI_API_KEY\n" in (
        real / "ai/localai/.env.example"
    ).read_text(encoding="utf-8")
    assert "LOCALAI_API_KEY=\n" in (real / "ai/litellm/.env.example").read_text(encoding="utf-8")
    seed = {
        "ai/localai": {"LOCALAI_API_KEY": "GENERATE_LOCALAI_API_KEY"},
        "ai/litellm": {"LOCALAI_API_KEY": ""},
    }
    tree = {"ai/localai": dict(seed["ai/localai"]), "ai/litellm": dict(seed["ai/litellm"])}
    secrets.generate_missing_secrets(tree, seed)

    key = tree["ai/localai"]["LOCALAI_API_KEY"]
    assert key and not key.startswith("GENERATE_")
    assert tree["ai/litellm"]["LOCALAI_API_KEY"] == key

    # An existing installation: the key is sticky, and LiteLLM's copy follows it.
    tree["ai/litellm"]["LOCALAI_API_KEY"] = ""
    secrets.generate_missing_secrets(tree, seed)
    assert tree["ai/localai"]["LOCALAI_API_KEY"] == key
    assert tree["ai/litellm"]["LOCALAI_API_KEY"] == key


def test_sync_env_gives_an_existing_installation_the_localai_key_on_both_sides(tmp_path):
    for rel in ("ai/localai", "ai/litellm"):
        (tmp_path / rel).mkdir(parents=True)
        (tmp_path / rel / ".env").write_text("LOG_LEVEL=info\n", encoding="utf-8")

    added = envtree.sync_new_env_keys(tmp_path, REAL_REPO)

    assert "LOCALAI_API_KEY" in added["ai/localai"] and "LOCALAI_API_KEY" in added["ai/litellm"]
    localai = common.parse_env_file(tmp_path / "ai/localai/.env")["LOCALAI_API_KEY"]
    litellm = common.parse_env_file(tmp_path / "ai/litellm/.env")["LOCALAI_API_KEY"]
    assert localai and not common.is_placeholder(localai)
    assert litellm == localai


# -- the sign-in client of Mein Bereich (profile me) ----------------------------------------

ME_SECRET = ("infra/me", "ME_OIDC_CLIENT_SECRET")


def test_the_sign_in_secrets_are_the_core_profiles_sign_in_clients():
    from lib import keycloak_role_sync

    assert secrets._SIGN_IN_SECRETS == {
        (node, key) for _, node, key in keycloak_role_sync.CORE_PROFILE_SIGN_IN.values()
    }
    assert ME_SECRET in secrets._SIGN_IN_SECRETS


def test_an_external_provider_gives_the_me_client_secret_the_placeholder():
    # The operator creates papaia-me in the provider and copies its secret; a generated
    # value would silently break the sign-in like a KC_* alias would.
    tree = envtree.load_seed_tree(REAL_REPO)
    seed = envtree.load_seed_tree(REAL_REPO)

    secrets.generate_missing_secrets(tree, seed, auth_provider="external_oidc")

    me = tree["infra/me"]
    assert me["ME_OIDC_CLIENT_SECRET"] == secrets._EXTERNAL_SECRET_PLACEHOLDER
    # The secrets that never leave the installation are still generated.
    assert not common.is_placeholder(me["ME_SESSION_SECRET"])
    assert not common.is_placeholder(me["PREFS_DB_PASSWORD"])


def test_an_external_provider_keeps_the_me_client_secret_the_operator_pasted():
    tree = envtree.load_seed_tree(REAL_REPO)
    seed = envtree.load_seed_tree(REAL_REPO)
    tree["infra/me"]["ME_OIDC_CLIENT_SECRET"] = "from-the-provider"

    secrets.generate_missing_secrets(tree, seed, auth_provider="external_oidc")
    assert tree["infra/me"]["ME_OIDC_CLIENT_SECRET"] == "from-the-provider"

    secrets.generate_missing_secrets(tree, seed, auth_provider="external_oidc", force=True)
    assert tree["infra/me"]["ME_OIDC_CLIENT_SECRET"] == secrets._EXTERNAL_SECRET_PLACEHOLDER


def test_the_bundled_keycloak_generates_the_me_client_secret_again_after_the_placeholder():
    # Back from an external provider: papaia-ctl creates papaia-me itself again and needs
    # a real secret for it (keycloak_role_sync skips a client whose secret is unset).
    tree = envtree.load_seed_tree(REAL_REPO)
    seed = envtree.load_seed_tree(REAL_REPO)
    secrets.generate_missing_secrets(tree, seed, auth_provider="external_oidc")

    secrets.generate_missing_secrets(tree, seed, auth_provider="internal_keycloak")

    value = tree["infra/me"]["ME_OIDC_CLIENT_SECRET"]
    assert value != secrets._EXTERNAL_SECRET_PLACEHOLDER
    assert not common.is_placeholder(value) and len(value) >= 32


def test_the_rag_api_checks_tokens_with_the_signing_key_of_the_chat():
    # The chat reads JWT_SECRET from the whole .env of its directory; a fixed value in its
    # environment block would part the two. Live: test_chat_file_search_docker.py.
    path = REAL_REPO / "src" / "ai" / "librechat" / "docker-compose.yml"
    services = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]
    assert services["librechat-ragapi"]["environment"]["JWT_SECRET"] == "${JWT_SECRET}"
    assert services["librechat"]["env_file"] == ["./.env"]
    assert "JWT_SECRET" not in services["librechat"]["environment"]

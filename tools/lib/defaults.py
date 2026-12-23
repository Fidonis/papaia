"""Sticky/derived default computation behind `papaia-ctl defaults`.

Pure logic: reads the config-dir tree and returns the KEY=VALUE map the
bash dispatcher prefills its prompts from. Printing stays in cli.py.
"""

from __future__ import annotations

from pathlib import Path

from . import common, envtree, ingress, localai_native, resolve, smtp


def compute_defaults(config_dir: Path, repo_root: Path) -> dict[str, str]:
    # The same rule as setup: a root .env without a configuration to keep pre-fills nothing.
    tree, config_seeded = envtree.load_setup_tree(config_dir, repo_root)
    root = tree.get("", {})
    librechat = tree.get("ai/librechat", {})
    app_host = root.get("PAPAIA_HOST", "")
    keycloak_port = root.get("KEYCLOAK_EXT_PORT", "8110")
    # The rules of resolve_hostnames: the prompt pre-fills a stored AUTH_HOST only when
    # setup would keep it, else the derivation from the app host the operator enters.
    stored_app_host = app_host if config_seeded and not common.is_placeholder(app_host) else ""
    auth_host_sticky = resolve.sticky_auth_host(
        root.get("AUTH_HOST", "") if config_seeded else "",
        prior_provider=root.get("AUTH_PROVIDER", "internal_keycloak"),
        stored_app_host=stored_app_host,
        keycloak_ext_port=keycloak_port,
    )
    profiles = [p for p in root.get("COMPOSE_PROFILES", "").split(",") if p]
    localai_runtime = root.get("LOCALAI_RUNTIME", "").strip()
    # Only surface a sticky LibreChat URL once the config dir is actually seeded:
    # on a fresh checkout the tree falls back to the shipped .env.example, whose
    # DOMAIN_SERVER (host.docker.internal:8000) differs from the localhost-based
    # default bash should prefill -- gating avoids a wrong sticky prefill.
    librechat_sticky = librechat.get("DOMAIN_SERVER", "") if config_seeded else ""
    if common.is_placeholder(librechat_sticky):
        librechat_sticky = ""
    localai_sticky = root.get("LOCALAI_PUBLIC_URL", "") if config_seeded else ""
    if common.is_placeholder(localai_sticky):
        localai_sticky = ""
    localai_variant_sticky = root.get("LOCALAI_IMAGE_VARIANT", "") if config_seeded else ""
    if common.is_placeholder(localai_variant_sticky):
        localai_variant_sticky = ""
    litellm_sticky = root.get("LITELLM_PUBLIC_URL", "") if config_seeded else ""
    if common.is_placeholder(litellm_sticky):
        litellm_sticky = ""
    manager_sticky = root.get("MANAGER_PUBLIC_URL", "") if config_seeded else ""
    if common.is_placeholder(manager_sticky):
        manager_sticky = ""
    # The port address an earlier release derived is no choice either: setup derives
    # the address again (resolve.browser_host), so the prompt and `-y` do not keep it.
    if resolve.earlier_port_address(
        litellm_sticky,
        resolve.derive_litellm_url_default,
        root.get("LITELLM_EXT_PORT", "8200"),
        stored_app_host,
    ):
        litellm_sticky = ""
    if resolve.earlier_port_address(
        manager_sticky,
        resolve.derive_manager_url_default,
        root.get("MANAGER_EXT_PORT", "8120"),
        stored_app_host,
    ):
        manager_sticky = ""
    # An earlier edge derivation is no choice: setup derives it again with the current
    # edge port (resolve.edge_url_default), so the prompt does not pre-fill it.
    auth_host_derived = resolve.derive_auth_host_default(
        app_host or "http://host.docker.internal", keycloak_port
    )
    if resolve.is_edge_derivation(auth_host_sticky, "auth"):
        auth_host_sticky = ""
        auth_host_derived = ingress.local_scheme(
            root.get("COMPOSE_PROJECT_NAME", ""), root
        ).url("auth")
    if resolve.is_edge_derivation(librechat_sticky, "chat"):
        librechat_sticky = ""
    if resolve.is_edge_derivation(manager_sticky, "manager"):
        manager_sticky = ""
    qdrant_port = root.get("QDRANT_EXT_PORT", "6333")
    qdrant_sticky = (
        resolve.sticky_service_url(
            root.get("QDRANT_PUBLIC_URL", ""), resolve.derive_qdrant_url_default, qdrant_port
        )
        if config_seeded
        else ""
    )
    jinaai = tree.get("ai/jinaai", {})
    reranker_model_sticky = jinaai.get("RERANKER_MODEL", "") if config_seeded else ""
    if common.is_placeholder(reranker_model_sticky):
        reranker_model_sticky = ""
    # Only a configured relay offers sticky values: the shipped example holds a port and
    # a security mode, which are defaults and nothing the operator chose. Never the
    # password, only whether one is stored.
    relay = smtp.Settings.from_env(root, tree.get(smtp.MODULE_DIR, {}))
    relay_stored = config_seeded and relay.configured
    return {
        "APP_HOST_STICKY": app_host,
        "AUTH_HOST_STICKY": auth_host_sticky,
        "AUTH_HOST_DERIVED": auth_host_derived,
        "KEYCLOAK_EXT_PORT": keycloak_port,
        "LIBRECHAT_HOST_STICKY": librechat_sticky,
        "LIBRECHAT_EXT_PORT": root.get("LIBRECHAT_EXT_PORT", "8000"),
        "LOCALAI_HOST_STICKY": localai_sticky,
        "LOCALAI_EXT_PORT": root.get("LOCALAI_EXT_PORT", "8080"),
        "LOCALAI_VARIANT_STICKY": localai_variant_sticky,
        # A hand-set `native` counts before the first setup too: the host check needs it.
        "LOCALAI_RUNTIME_STICKY": (
            localai_runtime if config_seeded or localai_runtime == localai_native.NATIVE else ""
        ),
        "LITELLM_HOST_STICKY": litellm_sticky,
        "LITELLM_EXT_PORT": root.get("LITELLM_EXT_PORT", "8200"),
        "MANAGER_HOST_STICKY": manager_sticky,
        "MANAGER_EXT_PORT": root.get("MANAGER_EXT_PORT", "8120"),
        "QDRANT_HOST_STICKY": qdrant_sticky,
        "QDRANT_EXT_PORT": qdrant_port,
        "LOCAL_AI_STICKY": (
            ("true" if "localai" in profiles else "false") if config_seeded else ""
        ),
        "MANAGER_STICKY": (
            ("true" if "manager" in profiles else "false") if config_seeded else ""
        ),
        "RAG_STICKY": (("true" if "rag" in profiles else "false") if config_seeded else ""),
        "VOICE_STICKY": (("true" if "voice" in profiles else "false") if config_seeded else ""),
        "KNOWLEDGE_MAP_STICKY": (
            ("true" if "knowledge-map" in profiles else "false") if config_seeded else ""
        ),
        "MEMORY_STICKY": (("true" if "memory" in profiles else "false") if config_seeded else ""),
        "ME_STICKY": (("true" if "me" in profiles else "false") if config_seeded else ""),
        "CONNECT_STICKY": (
            ("true" if "connect" in profiles else "false") if config_seeded else ""
        ),
        # Only a value chosen while the profile was on counts as a choice: the
        # template seeds cpu on every install, and that seed must not keep the
        # variant prompt from defaulting to the detection recommendation.
        "VOICE_VARIANT_STICKY": (
            root.get("VOICE_TTS_IMAGE_VARIANT", "")
            if config_seeded and "voice" in profiles
            else ""
        ),
        "SMTP_STICKY": (
            ("true" if smtp.PROFILE in profiles else "false") if config_seeded else ""
        ),
        "SMTP_HOST_STICKY": relay.host if relay_stored else "",
        "SMTP_PORT_STICKY": str(relay.port or "") if relay_stored else "",
        "SMTP_SECURITY_STICKY": relay.security if relay_stored else "",
        "SMTP_USER_STICKY": relay.user if relay_stored else "",
        "SMTP_FROM_STICKY": relay.from_address if relay_stored else "",
        "SMTP_FROM_NAME_STICKY": relay.from_name if relay_stored else "",
        "SMTP_PASSWORD_STORED": (
            "true" if relay_stored and smtp.read_password(config_dir) else "false"
        ),
        "AUTH_PROVIDER_STICKY": root.get("AUTH_PROVIDER", ""),
        "REVERSE_PROXY_PROVIDER_STICKY": root.get("REVERSE_PROXY_PROVIDER", ""),
        "NPM_ADMIN_HOST_STICKY": root.get("NPM_ADMIN_HOST", "") if config_seeded else "",
        "NPM_ADMIN_HOST_DERIVED": resolve.derive_npm_admin_host_default(
            app_host or "http://host.docker.internal",
            root.get("NPM_ADMIN_EXT_PORT", "8100"),
        ),
        "EXTERNAL_REVERSE_PROXY_STICKY": (
            "false" if "nginx" in profiles else ("true" if profiles else "")
        ),
        "LIBRECHAT_STICKY": (
            ("true" if resolve.CHAT_PROFILE in profiles else "false") if config_seeded else ""
        ),
        "WEB_SEARCH_STICKY": (
            (
                "true"
                if "librechat-websearch" in profiles
                or any(p in resolve._WEB_SEARCH_LEGACY_PROFILES for p in profiles)
                else "false"
            )
            if config_seeded
            else ""
        ),
        "RERANKER_MODEL_STICKY": reranker_model_sticky,
        "BACKUP_DIR_STICKY": root.get("PAPAIA_BACKUP_DIR", "") if config_seeded else "",
        "COMPOSE_PROFILES_STICKY": ",".join(profiles),
        "PLATFORM_VERSION": envtree.resolve_platform_version(repo_root),
        "CONFIG_SEEDED": "true" if config_seeded else "false",
    }

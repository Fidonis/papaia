from __future__ import annotations

import json
from pathlib import Path

import pytest

from lib import addons, agentgateway, envtree, reporting, secrets

REAL_REPO = Path(__file__).resolve().parents[2]


def test_external_oidc_checklist_lists_clients_and_placeholders(repo_root, config_dir, capsys):
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["OIDC_ISSUER"] = "https://idp.customer.com/realms/foo"
    tree[""]["PAPAIA_HOST"] = "https://papaia.example.com"
    tree[""]["OAUTH2_PROXY_CLIENT_SECRET"] = "REPLACE_WITH_VALID_SECRET"

    reporting.print_external_oidc_checklist(config_dir, tree)

    out = capsys.readouterr().out
    # All three OIDC clients with their redirect URIs
    assert "https://idp.customer.com/realms/foo" in out
    assert "librechat" in out and "/oauth/openid/callback" in out
    assert "oauth2-proxy" in out and "https://papaia.example.com/oauth2/callback" in out
    # The placeholder section names the env file and the key
    assert "REPLACE_WITH_VALID_SECRET" in out
    assert "OAUTH2_PROXY_CLIENT_SECRET" in out


def test_external_oidc_checklist_omits_placeholder_section_when_none(repo_root, config_dir, capsys):
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["OIDC_ISSUER"] = "https://idp.customer.com/realms/foo"
    tree[""]["PAPAIA_HOST"] = "https://papaia.example.com"

    reporting.print_external_oidc_checklist(config_dir, tree)

    out = capsys.readouterr().out
    assert "Replace REPLACE_WITH_VALID_SECRET" not in out
    assert "Apply and start the stack" in out


def test_keycloak_checklist_lists_imports_mappers_and_secret_hints(tmp_path, capsys):
    addon_path = tmp_path / "addon"
    addon_path.mkdir()
    config_dir = tmp_path / "config"
    bundle_dir = config_dir / "addons" / "paperless"
    bundle_dir.mkdir(parents=True)
    (bundle_dir / ".env").write_text(
        "KC_PAPERLESS_CLIENT_SECRET=REPLACE_WITH_KC_PAPERLESS_CLIENT_SECRET\n"
        "PAPERLESS_DBPASS=already-set\n",
        encoding="utf-8",
    )
    manifest = {
        "integration": {
            "keycloak": {
                "clients": ["integration/keycloak/clients/paperless.json"],
                "client_mappers": {
                    "litellm": ["integration/keycloak/mappers/audience.json"]
                },
            }
        },
        "env_replace_secrets": {
            "KC_PAPERLESS_CLIENT_SECRET": {"hint": "Clients → paperless → Credentials"}
        },
    }

    reporting.print_keycloak_checklist("paperless", manifest, addon_path, config_dir)

    out = capsys.readouterr().out
    assert "Import these OIDC clients" in out
    assert "paperless.json" in out
    assert "litellm" in out and "audience.json" in out
    assert "KC_PAPERLESS_CLIENT_SECRET" in out
    assert "Clients → paperless → Credentials" in out
    # Keys that already hold a real value get no secret-entry step line
    assert "PAPERLESS_DBPASS" not in out


def test_keycloak_checklist_numbers_the_install_notes_after_its_own_steps(tmp_path, capsys):
    addon_path = tmp_path / "addon"
    manifest = {
        "integration": {"keycloak": {"clients": ["clients/wiki.json"]}},
        "install_notes": ["Set MW_SERVER in the add-on .env.", "Allow the callback."],
    }
    reporting.print_keycloak_checklist("wiki", manifest, addon_path, tmp_path)
    out = capsys.readouterr().out
    assert "2. Set MW_SERVER in the add-on .env." in out
    assert "3. Allow the callback." in out


def test_keycloak_checklist_prints_install_notes_on_their_own(tmp_path, capsys):
    manifest = {"install_notes": ["Set MW_SERVER."]}
    reporting.print_keycloak_checklist("wiki", manifest, tmp_path, tmp_path)
    assert "1. Set MW_SERVER." in capsys.readouterr().out


def test_keycloak_checklist_takes_a_single_install_note_as_one_step(tmp_path, capsys):
    manifest = {"install_notes": "Set MW_SERVER."}
    reporting.print_keycloak_checklist("wiki", manifest, tmp_path, tmp_path)
    out = capsys.readouterr().out
    assert "1. Set MW_SERVER." in out
    assert "2." not in out


def test_keycloak_checklist_indents_a_multi_line_install_note(tmp_path, capsys):
    manifest = {"install_notes": ["Set these in the add-on .env:\nMW_SERVER\nMW_SITENAME\n"]}
    reporting.print_keycloak_checklist("wiki", manifest, tmp_path, tmp_path)
    assert "1. Set these in the add-on .env:\n   MW_SERVER\n   MW_SITENAME\n" in (
        capsys.readouterr().out
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (["A.", "B."], ["A.", "B."]),
        ("A.", ["A."]),
        (["A.  \n", "", "   ", None, 7], ["A.", "7"]),
        ({"step": "A."}, []),
        (None, []),
        (3, []),
    ],
)
def test_install_notes_are_the_steps_of_a_list_or_one_string(value, expected):
    assert addons.install_notes({"install_notes": value}) == expected


def test_install_notes_of_a_manifest_without_the_key_are_none():
    assert addons.install_notes({}) == []


def test_keycloak_checklist_leaves_out_an_empty_install_note(tmp_path, capsys):
    manifest = {"install_notes": ["Set MW_SERVER.", " ", "Allow the callback."]}
    reporting.print_keycloak_checklist("wiki", manifest, tmp_path, tmp_path)
    out = capsys.readouterr().out
    assert "1. Set MW_SERVER." in out and "2. Allow the callback." in out
    assert "3." not in out


def test_keycloak_checklist_silent_when_nothing_to_do(tmp_path, capsys):
    reporting.print_keycloak_checklist("paperless", {}, tmp_path, tmp_path)
    assert capsys.readouterr().out == ""


def _litellm_lists(config_dir, *names: str) -> None:
    path = config_dir / "ai" / "litellm" / "config.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    entries = "".join(
        f"  - model_name: {n}\n    litellm_params:\n      model: openai/{n}\n" for n in names
    )
    path.write_text("model_list:\n" + entries if names else "model_list: []\n", encoding="utf-8")


def _rag_tree(embedding_model: str | None = None) -> dict:
    tree: dict = {"": {"COMPOSE_PROFILES": "librechat,rag,manager"}, "ai/librechat": {}}
    if embedding_model is not None:
        tree["ai/librechat"]["RAG_EMBEDDINGS_MODEL"] = embedding_model
    return tree


def test_the_rag_hint_asks_for_the_embedding_model_while_litellm_does_not_list_it(
    tmp_path, capsys
):
    _litellm_lists(tmp_path, "qwen2.5-1.5b-instruct")
    reporting.print_rag_next_steps(tmp_path, _rag_tree())

    out = capsys.readouterr().out
    assert "1. Add the embedding model 'nomic-embed-text' to LiteLLM" in out
    assert "3. Manage connections" in out


def test_the_rag_hint_leaves_the_embedding_step_out_once_it_is_registered(tmp_path, capsys):
    _litellm_lists(tmp_path, "nomic-embed-text")
    reporting.print_rag_next_steps(tmp_path, _rag_tree())

    out = capsys.readouterr().out
    assert "embedding model" not in out
    assert "1. Give the people who run ingestion" in out
    assert "2. Manage connections" in out


def test_the_rag_hint_names_the_role_of_the_start_page_widget(tmp_path, capsys):
    _litellm_lists(tmp_path, "nomic-embed-text")
    reporting.print_rag_next_steps(tmp_path, _rag_tree())
    assert "the realm role 'rag-user'" in capsys.readouterr().out


def test_the_rag_hint_follows_the_configured_embedding_model(tmp_path, capsys):
    _litellm_lists(tmp_path, "nomic-embed-text")
    reporting.print_rag_next_steps(tmp_path, _rag_tree("bge-m3"))
    assert "Add the embedding model 'bge-m3' to LiteLLM" in capsys.readouterr().out


def test_the_rag_hint_asks_when_there_is_no_rendered_litellm_configuration(tmp_path, capsys):
    reporting.print_rag_next_steps(tmp_path, _rag_tree())
    assert "Add the embedding model 'nomic-embed-text'" in capsys.readouterr().out


def test_the_rag_hint_names_a_route_litellm_has(tmp_path, capsys):
    path = tmp_path / "ai" / "litellm" / "config.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"model_list": [
        {"model_name": n, "model_info": {"mode": "embedding"}} for n in ("bge-m3", "e5")
    ]}), encoding="utf-8")
    reporting.print_rag_next_steps(tmp_path, _rag_tree())

    out = capsys.readouterr().out
    assert "Unless it is a model of its Admin UI, set RAG_EMBEDDINGS_MODEL=bge-m3 in" in out
    assert "agentgateway" not in out


def _agentgateway_serves(config_dir, **kinds: str) -> None:
    """The rendered configuration of agentgateway, name -> format, as `render` nests it."""
    path = config_dir / agentgateway.CONFIG_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"llm": {"models": [
        {"name": name.replace("_", "-"), "provider": {"custom": {"formats": [{"type": kind}]}}}
        for name, kind in kinds.items()
    ]}}), encoding="utf-8")


def _agentgateway_tree(embedding_model: str | None = None,
                       profiles: str = "librechat,rag,manager,agentgateway") -> dict:
    tree = _rag_tree(embedding_model)
    tree[""] = {"COMPOSE_PROFILES": profiles, "PAPAIA_MODEL_GATEWAY": "agentgateway"}
    return tree


@pytest.mark.parametrize(
    ("served", "value"),
    [
        ({"papaia_embed": "embeddings", "a_model": "embeddings"}, "papaia-embed"),
        ({"team_embed": "embeddings", "team_chat": "completions"}, "team-embed"),
    ],
)
def test_the_rag_hint_names_a_route_agentgateway_has(tmp_path, capsys, served, value):
    # What LiteLLM's file lists does not count: agentgateway can leave a route out.
    _litellm_lists(tmp_path, "nomic-embed-text")
    _agentgateway_serves(tmp_path, **served)
    reporting.print_rag_next_steps(tmp_path, _agentgateway_tree())

    out = capsys.readouterr().out
    assert "file search embeds with 'nomic-embed-text'" in out
    assert f"Set RAG_EMBEDDINGS_MODEL={value} in" in out
    assert str(tmp_path / "ai" / "librechat" / ".env") in out
    assert "have to be embedded again" in out
    assert "LiteLLM" not in out


def test_the_rag_hint_is_silent_once_agentgateway_has_the_route(tmp_path, capsys):
    _agentgateway_serves(tmp_path, papaia_embed="embeddings")
    reporting.print_rag_next_steps(tmp_path, _agentgateway_tree("papaia-embed"))
    assert "RAG_EMBEDDINGS_MODEL" not in capsys.readouterr().out


def test_a_route_of_the_name_that_does_not_embed_does_not_count(tmp_path, capsys):
    _agentgateway_serves(tmp_path, team_a="completions", papaia_embed="embeddings")
    reporting.print_rag_next_steps(tmp_path, _agentgateway_tree("team-a"))
    assert "Set RAG_EMBEDDINGS_MODEL=papaia-embed in" in capsys.readouterr().out


@pytest.mark.parametrize("rendered", [True, False])
def test_the_rag_hint_asks_for_an_embedding_model_agentgateway_can_serve(
    tmp_path, capsys, rendered
):
    if rendered:
        _agentgateway_serves(tmp_path, team_chat="completions")
    reporting.print_rag_next_steps(tmp_path, _agentgateway_tree())

    out = capsys.readouterr().out
    assert "1. Give agentgateway an embedding model" in out
    assert f"{tmp_path / 'overlay/ai/model-gateway/models.yaml'}\n" in out
    assert "PAPAIA_DEFAULT_EMBED_MODEL" in out
    assert "set RAG_EMBEDDINGS_MODEL=papaia-embed in" in out
    assert "LiteLLM" not in out


def test_the_rag_hint_says_nothing_of_the_file_search_without_the_chat(tmp_path, capsys):
    profiles = "rag,manager,agentgateway"
    reporting.print_rag_next_steps(tmp_path, _agentgateway_tree(profiles=profiles))
    out = capsys.readouterr().out
    assert "Give agentgateway an embedding model" in out
    assert "RAG_EMBEDDINGS_MODEL" not in out

    _agentgateway_serves(tmp_path, papaia_embed="embeddings")
    reporting.print_rag_next_steps(tmp_path, _agentgateway_tree(profiles=profiles))
    assert "embedding" not in capsys.readouterr().out


def test_keycloak_checklist_leaves_managed_clients_to_start(tmp_path, capsys):
    addon_path = tmp_path / "addon"
    addon_path.mkdir()
    config_dir = tmp_path / "config"
    (config_dir / "addons" / "wiki").mkdir(parents=True)
    (config_dir / "addons" / "wiki" / ".env").write_text("KC_WIKI_SECRET=s\n", encoding="utf-8")
    manifest = {
        "integration": {
            "keycloak": {
                "clients": ["kc/wiki.json", "kc/manual.json"],
                "client_secrets": {"kc/wiki.json": {"secret_env": "KC_WIKI_SECRET"}},
            }
        }
    }

    reporting.print_keycloak_checklist("wiki", manifest, addon_path, config_dir)

    out = capsys.readouterr().out
    created, manual = out.split("Import these OIDC clients")
    assert "created by 'papaia-ctl start'" in created and "wiki.json" in created
    assert "manual.json" in manual and "wiki.json" not in manual


def test_keycloak_checklist_does_not_ask_to_enter_a_managed_secret(tmp_path, capsys):
    # The placeholder of a manual import, as an add-on for an older core still ships it:
    # `addon start` generates the value, so only the unmanaged key is listed.
    addon_path = tmp_path / "addon"
    addon_path.mkdir()
    config_dir = tmp_path / "config"
    (config_dir / "addons" / "wiki").mkdir(parents=True)
    (config_dir / "addons" / "wiki" / ".env").write_text(
        "KC_WIKI_SECRET=REPLACE_WITH_WIKI_SECRET\nKC_OTHER_SECRET=REPLACE_WITH_OTHER\n",
        encoding="utf-8",
    )
    manifest = {
        "integration": {
            "keycloak": {
                "clients": ["kc/wiki.json", "kc/other.json"],
                "client_secrets": {"kc/wiki.json": {"secret_env": "KC_WIKI_SECRET"}},
            }
        }
    }

    reporting.print_keycloak_checklist("wiki", manifest, addon_path, config_dir)

    out = capsys.readouterr().out
    assert "their secrets are generated" in out
    _, steps = out.split("manual steps required")
    assert "KC_OTHER_SECRET" in steps
    assert "KC_WIKI_SECRET" not in steps


def test_keycloak_checklist_without_manual_steps_for_a_managed_placeholder(tmp_path, capsys):
    addon_path = tmp_path / "addon"
    addon_path.mkdir()
    config_dir = tmp_path / "config"
    (config_dir / "addons" / "wiki").mkdir(parents=True)
    (config_dir / "addons" / "wiki" / ".env").write_text(
        "KC_WIKI_SECRET=REPLACE_WITH_WIKI_SECRET\n", encoding="utf-8"
    )
    manifest = {
        "integration": {
            "keycloak": {
                "clients": ["kc/wiki.json"],
                "client_secrets": {"kc/wiki.json": {"secret_env": "KC_WIKI_SECRET"}},
            }
        }
    }

    reporting.print_keycloak_checklist("wiki", manifest, addon_path, config_dir)

    assert "manual steps required" not in capsys.readouterr().out


def test_external_oidc_checklist_names_the_oauth2_proxy_callback(repo_root, config_dir, capsys):
    # oauth2-proxy's --redirect-url comes from OAUTH2_PROXY_PUBLIC_URL; the provider must
    # know exactly that callback.
    tree = envtree.load_seed_tree(repo_root)
    tree[""]["OIDC_ISSUER"] = "https://idp.customer.com/realms/foo"
    tree[""]["PAPAIA_HOST"] = "https://papaia.example.com"
    tree[""]["OAUTH2_PROXY_PUBLIC_URL"] = "https://oauth2.papaia.example.com"

    reporting.print_external_oidc_checklist(config_dir, tree)

    out = capsys.readouterr().out
    assert "https://oauth2.papaia.example.com/oauth2/callback" in out
    assert "https://papaia.example.com/oauth2/callback" not in out


def _external_tree(profiles: str) -> dict:
    tree = envtree.load_seed_tree(REAL_REPO)
    root = tree[""]
    root["OIDC_ISSUER"] = "https://idp.customer.com/realms/foo"
    root["PAPAIA_HOST"] = "https://papaia.example.com"
    root["ME_PUBLIC_URL"] = "https://me.papaia.example.com"
    root["COMPOSE_PROFILES"] = profiles
    secrets.generate_missing_secrets(tree, envtree.load_seed_tree(REAL_REPO),
                                     auth_provider="external_oidc")  # fmt: skip
    return tree


def test_external_oidc_checklist_lists_the_me_client_while_the_profile_is_on(config_dir, capsys):
    reporting.print_external_oidc_checklist(
        config_dir, _external_tree("oauth2-proxy,librechat,litellm,egress,audit,me")
    )

    out = capsys.readouterr().out
    clients = out.split("Register these OIDC clients", 1)[1].split("\n\n", 2)[1]
    assert "papaia-me" in clients
    assert "https://me.papaia.example.com/auth/callback" in clients
    assert "Mein Bereich (profile me)" in out
    assert "PKCE" in out and "https://me.papaia.example.com," in out
    assert "'openid profile'" in out
    assert "'papaia-prefs'" in out and "'prefs-read'" in out
    # Its secret is one of the placeholders to replace.
    steps = out.split("Replace REPLACE_WITH_VALID_SECRET in:", 1)[1]
    assert "infra/me/.env" in steps and "ME_OIDC_CLIENT_SECRET" in steps


def test_external_oidc_checklist_lists_the_workplace_client_while_the_profile_is_on(
    config_dir, capsys
):
    tree = _external_tree("oauth2-proxy,librechat,litellm,egress,audit,me,work")
    tree[""]["WORK_PUBLIC_URL"] = "https://work.papaia.example.com"
    reporting.print_external_oidc_checklist(config_dir, tree)

    out = capsys.readouterr().out
    clients = out.split("Register these OIDC clients", 1)[1].split("\n\n", 2)[1]
    assert "https://work.papaia.example.com/auth/callback" in clients
    assert "Workplace (profile work)" in out
    assert "https://work.papaia.example.com;" in out
    assert "'work-user'" in out and "'work-admin'" in out and "'papaia-work-me'" in out
    steps = out.split("Replace REPLACE_WITH_VALID_SECRET in:", 1)[1]
    assert "infra/work/.env" in steps and "WORK_OIDC_CLIENT_SECRET" in steps


def test_external_oidc_checklist_lists_the_rag_roles_while_the_profile_is_on(config_dir, capsys):
    reporting.print_external_oidc_checklist(
        config_dir, _external_tree("oauth2-proxy,librechat,litellm,egress,audit,rag,work")
    )

    out = capsys.readouterr().out
    assert "RAG system (profile rag)" in out
    assert "'qdrant-ingest-operator'" in out and "'rag-user'" in out


def test_external_oidc_checklist_leaves_the_workplace_out_while_the_profile_is_off(
    config_dir, capsys
):
    reporting.print_external_oidc_checklist(
        config_dir, _external_tree("oauth2-proxy,librechat,litellm,egress,audit,me")
    )

    out = capsys.readouterr().out
    assert "papaia-work" not in out
    assert "WORK_OIDC_CLIENT_SECRET" not in out


def test_external_oidc_checklist_leaves_the_me_client_out_while_the_profile_is_off(
    config_dir, capsys
):
    reporting.print_external_oidc_checklist(
        config_dir, _external_tree("oauth2-proxy,librechat,litellm,egress,audit")
    )

    out = capsys.readouterr().out
    assert "papaia-me" not in out
    assert "Mein Bereich" not in out
    assert "ME_OIDC_CLIENT_SECRET" not in out
    # The other placeholders are still listed.
    assert "OPENID_CLIENT_SECRET" in out


def _chat_mapper_checklist(tmp_path, capsys, profiles: str | None) -> str:
    addon_path = tmp_path / "addon"
    addon_path.mkdir(parents=True)
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    if profiles is not None:
        (config_dir / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    manifest = {
        "integration": {
            "keycloak": {
                "client_mappers": {
                    "librechat": ["integration/keycloak/mappers/chat.json"],
                    "litellm": ["integration/keycloak/mappers/gateway.json"],
                }
            }
        }
    }
    reporting.print_keycloak_checklist("paperless", manifest, addon_path, config_dir)
    return capsys.readouterr().out


def test_keycloak_checklist_names_the_chat_mapper_for_later_while_the_chat_is_off(
    tmp_path, capsys
):
    # The chat is optional (addon_api 21): its mapper is no step before the add-on starts.
    out = _chat_mapper_checklist(tmp_path, capsys, "keycloak,litellm")
    steps, _, later = out.partition("LibreChat is off")
    assert "litellm" in steps and "gateway.json" in steps
    assert "chat.json" not in steps
    assert "chat.json" in later


def test_keycloak_checklist_asks_for_the_chat_mapper_while_the_chat_is_on(tmp_path, capsys):
    for profiles in ("keycloak,librechat,litellm", None):
        out = _chat_mapper_checklist(tmp_path / str(profiles), capsys, profiles)
        assert "LibreChat is off" not in out
        assert "librechat" in out and "chat.json" in out

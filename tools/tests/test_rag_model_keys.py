"""Module keys of the search server and the ingester of the profile rag (ADR 0031 amendment 2).

Both embed with the model each collection names, so their keys hold every embedding route of
the rendered gateway configuration, each declared `internal`. The master key an earlier
release copied into their settings, and any other value the gateway did not make, leaves the
`.env` before the key is made, and the services are started again.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import yaml
from test_model_gateway import FakeLiteLLM

from lib import common, model_gateway, model_routes

REAL_REPO = Path(__file__).resolve().parents[2]
MASTER = "sk-synthetic-master"
SEARCH, INGEST = "papaia-rag-search", "papaia-rag-ingest"


@pytest.fixture(autouse=True)
def _releases_without_the_class_header(monkeypatch):
    """Each test names the releases it is about; by default the last ones that name no class
    per request, whatever the checkout pins."""
    _pinned_search(monkeypatch, (0, 5, 3), ingest=(1, 1, 3))


def _config(config_dir: Path, *, profiles: str = "litellm,rag", models: list[dict]) -> None:
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    common.write_env_file(config_dir / "ai" / "litellm" / ".env", {"LITELLM_MASTER_KEY": MASTER})
    rendered = config_dir / model_routes.LITELLM_CONFIG
    rendered.parent.mkdir(parents=True, exist_ok=True)
    rendered.write_text(yaml.safe_dump({"model_list": models}), encoding="utf-8")


def _rag_env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(config_dir / "ai" / "rag" / ".env")


def _model(name: str, **info) -> dict:
    entry: dict = {"model_name": name, "litellm_params": {"model": f"hosted_vllm/{name}"}}
    if info:
        entry["model_info"] = info
    return entry


MODELS = [
    _model("papaia-chat"),
    _model("papaia-embed"),
    _model("nomic-embed-text", mode="embedding"),
    _model("hosted-embed", papaia_features=["embeddings"]),
    _model("qwen2.5-7b-instruct"),
]


def test_the_needs_are_the_embedding_routes_of_the_rendered_configuration(config_dir):
    _config(config_dir, models=MODELS)
    for module in (SEARCH, INGEST):
        aliases, classes = model_gateway.core_module_needs(REAL_REPO, module, config_dir)
        assert aliases == ["hosted-embed", "nomic-embed-text", "papaia-embed"]
        assert classes == dict.fromkeys(aliases, "internal")


def test_without_a_rendered_configuration_nothing_is_needed(config_dir):
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / ".env").write_text("COMPOSE_PROFILES=litellm,rag\n", encoding="utf-8")
    assert model_gateway.core_module_needs(REAL_REPO, SEARCH, config_dir) == ([], {})


def test_the_master_key_leaves_both_settings_and_module_keys_take_its_place(config_dir):
    _config(config_dir, models=MODELS)
    common.write_env_file(config_dir / "ai" / "rag" / ".env", {
        "QDRANT_MCP_EMBEDDING_API_KEY": MASTER,
        "QI_EMBEDDING_API_KEY": MASTER,
        "QDRANT_JWT_SECRET": "kept",
    })
    assert model_gateway.holds_master_key(config_dir, SEARCH)
    gateway = FakeLiteLLM()

    changed, failed = model_gateway.sync(config_dir, REAL_REPO, gateway)

    assert failed == []
    assert set(changed) == {SEARCH, INGEST}
    env = _rag_env(config_dir)
    assert env["QDRANT_JWT_SECRET"] == "kept"
    rows = {row["key_alias"]: row for row in gateway.keys.values()}
    for module, setting in ((SEARCH, "QDRANT_MCP_EMBEDDING_API_KEY"),
                            (INGEST, "QI_EMBEDDING_API_KEY")):
        assert env[setting] != MASTER
        row = rows[model_gateway.key_alias(module)]
        assert hashlib.sha256(env[setting].encode()).hexdigest() == row["token"]
        assert row["models"] == ["hosted-embed", "nomic-embed-text", "papaia-embed"]
        assert row["metadata"]["papaia_need_classes"] == dict.fromkeys(row["models"], "internal")
        assert row["allowed_routes"] == list(model_gateway.MODULE_ROUTES)
        assert not model_gateway.holds_master_key(config_dir, module)
    # The master key was never revoked in the modules' name.
    deleted = [body for method, path, body in gateway.calls if path == "/key/delete"]
    assert deleted == []
    # The services are started again with their keys.
    assert model_gateway.core_services(SEARCH) == ("qdrant-mcp",)
    assert model_gateway.core_services(INGEST) == ("qdrant-ingest",)


def test_a_generated_value_is_no_key_and_is_replaced(config_dir):
    _config(config_dir, models=MODELS)
    common.write_env_file(config_dir / "ai" / "rag" / ".env", {
        "QDRANT_MCP_EMBEDDING_API_KEY": "0f" * 32, "QI_EMBEDDING_API_KEY": "1e" * 32,
    })
    gateway = FakeLiteLLM()
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    env = _rag_env(config_dir)
    assert env["QDRANT_MCP_EMBEDDING_API_KEY"].startswith("sk-synthetic-")
    assert env["QI_EMBEDDING_API_KEY"].startswith("sk-synthetic-")


def test_a_valid_key_is_kept_on_the_next_start(config_dir):
    _config(config_dir, models=MODELS)
    gateway = FakeLiteLLM()
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    first = _rag_env(config_dir)

    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == ([], [])
    assert _rag_env(config_dir) == first


def test_without_an_embedding_route_the_master_key_still_leaves(config_dir):
    _config(config_dir, models=[_model("papaia-chat")])
    common.write_env_file(config_dir / "ai" / "rag" / ".env", {
        "QDRANT_MCP_EMBEDDING_API_KEY": MASTER, "QI_EMBEDDING_API_KEY": MASTER,
    })
    gateway = FakeLiteLLM()

    changed, _failed = model_gateway.sync(config_dir, REAL_REPO, gateway)

    assert set(changed) == {SEARCH, INGEST}
    env = _rag_env(config_dir)
    assert "QDRANT_MCP_EMBEDDING_API_KEY" not in env and "QI_EMBEDDING_API_KEY" not in env
    assert gateway.keys == {}


def test_a_new_embedding_route_replaces_the_keys(config_dir):
    _config(config_dir, models=[_model("papaia-embed")])
    gateway = FakeLiteLLM()
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    _config(config_dir, models=[_model("papaia-embed"), _model("e5", mode="embedding")])

    changed, _failed = model_gateway.sync(config_dir, REAL_REPO, gateway)

    assert set(changed) == {SEARCH, INGEST}
    assert {tuple(row["models"]) for row in gateway.keys.values()} == {("e5", "papaia-embed")}


def test_the_profile_off_makes_no_key(config_dir):
    _config(config_dir, profiles="litellm", models=MODELS)
    gateway = FakeLiteLLM()
    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == ([], [])
    assert gateway.keys == {}


RAG_KEYS = {"QDRANT_MCP_EMBEDDING_API_KEY", "QI_EMBEDDING_API_KEY"}
ISSUERS = pytest.mark.parametrize("gateway", ["litellm", "agentgateway"])


def _with_keys(config_dir: Path, gateway: str) -> FakeLiteLLM | None:
    """Both modules with their keys, made by LiteLLM or by papaia-ctl; what `sync` takes as
    `admin`."""
    _config(config_dir, profiles=f"{gateway},rag", models=MODELS)
    admin = FakeLiteLLM() if gateway == "litellm" else None
    changed, failed = model_gateway.sync(config_dir, REAL_REPO, admin)
    assert set(changed) == {SEARCH, INGEST} and failed == []
    assert set(_rag_env(config_dir)) >= RAG_KEYS
    return admin


@ISSUERS
def test_the_profile_off_takes_the_keys_and_starts_nothing_again(config_dir, gateway):
    admin = _with_keys(config_dir, gateway)
    ids = {model_gateway.key_id(_rag_env(config_dir)[name]) for name in RAG_KEYS}
    _config(config_dir, profiles=gateway, models=MODELS)

    assert model_gateway.sync(config_dir, REAL_REPO, admin) == ([], [])

    assert not RAG_KEYS & set(_rag_env(config_dir))
    if admin is not None:
        assert admin.keys == {}
    else:
        assert {p["key_id"] for p in model_gateway.pending_revocations(config_dir)} == ids


@ISSUERS
def test_a_module_that_runs_and_lost_its_routes_is_started_again(config_dir, gateway):
    admin = _with_keys(config_dir, gateway)
    _config(config_dir, profiles=f"{gateway},rag", models=[_model("papaia-chat")])

    changed, failed = model_gateway.sync(config_dir, REAL_REPO, admin)

    assert set(changed) == {SEARCH, INGEST} and failed == []
    assert not RAG_KEYS & set(_rag_env(config_dir))


def _pinned_search(monkeypatch, release: tuple[int, int, int],
                   ingest: tuple[int, int, int] | None = None) -> None:
    from lib import rag_images

    real = rag_images.pinned_version

    def pinned(root, service):
        if service == rag_images.SEARCH_SERVICE:
            return release
        if service == rag_images.INGEST_SERVICE and ingest is not None:
            return ingest
        return real(root, service)

    monkeypatch.setattr(rag_images, "pinned_version", pinned)


def test_the_pinned_search_server_keeps_every_need_internal(config_dir):
    # 0.5.3 sends no class header: a need above internal would refuse its embeddings on a
    # route at the default class.
    _config(config_dir, models=MODELS)
    _, classes = model_gateway.core_module_needs(REAL_REPO, SEARCH, config_dir)
    assert set(classes.values()) == {"internal"}


def test_from_0_7_0_the_personal_model_is_judged_personal(config_dir, monkeypatch):
    _pinned_search(monkeypatch, (0, 7, 0), ingest=(1, 1, 3))
    _config(config_dir, models=MODELS)
    _, judged, _ = model_gateway.core_module_judged(config_dir, REAL_REPO, SEARCH)
    assert judged["papaia-embed"] == "personal"
    assert judged["nomic-embed-text"] == judged["hosted-embed"] == "internal"
    _, ingest = model_gateway.core_module_needs(REAL_REPO, INGEST, config_dir)
    assert set(ingest.values()) == {"internal"}


def test_a_release_that_names_the_class_declares_the_top_of_the_scale(config_dir, monkeypatch):
    # Search server 0.7.0 and ingester 1.4.0 name the class of the collection on every
    # embedding. A key that declared `internal` refused every request for a collection above
    # it, on any route; the class of the route alone decides now.
    _pinned_search(monkeypatch, (0, 7, 0), ingest=(1, 2, 0))
    _config(config_dir, models=MODELS)
    top = model_routes.scale()[-1]
    for module in (SEARCH, INGEST):
        _, declared = model_gateway.core_module_needs(REAL_REPO, module, config_dir)
        assert set(declared.values()) == {top}
    _, judged, _ = model_gateway.core_module_judged(config_dir, REAL_REPO, INGEST)
    assert set(judged.values()) == {"internal"}


def test_the_key_of_a_release_that_names_the_class_is_replaced(config_dir, monkeypatch):
    _config(config_dir, models=MODELS)
    gateway = FakeLiteLLM()
    model_gateway.sync(config_dir, REAL_REPO, gateway)
    _pinned_search(monkeypatch, (0, 7, 0), ingest=(1, 2, 0))

    changed, failed = model_gateway.sync(config_dir, REAL_REPO, gateway)

    assert sorted(changed) == [INGEST, SEARCH] and failed == []
    top = model_routes.scale()[-1]
    for row in gateway.keys.values():
        assert set(row["metadata"][model_gateway.NEED_CLASSES_KEY].values()) == {top}


def test_the_compose_file_names_the_personal_model_and_the_internal_keys():
    from lib import rag_images

    doc = yaml.safe_load((REAL_REPO / rag_images.COMPOSE).read_text(encoding="utf-8"))
    search = doc["services"]["qdrant-mcp"]["environment"]
    ingest = doc["services"]["qdrant-ingest"]["environment"]
    assert search["PERSONAL_EMBEDDING_MODEL"] == rag_images.PERSONAL_EMBEDDING_MODEL
    assert search["OIDC_JWKS_URL"] == ingest["QI_OIDC_JWKS_URL"] == "${OIDC_JWKS_URL:-}"
    assert rag_images.pinned_version(REAL_REPO, "qdrant-mcp") is not None
    assert rag_images.pinned_version(REAL_REPO, "no-such-service") is None


def test_an_external_provider_clears_the_internal_key_address(config_dir):
    from lib import gen_override

    config_dir.mkdir(parents=True, exist_ok=True)
    gen_override.generate_ssl_cert_override(config_dir, "external_oidc")
    path = config_dir / "overrides" / "docker-compose.ssl-cert.override.yml"
    services = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]
    assert services["qdrant-mcp"]["environment"] == {"SSL_CERT_FILE": "", "OIDC_JWKS_URL": ""}
    assert services["qdrant-ingest"]["environment"] == {
        "SSL_CERT_FILE": "", "QI_OIDC_JWKS_URL": "",
    }

"""Consistency of the rag module, read from the real checkout.

The module's names cross five files that nothing else ties together: the compose
file, its .env.example, the realm template, the LibreChat fragment and the
secret alias map. A rename in one of them breaks sign-in or the MCP wiring only
at runtime, so the contract is pinned here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from lib import (
    common,
    compat,
    doctor,
    envtree,
    keycloak_role_sync,
    model_gateway,
    rag_network,
    render_core,
    resolve,
    secrets,
)

REPO = Path(__file__).resolve().parents[2]
RAG_DIR = REPO / "src" / "ai" / "rag"
RAG_SERVICES = {
    "qdrant", "qdrant-mcp", "qdrant-ingest", "qdrant-ingest-tika", "qdrant-ingest-init",
    "qdrant-ingest-docling", "qdrant-mcp-tls", "qdrant-ingest-tls",
}
# The optional layout extractor runs with its own profile beside rag; the Tika server is
# the extraction service of the platform and runs for the workplace too (ADR 0050).
OWN_PROFILE = {"qdrant-ingest-docling": ["rag-docling"], "qdrant-ingest-tika": ["rag", "work"]}
OWN_MODULE = {"qdrant-ingest-tika": "papaia-extract"}

# Variables docker compose takes from the root .env or the environment of the
# process, not from the module's own .env.
PLATFORM_VARS = {"HOST_IP", "PAPAIA_CONFIG_DIR", "UID", "GID", "OIDC_ISSUER"}


def _compose() -> dict:
    return yaml.safe_load((RAG_DIR / "docker-compose.yml").read_text(encoding="utf-8"))


def _realm() -> dict:
    template = (REPO / "src/infra/keycloak/realm-import/papaia-realm.json.template").read_text(
        encoding="utf-8"
    )
    return json.loads(re.sub(r"\$\{env\.([^}]+)\}", r"secret-of-\1", template))


def _documented_keys(example: Path) -> set[str]:
    """Keys of an .env.example, set or only documented in a `# KEY=value` line."""
    keys = set(common.parse_env_file(example))
    for line in example.read_text(encoding="utf-8").splitlines():
        match = re.match(r"#\s*([A-Z][A-Z0-9_]*)=", line)
        if match:
            keys.add(match.group(1))
    return keys


def test_the_root_compose_includes_the_module_under_the_rag_profile():
    services = compat.resolve_core_services(REPO)
    assert {name for name in services if name in RAG_SERVICES} == RAG_SERVICES
    assert all(services[name] == OWN_PROFILE.get(name, ["rag"]) for name in RAG_SERVICES)


# The networks of each service (Fidonis/papaia#861): the text extractors parse foreign
# documents and sit on the internal extraction network alone, with the ingester and the
# search server (the text of a person's own documents, ADR 0048 decision 13) as their only
# peers. The other services have no route out either (ADR 0048 decision 19): they sit on the
# internal papaia-rag-net, which the generated override joins to their callers. The Tika
# server sits on the workplace's extraction network and joins the one of this module by the
# same override (ADR 0050).
NETWORKS = {
    "qdrant": ["papaia-rag-net"],
    "qdrant-mcp": ["papaia-rag-net", "papaia-audit-ingest-net", "papaia-rag-extract-net"],
    "qdrant-mcp-tls": ["papaia-rag-net"],
    "qdrant-ingest-tls": ["papaia-rag-net"],
    "qdrant-ingest": ["papaia-rag-net", "papaia-rag-extract-net"],
    "qdrant-ingest-tika": ["papaia-extract-net"],
    "qdrant-ingest-docling": ["papaia-rag-extract-net"],
}


def test_every_service_is_labelled_for_the_module_and_joins_its_networks():
    for name, service in _compose()["services"].items():
        assert service["labels"]["de.fidonis.module"] == OWN_MODULE.get(name, "papaia-rag"), name
        assert service["labels"]["de.fidonis.role"], name
        if service.get("network_mode") == "none":
            assert name == "qdrant-ingest-init", name  # the one-shot job needs no network
        else:
            assert service["networks"] == NETWORKS[name], name
        assert service["profiles"] == OWN_PROFILE.get(name, ["rag"]), name


def _override_services(tmp_path: Path) -> dict:
    config = tmp_path / "cfg"
    config.mkdir()
    (config / ".env").write_text("COMPOSE_PROFILES=rag,work\n", encoding="utf-8")
    return rag_network.override(config, connect=False)["services"]


def test_the_extraction_network_is_internal_and_holds_only_its_callers_and_extractors(tmp_path):
    compose = _compose()
    assert compose["networks"]["papaia-rag-extract-net"] == {
        "driver": "bridge", "internal": True,
    }
    added = _override_services(tmp_path)
    members = {
        name for name, service in compose["services"].items()
        if "papaia-rag-extract-net" in (service.get("networks") or [])
        or "papaia-rag-extract-net" in added.get(name, {}).get("networks", {})
    }
    callers = {"qdrant-ingest", "qdrant-mcp"}
    assert members == callers | {"qdrant-ingest-tika", "qdrant-ingest-docling"}
    for name in members - callers:
        extractor = compose["services"][name]
        assert extractor["cap_drop"] == ["ALL"], name
        assert extractor["security_opt"] == ["no-new-privileges:true"], name
        assert set(doctor.RAG_EXTRACTORS) == members - callers


def test_the_search_server_extracts_personal_documents_through_tika_with_a_size_limit():
    # Fidonis/papaia-me#101: the search server takes a file for a person's own document and
    # has Tika extract it on the internal network; nothing else of the server changes.
    server = _compose()["services"]["qdrant-mcp"]
    env = server["environment"]
    tika = _compose()["services"]["qdrant-ingest-tika"]
    assert env["RBAC_EXTRACT_URL"] == "http://qdrant-ingest-tika:9998"
    assert env["RBAC_EXTRACT_URL"] == _compose()["services"]["qdrant-ingest"]["environment"][
        "QI_TIKA_URL"
    ]
    assert int(env["RBAC_EXTRACT_MAX_BYTES"]) == 20 * 1024 * 1024
    assert tika["networks"] == ["papaia-extract-net"]
    assert "ports" not in server


def test_docling_opens_no_connection_of_its_own_and_writes_only_to_memory():
    docling = _compose()["services"]["qdrant-ingest-docling"]
    env = docling["environment"]
    for setting in ("DOCLING_SERVE_ENABLE_CALLBACKS", "DOCLING_SERVE_ENABLE_REMOTE_SERVICES",
                    "DOCLING_SERVE_ALLOW_EXTERNAL_PLUGINS", "DOCLING_SERVE_ENABLE_UI"):
        assert env[setting] == "false", setting
    assert env["DOCLING_SERVE_SINGLE_USE_RESULTS"] == "true"
    assert env["DOCLING_SERVE_SCRATCH_PATH"] == "/scratch"
    assert env["UVICORN_WORKERS"] == env["DOCLING_SERVE_ENG_LOC_NUM_WORKERS"] == "1"
    assert docling["read_only"] is True
    assert {entry.split(":", 1)[0] for entry in docling["tmpfs"]} == {"/scratch", "/tmp"}
    assert "ports" not in docling and "volumes" not in docling
    assert "qdrant-ingest-docling" in compat.NEVER_ATTACHABLE


def _setup_tree(profiles: str) -> dict:
    return {"": {"COMPOSE_PROFILES": profiles}, "ai/rag": {}}


def test_setup_switches_docling_on_with_the_address_of_the_ingester(tmp_path):
    args = resolve.SetupArgs(config_dir=tmp_path, enable_rag_docling=True)
    tree = resolve.resolve_rag_docling(_setup_tree("litellm,rag"), args)
    assert tree[""]["COMPOSE_PROFILES"] == "litellm,rag,rag-docling"
    assert tree["ai/rag"]["QI_DOCLING_URL"] == "http://qdrant-ingest-docling:5001"

    args = resolve.SetupArgs(config_dir=tmp_path, enable_rag_docling=False)
    tree = resolve.resolve_rag_docling(tree, args)
    assert tree[""]["COMPOSE_PROFILES"] == "litellm,rag"
    assert "QI_DOCLING_URL" not in tree["ai/rag"]


def test_docling_needs_rag_and_goes_with_it(tmp_path):
    args = resolve.SetupArgs(config_dir=tmp_path, enable_rag_docling=True)
    with pytest.raises(resolve.SetupError, match="--rag"):
        resolve.resolve_rag_docling(_setup_tree("litellm"), args)
    sticky = resolve.SetupArgs(config_dir=tmp_path)
    tree = _setup_tree("litellm,rag-docling")
    tree["ai/rag"]["QI_DOCLING_URL"] = "http://qdrant-ingest-docling:5001"
    tree = resolve.resolve_rag_docling(tree, sticky)
    assert tree[""]["COMPOSE_PROFILES"] == "litellm"
    assert "QI_DOCLING_URL" not in tree["ai/rag"]
    kept = resolve.resolve_rag_docling(_setup_tree("rag,rag-docling"), sticky)
    assert kept[""]["COMPOSE_PROFILES"] == "rag,rag-docling"


def test_every_interpolated_variable_is_documented():
    # Comments are skipped: the file's own header explains the `${VAR}` syntax.
    code = "\n".join(
        re.sub(r"\s#.*$", "", line)
        for line in (RAG_DIR / "docker-compose.yml").read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    used = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)", code))
    assert used, "the module interpolates at least its ports and secrets"
    documented = _documented_keys(RAG_DIR / ".env.example") | _documented_keys(
        REPO / "src" / ".env.example"
    )
    assert used - documented == set()
    # The platform variables must exist in the root .env.example, not just by name.
    root = _documented_keys(REPO / "src" / ".env.example")
    assert PLATFORM_VARS & used <= root


def test_ingest_environment_does_not_repeat_a_key_of_its_env_file():
    """environment: wins over env_file: and resolves through compose
    interpolation, which would blank a value set only in ai/rag/.env."""
    environment = set(_compose()["services"]["qdrant-ingest"]["environment"])
    active = set(common.parse_env_file(RAG_DIR / ".env.example"))
    assert environment & active == set()


def test_the_other_services_do_not_receive_the_whole_env_file():
    services = _compose()["services"]
    for name in ("qdrant", "qdrant-mcp", "qdrant-ingest-tika"):
        assert "env_file" not in services[name], name


def test_no_rag_service_publishes_a_port():
    # Qdrant is reached through the edge (`qdrant.<domain>`) and over papaia-net; with
    # direct port access the generated override publishes it (lib/direct_ports.py).
    published = {
        name: service["ports"]
        for name, service in _compose()["services"].items()
        if service.get("ports")
    }
    assert published == {}


def test_root_env_example_carries_the_derivable_urls_and_ports():
    root = common.parse_env_file(REPO / "src" / ".env.example")
    assert root["QDRANT_EXT_PORT"] == "6333"
    assert root["QDRANT_INGEST_EXT_PORT"] == "8300"
    assert root["QDRANT_PUBLIC_URL"].endswith(":" + root["QDRANT_EXT_PORT"])
    # The ingester has no web interface, so there is no browser-facing URL for it.
    assert "QDRANT_INGEST_PUBLIC_URL" not in root


def test_no_secret_of_another_service_is_copied_into_the_module():
    """The search server and the ingester embed with module keys of their own
    (ADR 0031 amendment 2): neither setting receives the gateway's master key."""
    targets = [
        key
        for aliases in secrets.SECRET_ALIASES.values()
        for alias_dir, key in aliases
        if alias_dir == "ai/rag"
    ]
    assert targets == []


def test_the_module_key_settings_are_the_ones_the_services_read():
    services = _compose()["services"]
    search = model_gateway.CORE_MODULES["papaia-rag-search"]
    ingest = model_gateway.CORE_MODULES["papaia-rag-ingest"]
    assert search[:3] == ingest[:3] == ("rag", "src/ai/rag", "ai/rag")
    assert services["qdrant-mcp"]["environment"]["EMBEDDING_API_KEY"] == (
        "${" + search[3] + ":-}"
    )
    assert search[4] == ("qdrant-mcp",)
    # The ingester reads its key from ai/rag/.env through env_file:, under its own name.
    assert ingest[3] == "QI_EMBEDDING_API_KEY"
    assert ingest[3] not in services["qdrant-ingest"]["environment"]
    assert services["qdrant-ingest"]["env_file"] == ["./.env"]
    assert ingest[4] == ("qdrant-ingest",)


def test_every_secret_of_the_module_is_generated_by_setup():
    seed = envtree.load_seed_tree(REPO)["ai/rag"]
    generated = {key for key, value in seed.items() if common.marks_generated_secret(value)}
    assert {"QDRANT_JWT_SECRET", "QI_CONNECTIONS_SECRET", "QI_API_TOKEN"} <= generated


def test_no_key_of_the_module_is_deleted_by_the_removed_keys_cleanup():
    """resolve._REMOVED_KEYS drops keys of the retired qdrant-rag module on every
    setup; a new key with a retired name would vanish on the next run."""
    seed = envtree.load_seed_tree(REPO)
    for node, key in resolve._REMOVED_KEYS:
        assert key not in seed.get(node, {}), (node, key)


def test_realm_template_ships_the_rag_clients_roles_and_mappers():
    realm = _realm()
    clients = {c["clientId"]: c for c in realm["clients"]}
    for client_id in keycloak_role_sync.PROFILE_CLIENTS["rag"]:
        assert client_id in clients, client_id

    for resource_server in ("mcp-qdrant", "mcp-qdrant-ingest"):
        client = clients[resource_server]
        assert client["standardFlowEnabled"] is False
        assert client["fullScopeAllowed"] is False
        assert "secret" not in client

    roles = {r["name"]: r for r in realm["roles"]["realm"]}
    assert {"qdrant-admin", "qdrant-ingest-operator"} <= set(roles)
    composite = set(roles["papaia-admin"]["composites"]["realm"])
    assert {"qdrant-admin", "qdrant-ingest-operator"} <= composite

    audiences = {
        m["config"]["included.client.audience"]
        for m in clients["librechat"]["protocolMappers"]
        if m["protocolMapper"] == "oidc-audience-mapper"
    }
    # Pinned exactly: every audience mapper on the librechat client belongs to
    # a known resource server — an unexplained extra audience would widen what
    # a LibreChat token can reach.
    # papaia-memory: the gateway hands the token on, and context and learning ask for a key
    # of the gateway besides, so the token alone opens nothing there (ADR 0052).
    assert audiences == {
        "mcp-qdrant", "mcp-qdrant-ingest", "mcp-knowledge-map", "papaia-memory",
    }


def test_the_removed_ingest_web_interface_leaves_nothing_behind():
    """qdrant-ingest 1.0.0 serves no web interface (`/ui` answers 404) and ignores its
    settings, so none of its client, secrets or URLs may stay in the module."""
    seed = envtree.load_seed_tree(REPO)
    assert not [key for key in seed["ai/rag"] if key.startswith("QI_UI_")]
    assert "KC_QDRANT_INGEST_UI_CLIENT_SECRET" not in seed["infra/keycloak"]

    clients = {c["clientId"] for c in _realm()["clients"]}
    assert "qdrant-ingest-ui" not in clients

    ingest = _compose()["services"]["qdrant-ingest"]
    assert not [key for key in ingest["environment"] if key.startswith("QI_UI_")]
    assert "QDRANT_INGEST_PUBLIC_URL" not in (RAG_DIR / "docker-compose.yml").read_text(
        encoding="utf-8"
    )


def test_the_ingester_only_reads_the_catalog_papaia_manager_writes():
    volumes = _compose()["services"]["qdrant-ingest"]["volumes"]
    catalog = [v for v in volumes if ":/config/catalog" in v]
    assert catalog == ["${PAPAIA_CONFIG_DIR}/ai/rag/catalog:/config/catalog:ro"]


def test_compose_constants_match_the_realm_and_the_librechat_fragment():
    realm = _realm()
    services = _compose()["services"]
    mcp = services["qdrant-mcp"]["environment"]
    role_names = {r["name"] for r in realm["roles"]["realm"]}
    client_ids = {c["clientId"] for c in realm["clients"]}

    assert mcp["OIDC_AUDIENCE"] in client_ids
    assert mcp["RBAC_ADMIN_ROLE"] in role_names

    fragment = yaml.safe_load(
        (RAG_DIR / "integration/ai/librechat/librechat.yaml").read_text(encoding="utf-8")
    )
    servers = fragment["mcpServers"]
    assert servers["Qdrant"]["url"] == f"http://qdrant-mcp:{mcp['MCP_PORT']}{mcp['MCP_PATH']}"
    # The ingester reaches the chat through its catalog entry qdrant.ingest
    # (lib/chat_servers.py), not through this fragment.
    assert set(servers) == {"Qdrant"}
    allowed = set(fragment["mcpSettings"]["allowedDomains"])
    assert allowed == {f"http://qdrant-mcp:{mcp['MCP_PORT']}"}


def _interpolation(value: str) -> tuple[str, str]:
    """('NAME', 'default') of a value written as `${NAME:-default}`."""
    match = re.fullmatch(r"\$\{([A-Z][A-Z0-9_]*):-([^}]*)\}", value)
    assert match, value
    return match.group(1), match.group(2)


def test_both_services_get_the_same_metadata_and_acl_collection_names():
    """The two services name these settings differently but must agree on the
    collections: one key feeds both, and the default is the one both services
    run on without it."""
    services = _compose()["services"]
    mcp = services["qdrant-mcp"]["environment"]
    ingest = services["qdrant-ingest"]["environment"]

    # The key is also qdrant-mcp's own setting name; the ingester's differs.
    for key, ingest_name, default in (
        ("EMBEDDING_META_COLLECTION", "QI_EMBED_META_COLLECTION", "_collection_meta"),
        ("RBAC_ACL_COLLECTION", "QI_RBAC_ACL_COLLECTION", "_rbac_acl"),
    ):
        assert _interpolation(mcp[key]) == (key, default)
        assert _interpolation(ingest[ingest_name]) == (key, default)


def test_the_ingester_operator_role_is_fixed_and_matches_the_realm():
    """Changing the role in ai/rag/.env would demand a role Keycloak does not
    have, so the compose pins it to the realm role instead of interpolating it."""
    realm = _realm()
    role = _compose()["services"]["qdrant-ingest"]["environment"]["QI_OIDC_OPERATOR_ROLE"]
    assert "$" not in role
    roles = {r["name"]: r for r in realm["roles"]["realm"]}
    assert role in roles
    assert role in roles["papaia-admin"]["composites"]["realm"]


def test_the_collection_name_keys_are_documented_and_the_derived_names_are_not():
    example = RAG_DIR / ".env.example"
    shared = {"EMBEDDING_META_COLLECTION", "RBAC_ACL_COLLECTION"}
    derived = {"QI_EMBED_META_COLLECTION", "QI_RBAC_ACL_COLLECTION", "QI_OIDC_OPERATOR_ROLE"}

    assert shared <= _documented_keys(example)
    # Commented out: the defaults apply until an operator renames the collections.
    assert shared & set(common.parse_env_file(example)) == set()
    # A `QI_...=` line would invite an edit that environment: silently overrides.
    assert derived & _documented_keys(example) == set()


def test_the_profile_fragment_registered_with_render_core_exists():
    path = REPO / render_core.PROFILE_FRAGMENTS["rag"]
    assert (path / "integration/ai/librechat/librechat.yaml").is_file()


def test_the_ingester_waits_for_the_job_that_hands_over_its_volumes():
    # Fidonis/papaia#788: the named volumes take the owner the image presets (1000:1000),
    # the service runs as ${UID}:${GID} of the root .env.
    services = _compose()["services"]
    init, ingest = services["qdrant-ingest-init"], services["qdrant-ingest"]
    assert ingest["depends_on"]["qdrant-ingest-init"] == {
        "condition": "service_completed_successfully"
    }
    assert init["image"] == ingest["image"]
    assert init["user"] == "0:0" and init["restart"] == "no"
    assert init["cap_drop"] == ["ALL"] and set(init["cap_add"]) == {"CHOWN", "DAC_READ_SEARCH"}
    assert init["read_only"] is True and init["network_mode"] == "none"
    assert "entrypoint" not in init
    # The same two volumes, at the same paths, and the outbox of the search server.
    named = ("qdrant-ingest-cache:", "qdrant-ingest-state:")
    assert sorted(v for v in init["volumes"] if v.startswith(named)) == sorted(
        v for v in ingest["volumes"] if v.startswith(named)
    )
    # Without nocopy Docker gives a volume that is still empty the image's owner again when
    # a container is created for it, after the job handed it over.
    assert len(init["volumes"]) == 3
    assert all(v.endswith(":nocopy") for v in init["volumes"])
    script = " ".join(init["command"])
    for needle in ("/data/state", "/data/cache", "${UID:-1000}", "${GID:-1000}", "chown -h"):
        assert needle in script
    assert ingest["user"] == "${UID:-1000}:${GID:-1000}"


def test_the_audit_outbox_of_the_search_server_belongs_to_its_user_before_it_starts():
    """qdrant-mcp runs as its image's 999:999; a volume Docker made while 0.5.3 ran (no such
    folder in that image) would be root's. The init job hands it over first."""
    services = _compose()["services"]
    init, search = services["qdrant-ingest-init"], services["qdrant-mcp"]
    assert "qdrant-mcp-audit:/data/mcp-audit:nocopy" in init["volumes"]
    assert "qdrant-mcp-audit:/var/lib/qdrant-mcp-rbac:nocopy" in search["volumes"]
    assert search["depends_on"]["qdrant-ingest-init"] == {
        "condition": "service_completed_successfully"
    }
    assert "user" not in search
    script = " ".join(init["command"])
    assert "/data/mcp-audit" in script and "chown -h 999:999" in script


def test_add_personal_document_declares_a_file_for_the_extraction():
    # Mein Bereich offers PDF, DOCX and ODT only while the catalog declares `file`
    # (Fidonis/papaia-me#101); the server takes exactly one of `text` and `file`.
    doc = yaml.safe_load((RAG_DIR / "exposes.yaml").read_text(encoding="utf-8"))
    entry = next(e for e in doc["exposes"] if e["id"] == "qdrant.collections")
    op = next(o for o in entry["operations"] if o["name"] == "add_personal_document")
    schema = op["input_schema"]
    assert "required" not in schema
    file = schema["properties"]["file"]
    assert file["required"] == ["name", "content_base64", "media_type"]
    assert "application/pdf" in file["properties"]["media_type"]["enum"]
    limit = int(_compose()["services"]["qdrant-mcp"]["environment"]["RBAC_EXTRACT_MAX_BYTES"])
    assert file["properties"]["content_base64"]["maxLength"] >= (limit + 2) // 3 * 4


def test_writes_into_shared_collections_take_content_up_to_internal():
    """The two operations that write into a collection named by the caller stay at `internal`;
    the operations on the person's own collection keep `personal`."""
    doc = yaml.safe_load((RAG_DIR / "exposes.yaml").read_text(encoding="utf-8"))
    entry = next(e for e in doc["exposes"] if e["id"] == "qdrant.collections")
    writes = {
        op["name"]: op["data_class_max"]
        for op in entry["operations"]
        if op["effect"] == "write" and op["name"].startswith(("upsert_", "add_"))
    }
    assert writes == {
        "upsert_points": "internal",
        "upsert_documents": "internal",
        "add_personal_document": "personal",
    }

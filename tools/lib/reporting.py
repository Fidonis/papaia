"""Operator-facing checklists ("views") printed by papaia-ctl.

Pure rendering over already-resolved state -- no file mutation, no
resolution logic. Kept out of cli.py so the checklist content is directly
unit-testable without argparse plumbing.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import (
    addons,
    chat_servers,
    common,
    envtree,
    gateway_address,
    hosted_model,
    keycloak_role_sync,
    me_profile,
    model_file,
    model_gateway,
    secrets,
    smtp,
)

# The operator notice when the model server is outside the installation (betrieb BE-05),
# in the operator's language as specified.
MODEL_OUTSIDE_NOTICE = (
    "Inhalte der Anfragen verlassen Ihr Netz. Prüfen Sie Auftragsverarbeitung und Übermittlung."
)


def print_model_location(config_dir: Path, repo_root: Path) -> None:
    """Print where the models of the installation run. Inside: every route of LiteLLM
    goes to a service of the stack or the native LocalAI of this host. Outside: a route
    leaves the stack (row K-20 of the communication matrix, through papaia-egress); any
    model server papaia does not run counts as outside, so the notice is never missed."""
    names = hosted_model.rendered_stack_names(config_dir, repo_root)
    try:
        found = hosted_model.routes(config_dir, names)
    except hosted_model.HostedModelError as exc:
        print(f"Model source: cannot be determined ({exc})")
        return
    if not found:
        print(
            "Model source: inside the installation (the models run in the stack or on this host)."
        )
        return
    targets = ", ".join(f"{host}:{port}" for host, port in found)
    print(f"Model source: outside the installation ({targets}).")
    print(f"  {MODEL_OUTSIDE_NOTICE}")


def _prefs_pairing_lines(config_dir: Path, repo_root: Path) -> list[str]:
    """One line per pairing with `papaia-prefs` in `security/pairings.yaml`, for the
    checklist of an external provider (Fidonis/papaia#448): the confirmed ones are on the
    allow-list of prefs and need the token exchange in the provider; the others wait."""
    from . import me_area, realm_sync  # both import the render path, which imports this

    try:
        register = realm_sync.reading_register(config_dir)
        pairings, _ = realm_sync.counted_pairings(config_dir, register)
    except (realm_sync.RealmSyncError, OSError) as exc:
        return [f"(the pairings cannot be read: {exc}; see 'papaia-ctl pairing list')"]
    lines = []
    for pairing in sorted(pairings, key=lambda p: p.client):
        if pairing.audience != me_area.PREFS_AUDIENCE:
            continue
        effects = ",".join(pairing.effects)
        if pairing.confirmed:
            lines.append(f"token exchange '{pairing.client}' -> 'papaia-prefs' ({effects})")
        else:
            lines.append(
                f"'{pairing.client}' -> 'papaia-prefs' ({effects}) waits for its confirmation"
                " and is not on the list yet"
            )
    return lines or ["(no pairing yet; 'papaia-ctl pairing list' shows the requested ones)"]


def print_external_oidc_checklist(
    config_dir: Path, tree: envtree.EnvTree, repo_root: Path | None = None
) -> None:
    """Print a step-by-step operator checklist for completing an external OIDC
    setup. Called after persist_tree so all resolved values are available. `repo_root`:
    the checkout whose declarations decide which pairings count (default: this one)."""
    root = tree.get("", {})
    librechat = tree.get("ai/librechat", {})
    litellm = tree.get("ai/litellm", {})

    issuer = root.get("OIDC_ISSUER", "<OIDC_ISSUER>")
    app_host = root.get("PAPAIA_HOST", "<PAPAIA_HOST>")
    librechat_url = librechat.get("DOMAIN_SERVER") or app_host
    litellm_redirect = litellm.get("GENERIC_REDIRECT_URI", "")
    # oauth2-proxy's --redirect-url base (src/infra/oauth2-proxy/docker-compose.yml).
    oauth2_url = (root.get("OAUTH2_PROXY_PUBLIC_URL") or "").rstrip("/") or app_host

    active_profiles = _active_profiles(root)
    rag_active = "rag" in active_profiles
    knowledge_map_active = "knowledge-map" in active_profiles
    me_active = "me" in active_profiles
    work_active = "work" in active_profiles
    # The chat is optional (addon_api 21): while it is off its client is no manual step.
    chat_active = chat_servers.chat_on(root)
    # The .env of a core profile's sign-in client that is off asks for nothing.
    unused = {
        node
        for profile, (_, node, _) in keycloak_role_sync.CORE_PROFILE_SIGN_IN.items()
        if profile not in active_profiles
    }
    if not chat_active:
        unused.add("ai/librechat")

    # Collect env files that still contain REPLACE_WITH_VALID_SECRET
    placeholder = secrets._EXTERNAL_SECRET_PLACEHOLDER
    needs_edit: list[tuple[str, str]] = []
    for rel_dir, values in sorted(tree.items()):
        if rel_dir in unused:
            continue
        for key, value in sorted(values.items()):
            if value == placeholder:
                env_file = f"{rel_dir}/.env" if rel_dir else ".env"
                needs_edit.append((env_file, key))

    clients = [
        ("librechat", f"{librechat_url}/oauth/openid/callback"),
        ("litellm", litellm_redirect or f"{app_host}/sso/callback"),
        ("oauth2-proxy", f"{oauth2_url}/oauth2/callback"),
    ]
    if not chat_active:
        clients = clients[1:]
    # Mein Bereich names its exact callback (realm_hardening: `<ME_PUBLIC_URL>/auth/callback`).
    me_url = (root.get("ME_PUBLIC_URL") or "").rstrip("/") or "<ME_PUBLIC_URL>"
    if me_active:
        clients.append(("papaia-me", f"{me_url}/auth/callback"))
    # The workplace too (realm_hardening: `<WORK_PUBLIC_URL>/auth/callback`).
    work_url = (root.get("WORK_PUBLIC_URL") or "").rstrip("/") or "<WORK_PUBLIC_URL>"
    if work_active:
        clients.append(("papaia-work", f"{work_url}/auth/callback"))

    sep = "─" * 65
    print()
    print("External OIDC — manual steps required before 'papaia-ctl start'")
    print(sep)
    print()
    if _is_keycloak_realm(issuer):
        print("If this is a Keycloak realm, papaia-ctl compares it with what papaia needs and")
        print("creates what is missing, with the secrets, mappers, scopes and roles below:")
        print()
        print("   papaia-ctl realm external plan  --client=<ID>    (writes nothing)")
        print("   papaia-ctl realm external apply --client=<ID>")
        print("   papaia-ctl realm external export --out=<DIR>     (without any access)")
        print()
        print("It uses a role that exists already only when you name it (--adopt=role:<NAME>):")
        print("whoever holds the role gets its rights in papaia, also when you create the rest")
        print("by hand. docs/external-realm.md names the rights the client needs. By hand instead:")
        print()
    print(f"1. Register these OIDC clients on {issuer}:")
    print()
    id_w = max(len(c[0]) for c in clients) + 2
    for client_id, redirect_uri in clients:
        print(f"   {client_id:<{id_w}} {redirect_uri}")
    print()
    if rag_active:
        print("   RAG system (profile rag), in the same provider:")
        mcp = "   - resource-server clients 'mcp-qdrant' and 'mcp-qdrant-ingest' (no login flows)"
        if chat_active:
            print(f"{mcp},")
            print("     and an audience mapper for each on the 'librechat' client's access tokens")
        else:
            print(mcp)
            print("   - with the chat off, their audience mappers on the 'librechat' client")
            print("     follow when the chat is switched on")
        print("   - the realm roles 'qdrant-ingest-operator' (required for the ingest MCP tools)")
        print("     and 'qdrant-admin'")
        print("   - the realm role 'rag-user' (the workplace's start page shows the number of")
        print("     the person's own documents)")
        print()
    if me_active:
        me = tree.get("infra/me", {})
        scope = me.get("ME_OIDC_SCOPE") or "openid profile"
        print("   Mein Bereich (profile me), in the same provider:")
        print("   - 'papaia-me' is a confidential client: authorization code flow with PKCE")
        print(f"     (S256), web origin {_origin(me_url)}, scopes '{scope}'; its secret goes")
        print("     into infra/me/.env as ME_OIDC_CLIENT_SECRET")
        print("   - token exchange for 'papaia-me' to the audience 'papaia-prefs': a")
        print("     resource-server client 'papaia-prefs' (no login flows) and an audience")
        print("     mapper for it on the exchanged token")
        print("   - the realm role 'prefs-read' for the service accounts that read a person's")
        print("     notification preferences")
        print("   - prefs accepts a client only once its pairing with 'papaia-prefs' is")
        print("     confirmed ('papaia-ctl pairing confirm', a write pairing also 'pairing")
        print("     approve' by a second person); papaia-ctl writes that list on setup, start")
        print("     and the add-on commands (security/azp/azp-allowlist.json). For each")
        print("     confirmed pairing, allow the token exchange in the provider as well:")
        for line in _prefs_pairing_lines(
            config_dir, repo_root or Path(__file__).resolve().parents[2]
        ):
            print(f"     {line}")
        print("     The manager ('papaia-manager', read only) is on the list without a")
        print("     pairing: allow its exchange to 'papaia-prefs' too if it shows a person's")
        print("     language and appearance. Its write is a pairing like Mein Bereich's.")
        warning = me_profile.account_url_warning(root, me)
        if warning:
            print(f"   - {warning}")
        print()
    if work_active:
        print("   Workplace (profile work), in the same provider:")
        print("   - 'papaia-work' is a confidential client: authorization code flow with PKCE")
        print(f"     (S256), web origin {_origin(work_url)}; its secret goes into")
        print("     infra/work/.env as WORK_OIDC_CLIENT_SECRET")
        print("   - the realm roles 'work-user' (use the workplace) and 'work-admin' (approve")
        print("     the MCP servers of the modules and their tools)")
        print("   - token exchange for 'papaia-work' to 'papaia-prefs' and to the MCP servers")
        print("     it calls, for each confirmed pairing, as for Mein Bereich")
        print("   - a resource-server client 'papaia-work-me' (no login flows) for the")
        print("     workplace's settings in Mein Bereich, reached by exchange from 'papaia-me'")
        print()
    if knowledge_map_active:
        print("   Knowledge map (profile knowledge-map), in the same provider:")
        if chat_active:
            print("   - a resource-server client 'mcp-knowledge-map' (no login flows), and an")
            print("     audience mapper for it on the 'librechat' client's access tokens")
            print("   - the 'librechat' access tokens must carry the realm roles in a flat")
            print("     'roles' claim ('realm_access' is not read) for the role-based map")
            print("     trimming, and a session id ('sid'): the map serves persons only")
            print("   - the map accepts the chat client 'librechat' only")
            print("     (security/knowledge-map/azp-allowlist.json, written by papaia-ctl)")
        else:
            print("   - a resource-server client 'mcp-knowledge-map' (no login flows)")
            print("   - with the chat off, the map accepts no chat client yet; its audience")
            print("     mapper on the 'librechat' client and the chat's place on the map's")
            print("     list (security/knowledge-map/azp-allowlist.json) follow when the chat")
            print("     is switched on")
        print()
    if needs_edit:
        print("2. Replace REPLACE_WITH_VALID_SECRET in:")
        print()
        path_w = max(len(e[0]) for e in needs_edit) + 2
        for env_file, key in needs_edit:
            print(f"   {env_file:<{path_w}} {key}")
        print()
    print("3. Apply and start the stack:")
    print()
    print("   papaia-ctl setup -y && papaia-ctl start")
    print()
    print(
        "See src/infra/keycloak/README.md"
        " 'Switching to an External OIDC Provider' for details."
    )


def _is_keycloak_realm(issuer: str) -> bool:
    """Whether the issuer has the form of a Keycloak realm; the command asks it itself."""
    from . import external_realm_access  # it needs the TLS modules, which import this

    try:
        external_realm_access.realm_of(issuer)
    except external_realm_access.AccessError:
        return False
    return True


def _origin(url: str) -> str:
    """Scheme and host (with port) of `url`; `url` itself when it has none."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else url


def _active_profiles(root: dict[str, str]) -> set[str]:
    return {p.strip() for p in root.get("COMPOSE_PROFILES", "").split(",") if p.strip()}


def _registered_models(config_dir: Path) -> set[str]:
    """The model names the rendered LiteLLM configuration lists (the generated LocalAI
    entries and those of an overlay); models added in the Admin UI are not known here."""
    path = config_dir / "ai" / "litellm" / "config.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return set()
    entries = data.get("model_list") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return set()
    return {e["model_name"] for e in entries if isinstance(e, dict) and "model_name" in e}


def _embedding_step(config_dir: Path, root: dict[str, str], model: str) -> list[str]:
    """What is left to do before something can be embedded, by the rendered configuration of
    the gateway that serves the consumers; empty when nothing is. The search server and the
    ingester take any embedding route, the chat's file search `model`, which its setting
    names."""
    from . import agentgateway, model_routes

    setting = agentgateway.CHAT_EMBED_VAR
    chat_env = config_dir / "ai" / "librechat" / ".env"
    again = "Files embedded with another model before have to be embedded again."
    own = gateway_address.active(root) == gateway_address.AGENTGATEWAY
    if own:
        routes = agentgateway.served_embeddings(config_dir) or []
        listed = set(routes)
    else:
        listed = _registered_models(config_dir)
        try:
            routes = model_routes.embedding_aliases(model_routes.load_rendered(config_dir))
        except model_routes.ModelRoutesError:
            routes = []
    chat = chat_servers.chat_on(root)
    if model in listed or (routes and not chat):
        return []
    if routes:
        value = f"{setting}={agentgateway.embedding_choice(routes)}"
        if own:
            said = ["agentgateway, and fails until it names one.", f"Set {value} in"]
        else:
            # Such a model serves file search and is not in the configuration.
            said = ["LiteLLM's configuration. Unless it is a model of its Admin UI, "
                    f"set {value} in"]
        return [
            f"LibreChat's file search embeds with '{model}', which is no embedding route of",
            *said, f"{chat_env} and run 'papaia-ctl start'.", again,
        ]
    if not own:
        return [
            f"Add the embedding model '{model}' to LiteLLM (or activate its line",
            "in the LocalAI models.txt). Nothing can be embedded or searched before that.",
        ]
    lines = [
        "Give agentgateway an embedding model: declare one (type: embedding) in",
        f"{config_dir / 'overlay' / model_file.MODELS_FILE}",
        "or activate its line in the LocalAI models.txt, name it in",
        f"{model_gateway.DEFAULT_EMBED_VAR} in {config_dir / '.env'} and run",
        "'papaia-ctl start'. Nothing can be embedded or searched before that.",
    ]
    if chat:
        lines += [
            f"LibreChat's file search embeds with '{model}'. Unless the model has that name,",
            f"set {setting}={model_gateway.EMBED_ALIAS} in",
            f"{chat_env}. {again}",
        ]
    return lines


def print_rag_next_steps(config_dir: Path, tree: envtree.EnvTree) -> None:
    """Print the steps that remain by hand after the RAG system was switched on.

    The ingester has no web interface. Connections, collections and ingest jobs are
    managed in papaia-manager, which creates the connection `default` to the integrated
    Qdrant itself, so setup seeds nothing and no secret is printed."""
    root = tree.get("", {})
    steps = []
    embedding_model = tree.get("ai/librechat", {}).get("RAG_EMBEDDINGS_MODEL") or "nomic-embed-text"
    embedding = _embedding_step(config_dir, root, embedding_model)
    if embedding:
        steps.append(embedding)
    steps.append(
        [
            "Give the people who run ingestion through the MCP tools the realm role",
            "'qdrant-ingest-operator', and those whose workplace start page shows the",
            "number of their own documents the realm role 'rag-user'.",
        ]
    )
    if "manager" in _active_profiles(root):
        steps.append(
            [
                "Manage connections, collections and ingest jobs in papaia-manager (menu RAG,",
                "administrators only). It creates the connection 'default' to http://qdrant:6333.",
            ]
        )
    else:
        steps.append(
            [
                "Connections, collections and ingest jobs are managed in papaia-manager,",
                "which is not enabled. Switch it on with 'papaia-ctl setup --manager', or",
                f"edit the catalog files in {config_dir / 'ai' / 'rag' / 'catalog'} by hand.",
            ]
        )
    print()
    print("RAG system enabled — after 'papaia-ctl start':")
    for number, lines in enumerate(steps, start=1):
        print(f"  {number}. {lines[0]}")
        for line in lines[1:]:
            print(f"     {line}")
    print("See README 'RAG system' for details.")


def print_smtp_next_steps(tree: envtree.EnvTree) -> None:
    """Print what the mail relay does and checks after it was switched on.

    Never prints the upstream password or the login."""
    module = tree.get(smtp.MODULE_DIR, {})
    sender = module.get(smtp.KEY_FROM, "")
    print()
    print("Mail relay enabled — after 'papaia-ctl start':")
    print("  1. Keycloak sends through the relay. The login page offers 'Forgot password?',")
    if tree.get("", {}).get("AUTH_PROVIDER", "internal_keycloak") == "internal_keycloak":
        print("     and an existing realm is updated by 'start' itself.")
    else:
        print("     once you point your own identity provider at smtp-relay:587.")
    print("  2. Run 'papaia-ctl doctor' to check the connection to your mail server.")
    print(f"  3. Mails go out as {sender}; your provider may only accept addresses it knows.")
    print("     The relay queues mail and retries for a day, so a send that reports success")
    print("     has been handed to the relay, not yet delivered. Recipient domains must resolve.")
    print("See README 'Outbound mail' for details.")


def _mapper_audience(addon_path: Path, rel: object) -> str | None:
    """The audience an add-on's mapper export adds, or None when it adds none, cannot be
    read or lies outside the add-on (the step stays then)."""
    if not isinstance(rel, str):
        return None
    path = (addon_path / rel).resolve()
    if not path.is_relative_to(addon_path.resolve()):
        return None
    try:
        mapper = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(mapper, dict) or mapper.get("protocolMapper") != "oidc-audience-mapper":
        return None
    audience = (mapper.get("config") or {}).get("included.client.audience")
    return audience if isinstance(audience, str) else None


def _declared_audiences(manifest: dict) -> set[str]:
    section = manifest.get("exposes")
    if not isinstance(section, list):
        return set()
    return {e["audience"] for e in section if isinstance(e, dict) and e.get("audience")}


def print_keycloak_checklist(
    name: str,
    manifest: dict,
    addon_path: Path,
    config_dir: Path,
    generated: set[str] = frozenset(),
) -> None:
    """`generated`: the audiences whose `librechat` mapper the core derives from the
    catalog (chat_servers). With the bundled Keycloak the core creates them, so the
    add-on's copy is no manual step; with an external provider the operator adds one per
    audience, whether the add-on ships an export or not."""
    integration = manifest.get("integration") or {}
    keycloak_cfg = integration.get("keycloak") or {}
    # Clients named under `client_secrets` are created by `start` (keycloak_role_sync);
    # the others remain a manual import.
    managed_entries = keycloak_role_sync.managed_clients(manifest)
    # In a distributed installation the sync runs on Keycloak's node with that node's
    # bundle: the clients of an add-on on another node are not created there, so they stay
    # the manual import they are without `client_secrets`, and the step says why.
    from . import deployment, topology  # topology imports the render path, which imports this

    elsewhere = topology.off_keycloak_node(deployment.load(config_dir), name)
    by_hand: list[dict] = []
    if elsewhere and managed_entries:
        by_hand, managed_entries = managed_entries, []
    managed = [c["path"] for c in managed_entries]
    clients = [c for c in keycloak_cfg.get("clients") or [] if c not in managed]
    mappers = keycloak_cfg.get("client_mappers") or {}
    root = common.parse_env_file(config_dir / ".env")
    internal = root.get("AUTH_PROVIDER", "internal_keycloak") == "internal_keycloak"
    own = _declared_audiences(manifest) & set(generated)
    exports = mappers.get(chat_servers.LIBRECHAT_CLIENT) if isinstance(mappers, dict) else None
    exports = exports if isinstance(exports, list) else []
    shipped = {_mapper_audience(addon_path, rel) for rel in exports}
    if internal and own and isinstance(mappers, dict):
        kept = [rel for rel in exports if _mapper_audience(addon_path, rel) not in own]
        mappers = {k: v for k, v in mappers.items() if k != chat_servers.LIBRECHAT_CLIENT}
        if kept:
            mappers[chat_servers.LIBRECHAT_CLIENT] = kept
    missing = sorted(own - shipped) if not internal else []
    # The chat is optional (addon_api 21): while it is off, what the add-on needs only for
    # the chat is no step before it starts; it is named for the day the chat is switched on.
    deferred: list[str] = []
    if not chat_servers.chat_on(root):
        if isinstance(mappers, dict) and chat_servers.LIBRECHAT_CLIENT in mappers:
            later = mappers.get(chat_servers.LIBRECHAT_CLIENT)
            deferred += [str(addon_path / rel) for rel in later] if isinstance(later, list) else []
            mappers = {k: v for k, v in mappers.items() if k != chat_servers.LIBRECHAT_CLIENT}
        deferred += [f"an audience mapper for {audience}" for audience in missing]
        missing = []
    replace_secret_cfg = manifest.get("env_replace_secrets") or {}

    bundle_env = config_dir / "addons" / name / ".env"
    bundle_vals = common.parse_env_file(bundle_env)
    # A managed client's secret may still carry the placeholder of a manual import (the
    # form an older core needs); `addon start` generates it, so nothing is entered by hand.
    managed_keys = {c["secret_env"] for c in managed_entries}
    replace_keys = [
        k
        for k, v in bundle_vals.items()
        if v.startswith("REPLACE_WITH_") and k not in managed_keys
    ]
    # A client that is imported by hand: its secret is entered whatever the .env holds now,
    # also a value generated for it, which the imported client does not have.
    replace_keys += [
        k for k in dict.fromkeys(c["secret_env"] for c in by_hand) if k not in replace_keys
    ]

    # Written by hand in the manifest: a single step as a plain string is a list of one,
    # not one step per character.
    notes = addons.install_notes(manifest)

    if managed:
        print()
        print(
            f"Addon '{name}' — Keycloak clients created by 'papaia-ctl start' or "
            "'papaia-ctl addon start', in an external realm by 'papaia-ctl realm external "
            "apply' (their secrets are generated):"
        )
        for rel in managed:
            print(f"   {addon_path / rel}")

    if not clients and not mappers and not missing and not replace_keys and not notes:
        _print_deferred_chat_steps(deferred)
        return

    sep = "─" * 65
    print()
    print(f"Addon '{name}' — manual steps required before 'papaia-ctl addon start'")
    print(sep)
    print()
    step = 1
    if clients:
        print(f"{step}. Import these OIDC clients in the 'papaia' realm:")
        print()
        for rel in clients:
            print(f"   {addon_path / rel}")
        print()
        print("   Keycloak Admin UI → Clients → Import client.")
        if by_hand and elsewhere:
            print()
            node, keycloak = elsewhere
            print(f"   Add-on '{name}' runs on node '{node}', Keycloak on node '{keycloak}'.")
            print("   'papaia-ctl start' creates the clients of add-ons on Keycloak's node only,")
            print("   so its clients are imported by hand.")
        print()
        step += 1
    if mappers:
        print(f"{step}. Add protocol mappers to these existing clients:")
        print()
        for client_name, mapper_paths in mappers.items():
            for rel in mapper_paths:
                print(f"   {client_name}: {addon_path / rel}")
        print()
        print("   Clients → <client> → Client scopes → Dedicated → Add mapper → By configuration.")
        print()
        step += 1
    if missing:
        print(f"{step}. Add an audience mapper to the access tokens of the 'librechat' client")
        print("   for each of these audiences (the chat reaches the tool server with them):")
        print()
        for audience in missing:
            print(f"   {audience}")
        print()
        step += 1
    if replace_keys:
        print(f"{step}. After importing, enter the client secrets in:")
        print(f"   {bundle_env}")
        print()
        key_w = max(len(k) for k in replace_keys) + 2
        for key in replace_keys:
            hint = (replace_secret_cfg.get(key) or {}).get("hint", "")
            if not hint and any(c["secret_env"] == key for c in by_hand):
                hint = "the secret of the client you imported (Clients → <client> → Credentials)"
            suffix = f"  {hint}" if hint else ""
            print(f"   {key:<{key_w}}{suffix}")
        print()
        step += 1
    for note in notes:
        # A multi-line note (a YAML `|` block) keeps the indent of the other steps.
        print(f"{step}. " + str(note).rstrip().replace("\n", "\n   "))
        print()
        step += 1
    _print_deferred_chat_steps(deferred)


def _print_deferred_chat_steps(deferred: list[str]) -> None:
    """The add-on's mappers for the chat while the chat is off: no step now, named for the
    day it is switched on."""
    if not deferred:
        return
    print()
    print("LibreChat is off, so the add-on's parts for the chat stay unused. When it is")
    print("switched on, add to the access tokens of the 'librechat' client:")
    print()
    for item in deferred:
        print(f"   {item}")
    print()

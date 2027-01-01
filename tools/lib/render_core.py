"""3-layer config merge + Keycloak realm-secret baking.

Renders the effective core configuration into $PAPAIA_CONFIG_DIR:

    repo base (src/<target>)
      + active-profile fragments (src/<module>/integration/<target>, PROFILE_FRAGMENTS)
      + active-addon fragments (addons/<name>/integration/<target>)
      + generated fragments (the LocalAI models in LiteLLM's model_list, the chat's
        tool servers from the platform catalog)
      + customer overlay ($PAPAIA_CONFIG_DIR/overlay/<target>)
      --render--> $PAPAIA_CONFIG_DIR/<target>

On the lean core, `deployment.yaml`'s `addons` list is always empty, so
the addon layer is a real loop that iterates zero times -- not a stub.

Realm-secret baking supersedes Keycloak's native `${env.VAR}` import-time
substitution (found unreliable in practice): secrets are substituted into
the realm JSON before Keycloak ever sees the file. The rendered realm also
carries the realm hardening of the security profile (realm_hardening).
"""

from __future__ import annotations

import copy
import functools
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import stat
import sys
import uuid
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

import yaml

from . import (
    agentgateway,
    agentgateway_access,
    catalog,
    chat_optin,
    chat_relay,
    chat_servers,
    chat_tools,
    common,
    delegation_lifetime,
    deployment,
    egress,
    erasure_journal,
    federation,
    gateway_address,
    halt,
    hosted_model,
    idp_bridge,
    keycloak_role_sync,
    knowledge_map,
    local_ca,
    localai_native,
    me_profile,
    memory_profile,
    model_file,
    model_gateway,
    model_names,
    model_routes,
    model_usage,
    name_layers,
    rag_chat,
    realm_hardening,
    replay_access,
    service_account_keys,
    smtp,
    sql_uplink,
    work_presets,
)

logger = logging.getLogger(__name__)

# Mirrors sync-config.sh's FILES/DIRS list, minus the stale `ai/n8n/nginx.conf`
# entry (ai/n8n was deleted by #92's lean-out commit; sync-config.sh just
# never had that line removed). LocalAI entries are kept since LocalAI
# remains in the lean-core keep-list.
BASE_RENDER_TARGETS: list[str] = [
    "ai/librechat/librechat.yaml",
    "ai/litellm/config.yaml",
    "ai/litellm/prometheus.yml",
    "ai/localai/models.txt",
    "ai/localai/models",
    "ai/voice/chatterbox.yaml",
    "services/searxng/settings.yml",
    "infra/keycloak/keycloak.conf",
    "infra/keycloak/themes/papaia",
]

# The realm Keycloak imports on its first start (bake_realm_secrets), a folder it mounts.
REALM_IMPORT_DIR = "infra/keycloak/realm-import"
# What containers mount from the rendered configuration: Keycloak (its configuration, the
# realm import and the login theme), LibreChat, LiteLLM, SearXNG and the others. A container
# that runs as an account of its own reads a file only when everyone may read it and lists a
# folder only when everyone may search it (doctor rendered_files).
CONTAINER_READ_PATHS: tuple[str, ...] = (*BASE_RENDER_TARGETS, REALM_IMPORT_DIR)

_STRUCTURED_SUFFIXES = {".yaml", ".yml", ".json"}

# Core modules that ship integration fragments of their own (same layout as an
# add-on: `<path>/integration/<target>`), merged only while the module's Compose
# profile is active -- a stack without the RAG system must not list its MCP
# servers in LibreChat. The fragments sit between the repo base and the add-on
# layer.
PROFILE_FRAGMENTS: dict[str, str] = {
    "rag": "src/ai/rag",
    "voice": "src/ai/voice",
    "knowledge-map": "src/ai/knowledge-map",
}

# LiteLLM's configuration, which takes the generated model_list of the LocalAI models.
LITELLM_CONFIG = "ai/litellm/config.yaml"
# LibreChat's configuration, which takes the tool servers of the catalog (chat_servers).
LIBRECHAT_CONFIG = chat_servers.LIBRECHAT_FRAGMENT
# The reranker of the chat's web search: its service, and the directory of its .env.
RERANKER_SERVICE = "jina-reranker-api"
RERANKER_DIR = "ai/jinaai"
LOCALAI_PROFILE = "localai"
LOCALAI_MODELS_FILE = "ai/localai/models.txt"
LOCALAI_MODELS_DIR = "ai/localai/models"
# The model YAMLs the last render wrote, next to their directory, which the init job mounts.
# Only these are the render's to delete: until 1.8 the rendered directory was the only place
# for a model YAML of one's own, so any other file there can be the only copy.
LOCALAI_MODELS_RECORD = "ai/localai/.rendered-models"
# LocalAI reads the model YAMLs when it starts and a reload forgets none. Each removal writes
# a new label, so `start` recreates it. An addition writes none: LocalAI would be down while
# the init job downloads the model.
LOCALAI_MODELS_OVERRIDE = "overrides/docker-compose.localai-models.override.yml"
# LiteLLM resolves `os.environ/...` itself, so the key is never written into the file.
LOCALAI_API_KEY_REF = "os.environ/LOCALAI_API_KEY"


class RenderError(Exception):
    """A user-facing rendering failure (e.g. an unresolved realm placeholder).

    `line` and `column` (1-based) are set when the failure is a position in a file."""

    def __init__(self, message: str, *, line: int | None = None, column: int | None = None):
        super().__init__(message)
        self.line = line
        self.column = column


def _localai_api_base(config_dir: Path) -> str:
    """Where LiteLLM reaches LocalAI's OpenAI-compatible API: the container on the stack
    network, or the native process on the Mac (LOCALAI_RUNTIME=native, ADR 0012)."""
    root_env = common.parse_env_file(config_dir / ".env")
    if localai_native.runtime(root_env) == localai_native.NATIVE:
        return localai_native.api_base(root_env)
    return "http://localai:8080/v1"


def _active_model_files(models_text: str) -> set[str]:
    """The file names models.txt downloads: the last path segment of every active line, as
    the init job derives them."""
    names = set()
    for line in models_text.splitlines():
        url = line.strip()
        if url and not url.startswith("#"):
            names.add(url.rsplit("/", 1)[-1])
    return names


def _localai_model_files(directory: Path) -> list[Path]:
    """The model YAMLs in `directory` that the init job copies: top-level `*.yaml` files,
    without dotfiles (the shell glob skips them; pathlib's does not)."""
    if not directory.is_dir():
        return []
    return sorted(
        p for p in directory.glob("*.yaml") if p.is_file() and not p.name.startswith(".")
    )


def _localai_model_names(repo_root: Path, config_dir: Path) -> set[str]:
    """The names of the model YAMLs a render writes: shipped ones and overlay-only ones."""
    shipped = repo_root / "src" / LOCALAI_MODELS_DIR
    overlay = config_dir / "overlay" / LOCALAI_MODELS_DIR
    return {p.name for d in (shipped, overlay) for p in _localai_model_files(d)}


def _localai_model_configs(
    repo_root: Path, config_dir: Path, active_addons: list[dict]
) -> list[dict]:
    """The effective LocalAI model YAMLs: the shipped ones with their overlay, and those that
    exist only in the overlay. Only the top-level `*.yaml`, which is all the init job copies
    (`cp /models-config/configs/*.yaml`), so a `.yml` is never registered without reaching
    LocalAI."""
    configs = []
    for name in sorted(_localai_model_names(repo_root, config_dir)):
        rel_path = f"{LOCALAI_MODELS_DIR}/{name}"
        text = _effective_text(rel_path, repo_root, config_dir, active_addons)
        if text is None:
            text = _overlay_only_text(rel_path, config_dir)
        data = yaml.safe_load(text)
        if isinstance(data, dict):
            configs.append(data)
    return configs


def _localai_models(
    repo_root: Path, config_dir: Path, active_addons: list[dict]
) -> list[dict] | None:
    """The LiteLLM entries of the LocalAI models that models.txt downloads, sorted by name, or
    None while the localai profile is off.

    Built from the effective models.txt (with its overlay), not from the rendered file on
    disk: `render` writes LiteLLM's configuration first, and a preview must not depend on
    a render having run. A model is registered when its YAML's `parameters.model` is the
    file name of an active line."""
    root_env = common.parse_env_file(config_dir / ".env")
    if LOCALAI_PROFILE not in common.cluster_profiles(root_env):
        return None
    text = _effective_text(LOCALAI_MODELS_FILE, repo_root, config_dir, active_addons)
    if text is None:
        return None
    files = _active_model_files(text)
    api_base = _localai_api_base(config_dir)
    entries = []
    for model in _localai_model_configs(repo_root, config_dir, active_addons):
        name = model.get("name")
        params = model.get("parameters")
        if not isinstance(name, str) or not name or not isinstance(params, dict):
            continue
        if params.get("model") not in files:
            continue
        entry: dict = {
            "model_name": name,
            "litellm_params": {
                "model": f"openai/{name}",
                "api_base": api_base,
                "api_key": LOCALAI_API_KEY_REF,
            },
        }
        if model.get("embeddings") is True:
            entry["model_info"] = {"mode": "embedding"}
        elif model.get("reranking") is True:
            # LocalAI answers `/v1/rerank` in the request and answer shape of LiteLLM's
            # `hosted_vllm` rerank (`{api_base}/rerank`), a provider whose only endpoint
            # is api_base, so the route stays local (lib/hosted_model.py).
            entry["litellm_params"]["model"] = f"hosted_vllm/{name}"
            entry["model_info"] = {"mode": "rerank"}
        entries.append(entry)
    return sorted(entries, key=lambda e: e["model_name"])


def _chat_servers(config_dir: Path, repo_root: Path) -> list[chat_servers.ChatServer]:
    try:
        return chat_servers.servers(config_dir, repo_root)
    except catalog.CatalogError as exc:
        raise RenderError(f"platform catalog: {exc}") from exc


def _chat_layer(config_dir: Path, repo_root: Path) -> dict:
    """The LibreChat entries of the catalog's tool servers whose module ships no fragment
    of its own (V-10 step 13), and of the add-ons outside the suite the operator allowed,
    which point to the chat relay (ADR 0029). Between the add-on layers and the overlay,
    so the operator can still change or switch off an entry."""
    shipped = chat_servers.shipping_fragments(config_dir, repo_root, PROFILE_FRAGMENTS)
    try:
        relayed = chat_optin.chat_entries(chat_optin.allowed(config_dir, repo_root))
    except chat_optin.OptInError as exc:
        raise RenderError(f"chat relay: {exc}") from exc
    return chat_servers.fragment(_chat_servers(config_dir, repo_root), shipped, relayed)


def _without_overridden(generated: list[dict], overlay) -> list[dict]:
    """The generated entries whose model_name the overlay does not list itself.

    A list merge appends, so an overlay entry with the same name would otherwise sit next
    to the generated one and LiteLLM would route the name to either."""
    if not isinstance(overlay, dict) or not isinstance(overlay.get("model_list"), list):
        return generated
    names = {e.get("model_name") for e in overlay["model_list"] if isinstance(e, dict)}
    return [e for e in generated if e["model_name"] not in names]


def _active_profiles(config_dir: Path) -> set[str]:
    """COMPOSE_PROFILES is read from the root .env, which is what compose
    itself uses; deployment.yaml only mirrors it."""
    raw = common.parse_env_file(config_dir / ".env").get("COMPOSE_PROFILES", "")
    return {p.strip() for p in raw.split(",") if p.strip()}


def _profile_layers(config_dir: Path) -> list[dict]:
    """One add-on-shaped layer per active profile that ships fragments."""
    active = _active_profiles(config_dir)
    return [{"path": path} for profile, path in PROFILE_FRAGMENTS.items() if profile in active]


def _active_layers(config_dir: Path) -> list[dict]:
    """The fragment layers between the repo base and the overlay, in merge order."""
    return _profile_layers(config_dir) + deployment.active_addons(deployment.load(config_dir))


def unreadable_paths(config_dir: Path) -> list[str]:
    """The rendered paths of CONTAINER_READ_PATHS a container that runs as an account of its
    own cannot read: a file not everyone may read, a folder not everyone may list and search.
    Relative to `config_dir`, with the mode, in order; a path not rendered yet is no finding.
    Symbolic links are not followed (the overlay is never linked into the rendered tree)."""
    found: list[str] = []
    for rel_path in CONTAINER_READ_PATHS:
        top = config_dir / rel_path
        if top.is_symlink() or not top.exists():
            continue
        walked = [top]
        if top.is_dir():
            for folder, dirs, files in os.walk(top, followlinks=False):
                dirs.sort()
                walked += [Path(folder) / name for name in sorted(dirs + files)]
        for path in walked:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                continue
            needed = 0o005 if stat.S_ISDIR(info.st_mode) else 0o004
            mode = stat.S_IMODE(info.st_mode)
            if mode & needed != needed:
                found.append(f"{path.relative_to(config_dir).as_posix()} ({mode:o})")
    return found


def ensure_names_folder(config_dir: Path) -> None:
    """The folder of the installation register, which papaia-connect mounts: made before
    Compose would create it as root. A link in its place would mount whatever it points
    to. Where a root run takes no state file (a linked or group-writable configuration
    directory), the folder is made by `_open_names_folder`."""
    from . import config_owner  # POSIX only

    folder = name_layers.installation_register_path(config_dir).parent
    if folder.is_symlink():
        raise RenderError(f"names of installed add-ons: {folder} is a link; remove it")
    try:
        name_layers.ensure_shared_folder(config_dir)
    except (name_layers.StateError, OSError) as exc:
        if not config_owner.refused_for_root(config_dir, "security"):
            raise RenderError(f"names of installed add-ons: {exc}") from exc
        try:
            _open_names_folder(Path(config_dir), folder)
        except (OSError, config_owner.OwnerError) as failed:
            raise RenderError(f"names of installed add-ons: {failed}") from failed


def _open_names_folder(config_dir: Path, folder: Path) -> None:
    """The folder of the installation register for a root run where the group may write:
    every folder is opened below its parent, never through a link, a missing one is handed
    to the owner of the configuration directory (lib/config_owner.py), and only the folder
    of the register is made readable for the service that mounts it."""
    from . import config_owner  # POSIX only

    # The configuration directory is the one the command was given, linked or not.
    path = config_dir.resolve()
    fd = os.open(path, config_owner.DIR_FLAGS)
    try:
        owner = config_owner.owner_of(os.fstat(fd))
        for part in folder.relative_to(config_dir).parts:
            path = path / part
            below = config_owner.open_folder(fd, part, owner, path, create=True)
            os.close(fd)
            fd = below
            config_owner.check_folder(fd, (0, owner[0]), path, private=False)
        os.fchmod(fd, 0o755)
    finally:
        os.close(fd)


def ensure_gateway_alias(config_dir: Path, repo_root: Path) -> None:
    """Which gateway serves the consumers (PAPAIA_MODEL_GATEWAY), checked, and the alias of
    LiteLLM's service that follows from it (lib/gateway_address.py), written into the root
    .env and its copy in the checkout before `up`: the value is an edit of one line, by
    hand or by an upgrade's change, and the alias must never stay behind it."""
    root = common.parse_env_file(config_dir / ".env")
    value = str(root.get(gateway_address.SETTING) or "").strip()
    if value and value not in gateway_address.GATEWAYS:
        raise RenderError(
            f"{gateway_address.SETTING} takes {' or '.join(gateway_address.GATEWAYS)}; "
            "set it with 'papaia-ctl setup --model-gateway=...'"
        )
    if value == gateway_address.AGENTGATEWAY and (
        gateway_address.AGENTGATEWAY not in common.cluster_profiles(root)
    ):
        raise RenderError(
            f"{gateway_address.SETTING}=agentgateway, but the profile agentgateway is off; "
            "run 'papaia-ctl setup --model-gateway=agentgateway'"
        )
    alias = gateway_address.litellm_alias(root)
    for path in (config_dir / ".env", repo_root / "src" / ".env"):
        if not path.is_file():
            continue
        stored = common.parse_env_file(path).get(gateway_address.ALIAS_KEY, "")
        if (stored or gateway_address.NAME) != alias:
            common.write_env_file(path, {gateway_address.ALIAS_KEY: alias})


def render(config_dir: Path, repo_root: Path) -> None:
    # First: the realm (bake_realm_secrets) and Mein Bereich (ensure_me_mail) read the
    # relay's sender name, so it follows a renamed installation before either is rendered.
    ensure_relay_sender(config_dir, repo_root)
    # The private keys of Keycloak's TLS out of certs/, which many services mount (an older
    # release or restore point keeps them there), before any of them starts.
    for name in local_ca.secure(config_dir):
        print(f"Moved certs/{name} to {local_ca.KEYS_DIR}/{name}.", file=sys.stderr)
    from . import realm_sync  # it imports the render path

    try:
        memory_profile.ensure_files(
            config_dir, _active_profiles(config_dir),
            four_eyes=not realm_sync.self_approval_allowed(config_dir),
        )
    except memory_profile.MemoryProfileError as exc:
        raise RenderError(str(exc)) from exc
    active_addons = _active_layers(config_dir)

    # Mounted into services that run as accounts of their own: folders an earlier run made
    # under `umask 077` are opened here too.
    common.share_dir(config_dir / "certs")
    common.share_dir(config_dir / "certs" / "trust")

    for target in BASE_RENDER_TARGETS:
        base_path = repo_root / "src" / target
        if base_path.is_dir():
            _render_dir(target, repo_root, config_dir, active_addons)
            common.share_tree(config_dir / target)
        else:
            _render_file(target, repo_root, config_dir, active_addons)

    # The bridge to an external Keycloak, whose configuration names the realm.
    try:
        idp_bridge.render(config_dir)
    except (idp_bridge.IssuerError, OSError) as exc:
        raise RenderError(f"idp-bridge: {exc}") from exc
    ensure_gateway_alias(config_dir, repo_root)
    model_usage.note_litellm(
        config_dir, common.cluster_profiles(common.parse_env_file(config_dir / ".env")))
    try:
        model_gateway.check_gateway_env(
            common.parse_env_file(config_dir / "ai" / "litellm" / ".env")
        )
    except model_gateway.ModelGatewayError as exc:
        raise RenderError(str(exc)) from exc
    # The route file the gateway reads (alias -> data class), before `up` mounts it.
    try:
        model_routes.render(config_dir)
    except model_routes.ModelRoutesError as exc:
        raise RenderError(f"model gateway: {exc}") from exc
    except OSError as exc:
        raise RenderError(f"model gateway: the route file cannot be written: {exc}") from exc
    # The gateway's audit outbox (refusals of the class guard), before `up` mounts it.
    try:
        model_gateway.ensure_outbox(config_dir)
    except model_gateway.ModelGatewayError as exc:
        raise RenderError(f"model gateway: {exc}") from exc

    render_litellm_config_label(config_dir)
    _render_memory_tools(config_dir, repo_root)
    render_librechat_config_label(config_dir)
    render_librechat_addon_content(config_dir, repo_root)
    for warning in render_docker_gate_projects(config_dir, repo_root):
        logger.warning("%s", warning)
    bake_realm_secrets(repo_root, config_dir)

    # The exit is always on (profile `egress`); its configuration follows every change
    # of the active add-ons and of the protected hosts.
    try:
        egress.render(config_dir, repo_root)
    except egress.EgressError as exc:
        raise RenderError(str(exc)) from exc
    # The one direct route, to the SQL source: its host rules, and one add-on with
    # `mcp-mssql` at most (docs/network.md).
    try:
        sql_uplink.render_rules(config_dir)
        sql_uplink.sql_addon(config_dir, repo_root)
    except (sql_uplink.SqlUplinkError, egress.EgressError) as exc:
        raise RenderError(str(exc)) from exc

    ensure_lifecycle_key(config_dir)
    ensure_lifecycle_journal(config_dir, repo_root)
    render_manager_journal_mount(config_dir)
    render_memory_journal(config_dir)
    # The logins of papaia-replay (chat role password, gateway key), in the folder its
    # container mounts; Compose must not create it (docs/replay.md).
    try:
        replay_access.render(config_dir)
    except (replay_access.ReplayAccessError, OSError) as exc:
        raise RenderError(f"papaia-replay: {exc}") from exc
    # The key of the chat relay and the folder of its list of allowed servers, both
    # mounted by its container; Compose must not create them (docs/chat-relay.md).
    try:
        chat_relay.render(config_dir)
        # The relay's list: the confirmed opt-ins of running add-ons (lib/chat_optin.py).
        chat_optin.render_list(config_dir, repo_root)
    except (chat_relay.ChatRelayError, chat_optin.OptInError, OSError) as exc:
        raise RenderError(f"papaia-chat-relay: {exc}") from exc
    # The folder of the platform halt, mounted read-only by the services that act;
    # Compose must not create it (docs/halt.md).
    try:
        halt.ensure_dir(config_dir)
    except (halt.HaltError, OSError) as exc:
        raise RenderError(f"the folder of the platform halt: {exc}") from exc
    # The ledger of erasures in agentgateway's request log, mounted by its upkeep. Made also
    # while the profile is off: a restore can switch it on, and state/ is not restored.
    try:
        model_usage.ensure_ledger_dir(config_dir)
    except OSError as exc:
        raise RenderError(f"the folder of the request log's erasures: {exc}") from exc
    # agentgateway, the second model gateway: after the gateway configuration, the route
    # file and the folders its services mount.
    try:
        for warning in agentgateway.render(config_dir, repo_root):
            logger.warning("agentgateway: %s", warning)
    except (agentgateway.AgentGatewayError, OSError) as exc:
        raise RenderError(f"agentgateway: {exc}") from exc
    # The status sync of the federation (security/idp.yaml): its key and the file
    # papaia-lifecycle reads, both in the folder the container mounts.
    try:
        federation.render(config_dir)
    except (federation.FederationError, service_account_keys.KeyFileError) as exc:
        raise RenderError(str(exc)) from exc
    ensure_people_key(config_dir)
    ensure_audit_report_key(config_dir)
    ensure_me_secrets(config_dir)
    ensure_me_mail(config_dir, repo_root)

    profiles = _active_profiles(config_dir)
    if "connect" in profiles:
        ensure_names_folder(config_dir)
    # The knowledge map is a generated artifact like the baked realm, not a
    # merge target; it is rendered only while its profile is active so a lean
    # installation's output stays byte-identical.
    if "knowledge-map" in profiles:
        try:
            warnings = knowledge_map.render(
                config_dir,
                repo_root,
                profiles,
                deployment.active_addons(deployment.load(config_dir)),
            )
        except knowledge_map.KnowledgeMapError as exc:
            raise RenderError(str(exc)) from exc
        for warning in warnings:
            logger.warning("%s", warning)
    render_knowledge_map_telemetry(config_dir)

    # The platform catalog follows every change of the add-ons, their state and the
    # active profiles; it is written only when its content changed.
    try:
        catalog.render(config_dir, repo_root)
    except catalog.CatalogError as exc:
        raise RenderError(f"platform catalog: {exc}") from exc
    # The models behind the aliases, for what a module shows to persons.
    try:
        model_names.render(config_dir)
    except catalog.CatalogError as exc:
        raise RenderError(f"platform folder: {exc}") from exc
    # The workplace presets next to it. A preset that does not pass is left out with a
    # warning and never stops a render.
    try:
        work_presets.render(config_dir, repo_root)
    except catalog.CatalogError as exc:
        raise RenderError(f"workplace presets: {exc}") from exc
    # Mein Bereich (profile `me`): its module list and the module CAs, and the folder of
    # the azp allow-list of prefs, before `up` mounts them (Compose must not create them).
    from . import me_area  # it imports realm_sync, which imports the render path

    try:
        me_area.render(config_dir, repo_root)
    except (me_area.rs.RealmSyncError, OSError) as exc:
        raise RenderError(f"Mein Bereich: {exc}") from exc
    # The knowledge map (profile `knowledge-map`): the folders of its azp allow list and
    # of the catalog it mounts, and the list until the realm sync writes it (or removes
    # it with the profile off).
    from . import knowledge_map_access  # it imports realm_sync, like me_area

    try:
        knowledge_map_access.render(config_dir)
    except (knowledge_map_access.rs.RealmSyncError, OSError) as exc:
        raise RenderError(f"knowledge map: {exc}") from exc
    # The azp allow list of every audience an active add-on declares: its folder and,
    # until the realm sync writes the pairings, an empty list (lib/addon_azp.py).
    from . import addon_azp  # it imports realm_sync, like me_area

    try:
        addon_azp.render(config_dir, repo_root)
    except (addon_azp.rs.RealmSyncError, OSError) as exc:
        raise RenderError(f"add-on azp allow lists: {exc}") from exc
    # The list of the accounts that may list the persons of their module: the folder
    # papaia-people mounts and, until the realm sync writes it, an empty list.
    from . import people_members  # it imports realm_sync, like me_area

    try:
        people_members.render(config_dir, _active_profiles(config_dir))
    except (addon_azp.rs.RealmSyncError, OSError) as exc:
        raise RenderError(f"module members: {exc}") from exc


LIFECYCLE_ACCOUNT = "svc-papaia-lifecycle"


def ensure_lifecycle_key(config_dir: Path) -> None:
    """With the `lifecycle` profile, the key pair of svc-papaia-lifecycle exists before
    `up`: the container mounts its folder and Compose must not create it. The realm sync
    registers the public key after the start."""
    if "lifecycle" not in _active_profiles(config_dir):
        return
    keys = service_account_keys.KeyStore(config_dir / "security" / "service-accounts")
    try:
        if keys.public_jwk(LIFECYCLE_ACCOUNT) is None:
            keys.generate(LIFECYCLE_ACCOUNT)
    except service_account_keys.KeyFileError as exc:
        raise RenderError(str(exc)) from exc


PEOPLE_ACCOUNT = "svc-papaia-people"


def ensure_people_key(config_dir: Path) -> None:
    """With the `people` profile, the key pair of svc-papaia-people exists before `up`:
    the container mounts its folder and Compose must not create it. The realm sync
    registers the public key after the start."""
    if "people" not in _active_profiles(config_dir):
        return
    keys = service_account_keys.KeyStore(config_dir / "security" / "service-accounts")
    try:
        if keys.public_jwk(PEOPLE_ACCOUNT) is None:
            keys.generate(PEOPLE_ACCOUNT)
    except service_account_keys.KeyFileError as exc:
        raise RenderError(str(exc)) from exc


AUDIT_REPORT_ACCOUNT = "svc-papaia-audit-report"


def ensure_audit_report_key(config_dir: Path) -> None:
    """With the `audit` profile, the key pair of svc-papaia-audit-report exists before
    `up`: papaia-audit mounts its folder and Compose must not create it. The realm sync
    registers the public key after the start."""
    if "audit" not in _active_profiles(config_dir):
        return
    keys = service_account_keys.KeyStore(config_dir / "security" / "service-accounts")
    try:
        if keys.public_jwk(AUDIT_REPORT_ACCOUNT) is None:
            keys.generate(AUDIT_REPORT_ACCOUNT)
    except service_account_keys.KeyFileError as exc:
        raise RenderError(str(exc)) from exc


def ensure_me_secrets(config_dir: Path) -> None:
    """With the `me` profile, the file secrets of the profile exist before `up`, written
    from their generated values in infra/me/.env (src/infra/me/docker-compose.yml). The
    folder is the owner's alone; the file is readable inside the containers that mount
    it (prefs as 10001, prefs-db as postgres), like the 0444 file of a Docker secret.

    The file is written only when the value changed: prefs and prefs-db mount it as a
    single file, and a running prefs would lose it on every render (write_if_changed)."""
    if "me" not in _active_profiles(config_dir):
        return
    values = common.parse_env_file(config_dir / "infra" / "me" / ".env")
    for name, rel in me_profile.FILE_SECRETS.items():
        value = values.get(name, "")
        if not value or value.startswith("GENERATE_"):
            raise RenderError(
                f"infra/me/.env: {name} is not generated yet; run 'papaia-ctl setup'"
            )
        path = config_dir / rel
        common.ensure_dir(path.parent)
        os.chmod(path.parent, 0o700)
        # The temp file is 0600 until it has the value; the folder is 0700 already.
        common.write_if_changed(path, value, mode=0o644)


RELAY_SENDER_WRITER = "papaia-ctl/relay-sender"
RELAY_ENV_REF = f"{smtp.MODULE_DIR}/.env"


def ensure_relay_sender(
    config_dir: Path, repo_root: Path, *, installation_name: str | None = None
) -> list[str]:
    """The relay's sender name and From header follow the name of the installation (the
    catalog's) on every render of `start` and of the add-on commands, as they do on every
    setup run (resolve._follow_installation_name). After a rename without setup
    (`papaia-ctl settings set branding.name`, the manager's settings page) the relay and
    Mein Bereich then send under the same name from the next start on.

    Only a relay with a stored sender address is touched, whether its profile is on or
    off (setup keeps its settings either way), and nothing else of it changes. The header
    is part of the relay's service definition, so the `up` of that start recreates the
    relay. A name or address the relay cannot send with stops the render with its source
    named; nothing is written then. A change is one `papaia.audit/1` row naming the
    variables, never their values. Returns the names that changed."""
    from . import realm_sync as rs  # the realm sync imports the render path

    path = config_dir / RELAY_ENV_REF
    if not path.is_file():
        return []
    current = common.parse_env_file(path)
    if not current.get(smtp.KEY_FROM, "").strip():
        return []
    try:
        address = smtp.validate_address(current[smtp.KEY_FROM])
    except smtp.SmtpConfigError as exc:
        raise RenderError(f"{RELAY_ENV_REF}: {exc}") from exc
    try:
        if installation_name is None:
            installation_name = catalog.installation_name(config_dir)
        name = smtp.validate_display_name(installation_name)
    except catalog.CatalogError as exc:
        raise RenderError(f"{RELAY_ENV_REF}: platform catalog: {exc}") from exc
    except smtp.SmtpConfigError as exc:
        raise RenderError(
            f"{RELAY_ENV_REF}: the name of the installation ('{installation_name}') is the"
            f" sender name of every mail and cannot be used as it is: {exc} Change `name` in"
            " overlay/platform/branding.yaml."
        ) from exc
    wanted = {
        smtp.KEY_FROM_NAME: name,
        smtp.KEY_FROM_HEADER: smtp.sender_header(name, address),
    }
    changed = [key for key, value in wanted.items() if current.get(key, "") != value]
    if changed:
        change = rs.Change(
            "env_file", RELAY_ENV_REF, "sender name of the mail relay written", "env.write"
        )
        with rs.AuditLog(
            rs.audit_path(config_dir), rs.new_correlation_id(), writer=RELAY_SENDER_WRITER
        ) as audit:
            try:
                # Only these lines change; every other line of the file stays as it is.
                common.write_env_file(path, wanted)
            except OSError:
                audit.write(change, "error", "io", host=True)
                raise
            audit.write(
                change, "allowed", host=True, detail={"objects": changed, "count": len(changed)}
            )
    # The checkout's copy (materialised before the render of `start`) follows at once, so
    # the `up` of this start already recreates the relay with the new header. It mirrors
    # the audited configuration file and gets no row of its own.
    checkout = repo_root / "src" / RELAY_ENV_REF
    if checkout.is_file():
        copy = common.parse_env_file(checkout)
        if any(copy.get(key, "") != value for key, value in wanted.items()):
            common.write_env_file(checkout, wanted)
    return changed


ME_MAIL_WRITER = "papaia-ctl/me-mail"
ME_ENV_REF = "infra/me/.env"


def ensure_me_mail(
    config_dir: Path, repo_root: Path, *, installation_name: str | None = None
) -> list[str]:
    """The settings of prefs for the test message by mail (me_profile.mail_env), written
    into infra/me/.env of the configuration and, where it exists, of the checkout, before
    `up`: the relay's name while the profiles `me` and `smtp` are on, its sender address,
    the name of the installation (the catalog's, the one the relay writes into From) and
    the https link to the page "Benachrichtigungen". A value prefs would refuse stops the
    render with the variable named; nothing is written then. A change is one
    `papaia.audit/1` row naming the variables, never their values. Returns the names that
    changed."""
    from . import realm_sync as rs  # the realm sync imports the render path

    root = common.parse_env_file(config_dir / ".env")
    relay = common.parse_env_file(config_dir / smtp.MODULE_DIR / ".env")
    path = config_dir / ME_ENV_REF
    try:
        if installation_name is None:
            installation_name = catalog.installation_name(config_dir)
        wanted = me_profile.mail_env(
            profiles=common.cluster_profiles(root),
            public_url=root.get("ME_PUBLIC_URL", ""),
            relay=relay,
            installation_name=installation_name,
        )
    except (catalog.CatalogError, me_profile.MeProfileError) as exc:
        raise RenderError(f"{ME_ENV_REF}: {exc}") from exc
    if not path.is_file():
        return []
    current = common.parse_env_file(path)
    changed = [name for name in me_profile.MAIL_DERIVED if current.get(name, "") != wanted[name]]
    if changed:
        change = rs.Change("env_file", ME_ENV_REF, "mail settings of prefs written", "env.write")
        with rs.AuditLog(
            rs.audit_path(config_dir), rs.new_correlation_id(), writer=ME_MAIL_WRITER
        ) as audit:
            try:
                # Only these lines change; every other line of the file stays as it is.
                common.write_env_file(path, wanted)
            except OSError:
                audit.write(change, "error", "io", host=True)
                raise
            audit.write(
                change, "allowed", host=True, detail={"objects": changed, "count": len(changed)}
            )
    # The checkout's copy (materialised before the render of `start`) follows at once, so
    # this start already runs with the values. It is a mirror of the audited configuration
    # file, written from it, so it gets no row of its own; the same holds for setup, which
    # writes these values with every other derived value of the tree (resolve_me_mail).
    checkout = repo_root / "src" / ME_ENV_REF
    if checkout.is_file():
        copy = common.parse_env_file(checkout)
        if any(copy.get(name, "") != value for name, value in wanted.items()):
            common.write_env_file(checkout, wanted)
    return changed


ERASURE_KEY_FILE = Path("security") / "erasure-hmac"
JOURNAL_FOLDER = "erasure-journal"
# The backup target the journal folder was set up on; its folder must exist from then on.
JOURNAL_TARGET_FILE = Path("security") / "erasure-journal-target"
_ERASURE_KEY_TEXT = re.compile(rb"[0-9A-Fa-f]{64,2048}\r?\n?")


def ensure_lifecycle_journal(config_dir: Path, repo_root: Path | None = None) -> None:
    """With the `lifecycle` profile, the installation key `erasure-hmac` and the journal
    folder `$PAPAIA_BACKUP_DIR/erasure-journal` exist before `up`; the container mounts
    both and Compose must not create them (sicherheit §4.9). The key is made once and
    kept: a new key would cut every journal entry off from its person. It lives in the
    configuration directory, so it is part of the backup, never next to the journal.

    The backup target itself is never created, and the journal folder only once per
    target (recorded in `security/erasure-journal-target`): a missing folder after that
    is an unmounted target, whose empty mount point must not become an empty journal on
    the host's own disk (RE-06, betrieb BE-16a Nr. 2a (e)).

    Without the profile the key is still made when an active add-on of `repo_root` has
    erasure writers (lib/erasure_journal.py, `writer_addons`): such an add-on mounts the
    key in any case and keeps its journal as a local copy until the profile is on. The
    journal folder and the backup target stay untouched then."""
    if "lifecycle" not in _active_profiles(config_dir):
        if repo_root is not None and _erasure_writers(config_dir, repo_root):
            ensure_erasure_key(config_dir)
        return
    backup_dir = common.parse_env_file(config_dir / ".env").get("PAPAIA_BACKUP_DIR", "")
    if not backup_dir:
        raise RenderError("the lifecycle profile needs PAPAIA_BACKUP_DIR (the erasure journal)")
    if not Path(backup_dir).is_absolute():
        raise RenderError(f"PAPAIA_BACKUP_DIR must be an absolute path, not {backup_dir!r}")
    ensure_erasure_key(config_dir)
    _ensure_journal_folder(config_dir, Path(backup_dir))


def _erasure_writers(config_dir: Path, repo_root: Path) -> list[str]:
    try:
        return erasure_journal.writer_addons(config_dir, repo_root)
    except erasure_journal.ErasureJournalError as exc:
        raise RenderError(str(exc)) from exc


def ensure_erasure_key(config_dir: Path) -> None:
    """Make the installation key `security/erasure-hmac` once (mode 0600), or check the one
    there. An empty directory in its place is what Docker leaves when a container mounted
    the key before it existed: it holds nothing and is replaced by the key. Any other
    directory stops the render, since it is not the core's."""
    key = config_dir / ERASURE_KEY_FILE
    key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        st = os.lstat(key)
    except FileNotFoundError:
        st = None
    if st is not None and stat.S_ISDIR(st.st_mode):
        try:
            key.rmdir()
        except OSError as exc:
            raise RenderError(
                f"{key} (erasure-hmac) is a directory that is not empty; the key belongs "
                "there. Check what it holds, move it away and run again."
            ) from exc
        print(
            f"WARNING: removed the empty directory {key} that Docker had created in place "
            "of the installation key erasure-hmac; the key is made now.",
            file=sys.stderr,
        )
    try:
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        _check_erasure_key(key)
    else:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(secrets.token_hex(32) + "\n")


def _ensure_journal_folder(config_dir: Path, backup_dir: Path) -> None:
    folder = backup_dir / JOURNAL_FOLDER
    marker = config_dir / JOURNAL_TARGET_FILE
    try:
        recorded = marker.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        recorded = None
    if folder.is_dir():
        if recorded != str(backup_dir):
            _write_journal_target(marker, backup_dir)
        return
    if recorded == str(backup_dir):
        raise RenderError(
            f"the erasure journal {folder} is missing: the backup target is not mounted. "
            "Mount it and run again. Only if the target was replaced by a new, empty one, "
            "create the folder (mode 0700): papaia-lifecycle then writes its local copy "
            "of the journal into it."
        )
    if not backup_dir.is_dir():
        raise RenderError(
            f"the backup target PAPAIA_BACKUP_DIR={backup_dir} does not exist: create or "
            "mount it before the lifecycle profile is switched on (the erasure journal "
            "lives there)"
        )
    folder.mkdir(mode=0o700)
    _write_journal_target(marker, backup_dir)


def _write_journal_target(marker: Path, backup_dir: Path) -> None:
    common.atomic_write_private(marker, f"{backup_dir}\n")


# papaia-manager mounts the backup target read-write at its host path, for the catalogue
# of restore points and `papaia-ctl backup|restore --backup-dir` (src/manager). The journal
# folder in it is papaia-lifecycle's alone (lib/erasure_journal.py): this override mounts
# the folder read-only over the manager's view of the target, and of the workspace when
# the target lies in it. Written only while the folder exists, since Compose must not
# create it.
MANAGER_JOURNAL_OVERRIDE = "overrides/docker-compose.manager-erasure-journal.override.yml"
MANAGER_SERVICE = "papaia-manager"


def render_manager_journal_mount(config_dir: Path) -> None:
    """Write the manager's read-only mount of the journal folder while the `lifecycle` and
    `manager` profiles are on and the folder exists; remove it otherwise."""
    override_path = config_dir / MANAGER_JOURNAL_OVERRIDE
    profiles = _active_profiles(config_dir)
    backup_dir = common.parse_env_file(config_dir / ".env").get("PAPAIA_BACKUP_DIR", "")
    folder = Path(backup_dir) / JOURNAL_FOLDER if backup_dir else None
    if (
        not {"lifecycle", "manager"} <= profiles
        or folder is None
        or not folder.is_absolute()
        or not folder.is_dir()
    ):
        override_path.unlink(missing_ok=True)
        return
    override = {
        "services": {
            MANAGER_SERVICE: {
                "volumes": [{
                    "type": "bind",
                    "source": str(folder),
                    "target": str(folder),
                    "read_only": True,
                    "bind": {"create_host_path": False},
                }]
            }
        }
    }
    override_path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(override_path, _dump_override(override))


MEMORY_JOURNAL_OVERRIDE = "overrides/docker-compose.memory-erasure-journal.override.yml"
_MEMORY_JOURNAL_KEY = "/run/papaia/erasure-hmac"


def _hand_over(path: Path, owner: int) -> None:
    """After a `start` as root: the service runs as `owner` and has to open its file."""
    if getattr(os, "geteuid", lambda: -1)() != 0 or not path.is_file():
        return
    try:
        if os.lstat(path).st_uid != owner:
            os.chown(path, owner, -1, follow_symlinks=False)
    except OSError as exc:  # a target that does not let root change owners
        print(f"WARNING: {path} cannot be handed to user {owner} ({exc.strerror}); "
              "papaia-memory cannot open it until it belongs to that user", file=sys.stderr)


def render_memory_journal(config_dir: Path) -> None:
    """papaia-memory's own journal file and the installation key, mounted into its two
    services while the `lifecycle` and `memory` profiles are on; nothing without them."""
    override_path = config_dir / MEMORY_JOURNAL_OVERRIDE
    try:
        folder = erasure_journal.journal_folder(config_dir)
        found = erasure_journal.core_modules(config_dir)
        if folder is None or not found:
            override_path.unlink(missing_ok=True)
            return
        ((module, services),) = found.items()
        problem = erasure_journal.missing_journal(folder, module)
        if problem is not None:
            raise RenderError(problem)
        owner = os.stat(config_dir).st_uid
        erasure_journal.ensure_journal_file(
            folder, module, owner, create=erasure_journal.lifecycle_creator(config_dir))
        _hand_over(folder / f"{module}.jsonl", owner)
    except erasure_journal.ErasureJournalError as exc:
        raise RenderError(str(exc)) from exc
    override = erasure_journal.module_override(folder, module, list(services))
    for body in override["services"].values():
        body["volumes"].append({
            "type": "bind", "source": str(config_dir / ERASURE_KEY_FILE),
            "target": _MEMORY_JOURNAL_KEY, "read_only": True,
            "bind": {"create_host_path": False}})
        body["environment"] = {
            "MEMORY_JOURNAL": f"{erasure_journal.CONTAINER_DIR}/{module}.jsonl",
            "MEMORY_JOURNAL_KEY": _MEMORY_JOURNAL_KEY}
    override_path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(override_path, _dump_override(override))


# How long the map server keeps routing telemetry is resolved by
# lib/knowledge_map.telemetry_retention: 0 by default under professional secrecy, which
# Compose cannot derive from the setting. Where the result is not the compose file's own
# default, an override carries it. It wins over the compose file, so it only sets a default:
# a value of the shell or the root `.env` still counts, and the module's `.env`, which an
# override does not read, is taken into that default.
KNOWLEDGE_MAP_TELEMETRY_OVERRIDE = "overrides/docker-compose.knowledge-map-telemetry.override.yml"
KNOWLEDGE_MAP_SERVICE = "knowledge-map-mcp"


def render_knowledge_map_telemetry(config_dir: Path) -> None:
    """Write the override of the map's retention while the `knowledge-map` profile is on
    and the retention is not the compose file's default; remove it otherwise."""
    override_path = config_dir / KNOWLEDGE_MAP_TELEMETRY_OVERRIDE
    days = None
    if "knowledge-map" in _active_profiles(config_dir):
        try:
            # None for a value that is no number: the map server refuses that one.
            days = knowledge_map.telemetry_retention(config_dir)["retention_days"]
        except knowledge_map.KnowledgeMapError as exc:
            raise RenderError(str(exc)) from exc
    if days in (None, knowledge_map.DEFAULT_RETENTION_DAYS):
        override_path.unlink(missing_ok=True)
        return
    environment = {knowledge_map.RETENTION_VAR: f"${{{knowledge_map.RETENTION_VAR}:-{days}}}"}
    override = {"services": {KNOWLEDGE_MAP_SERVICE: {"environment": environment}}}
    override_path.parent.mkdir(parents=True, exist_ok=True)
    common.atomic_write(override_path, _dump_override(override))


def _check_erasure_key(key: Path) -> None:
    st = os.lstat(key)
    if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
        raise RenderError(f"{key} (erasure-hmac) must be a regular file with mode 0600")
    if not _ERASURE_KEY_TEXT.fullmatch(key.read_bytes()) or len(key.read_bytes().strip()) % 2:
        raise RenderError(f"{key} (erasure-hmac) must hold the key as 64 to 2048 hex digits")


class _QuotedStrings(yaml.SafeDumper):
    """Writes every string double-quoted and leaves booleans and numbers alone. safe_dump
    leaves some number-like hashes plain, and Compose reads those as floats (`0e17...`
    becomes "0"), which would let two different labels compare equal."""


_QuotedStrings.add_representer(
    str, lambda dumper, value: dumper.represent_scalar("tag:yaml.org,2002:str", value, style='"')
)


def _dump_override(override: dict) -> str:
    """A generated Compose override whose labels carry a hash or a random value."""
    return common.with_generated_marker(
        yaml.dump(override, Dumper=_QuotedStrings, sort_keys=False, default_flow_style=False)
    )


# LiteLLM reads its configuration, a bind mount, only when it starts, and a changed file
# leaves the service's Compose hash as it was. The override labels the service with a hash
# of the rendered file, so `start` recreates LiteLLM when the configuration changes (a
# LocalAI model line activated, an edit of the LiteLLM overlay) and leaves it running
# otherwise.
LITELLM_CONFIG_OVERRIDE = "overrides/docker-compose.litellm-config.override.yml"


# LibreChat reads librechat.yaml only at its start, and a running container keeps the file it
# mounted. The hash label recreates it at the next `start` when the rendered file changed (an
# overlay edit, the tools of chat.default_tools) and leaves it running otherwise.
LIBRECHAT_CONFIG_OVERRIDE = "overrides/docker-compose.librechat-config.override.yml"


def render_librechat_config_label(config_dir: Path) -> None:
    """Write the override that labels `librechat` with a hash of its rendered configuration,
    or remove it while there is no rendered configuration."""
    override_path = config_dir / LIBRECHAT_CONFIG_OVERRIDE
    try:
        content = (config_dir / LIBRECHAT_CONFIG).read_bytes()
    except FileNotFoundError:
        override_path.unlink(missing_ok=True)
        return
    service: dict = {"labels": {"org.papaia.config-hash": hashlib.sha256(content).hexdigest()[:16]}}
    environment = memory_profile.chat_environment(config_dir)
    if environment:
        service["environment"] = environment
    # With a secret in it the file is the owner's alone; only Compose reads it.
    common.atomic_write(override_path, _dump_override({"services": {"librechat": service}}),
                        mode=0o600 if environment else common.SHARED_FILE_MODE)


def _render_memory_tools(config_dir: Path, repo_root: Path) -> None:
    """The classes of the chat's tool servers for the memory hook of the gateway. Whatever
    keeps them from being read leaves the servers out: their calls then carry no memory."""
    if memory_profile.PROFILE not in _active_profiles(config_dir):
        memory_profile.write_tools(config_dir, {})
        return  # without the profile no catalog is built for nothing
    from . import chat_tools  # it imports the catalog, which imports the render path

    try:
        servers = chat_tools.available_servers(config_dir, repo_root) or []
    except chat_tools.ChatToolsError as exc:
        logger.warning("memory: no classes of the chat's tool servers (%s)", exc)
        servers = []
    memory_profile.write_tools(config_dir,
                               {s.name: s.data_class for s in servers
                                if s.described and not s.outside},
                               chat_tools.catalog_servers(config_dir, repo_root))


def render_litellm_config_label(config_dir: Path) -> None:
    """Write the override that labels `litellm` with a hash of its rendered configuration,
    or remove it while there is no rendered configuration."""
    override_path = config_dir / LITELLM_CONFIG_OVERRIDE
    try:
        content = (config_dir / LITELLM_CONFIG).read_bytes()
    except FileNotFoundError:
        override_path.unlink(missing_ok=True)
        return
    override = {
        "services": {
            "litellm": {
                "labels": {"org.papaia.config-hash": hashlib.sha256(content).hexdigest()[:16]}
            }
        }
    }
    common.atomic_write(override_path, _dump_override(override))


# The Docker socket broker (docs/docker-gate.md) answers for the containers of the compose
# projects in DOCKER_GATE_PROJECTS only; its compose file names the core's project. Every
# add-on runs as a compose project of its own (deployment.addon_project), so the manager
# saw none of them. The override adds the project of every active add-on, taken from
# deployment.yaml at each render (setup, start, addon install, remove and uninstall);
# nothing else, never a pattern. Without an active add-on there is no override and the
# compose file's value stands. The gate refuses more than MAX_GATE_PROJECTS names, so a
# longer list is not written: the gate keeps the core's project and the render warns.
DOCKER_GATE_OVERRIDE = "overrides/docker-compose.docker-gate-projects.override.yml"
DOCKER_GATE_SERVICE = "papaia-docker-gate"
# MAX_PROJECTS of src/infra/docker-gate/docker_gate.py.
MAX_GATE_PROJECTS = 32


def docker_gate_projects(config_dir: Path, repo_root: Path) -> list[str]:
    """The core's compose project, then the projects of the active add-ons in the order
    of deployment.yaml, each once. A name Compose would not take is left out."""
    core = (
        common.parse_env_file(config_dir / ".env").get("COMPOSE_PROJECT_NAME") or "papaia"
    ).strip()
    projects = [core]
    for entry in deployment.active_addons(deployment.load(config_dir) or {}):
        if not entry.get("name") or not isinstance(entry.get("path"), str):
            continue
        project = deployment.addon_project(entry, repo_root)
        if deployment.is_project_name(project) and project not in projects:
            projects.append(project)
    return projects


def render_docker_gate_projects(config_dir: Path, repo_root: Path) -> list[str]:
    """Write the override that names the add-on projects to the gate, or remove it while
    no add-on is active. Returns the warnings of the render."""
    override_path = config_dir / DOCKER_GATE_OVERRIDE
    projects = docker_gate_projects(config_dir, repo_root)
    if len(projects) > MAX_GATE_PROJECTS:
        override_path.unlink(missing_ok=True)
        return [
            f"the Docker gate takes at most {MAX_GATE_PROJECTS} compose projects and this "
            f"installation has {len(projects)} with its add-ons; the manager sees the "
            "containers of the core only"
        ]
    if len(projects) == 1:
        override_path.unlink(missing_ok=True)
        return []
    override = {
        "services": {
            DOCKER_GATE_SERVICE: {"environment": {"DOCKER_GATE_PROJECTS": ",".join(projects)}}
        }
    }
    common.atomic_write(override_path, _dump_override(override))
    return []


# Agents and prompts an add-on contributes to LibreChat (addon_api 4): files under
# <addon>/integration/ai/librechat/{agents,prompts}/, rendered as <addon>__<file> into
# $PAPAIA_CONFIG_DIR/ai/librechat/addon-{agents,prompts}/ and mounted by a generated
# override, whose label carries a hash of the content so `start` recreates LibreChat
# when it changes. Its init scripts upsert the files and delete what an add-on no
# longer provides.
LIBRECHAT_ADDON_CONTENT: dict[str, tuple[str, tuple[str, ...]]] = {
    "agents": ("addon-agents", (".yaml", ".yml")),
    "prompts": ("addon-prompts", (".md", ".markdown")),
}
LIBRECHAT_ADDON_OVERRIDE = "overrides/docker-compose.librechat-addons.override.yml"
_LIBRECHAT_DATA = "/app/api/data"


def _agent_problem(text: str, mcp_servers: set[str]) -> str | None:
    """Why an add-on agent file cannot be provisioned, or None. An agent that names
    an MCP server the rendered librechat.yaml lacks would appear without its tools."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return f"not valid YAML ({exc})"
    if not isinstance(doc, dict):
        return "not a mapping"
    missing = [k for k in ("id", "name", "provider", "model") if not doc.get(k)]
    if missing:
        return "missing " + ", ".join(missing)
    servers = doc.get("mcpServers") or []
    if not isinstance(servers, list) or not all(isinstance(s, str) for s in servers):
        return "has an mcpServers entry that is not a list of server names"
    unknown = [s for s in servers if s not in mcp_servers]
    if unknown:
        return "names MCP servers librechat.yaml does not define: " + ", ".join(unknown)
    return None


def render_librechat_addon_content(config_dir: Path, repo_root: Path) -> list[str]:
    """Render the LibreChat agents and prompts of the active add-ons and write or
    remove their override. Returns the warnings printed for skipped files."""
    rendered_yaml = config_dir / "ai" / "librechat" / "librechat.yaml"
    try:
        librechat = yaml.safe_load(rendered_yaml.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        librechat = {}
    mcp_servers = set((librechat.get("mcpServers") or {}) if isinstance(librechat, dict) else {})

    warnings: list[str] = []
    digest = hashlib.sha256()
    mounts: list[dict] = []
    addons = [a for a in deployment.active_addons(deployment.load(config_dir)) if a.get("name")]
    for kind, (dirname, suffixes) in LIBRECHAT_ADDON_CONTENT.items():
        out_dir = config_dir / "ai" / "librechat" / dirname
        if out_dir.exists():
            shutil.rmtree(out_dir)
        written = 0
        for addon in addons:
            src_dir = repo_root / addon["path"] / "integration" / "ai" / "librechat" / kind
            if not src_dir.is_dir():
                continue
            for src in sorted(src_dir.iterdir()):
                if not src.is_file() or src.suffix.lower() not in suffixes:
                    continue
                # A file that cannot be read is skipped like an invalid one: one broken
                # add-on file must not stop `start` for the whole stack.
                try:
                    content = src.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    warnings.append(
                        f"addon '{addon['name']}': {kind[:-1]} {src.name} cannot be read ({exc})"
                    )
                    continue
                if kind == "agents":
                    problem = _agent_problem(content, mcp_servers)
                    if problem:
                        warnings.append(f"addon '{addon['name']}': agent {src.name} {problem}")
                        continue
                name = f"{addon['name']}__{src.name}"
                common.atomic_write(out_dir / name, content)
                digest.update(f"{kind}/{name}\0{content}\0".encode())
                written += 1
        if written:
            mounts.append(
                {
                    "type": "bind",
                    "source": str(out_dir),
                    "target": f"{_LIBRECHAT_DATA}/{dirname}",
                    "read_only": True,
                }
            )

    for warning in warnings:
        print(f"WARNING: {warning} -- skipped", file=sys.stderr)

    override_path = config_dir / LIBRECHAT_ADDON_OVERRIDE
    if not mounts:
        # Removing the override changes LibreChat's labels too, so the next start
        # recreates it and its init scripts delete the agents and prompts of the
        # removed add-ons.
        override_path.unlink(missing_ok=True)
        return warnings
    override = {
        "services": {
            "librechat": {
                "volumes": mounts,
                "labels": {"org.papaia.addon-content": digest.hexdigest()[:16]},
            }
        }
    }
    common.atomic_write(override_path, _dump_override(override))
    return warnings


def librechat_addon_override_for(
    config_dir: Path, host_config_dir: str
) -> tuple[str, list[str]] | None:
    """The override of the add-ons' LibreChat content for a host whose config directory is
    `host_config_dir`, and the content directories it mounts there, relative to a config
    directory; None without add-on content (lib/topology.py)."""
    path = config_dir / LIBRECHAT_ADDON_OVERRIDE
    if not path.is_file():
        return None
    override = yaml.safe_load(path.read_text(encoding="utf-8"))
    content: list[str] = []
    for mount in override["services"]["librechat"]["volumes"]:
        # The mount target names the directory: `source` is spelled as the render's
        # --config-dir was, which need not be how this run spells it.
        rel = f"ai/librechat/{PurePosixPath(mount['target']).name}"
        mount["source"] = f"{host_config_dir}/{rel}"
        content.append(rel)
    return _dump_override(override), content


def _parse_structured(suffix: str, text: str, label: str):
    """Parse one layer. A layer that does not parse is a RenderError that names it (`label`)
    and, when the parser says, the line -- not a traceback: `start` renders before it brings
    anything up, so a typo in a hand-edited overlay would otherwise stop it with no hint."""
    if suffix in (".yaml", ".yml"):
        try:
            return yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            reason = str(getattr(exc, "problem", None) or "invalid YAML")
            if mark is None:
                raise RenderError(f"{label}: invalid YAML: {reason}") from exc
            line, column = mark.line + 1, mark.column + 1
            raise RenderError(
                f"{label}: invalid YAML at line {line}, column {column}: {reason}",
                line=line,
                column=column,
            ) from exc
    if suffix == ".json":
        try:
            return json.loads(text)
        except ValueError as exc:
            line = getattr(exc, "lineno", None)
            column = getattr(exc, "colno", None)
            where = f" at line {line}, column {column}" if line else ""
            raise RenderError(
                f"{label}: invalid JSON{where}: {getattr(exc, 'msg', exc)}",
                line=line,
                column=column,
            ) from exc
    return None


def _load_structured(path: Path, label: str | None = None):
    return _parse_structured(path.suffix, path.read_text(encoding="utf-8"), label or str(path))


def _dump_structured(suffix: str, data) -> str:
    if suffix in (".yaml", ".yml"):
        return yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
    if suffix == ".json":
        return json.dumps(data, indent=2, sort_keys=False) + "\n"
    raise RenderError(f"Cannot serialize unstructured suffix: {suffix}")


def _deep_merge(base, overlay):
    if isinstance(base, dict) and isinstance(overlay, dict):
        merged = dict(base)
        for key, value in overlay.items():
            merged[key] = _deep_merge(merged[key], value) if key in merged else value
        return merged
    if isinstance(base, list) and isinstance(overlay, list):
        # Append-and-dedup: overlay items not already present are appended.
        # repr() gives a stable content-identity key for dicts/lists/scalars.
        seen = {repr(x) for x in base}
        return list(base) + [x for x in overlay if repr(x) not in seen]
    # Scalars: the higher layer replaces the lower one wholesale.
    return overlay


# Stands for "the overlay file on disk" where `_effective_text` is also given a draft.
_ON_DISK = object()


def _model_spec_problems(merged: object) -> list[str]:
    """The model specs of the merged librechat.yaml that bind an MCP server it does not
    define: every name in `modelSpecs.list[].mcpServers` must be a key of `mcpServers`.
    LibreChat drops such a name without a word, and the spec keeps answering without the
    tools (a server renamed in the overlay, a spec that kept the old name)."""
    if not isinstance(merged, dict):
        return []
    specs = merged.get("modelSpecs")
    items = specs.get("list") if isinstance(specs, dict) else None
    if not isinstance(items, list):
        return []
    servers = merged.get("mcpServers")
    defined = sorted(servers) if isinstance(servers, dict) else []
    problems: list[str] = []
    for index, spec in enumerate(items):
        if not isinstance(spec, dict) or spec.get("mcpServers") is None:
            continue
        name = spec.get("name")
        label = f"'{name}'" if isinstance(name, str) and name else f"#{index + 1}"
        names = spec["mcpServers"]
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            problems.append(f"model spec {label}: mcpServers is not a list of server names")
            continue
        unknown = [n for n in names if n not in defined]
        if unknown:
            problems.append(
                f"model spec {label} names the MCP server(s) {', '.join(unknown)}, which "
                "mcpServers does not define (defined: " + (", ".join(defined) or "none") + ")"
            )
    return problems


def _merge_layer(merged, layer, label: str):
    """Merge one parsed layer onto what is below it. A mapping below takes only a mapping:
    anything else would replace the whole configuration with it."""
    if isinstance(merged, dict) and not isinstance(layer, dict):
        raise RenderError(
            f"{label}: the top level must be a mapping (key: value)", line=1, column=1
        )
    return _deep_merge(merged, layer)


def _without_missing_reranker(merged, overlay, config_dir: Path, repo_root: Path):
    """librechat.yaml whose web search ranks nothing while the reranker of the core has no
    model: the model gateway refuses the key of a consumer without a model, so each search
    would log a 401 (Fidonis/papaia#1083). With `none` the chat takes the passages in the
    order of the page, as it did after the refused request.

    Left alone: a `rerankerType` the overlay sets, any type but `jina`, and a Jina address
    other than the core's service, whose model the core does not know."""
    search = merged.get("webSearch") if isinstance(merged, dict) else None
    if not isinstance(search, dict) or search.get("rerankerType") != "jina":
        return merged
    own = overlay.get("webSearch") if isinstance(overlay, dict) else None
    if isinstance(own, dict) and "rerankerType" in own:
        return merged
    address = str(search.get("jinaApiUrl") or "").strip()
    if address in ("", "${JINA_API_URL}"):
        chat = common.parse_env_file(config_dir / "ai" / "librechat" / ".env")
        address = chat.get("JINA_API_URL", "").strip()
    if address and urlsplit(address).hostname != RERANKER_SERVICE:
        return merged
    shipped = common.parse_env_file(repo_root / "src" / RERANKER_DIR / ".env.example")
    model = common.parse_env_file(config_dir / RERANKER_DIR / ".env").get("RERANKER_MODEL", "")
    if model.strip() not in ("", shipped.get("RERANKER_MODEL", "").strip()):
        return merged
    return {**merged, "webSearch": {**search, "rerankerType": "none"}}


def _chat_route_class(
    repo_root: Path, config_dir: Path, active_addons: list[dict], librechat: object
) -> str:
    """The route class the chat hands to the RAG search server (lib/rag_chat.py): the lowest
    class of the gateway configuration this render writes, `public` when it has none or
    cannot be rendered (its own render then reports why)."""
    return rag_chat.chat_route_class(
        librechat, _gateway_config(repo_root, config_dir, active_addons),
        common.parse_env_file(config_dir / ".env"),
    )


def _gateway_config(
    repo_root: Path, config_dir: Path, active_addons: list[dict]
) -> object | None:
    """The gateway configuration this render writes, for a render step that needs its
    routes before the file is written; None without the gateway or when it cannot be
    rendered."""
    if not model_routes.gateway_on(config_dir):
        return None
    try:
        text = _effective_text(LITELLM_CONFIG, repo_root, config_dir, active_addons, quiet=True)
        return yaml.safe_load(text) if text else None
    except (RenderError, yaml.YAMLError):
        return None


def _gateway_routes(
    repo_root: Path, config_dir: Path, active_addons: list[dict]
) -> dict[str, str]:
    """Model name -> class of the gateway configuration this render writes."""
    try:
        return model_routes.routes_of(_gateway_config(repo_root, config_dir, active_addons) or {})
    except model_routes.ModelRoutesError:
        return {}


def planned_gateway_config(config_dir: Path, repo_root: Path) -> object | None:
    """The gateway configuration the next render would write from the layers on disk; None
    without the gateway or when it cannot be rendered."""
    return _gateway_config(repo_root, config_dir, _active_layers(config_dir))


def check_extra_models(config_dir: Path, repo_root: Path) -> None:
    """Refuse a further model of a core module (model_gateway.EXTRA_MODEL_VARS) that is no
    chat model of the gateway, before anything is rendered or started. Judged on the
    configuration this render would write; without the gateway, or when that cannot be
    rendered (the render then says why), nothing is checked."""
    if not any(model_gateway.extra_models(config_dir, module)
               for module in model_gateway.active_core_modules(config_dir)):
        return
    config = planned_gateway_config(config_dir, repo_root)
    if config is None:
        return
    try:
        problems = model_gateway.extra_model_problems(config_dir, config)
    except model_routes.ModelRoutesError:
        return  # malformed model_info: the render names it
    if problems:
        raise RenderError("; ".join(problems) + ". Nothing was rendered or started.")


def _mark_addon_models(fragment: object) -> None:
    """Mark the models of an add-on's fragment that take their key from a variable, so the
    rendered configuration still tells them apart from the stack's and the operator's."""
    entries = fragment.get("model_list") if isinstance(fragment, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        params = entry.get("litellm_params") if isinstance(entry, dict) else None
        key = params.get("api_key") if isinstance(params, dict) else None
        if isinstance(key, str) and key.startswith("os.environ/"):
            info = entry.get("model_info")
            entry["model_info"] = {
                **(info if isinstance(info, dict) else {}), model_routes.ADDON_KEY: True}


def _check_model_file_keys(own: list[dict], config_dir: Path, names: frozenset[str]) -> None:
    """A model of the model file names a variable only where its key belongs
    (hosted_model.may_take_key); this holds for every gateway that reads the render."""
    env = common.parse_env_file(config_dir / ".env")
    for entry in own:
        params = entry["litellm_params"]
        if not params["api_key"].startswith("os.environ/"):
            continue
        variable = params["api_key"].removeprefix("os.environ/")
        local = hosted_model.is_local(entry, config_dir, env, names)
        if not hosted_model.may_take_key(variable, params["api_base"], local, env):
            raise RenderError(
                f"{model_file.MODELS_FILE}: model {entry['model_name']}: {variable} is not a "
                "key for its `url`. MODEL_KEY_<NAME> is for a model server inside the "
                "installation, INFERENCE_HOST_<NAME> and TEST_HOSTED_<NAME> for one outside "
                "it, LOCALAI_API_KEY and VOICE_API_KEY for the stack's own server of that key "
                "while it runs"
            )


def _with_model_file(config_dir: Path, overlay) -> tuple[object, list[dict]]:
    """The LiteLLM overlay with the models of the operator's model file (model_file) after
    its own, and those alone."""
    try:
        own = model_file.models(config_dir)
    except model_file.ModelFileError as exc:
        raise RenderError(str(exc)) from None
    if not own:
        return overlay, []
    if overlay is None:
        overlay = {}
    if not isinstance(overlay, dict) or not isinstance(overlay.get("model_list") or [], list):
        raise RenderError(f"overlay/{LITELLM_CONFIG}: model_list must be a list")
    return {**overlay, "model_list": [*(overlay.get("model_list") or []), *own]}, own


def _refuse_defined_twice(own: list[dict], below: list, base, overlay) -> None:
    """A model of the model file under a name the LiteLLM layers define as well would be
    served by either. A model LocalAI's list generates gives way to it instead."""
    if not own:
        return
    others = overlay["model_list"][: -len(own)]
    taken = {e.get("model_name") for e in [*below, *others] if isinstance(e, dict)}
    taken |= model_routes.group_aliases(base) | model_routes.group_aliases(overlay)
    repeated = sorted(e["model_name"] for e in own if e["model_name"] in taken)
    if repeated:
        raise RenderError(
            f"{model_file.MODELS_FILE}: already a model of another layer: "
            f"{', '.join(repeated)}; keep one definition"
        )


def _effective_text(
    rel_path: str,
    repo_root: Path,
    config_dir: Path,
    active_addons: list[dict],
    overlay_text=_ON_DISK,
    *,
    quiet: bool = False,
) -> str | None:
    """What `rel_path` renders to, or None when the repository has no such file.

    `overlay_text` stands in for the overlay: the default reads it from disk, as `render`
    does, a string is used as if the file held it, and None means there is no overlay.
    Shared by `render` and `preview`, so a preview cannot drift from what a render writes.
    `quiet` leaves the warnings out, for a second look at a file the render reports on its
    own (the gateway configuration, which the chat's route class is taken from)."""
    base_path = repo_root / "src" / rel_path
    if not base_path.is_file():
        return None  # missing-source: mirrors sync-config.sh's [missing-source] skip

    overlay_path = config_dir / "overlay" / rel_path
    overlay_label = f"overlay/{rel_path}"
    if base_path.suffix in _STRUCTURED_SUFFIXES:
        merged = _load_structured(base_path, f"src/{rel_path}")
        for addon in active_addons:
            frag_path = repo_root / addon["path"] / "integration" / rel_path
            if frag_path.is_file():
                label = f"{addon['path']}/integration/{rel_path}"
                fragment = _load_structured(frag_path, label)
                if rel_path == LITELLM_CONFIG and addon.get("name"):  # a profile has none
                    _mark_addon_models(fragment)
                merged = _merge_layer(merged, fragment, label)
        layer = None
        if overlay_text is _ON_DISK:
            if overlay_path.is_file():
                layer = _load_structured(overlay_path, overlay_label)
        elif overlay_text is not None:
            layer = _parse_structured(base_path.suffix, overlay_text, overlay_label)
        computed: str | None = None
        own_models: list[dict] = []
        if rel_path == LITELLM_CONFIG:
            layer, own_models = _with_model_file(config_dir, layer)
        if rel_path == LIBRECHAT_CONFIG:
            generated_chat = _chat_layer(config_dir, repo_root)
            if generated_chat:
                merged = _merge_layer(merged, generated_chat, "platform catalog (generated)")
            search = rag_chat.search_servers(merged)
            if search:
                # The route class of the chat for the RAG search server, the profile's or an
                # add-on's, below the overlay so the operator can set it; judged on the
                # endpoints the overlay leaves.
                whole = copy.deepcopy(merged)
                if layer is not None:
                    whole = _merge_layer(whole, copy.deepcopy(layer), overlay_label)
                computed = _chat_route_class(repo_root, config_dir, active_addons, whole)
                merged = _merge_layer(
                    merged, rag_chat.header_layer(computed, search),
                    "route class of the chat (generated)",
                )
        if rel_path == LITELLM_CONFIG:
            generated = _localai_models(repo_root, config_dir, active_addons)
            if generated is not None:
                generated = _without_overridden(generated, layer)
                merged = _merge_layer(
                    merged, {"model_list": generated}, f"{LOCALAI_MODELS_FILE} (generated)"
                )
        if rel_path == LITELLM_CONFIG:
            # Only the overlay sets the data class of a route: an add-on or a profile
            # cannot raise it (ADR 0031).
            for report in model_routes.drop_layer_classes(merged):
                if not quiet:
                    logger.warning("%s", report)
            # Only an entry the overlay adds may address a declared inference host.
            below = hosted_model.layer_entries(merged)
            _refuse_defined_twice(own_models, below, merged, layer)
        if layer is not None:
            merged = _merge_layer(merged, layer, overlay_label)
        if rel_path == LIBRECHAT_CONFIG:
            from . import topology  # it imports this module

            merged = _without_missing_reranker(merged, layer, config_dir, repo_root)
            if topology.is_distributed(config_dir):
                merged = gateway_address.across_nodes(merged)
            # Every layer is in: a model spec may bind only the MCP servers they define.
            merged = memory_profile.chat_configuration(merged, _active_profiles(config_dir))
            problems = _model_spec_problems(merged)
            if problems:
                raise RenderError(f"{rel_path}: " + "; ".join(problems))
            for server in rag_chat.search_servers(merged):
                try:
                    rendered = rag_chat.check_rendered(merged, server)
                except rag_chat.RagChatError as exc:
                    raise RenderError(f"{rel_path}: {exc}") from exc
                if computed is None:  # the overlay alone defines the server
                    computed = _chat_route_class(repo_root, config_dir, active_addons, merged)
                if rag_chat.raised_by_overlay(rendered, computed) and not quiet:
                    logger.warning(
                        "%s: the overlay sets %s of the MCP server %s to %s, above %s, the "
                        "lowest route class of the chat's models: the search server returns "
                        "collections up to %s to every model the chat offers (docs/rag.md)",
                        rel_path, rag_chat.HEADER, server, rendered, computed, rendered,
                    )
            # What a new chat starts with (installation settings chat.default_tools and
            # chat.default_mcp_servers, the servers only where the model's class allows).
            try:
                own = chat_tools.own_settings(merged)
                merged = chat_tools.apply(merged, chat_tools.for_specs(config_dir))
                merged = chat_tools.apply_servers(
                    merged, config_dir, repo_root,
                    functools.partial(_gateway_routes, repo_root, config_dir, active_addons),
                )
                # No web tools by default beside the RAG search server (Fidonis/papaia#862).
                separated = chat_tools.separate_web(merged, own)
                if separated and not quiet:
                    logger.info(
                        "%s: no web search or scraper by default in the model spec(s) %s, "
                        "which start with the RAG search server (docs/rag.md)",
                        rel_path, ", ".join(separated),
                    )
                notice = chat_tools.web_search_notice(config_dir)
                if notice and chat_tools.has_specs(merged) and not quiet:
                    logger.warning("%s", notice)
            except chat_tools.ChatToolsError as exc:
                raise RenderError(str(exc)) from exc
        if rel_path == LITELLM_CONFIG:
            # The aliases map onto the named default models of every layer; the settings
            # that keep contents out of the gateway hold whichever layer touched them.
            try:
                merged, warnings = model_gateway.apply(
                    merged, common.parse_env_file(config_dir / ".env")
                )
            except model_gateway.ModelGatewayError as exc:
                raise RenderError(str(exc)) from exc
            for warning in warnings:
                if not quiet:
                    logger.warning("%s", warning)
            # Every layer is in: a route outside the stack is refused here whichever
            # layer brought it, unless the overlay addresses a declared inference host or
            # the test stack switched the hosted model on.
            try:
                names = hosted_model.stack_names(repo_root, config_dir, active_addons)
                merged = hosted_model.guard(
                    merged, config_dir, names, overlay=layer, below=below
                )
            except hosted_model.HostedModelError as exc:
                raise RenderError(str(exc)) from exc
            _check_model_file_keys(own_models, config_dir, names)
            # The data class of every route, after the aliases and the hosted marks.
            try:
                merged, reports = model_routes.apply(
                    merged, common.parse_env_file(config_dir / ".env")
                )
            except model_routes.ModelRoutesError as exc:
                raise RenderError(f"model gateway: {exc}") from exc
            for report in reports:
                if not quiet:
                    logger.warning("%s", report)
        return _dump_structured(base_path.suffix, merged)

    # Non-structured file: the highest layer present replaces the base
    # wholesale (no line-level diffing).
    content_path = base_path
    for addon in active_addons:
        frag_path = repo_root / addon["path"] / "integration" / rel_path
        if frag_path.is_file():
            content_path = frag_path
    if overlay_text is _ON_DISK:
        if overlay_path.is_file():
            content_path = overlay_path
        text = content_path.read_text(encoding="utf-8")
    elif overlay_text is not None:
        text = overlay_text
    else:
        text = content_path.read_text(encoding="utf-8")
    if rel_path == LOCALAI_MODELS_FILE:
        # The default model `setup --local-ai` names is downloaded without a hand-made line.
        text = model_gateway.with_default_download(
            text, common.parse_env_file(config_dir / ".env")
        )
    return text


# Binary files of a rendered directory (the fonts of the login theme): the highest layer
# present (add-on fragment, then overlay) is copied byte for byte, never read as text.
BINARY_SUFFIXES = frozenset({".woff2", ".woff", ".png", ".ico"})


def _render_binary(
    rel_path: str, repo_root: Path, config_dir: Path, active_addons: list[dict]
) -> None:
    content_path = repo_root / "src" / rel_path
    for addon in active_addons:
        frag_path = repo_root / addon["path"] / "integration" / rel_path
        if frag_path.is_file():
            content_path = frag_path
    overlay_path = config_dir / "overlay" / rel_path
    if overlay_path.is_file():
        content_path = overlay_path
    target = config_dir / rel_path
    common.ensure_dir(target.parent)
    tmp_path = target.with_suffix(target.suffix + ".tmp")
    tmp_path.write_bytes(content_path.read_bytes())
    os.chmod(tmp_path, common.SHARED_FILE_MODE)
    os.replace(tmp_path, target)


def _render_file(
    rel_path: str, repo_root: Path, config_dir: Path, active_addons: list[dict]
) -> None:
    content = _effective_text(rel_path, repo_root, config_dir, active_addons)
    if content is None:
        return
    # Several targets are mounted as single files (keycloak.conf, librechat.yaml, the
    # LiteLLM and SearXNG configuration, ...): an unchanged one keeps its file, so a
    # render while the stack runs does not take it from the running container.
    common.write_if_changed(config_dir / rel_path, content)


def preview(config_dir: Path, repo_root: Path, rel_path: str, overlay_text: str | None) -> dict:
    """The effective text of one target with `overlay_text` as its overlay, next to the text it
    has with the overlay on disk. Writes nothing.

    `overlay_text` None means "no overlay" and "" an empty one (nothing is merged). Only the
    file targets of BASE_RENDER_TARGETS qualify; a layer that does not parse is a RenderError,
    as it is in `render`."""
    if rel_path not in BASE_RENDER_TARGETS:
        raise RenderError(f"{rel_path}: not a render target")
    base_path = repo_root / "src" / rel_path
    if base_path.is_dir():
        raise RenderError(f"{rel_path}: is a directory; preview one file of it at a time")
    layers = _active_layers(config_dir)
    current = _effective_text(rel_path, repo_root, config_dir, layers)
    if current is None:
        raise RenderError(f"{rel_path}: the repository has no such file")
    draft = _effective_text(rel_path, repo_root, config_dir, layers, overlay_text)
    assert draft is not None
    return {
        "target": rel_path,
        "structured": base_path.suffix in _STRUCTURED_SUFFIXES,
        "current": current,
        "preview": draft,
        "changed": current != draft,
    }


def _overlay_only_text(rel_path: str, config_dir: Path) -> str:
    """The text of an overlay file the repository has no base for. A structured file that does
    not parse is a RenderError that names it, as for every other layer."""
    path = config_dir / "overlay" / rel_path
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise RenderError(f"overlay/{rel_path}: not a UTF-8 text file ({exc.reason})") from exc
    if path.suffix in _STRUCTURED_SUFFIXES:
        _parse_structured(path.suffix, text, f"overlay/{rel_path}")
    return text


def _render_dir(
    rel_path: str, repo_root: Path, config_dir: Path, active_addons: list[dict]
) -> None:
    base_dir = repo_root / "src" / rel_path
    if not base_dir.is_dir():
        return
    if rel_path == LOCALAI_MODELS_DIR:
        # Before writing: where file names ignore case, a YAML renamed only in case is
        # written into the file of the old name, which would then be deleted as stale.
        _remove_stale_model_files(repo_root, config_dir)
    src_root = repo_root / "src"
    for file_path in sorted(base_dir.rglob("*")):
        if file_path.is_file():
            sub_rel = file_path.relative_to(src_root).as_posix()
            if file_path.suffix in BINARY_SUFFIXES:
                _render_binary(sub_rel, repo_root, config_dir, active_addons)
            else:
                _render_file(sub_rel, repo_root, config_dir, active_addons)
    # Files only the overlay has are rendered for the LocalAI models alone, and there only the
    # model YAMLs the init job copies: an operator's own model. Every other overlay-only file
    # (a Finder `.DS_Store`, a theme `logo.png`, ...) stays ignored, as it always was.
    if rel_path != LOCALAI_MODELS_DIR:
        return
    overlay_root = config_dir / "overlay"
    for file_path in _localai_model_files(overlay_root / rel_path):
        sub_rel = file_path.relative_to(overlay_root).as_posix()
        if not (src_root / sub_rel).is_file():
            text = _overlay_only_text(sub_rel, config_dir)
            common.atomic_write(config_dir / sub_rel, text)
    names = sorted(_localai_model_names(repo_root, config_dir))
    common.atomic_write(config_dir / LOCALAI_MODELS_RECORD, "".join(f"{n}\n" for n in names))


def _remove_stale_model_files(repo_root: Path, config_dir: Path) -> None:
    """Delete the model YAMLs an earlier render wrote that neither the repository nor the
    overlay has any longer, and label LocalAI anew. The init job copies every YAML of the
    rendered directory, so a leftover would keep the model in LocalAI."""
    try:
        record = (config_dir / LOCALAI_MODELS_RECORD).read_text(encoding="utf-8")
    except FileNotFoundError:
        return
    recorded = set(record.splitlines())
    names = _localai_model_names(repo_root, config_dir)
    stale = [
        path
        for path in _localai_model_files(config_dir / LOCALAI_MODELS_DIR)
        if path.name in recorded and path.name not in names
    ]
    if not stale:
        return
    override = {
        "services": {"localai": {"labels": {"org.papaia.models-removed": uuid.uuid4().hex[:16]}}}
    }
    common.atomic_write(config_dir / LOCALAI_MODELS_OVERRIDE, _dump_override(override))
    for path in stale:
        path.unlink()
        logger.info("removed %s/%s: no longer in the overlay", LOCALAI_MODELS_DIR, path.name)


# Browser-facing URLs in the root .env. A stored URL counts even while its service is off:
# disabling HSTS where it was not needed costs less than a service the browser cannot reach.
_BROWSER_URL_KEYS = (
    "PAPAIA_HOST",
    "MANAGER_PUBLIC_URL",
    "LITELLM_PUBLIC_URL",
    "AGENTGATEWAY_PUBLIC_URL",
    "LOCALAI_PUBLIC_URL",
    "QDRANT_PUBLIC_URL",
    "NPM_ADMIN_HOST",
)


def _auth_host_shares_a_plain_http_hostname(env: dict[str, str], domain_server: str) -> bool:
    """True when a plain-http browser URL is on the auth host's hostname or a subdomain of it.

    HSTS applies to a hostname on every port, and Keycloak's default header carries
    includeSubDomains, so after a single Keycloak visit the browser upgrades those http
    URLs to https for a year. The local defaults put papaia-manager, LiteLLM, LocalAI and
    Qdrant on the auth host's hostname; a deployment whose plain-http services live on
    hostnames of their own is unaffected.
    """
    auth_hostname = urlsplit(env.get("AUTH_HOST", "")).hostname
    if not auth_hostname:
        return False
    browser_urls = [env.get(key, "") for key in _BROWSER_URL_KEYS]
    browser_urls.append(domain_server)
    for url in browser_urls:
        if not url.startswith("http://"):
            continue
        hostname = urlsplit(url).hostname or ""
        if hostname == auth_hostname or hostname.endswith("." + auth_hostname):
            return True
    return False


def bake_realm_secrets(repo_root: Path, config_dir: Path) -> None:
    template_path = repo_root / "src/infra/keycloak/realm-import/papaia-realm.json.template"
    template = template_path.read_text(encoding="utf-8")

    env: dict[str, str] = {}
    env.update(common.parse_env_file(config_dir / ".env"))
    env.update(common.parse_env_file(config_dir / "infra/keycloak/.env"))
    from . import topology  # it imports this module

    admin_hosts = topology.admin_hosts_value(config_dir, env)
    if admin_hosts:
        env[topology.ADMIN_HOSTS_KEY] = admin_hosts

    def replace(match: re.Match) -> str:
        var = match.group(1)
        if var not in env:
            raise RenderError(f"Realm template references undefined ${{env.{var}}}: {var}")
        return env[var]

    # Without its secret the client of agentgateway's administration UI is left out, not
    # the render refused: with an external identity provider `start` adds no new secret
    # of the bundled Keycloak, and nothing imports this realm. `setup` makes the secret.
    no_secret = not env.get(agentgateway_access.SECRET_KEY)
    if no_secret:
        env[agentgateway_access.SECRET_KEY] = ""
    resolved = re.sub(r"\$\{env\.([^}]+)\}", replace, template)
    realm = json.loads(resolved)  # validate the substitution didn't break the JSON
    if no_secret:
        realm["clients"] = [client for client in realm.get("clients", [])
                            if client.get("clientId") != agentgateway_access.CLIENT_ID]

    # The audience of every tool server the chat reaches from the catalog: the core is
    # the one writer of these mappers (V-10 step 13), the add-ons ship none.
    chat_servers.add_audience_mappers(realm, _chat_servers(config_dir, repo_root))
    if memory_profile.PROFILE not in _active_profiles(config_dir):
        memory_profile.without_chat_mappers(realm)

    # Realm settings of the security profile and the redirect URIs of the template's
    # sign-in clients from the configured hosts (realm_hardening); `realm sync` applies
    # the same target to a realm that exists already.
    # While the chat is off its client signs nobody in and its address decides nothing,
    # here or for the HSTS header below.
    chat = chat_servers.chat_on(env)
    librechat = common.parse_env_file(config_dir / "ai/librechat/.env") if chat else {}
    try:
        lifetime = delegation_lifetime.stored(config_dir)
        realm_hardening.apply_to_realm(
            realm, realm_hardening.load(env, librechat, lifetime=lifetime, chat=chat)
        )
    except (realm_hardening.HardeningError, delegation_lifetime.LifetimeError) as exc:
        raise RenderError(f"Realm hardening: {exc}") from exc

    # The mail relay is optional, so its block cannot sit in the template: a
    # placeholder substitution cannot leave an object out. The relay needs no
    # login, which is also why no secret is baked in here. While the profile is off
    # the file stays exactly as the template resolved.
    relay = smtp.Settings.load(config_dir)
    if relay.active:
        realm["smtpServer"] = smtp.realm_smtp_server(relay)
        # A reset link is only worth offering where it can be delivered.
        realm["resetPasswordAllowed"] = True

    # On a hostname shared with plain-http services, the papaia realm must not send
    # Keycloak's default HSTS header (see _auth_host_shares_a_plain_http_hostname).
    # max-age=0 instead of an empty header: a papaia-realm response then also clears
    # an entry the browser learned before. Only this header is set; Keycloak keeps its
    # defaults for every browser header the realm does not name. An existing realm
    # gets the value from keycloak_role_sync, since --import-realm skips it.
    domain_server = librechat.get("DOMAIN_SERVER", "")
    if _auth_host_shares_a_plain_http_hostname(env, domain_server):
        realm["browserSecurityHeaders"] = {
            "strictTransportSecurity": keycloak_role_sync.NO_HSTS
        }

    resolved = json.dumps(realm, indent=2, ensure_ascii=False) + "\n"

    out_dir = config_dir / REALM_IMPORT_DIR
    common.ensure_dir(out_dir)
    # The file holds client secrets, and everyone may read it, for Keycloak. The folder above
    # the mounts keeps the other accounts of the host out; Docker resolves the path as root.
    common.restrict(config_dir / "infra/keycloak", 0o700)
    common.atomic_write(out_dir / "papaia-realm.json", resolved)
    common.share_tree(out_dir)

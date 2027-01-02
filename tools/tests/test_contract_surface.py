"""Freezes the addon-facing contract surface of this checkout.

The addon_api generation in the ADDON_API file can only guard seam breaks
that someone remembers to declare. This snapshot removes the remembering:
it pins every element of the surface addons program against -- the
attachable service names from the real src/docker-compose.yml (the seam
that actually broke once, via a service rename), the render targets addons
may layer integration fragments onto, the manifest keys the tools read,
and the cross-service env alias map addon .env files implicitly rely on.

When one of these asserts fails, there are exactly two legitimate ways
forward, and silence is not one of them:

  * the change breaks existing addons -> bump ADDON_API
    (current += 1 and min = current) and update the snapshot here, or
  * the change is additive/compatible -> update the snapshot here
    deliberately (and bump `current` only, keeping `min`, if addons can
    opt in to something new).
"""

from __future__ import annotations

from pathlib import Path

from lib import compat, render_core, secrets

REPO = Path(__file__).resolve().parents[2]

_SURFACE_CHANGED = (
    "Addon-facing contract surface changed. Either bump ADDON_API"
    " (breaking: current += 1 and min = current) or update this snapshot"
    " deliberately (additive change). See docs/adr/0002-addon-core-compatibility-gating.md."
)

# The window this snapshot was taken against.
#
# Gen 2 (additive): `networks.app_network` may carry a
# `${PAPAIA_PROJECT:-papaia}-<name>-net` template that gen_override.py and
# `py_cli addon-networks` resolve against the rendered core .env, so add-on
# bridges are scoped per deployment. A plain literal still works, so `min`
# stays 1; add-ons that adopt the template declare `requires.addon_api: 2`.
#
# Gen 3 (additive): the mail relay `smtp-relay` (profile `smtp`) is a core service an
# add-on may list under `networks.attach` to send mail without holding the mail
# server's credentials. Nothing existing changed, so `min` stays 1; add-ons that
# attach it declare `requires.addon_api: 3`, and an older core reports them
# incompatible instead of failing on an unknown service.
#
# Gen 4 (additive): `requires.addons` names other add-ons an add-on builds on;
# install, start, upgrade and `addon check` refuse it while one of them is not
# active or too old. `networks.join_addons` lets listed services of an add-on
# join a required add-on's network. `exports` lists bundle keys an add-on lets
# others read, and `env_prompts.<key>.default_from_addon` fills a prompt from one.
# `actions` declares maintenance actions that `papaia-ctl addon run` executes.
# Manifests without these keys are unchanged, so `min` stays 1; add-ons that
# use them declare `requires.addon_api: 4`, and an older core reports
# them incompatible instead of ignoring the requirement.
#
# Gen 5 (additive): the voice profile's engines `speaches` and `chatterbox` are
# core services an add-on may list under `networks.attach`, and
# `ai/voice/chatterbox.yaml` is a render target add-ons may layer fragments
# onto. Nothing existing changed, so `min` stays 1; add-ons that attach the
# engines or layer that target declare `requires.addon_api: 5`.
#
# Gen 6 (additive): the `knowledge` manifest key (ADR 0014) lets an add-on declare
# the knowledge sources it contributes to the knowledge-map profile (ADR 0013).
# Older cores ignore the key, so `min` stays 1; add-ons that declare it include 6
# in `requires.addon_api` to document the dependency. Note the gate's any-match
# semantics: an add-on listing [2, 6] still installs on a gen-2..5 core (the 2
# matches), which is wanted here because the key is additive — a core below
# gen 6 simply renders no map entry for it.
#
# Gen 7 to 12 (additive) are fixed together as one binding table (ADDON_API_GENERATIONS
# below, mirrored in the comment table of the ADDON_API file). Each one adds a manifest
# key or an attachable seam and nothing existing changes, so `min` stays 1. Unlike
# gen 6, a manifest that uses a key of gen 7 or later is never silently accepted by a
# core below that generation: `addon check` reports it INCOMPATIBLE and names the
# missing generation, whatever `requires.addon_api` lists (GENERATION_FEATURES).
#
# Gen 7 (additive): `exposes:` (also `exposes.yaml` of core profiles), rendering of
# `services.json` and `groups.json`, declared roles, exchange scopes `aud-<addon>`,
# service accounts and `models.needs` inside `exposes`; `keycloak`, `litellm`,
# `papaia-audit` and `papaia-egress` attachable. ADR 0017 (contract), 0018 (identity).
#
# Gen 8 (additive): `personal_settings:`; `me-web` and `prefs` attachable. ADR 0020.
#
# Gen 9 (additive): `connect` attachable with a registry client. ADR 0021.
#
# Gen 10 (additive): install-time approval hook -- approval at install up to the
# highest declared class. ADR 0017 (addendum).
#
# Gen 11 (additive): `pki:` -- internal TLS under the `kritis` security profile.
# ADR 0019 (PKI), 0022 (security profile).
#
# Gen 12 (additive): add-on ingress `integration.nginx` as a list of entries
# `{host_key, service, port, websocket, max_body}`. The fragment path form of
# `integration.nginx` stays generation 1. ADR 0023 (ingress and delivery).
#
# Gen 13 (additive): `volumes[]` `{name, backup: include|exclude, reason}`; `backup` leaves
# an excluded volume out of every archive (BE-14, RE-05).
#
# Gen 14 (additive): the reserved `actions` `erasure-replay` and `post-restore`; `restore`
# runs them before the add-on starts, never `addon run` (RE-06, BE-16, BE-17).
#
# Gen 15 (additive): the reserved `actions` `person-export`, `person-erase` and
# `transfer-ownership`; `papaia-ctl person export|erase` runs them for a person whose
# account is gone, never `addon run` and never `restore` (OPS-08, OPS-03).
#
# Gen 16 (additive): `networks.isolated` -- internal networks of an add-on that the core
# joins with `litellm` and nothing else (ISOLATED_ATTACHABLE), so a service that reads
# foreign content shares a network with the model gateway alone. ADR 0026.
#
# Gen 17 (additive): `networks.join_addons[].network` -- the listed services join the
# internal network the required add-on offers through an `exposes` entry (its
# `address.service` is on it) and never that add-on's `app_network`. An entry without the
# key renders as before. A manifest that uses it must name no generation below 17 in
# `requires.addon_api`, so an older core refuses it instead of joining the app network.
# ADR 0027.
#
# Gen 18 (additive): `client_addresses` -- the realm sync sets the redirect URIs, web origin,
# post-logout redirects and back-channel logout URL of a confidential client the add-on owns
# in the names register, as exact paths on one of the add-on's own interfaces
# (`integration.nginx`), and removes those the manifest no longer declares. A client
# without the key keeps what it has. ADR 0028.
#
# Gen 19 (additive): `actions.<name>.on_uninstall` -- the one action `addon uninstall
# --purge-data` runs before the add-on's containers and volumes are removed, for what the
# add-on wrote outside its own volumes. A core below 19 would skip it, so a manifest that
# sets it must name no generation below 19.
#
# Gen 20 (additive, no manifest key): the core writes the azp allow list of every audience
# an add-on declares in `exposes` at security/addon-azp/<audience>/azp-allowlist.json,
# issues the audit client certificate of a module add-on into
# infra/audit/clients/<add-on>/ before its containers start, sets PAPAIA_MODE=suite for
# add-ons (unless the root .env names another mode), and creates the clients of
# the papaia-kit 0.1.1 naming register (the Flow clients papaia-flow-use and
# papaia-flow-me). A module that mounts either folder or signs in with such a client
# declares addon_api 20, so a core below 20 refuses it instead of starting it without them.
#
# Gen 21 (additive, no manifest key): the chat is optional. An add-on that attaches a
# service of the profile librechat stays compatible while the profile is off, without
# a warning (compat.SOFT_DOCKING_PROFILES); what it brings for the chat lies unused
# until the profile is switched on.
#
# Gen 22 (additive): `networks.join_addons[].optional` -- an entry with `network` docks onto
# the network a module offers only while that module is installed, active, running and
# offering it. The target needs no `requires.addons` entry; its absence is no warning, a
# change of the docking is a note, and the add-on starts after the module it docks onto.
#
# Gen 23 (additive): `events.send` (provider: an own exposes entry with events and the two
# environment keys for the receiver's address and the secret) and `events.receive`
# (consumer: an own exposes entry with an address, a path and a key prefix). The core keeps
# one secret per provider entry and receiver under security/events/<entry>/<consumer>/
# and renders it into both bundles; lib/events.py.
#
# Gen 24 (additive, no manifest key): the names papaia-kit 0.4.0 registers for add-ons
# (`espocrm-user`, `espocrm-admin`, `paperless-user`, `paperless-admin`, `mcp-espocrm`,
# `aud-mcp-espocrm`), the flat `roles` claim in every exchange scope and an audit source
# for every `mcp-*` audience of the register. The realm sync of an older core stops at a
# role its register does not name, so an add-on that declares one of them declares
# addon_api 24 and an older core refuses it at the gate.
#
# Gen 25 (additive): `checks:` -- an add-on declares health checks, each a command run in the
# running container of one of its services on an interval (5m to 7d); the core runs them from
# one host timer and mails the operator through the internal relay; lib/checks.py,
# docs/alerting.md. A core below 25 would install the add-on and never run its checks, so
# the gate refuses the key there (GENERATION_FEATURES).
# Gen 26 (additive, no manifest key): the CA of the service behind the personal area of a
# `personal_settings` declaration of contract 2 (the `address` of its `exposes` entry of kind
# `me`) reaches Mein Bereich in `module-ca/`, as for the `endpoint` of contract 1. An older
# core writes none, so an add-on that serves a contract-2 area over https declares
# addon_api 26 and an older core refuses it at the gate.
# Gen 28 (additive): a declared service account may name the audience `papaia-people` and,
# once the operator confirmed it, lists the persons of its module (lib/people_members.py),
# with the fields `module_members.fields` declares. A core below 28 refuses the realm sync over
# such an account, so the add-on declares addon_api 28 and the gate refuses it there
# (GENERATION_FEATURES).
# Gen 30 names no manifest key: an add-on with names of its own declares it, and the core
# refuses one that does not (lib/addon_names.py).
# Gen 31 (additive): `work.presets` -- presets for the workplace in `platform/presets.json`
# (lib/work_presets.py). Unlike the keys of generation 7 on it is not in GENERATION_FEATURES,
# like `knowledge` (6): an add-on runs the same without presets, so a core below 31 ignores
# the block and the add-on stays installable there.
# Gen 32 (additive): `model-gateway`, the neutral name of the model gateway, in
# `networks.attach` and `networks.isolated`, and PAPAIA_MODEL_GATEWAY_URL among the keys
# the core owns (ADR 0026 addendum).
# Gen 33 (additive): `networks.egress.operator_hosts`, the frames inside which the operator sets
# exact egress hosts of the add-on (lib/egress.py, ADR 0054). A core below 33 refuses the field
# as unknown and stops the render of the exit, so it is in GENERATION_FEATURES.
# Gen 34 (additive, no manifest key): `client_keys` may declare the key of the tool server
# clients `mcp-paperless` and `mcp-espocrm`, which the realm sync then sets up to exchange a
# received token for one that reads preferences (ADR 0046). The realm sync of a core below 34
# refuses the whole run over such a declaration, so the add-on declares addon_api 34 and no
# older generation, and the gate refuses it there.
ADDON_API_WINDOW = (1, 35)

# The binding meaning of every generation the core serves. Changing a line here is a
# contract change, not a wording fix.
ADDON_API_GENERATIONS = {
    1: (
        "base contract: `networks.app_network`, `networks.attach`, `integration.<service>`"
        " fragments, Keycloak clients, `env_prompts`, `requires.addon_api`"
    ),
    2: "`networks.app_network` may be the `${PAPAIA_PROJECT:-papaia}-<name>-net` template",
    3: "`smtp-relay` (profile `smtp`) attachable",
    4: (
        "`requires.addons`, `networks.join_addons`, `exports`,"
        " `env_prompts.<key>.default_from_addon`, `actions`, LibreChat agents and prompts,"
        " managed Keycloak clients"
    ),
    5: (
        "`speaches` and `chatterbox` (profile `voice`) attachable, render target"
        " `ai/voice/chatterbox.yaml`"
    ),
    6: "`knowledge:` (ADR 0014)",
    7: (
        "`exposes:` (also `exposes.yaml` of core profiles), rendering of `services.json` and"
        " `groups.json`, declared roles, exchange scopes `aud-<addon>`, service accounts,"
        " `models.needs`; `keycloak`, `litellm`, `papaia-audit`, `papaia-egress` attachable"
        " (ADR 0017, 0018)"
    ),
    8: "`personal_settings:`; `me-web` and `prefs` attachable (ADR 0020)",
    9: "`connect` attachable, registry client (ADR 0021)",
    10: (
        "install-time approval hook: approval at install up to the highest declared class"
        " (ADR 0017 addendum)"
    ),
    11: "`pki:`, internal TLS under the `kritis` security profile (ADR 0019, 0022)",
    12: "add-on ingress `integration.nginx` (ADR 0023)",
    13: "`volumes[]` with `backup: include|exclude` and a reason, read by `backup`",
    14: (
        "reserved `actions` `erasure-replay` and `post-restore`, run by `restore` before the"
        " add-on starts"
    ),
    15: (
        "reserved `actions` `person-export`, `person-erase` and `transfer-ownership`, run by"
        " `papaia-ctl person export|erase`"
    ),
    16: "`networks.isolated`: internal add-on networks only `litellm` joins (ADR 0026)",
    17: (
        "`networks.join_addons[].network`: join the internal network a required add-on offers"
        " through an `exposes` entry instead of its `app_network` (ADR 0027)"
    ),
    18: (
        "`client_addresses`: the realm sync sets the sign-in addresses of a client the add-on"
        " owns as exact paths on its own interface (ADR 0028)"
    ),
    19: (
        "`actions.<name>.on_uninstall`: the one action `addon uninstall --purge-data` runs"
        " before the add-on's containers and volumes are removed"
    ),
    20: (
        "azp allow lists, module audit certificates and suite mode: the core writes the"
        " allow list of every audience an add-on declares in `exposes`"
        " (`security/addon-azp/<audience>/`), issues the audit client certificate of a"
        " module add-on (`infra/audit/clients/<add-on>/`) before it starts, sets"
        " `PAPAIA_MODE=suite` for add-ons and creates the clients of the names the"
        " papaia-kit 0.1.1 register adds (`papaia-flow-use`, `papaia-flow-me`)"
    ),
    21: (
        "soft docking onto the chat: an add-on that attaches a service of the profile"
        " `librechat` stays compatible while the profile is off, without a warning; what it"
        " brings for the chat (its network, tool server entry, chat content and audience"
        " mappers) lies unused until the profile is switched on; `papaia-work-bff` (profile"
        " `work`, the workplace) attachable"
    ),
    22: (
        "optional docking: `networks.join_addons[].optional` joins the network an add-on"
        " offers only while that add-on is installed, active and offering it; the target"
        " needs no `requires.addons` entry, and its absence is no warning"
    ),
    23: (
        "event signing secrets: `events.send` and `events.receive`; the core keeps one"
        " secret per provider entry and receiver (`security/events/<entry>/<consumer>/`)"
        " and renders it with the receiver's address into both bundles"
    ),
    24: (
        "module roles of the papaia-kit 0.4.0 register: an add-on may declare"
        " `espocrm-user`, `espocrm-admin`, `paperless-user` and `paperless-admin` in"
        " `exposes[].roles`, and the realm sync creates them; the tool server client"
        " `mcp-espocrm` and its exchange scope `aud-mcp-espocrm` come from the same"
        " register; every exchange scope carries the flat `roles` claim, so a tool server"
        " can check the module role of an exchanged token; every `mcp-*` audience of the"
        " register is an audit source"
    ),
    25: (
        "`checks:` (docs/alerting.md): an add-on declares health checks, each a command run"
        " in the running container of one of its services; the core runs them on an interval"
        " and mails the operator when one fails"
        ),
    26: (
        "personal area of kind `me` over https: the core hands Mein Bereich the CA of the"
        " service a `personal_settings` declaration of contract 2 names through its"
        " `exposes` entry of kind `me` (`personal-settings/module-ca/<add-on>.pem`, as for"
        " the `endpoint` of contract 1; ADR 0044)"
    ),
    27: (
        "`revocations:`: an add-on names the services that run the kit's check chain; while"
        " the profile `lifecycle` is on the core mounts the signed revocation list read-only"
        " into them at `/var/lib/papaia-security-state` and sets `PAPAIA_REVOCATIONS_DIR`"
        " (ADR 0043)"
    ),
    28: (
        "a service account in `exposes[].service_accounts[]` may name the audience"
        " `papaia-people`, and `module_members.fields` the fields of a person it needs: after"
        " `papaia-ctl addon members allow` it lists the persons who hold a role of its add-on"
        " (docs/people.md)"
    ),
    29: (
        "`networks.audit`: an internal network of the add-on for its audit rows, which only"
        " `papaia-audit` joins, next to the services the entry names (docs/audit.md)"
    ),
    30: (
        "roles, service accounts and audiences the platform register does not list: an add-on"
        " declaring one declares this generation; `addon install` and `addon upgrade` show its"
        " source and names and register them only once the operator confirmed them"
        " (`--accept-names`), and it starts only unchanged (docs/addon-names.md)"
    ),
    31: (
        "`work.presets`: presets for the workplace, one file each, which the core checks at"
        " `addon install` and `addon upgrade` and renders into `platform/presets.json`; a"
        " core below 31 ignores the block, so an add-on does not require 31 for it"
        " (docs/architecture.md)"
    ),
    32: (
        "`model-gateway`, the neutral name of the model gateway: `networks.attach` and"
        " `networks.isolated` may name it, `http://model-gateway:4000` answers on every"
        " add-on network the core attaches the gateway to, and `PAPAIA_MODEL_GATEWAY_URL`"
        " carries its address"
        " (ADR 0026 addendum, docs/model-gateway.md)"
    ),
    33: (
        "`networks.egress.operator_hosts`: frames of the form `*.<suffix>` inside which the"
        " operator names exact hosts for the add-on's allow list"
        " (`security/egress-operator-hosts.yaml`, port 443; ADR 0054, docs/egress.md)"
    ),
    34: (
        "`client_keys` for the tool server clients `mcp-paperless` and `mcp-espocrm`: with an"
        " approved pairing to `papaia-prefs` the tool server exchanges a token it received for"
        " one that reads the person's preferences (ADR 0046, docs/architecture.md)"
    ),
    35: (
        "`delegation_consent`: the person is asked for consent at the identity provider"
        " when she gives the add-on a delegation, with a sentence of the add-on in German"
        " and English; the holder's client requires consent and may ask for the scope"
        " `<module>:delegation.consent` (docs/architecture.md)"
    ),
}

# Manifest keys whose use requires a core of at least this generation.
# `integration.nginx` counts only in its list form (ingress entries).
GENERATION_FEATURES = {
    "exposes": 7,
    "networks.egress": 7,
    "personal_settings": 8,
    "pki": 11,
    "integration.nginx": 12,
    "volumes": 13,
    "actions.erasure-replay": 14,
    "actions.post-restore": 14,
    "actions.person-export": 15,
    "actions.person-erase": 15,
    "actions.transfer-ownership": 15,
    "networks.isolated": 16,
    "networks.join_addons.network": 17,
    "client_addresses": 18,
    "actions.on_uninstall": 19,
    "networks.join_addons.optional": 22,
    "events": 23,
    "checks": 25,
    "revocations": 27,
    "exposes.service_accounts.audiences.papaia-people": 28,
    "module_members": 28,
    "networks.audit": 29,
    "networks.model-gateway": 32,
    "networks.egress.operator_hosts": 33,
    "delegation_consent": 35,
}

# The core services an add-on may put on one of its isolated networks (addon_api 16).
# Closed: widening it is a new generation and a new ADR (ADR 0026).
ISOLATED_ATTACHABLE = frozenset({"litellm", "model-gateway"})

# Seam 1: core services an addon may attach to (and their profiles).
ATTACHABLE_SERVICES = {
    # agentgateway and what serves it (docs/model-gateway.md): no add-on attaches them
    # (compat.NEVER_ATTACHABLE).
    "agentgateway": ["agentgateway"],
    "agentgateway-db": ["agentgateway"],
    "agentgateway-db-maintenance": ["agentgateway"],
    "model-gateway-prometheus": ["agentgateway"],
    "model-guard": ["agentgateway"],
    # Switched on by the generated override of agentgateway while the memory is on.
    "papaia-memory-gateway": ["papaia-memory-gateway"],
    "chatterbox": ["voice"],
    # The connection registry (addon_api 9, ADR 0021). Add-ons attach `connect`; the
    # database and the one-shot migration are on papaia-connect-db-net with the
    # registry alone (compat.NEVER_ATTACHABLE).
    "connect": ["connect"],
    "connect-db": ["connect"],
    "connect-migrate": ["connect"],
    "firecrawl": ["web-search"],
    "firecrawl-nuq-postgres": ["web-search"],
    "firecrawl-playwright-service": ["web-search"],
    "firecrawl-rabbitmq": ["web-search"],
    "firecrawl-redis": ["web-search"],
    "jina-reranker-api": ["librechat-websearch"],
    "keycloak": ["keycloak"],
    "knowledge-map-mcp": ["knowledge-map"],
    "keycloak-postgres": ["keycloak"],
    "librechat": ["librechat"],
    "librechat-meilisearch": ["librechat"],
    "librechat-mongodb": ["librechat"],
    "librechat-ragapi": ["librechat"],
    "librechat-vectordb": ["librechat"],
    "litellm": ["litellm"],
    "litellm-db": ["litellm"],
    "litellm-prometheus": ["litellm"],
    "localai": ["localai"],
    "localai-model-init": ["localai"],
    "mcp-firecrawl": ["librechat-websearch"],
    # The web search server of the workplace; no add-on may attach it
    # (compat.NEVER_ATTACHABLE). SearXNG and Firecrawl moved to the profile `web-search`,
    # which is on wherever `librechat-websearch` is. Additive: no ADDON_API bump.
    "mcp-websearch": ["web-search-mcp"],
    # The sandbox (ADR 0061): the workplace alone calls its gateway, the executors have no
    # network, and no add-on may attach either (compat.NEVER_ATTACHABLE). Additive.
    "mcp-sandbox": ["sandbox"],
    "papaia-sandbox-executor": ["sandbox"],
    # Mein Bereich and the preference store (addon_api 8, ADR 0020). Add-ons attach
    # `prefs` or `me-web`; the database is on papaia-prefs-db-net with prefs alone
    # (compat.NEVER_ATTACHABLE).
    "me-web": ["me"],
    "nginx-proxy-manager": ["nginx"],
    "nginx-proxy-manager-auth": ["nginx"],
    "oauth2-proxy": ["oauth2-proxy"],
    # The audit store (always on). Sources deliver to papaia-audit; its database is on
    # papaia-audit-net only; no add-on may attach it or the one-shot schema step
    # (compat.NEVER_ATTACHABLE).
    "papaia-audit": ["audit"],
    "papaia-audit-db": ["audit"],
    "papaia-audit-schema": ["audit"],
    # The manager's Docker socket broker (docs/docker-gate.md); never attachable
    # (compat.NEVER_ATTACHABLE): its network holds the manager and the gate only.
    "papaia-docker-gate": ["manager"],
    "papaia-manager": ["manager"],
    # The TLS bridge in front of the manager's API (Fidonis/papaia#952); the core joins it
    # to the network of an add-on whose client is paired with papaia-manager-api. Additive.
    "manager-tls": ["manager"],
    # The single exit (always on). An add-on reaches it through `networks.egress`,
    # which joins it to the add-on's egress network; see lib/egress.py.
    "papaia-egress": ["egress"],
    # Account revocation (optional). Add-ons read its list from the volume
    # papaia-security-state; they do not attach to the service itself.
    "papaia-lifecycle": ["lifecycle"],
    "papaia-lifecycle-init": ["lifecycle"],
    # The edge's start gate check (sicherheit §4.9 (2a)): asked by the proxy only, holds
    # no secret; no add-on may attach it (compat.NEVER_ATTACHABLE). Additive: a new
    # service, no rename, no ADDON_API bump.
    "papaia-startgate-check": ["lifecycle"],
    # The start gate's deletions in chat and gateway (docs/replay.md): papaia-lifecycle
    # alone calls it; no add-on may attach it (compat.NEVER_ATTACHABLE). Additive.
    "papaia-replay": ["lifecycle"],
    # The chat relay (ADR 0029, docs/chat-relay.md): the chat alone calls it; no add-on may
    # attach it (compat.NEVER_ATTACHABLE). Additive.
    "papaia-chat-relay": ["librechat"],
    # People lookup (optional, additive). Only `assist-gate` may call it (token audience
    # papaia-people); `networks.attach` is checked against the core's services, so an
    # older core refuses an add-on that attaches it.
    "papaia-people": ["people"],
    "prefs": ["me"],
    "prefs-db": ["me"],
    "qdrant": ["rag"],
    "qdrant-ingest": ["rag"],
    "qdrant-ingest-init": ["rag"],
    # Also the extraction service of the workplace from 1.16.0 on (ADR 0050). Additive: the
    # service keeps its name and its profile `rag`.
    "qdrant-ingest-tika": ["rag", "work"],
    # The text extraction of the workplace: its backend alone calls it; no add-on may
    # attach it (compat.NEVER_ATTACHABLE). Additive.
    "papaia-extract": ["work"],
    # The optional layout extractor (profile rag-docling); no add-on may attach it
    # (compat.NEVER_ATTACHABLE). Additive.
    "qdrant-ingest-docling": ["rag-docling"],
    "qdrant-mcp": ["rag"],
    # The TLS bridge in front of the search server (ADR 0048 decision 14); the core joins
    # it to the network of an add-on whose client is paired with mcp-qdrant. Additive.
    "qdrant-mcp-tls": ["rag"],
    # The same bridge in front of the ingester's tool server (Fidonis/papaia#868); joined
    # to the network of an add-on whose client is paired with mcp-qdrant-ingest. Additive.
    "qdrant-ingest-tls": ["rag"],
    "searxng": ["web-search"],
    "smtp-relay": ["smtp"],
    "speaches": ["voice"],
    "speaches-model-init": ["voice"],
    # The workplace (profile `work`, addon_api 21): add-ons attach `papaia-work-bff` to offer
    # it their MCP servers; its database is never attachable (compat.NEVER_ATTACHABLE).
    # Additive.
    "papaia-work-bff": ["work"],
    "work-db": ["work"],
    # The memory of persons, teams and the company (ADR 0052). The gateway asks it on
    # papaia-net; its database and the one-shot schema step stay on their own network.
    "papaia-memory": ["memory"],
    "papaia-memory-db": ["memory"],
    "papaia-memory-schema": ["memory"],
    "work-web": ["work"],
}

# Seam 2: render targets addons may layer integration fragments onto.
#
# `services/homepage/config` is deliberately absent: the Homepage dashboard was
# superseded by papaia-manager and removed from the stack, which retires the
# Homepage seam with it. Updated as an additive-style snapshot change without an
# ADDON_API bump -- 1.0.0 is still an open milestone, so the contract generation
# is being finalised rather than broken for a released core.
BASE_RENDER_TARGETS = [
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

# Manifest keys the tools actually read from papaia-app.yaml. Reading a new
# key is additive; renaming or dropping one breaks shipped manifests.
# `version` and `components` are read by `addon upgrade`, `addon list` and
# `addon components` for display and for the delta between two versions; no
# gate decision depends on either.
# `networks.app_network` may be a literal name or, since addon_api 2, a
# `${PAPAIA_PROJECT:-papaia}-<name>-net` template resolved against the core .env
# (gen_override.resolve_app_network).
MANIFEST_KEYS = [
    "name",
    "version",
    "components",
    "networks.app_network",
    "networks.attach",
    "networks.join_addons",
    "local_ca_env",
    "env_prompts",
    "env_prompts.<key>.default_from_addon",
    "exports",
    "actions",
    # Additive, not yet assigned a generation: the action `addon uninstall --clean-up`
    # runs first.
    "actions.<name>.on_uninstall",
    "env_replace_secrets",
    "integration.keycloak.clients",
    "integration.keycloak.client_mappers",
    "integration.<service> (fragment paths)",
    "requires.addon_api",
    "requires.addons",
    "papaia_compat",
    # Display only: printed after the core's own steps in the install checklist. An older
    # core ignores the key and an add-on has nothing to gate on, so no ADDON_API bump.
    "install_notes",
    # Since addon_api 6: declares the knowledge sources an add-on contributes to the
    # knowledge-map profile (ADR 0014). Read by knowledge_map.collect_sources.
    "knowledge",
    # Since addon_api 7, 8, 11 and 12: read by compat.manifest_generation_features so that
    # a core below the generation reports the add-on instead of ignoring the key.
    "exposes",
    "personal_settings",
    "pki",
    "integration.nginx (ingress entries)",
    # Since addon_api 16: internal networks the core joins with litellm only (ADR 0026).
    "networks.isolated",
    # Since addon_api 17: the network a required add-on offers (ADR 0027).
    "networks.join_addons[].network",
    # Since addon_api 18: sign-in addresses of the add-on's own clients (ADR 0028).
    "client_addresses",
    # Since addon_api 19: the action `addon uninstall --purge-data` runs.
    "actions.<name>.on_uninstall",
    # Since addon_api 22: dock onto a module that may be absent.
    "networks.join_addons[].optional",
    # Since addon_api 23: event deliveries between add-ons (lib/events.py).
    "events",
    # Additive: the clients that may ask for the scope of the add-on's approvals
    # (lib/decision_clients.py). An older core ignores the key, so no ADDON_API bump.
    "decision_clients",
    "delegation_consent",
    # Since addon_api 27: the services that read the signed revocation list (ADR 0043).
    "revocations",
    # Since addon_api 28: the fields of the persons of the module it lists (docs/people.md).
    "module_members",
    # Since addon_api 29: the network for the audit rows of a tool server (docs/audit.md).
    "networks.audit",
    # Since addon_api 33: the frames inside which the operator sets exact egress hosts
    # (docs/egress.md).
    "networks.egress.operator_hosts",
]

# Cross-service secret alias map -- the env-naming contract addon .env
# files implicitly depend on (e.g. LITELLM_API_KEY mirroring the master key).
SECRET_ALIASES = {
    ("infra/keycloak", "KC_LIBRECHAT_CLIENT_SECRET"): [("ai/librechat", "OPENID_CLIENT_SECRET")],
    ("infra/keycloak", "KC_LITELLM_CLIENT_SECRET"): [("ai/litellm", "GENERIC_CLIENT_SECRET")],
    ("infra/keycloak", "KC_OAUTH2_PROXY_CLIENT_SECRET"): [("", "OAUTH2_PROXY_CLIENT_SECRET")],
    ("infra/keycloak", "KC_LOCALAI_CLIENT_SECRET"): [("ai/localai", "LOCALAI_OIDC_CLIENT_SECRET")],
    ("infra/keycloak", "KC_MANAGER_CLIENT_SECRET"): [("manager", "MANAGER_OIDC_CLIENT_SECRET")],
    ("ai/litellm", "LITELLM_MASTER_KEY"): [
        ("ai/librechat", "LITELLM_API_KEY"),
        ("ai/jinaai", "LITELLM_API_KEY"),
        # The two settings of ai/rag hold module keys since ADR 0031 amendment 2; the
        # module is core-only, so no add-on read them.
        ("ai/knowledge-map", "KM_EMBEDDING_API_KEY"),
    ],
    ("ai/jinaai", "JINAAI_RERANKER_API_KEY"): [("ai/librechat", "JINA_API_KEY")],
    ("ai/localai", "LOCALAI_API_KEY"): [("ai/litellm", "LOCALAI_API_KEY")],
    ("ai/voice", "VOICE_API_KEY"): [("ai/litellm", "VOICE_API_KEY")],
}


def test_addon_api_window_matches_snapshot():
    assert compat.resolve_addon_api_window(REPO) == ADDON_API_WINDOW, _SURFACE_CHANGED


def test_generation_table_matches_snapshot():
    assert compat.ADDON_API_GENERATIONS == ADDON_API_GENERATIONS, _SURFACE_CHANGED


def test_generation_table_covers_the_served_window():
    minimum, current = ADDON_API_WINDOW
    assert sorted(ADDON_API_GENERATIONS) == list(range(minimum, current + 1)), _SURFACE_CHANGED


def _addon_api_file_table() -> dict[int, str]:
    """The comment table of the ADDON_API file: `#   <n>  <meaning>` with the meaning
    continued on indented comment lines."""
    table: dict[int, str] = {}
    number = None
    in_table = False
    for raw in (REPO / "ADDON_API").read_text(encoding="utf-8").splitlines():
        if raw.startswith("# Generations"):
            in_table = True
            continue
        if not in_table:
            continue
        if not raw.startswith("#") or raw.strip() == "#":
            break
        head = raw[1:].split(maxsplit=1)
        if head and head[0].isdigit() and raw[1:].startswith("  "):
            number = int(head[0])
            table[number] = head[1].strip()
        elif number is not None:
            table[number] += " " + raw[1:].strip()
    return table


def test_addon_api_file_states_the_same_table():
    # The file operators read and the table the tools enforce must not drift apart.
    assert _addon_api_file_table() == ADDON_API_GENERATIONS, _SURFACE_CHANGED


def test_generation_features_match_snapshot():
    assert compat.GENERATION_FEATURES == GENERATION_FEATURES, _SURFACE_CHANGED
    for generation in GENERATION_FEATURES.values():
        assert generation in ADDON_API_GENERATIONS, _SURFACE_CHANGED


def test_isolated_attachable_services_match_snapshot():
    assert compat.ISOLATED_ATTACHABLE == ISOLATED_ATTACHABLE, _SURFACE_CHANGED
    assert not ISOLATED_ATTACHABLE & compat.NEVER_ATTACHABLE, _SURFACE_CHANGED
    # `model-gateway` is the neutral name of `litellm`, no service of its own.
    assert ISOLATED_ATTACHABLE - {"model-gateway"} <= set(ATTACHABLE_SERVICES), _SURFACE_CHANGED


def test_attachable_services_match_snapshot():
    # Deliberately read from the checkout's real src/docker-compose.yml,
    # not from a test fixture -- only then does an actual service rename
    # (the seam break that has happened before) fail CI.
    services = compat.resolve_core_services(REPO)
    assert services == ATTACHABLE_SERVICES, _SURFACE_CHANGED


# Seam 2b (addon_api 4): directories under <addon>/integration/ an add-on drops
# LibreChat agents and prompts into, and where they are rendered.
LIBRECHAT_ADDON_CONTENT = {
    "agents": ("addon-agents", (".yaml", ".yml")),
    "prompts": ("addon-prompts", (".md", ".markdown")),
}


def test_librechat_addon_content_matches_snapshot():
    assert render_core.LIBRECHAT_ADDON_CONTENT == LIBRECHAT_ADDON_CONTENT, _SURFACE_CHANGED


def test_base_render_targets_match_snapshot():
    assert render_core.BASE_RENDER_TARGETS == BASE_RENDER_TARGETS, _SURFACE_CHANGED


def test_secret_aliases_match_snapshot():
    assert secrets.SECRET_ALIASES == SECRET_ALIASES, _SURFACE_CHANGED


def test_manifest_keys_are_declared():
    # No mechanical source for "keys the code reads" exists; this list is
    # the reviewed declaration. Touching manifest handling means touching
    # this file -- which is exactly the reminder it is here to produce.
    assert len(MANIFEST_KEYS) == 37, _SURFACE_CHANGED


def test_every_manifest_key_of_the_contract_is_known_to_the_gate():
    # A key missing there is reported to the operator as one without effect.
    assert {key.split(".")[0] for key in MANIFEST_KEYS} <= compat.MANIFEST_KEYS, _SURFACE_CHANGED

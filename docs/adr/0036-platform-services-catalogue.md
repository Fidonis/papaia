---
adr: 0036
title: Render the platform catalog from exposes declarations
status: Proposed
date: 2026-11-22
deciders:
  - marko-boehm
tags:
  - addon-contract
  - manifest
  - mcp
supersedes: null
superseded_by: null
---

# 0036. Render the platform catalog from `exposes` declarations

## Context

Modules that consume the services of an installation need a machine-readable list of
what it offers: which tool servers and APIs exist, under which internal address and
audience, for which identity and with which operations. Without one, what an add-on or
a core profile offers is known only from READMEs and from configuration each consumer
writes by hand. LibreChat's configuration (`ai/librechat/librechat.yaml`) lists tool
servers, but in LibreChat's own format, without audience, identity or trust, and it is
no interface for other modules.

The format of such a list is not the core's to define. papaia-kit defines the manifest
section `exposes` (schema `exposes.v1`) and the catalog `papaia.platform-services/1`
(schema `platform-services.v1`). The core vendors these schemas and renders the catalog
of one installation; the modules read it.

## Decision

1. **Declarations in the kit's format.** An add-on declares each surface it offers in
   `exposes:` of its `papaia-app.yaml`. The key belongs to contract generation 7
   (`ADDON_API`), together with the rendering of `services.json` and `groups.json`. A
   core profile declares the same list in an `exposes.yaml` next to its compose file;
   the catalog reads the profiles named in `CORE_PROFILES` of `tools/lib/catalog.py`
   while they are active. Today these are `rag` (`src/ai/rag/exposes.yaml`, the tool
   server `qdrant.collections`), `librechat-websearch` (`src/ai/mcp-firecrawl/exposes.yaml`,
   the tool server `firecrawl`) and `connect` (`src/infra/connect/exposes.yaml`, the
   connection registry `connect`, ADR 0021). The profile `me` keeps an `exposes.yaml`
   for the realm sync only, and `prefs` stays out of the catalog. Mein Bereich itself is
   listed as a page of the core for every signed-in person (`CORE_PAGES`,
   `src/infra/me/catalog.yaml`, `visible_for_roles: []`), so the page frame of papaia-kit
   links it in its account menu, from the brand and in the switcher. The schemas are those of
   papaia-kit 0.1.0, vendored under `tools/schemas/kit` with the sha256 of every file in
   `snapshot.json`.
2. **Firecrawl is listed, the knowledge map follows.** The Firecrawl tool server enters
   the catalog with the profile `librechat-websearch`, which starts it. It checks no token
   (the internal network is its boundary), so its entry has `identity: [service]`: the
   chat generates no audience mapper and no server entry for it, and keeps its own
   `FirecrawlMCP`. The entry of the knowledge map (`knowledge-map-mcp`, audience
   `mcp-knowledge-map`, identity `person`) needs the standard operations `describe_access`
   and `check_access` that `exposes.v1` demands of every tool server that accepts persons,
   and the pinned image does not offer them yet (Fidonis/papaia#435).
3. **One writer.** `papaia-ctl catalog render` writes
   `$PAPAIA_CONFIG_DIR/platform/services.json`, and so do every render of the
   configuration (`setup`, `start`, the `addon` commands), `addon stop` and
   `stop --addons`. Until `realm sync` writes the realm's groups, the render also writes
   an empty `groups.json` (`papaia.platform-groups/1`: `id`, `path`, `display_name` and
   `technical` per group, no members).
4. **What an entry carries.** One entry per declared `id`, sorted by id. From the
   declaration: `id`, `kind`, `title` and `description` in `de` and `en` (a missing
   language falls back to the other, a longer text is shortened to 200 characters), and
   `audience`, `identity`, `operations`, `events`, `downstream`, `standard_operations`
   and `roles` as declared. Added by the core:
   - `provider` (the add-on's name or `core:<profile>`) and `version`;
   - `state`, `running` or `stopped`: an installed add-on stays listed while stopped, an
     add-on that is not installed is absent, a core profile is listed while it is active;
   - `trust`: `platform` for a core profile and for an add-on that the compatibility
     matrix names for the suite of this core at a matching version, `addon` for every
     other add-on; a module never declares it;
   - `address`: the internal URL resolved from `address.service`, `port`, `scheme` and
     `path` against the module's `docker-compose.yml` (the container name, else the
     service name). Under the security profile `kritis` a module service is reached over
     https under a name its server certificate covers (ADR 0019, ADR 0022);
   - `ui[].public_url`: the public https address of each user interface, from
     `<HOST_KEY>_HOST` in the add-on's `.env` or the root `.env` (a placeholder such as
     `CHANGE_ME` counts as unset), else the address the core gives the add-on's
     `integration.nginx` entry of that host key (`<host key>.<domain>`, lib/ingress.py),
     else the add-on's own public URL `<NAME>_PUBLIC_URL` in its `.env` (the manifest's
     `name` in capitals, `-` as `_`; https only), for the one host key nothing else
     names. An entry with a user interface that still has no https address stays out of
     the catalog with a warning naming the key to set, as a core profile's interface
     without a host does; the rest of the catalog renders (#721);
   - `content_hash`: `sha256:` over the RFC 8785 form of the entry.

   Fields that serve the core alone (`service_accounts`, `storage`, `requires`, ...)
   stay out, because every consuming module mounts the catalog.
5. **What the document carries besides `services`.** `format`, `generated_at`,
   `addon_api` (the current contract generation), `security_profile`, `identity` (the
   issuer, the internal token endpoint and the internal JWKS URI), `models` (the model
   aliases with the data class of their route, ADR 0031), `branding`,
   `approvals.four_eyes`, `platform_notices` and `delegations`.
6. **Checks before anything is written.** Every section against `exposes.v1`, with an id
   once per section and `resource.id_field` naming a property of the operation's
   `input_schema` (`tools/lib/exposes.py`); every id once in the installation; every
   `address.service` a service of the module's compose file; the brand, logo and four-eyes overlays, the delegation lifetime and
   the model routes the document publishes; the whole document against
   `platform-services.v1` and at most 1 MiB. A failure names the provider and the field,
   stops the render and leaves both files as they were; `catalog render` exits 3.
7. **Add-on commands check first.** `addon check` reports a section the schema refuses as
   an error on the axis `exposes`. `addon install`, `addon start`, `addon upgrade` and
   `addon rollback` build the catalog of the installation they are about to save and
   refuse an add-on that would break it (exit 2, `deployment.yaml` unchanged). They also
   refuse a catalog id another provider declares, an audience another service serves and
   a service or container name already in use, even where the installation has no
   catalog yet.
8. **Writes.** Atomic (temporary file, rename), mode 0644 in a 0755 directory, and only
   when the content changed (`generated_at` aside). Every write leaves one
   `papaia.audit/1` row attributed to the host.
9. **No catalog without its preconditions.** While the core serves no contract generation
   with `exposes` (7), or `OIDC_ISSUER` in the root `.env` is unset or not an https
   address, the render writes no catalog and logs why; `catalog render` names the reason
   and exits 3.
10. **The chat follows the catalog.** An entry of `kind: mcp` with `trust: platform`,
    identity `person`, an address and an audience gets an audience mapper on the
    `librechat` client, unless the client already maps that audience, and a LibreChat
    `mcpServers` entry, unless its module ships a LibreChat fragment of its own
    (`tools/lib/chat_servers.py`). A tool server with
    `trust: addon` reaches the chat only through the chat relay
    ([ADR 0029](0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md)).

## Consequences

- **Positive**: consumers read one directory, mounted read-only, in the format the kit
  defines, and need no knowledge of LibreChat's format. They may rely on: ids that are
  unique in the installation, entries sorted by id, `trust` set by the core, a
  `content_hash` per entry that changes with that entry alone (stopping an add-on
  changes the hashes of its entries and no other), and a file that passed
  `platform-services.v1`, is replaced whole and is rewritten only on a change.
- **Positive**: one declaration describes a module to several readers. Besides the
  catalog, the realm sync takes roles, audiences and service accounts from it, the chat
  its tool servers, and `privacy-pack` and `person` the declared storage.
- **Neutral**: the catalog is an offer, not a permission. It holds internal addresses,
  audiences and public addresses but no secrets, and it grants nothing.
- **Neutral**: the document is checked against the kit's schema, so the core adds no
  fields of its own; a new kit release reaches the core as a new vendored snapshot
  (`tools/kit_snapshot.py`).
- **Negative**: one invalid declaration stops every render. The add-on commands
  therefore check the prospective catalog before they save the registration.
- **Negative**: a core profile enters the catalog only with an `exposes.yaml` and an
  entry in `CORE_PROFILES`. The knowledge map is not listed until its tool server offers
  the standard operations.

## Alternatives considered

- **Consumers read the rendered `librechat.yaml`.** Rejected: ties every consumer to
  LibreChat's format, which carries no audience, identity or trust and is no interface.
- **A hand-written list per consumer.** Rejected: goes stale with every add-on change.
- **Derive the entries from the LibreChat fragments.** Rejected: the fragments know no
  audience, identity, operations or user interfaces. The core goes the other way and
  derives chat entries from the catalog.

## History

This record was first written for a second renderer of the catalog
(Fidonis/papaia#436), with the entry fields `url`, `auth` and `consumable` and a schema
`tools/schemas/platform-services.schema.json` of its own. That renderer is not part of
the 1.10.0 release line; the record was aligned with the catalog the core ships.

## References

- `tools/lib/catalog.py`, `tools/lib/exposes.py`, `tools/lib/chat_servers.py`
- `tools/schemas/kit/`: `exposes.v1`, `platform-services.v1`, `platform-groups.v1`,
  `snapshot.json`
- [docs/architecture.md](../architecture.md), "Platform catalog"
- `ADDON_API`, generation 7; its decision record is reserved as ADR 0017
- [ADR 0019](0019-issue-internal-tls-from-one-platform-ca.md), the platform PKI
- [ADR 0021](0021-connection-registry-as-a-core-profile.md), the core profile `connect`
- [ADR 0022](0022-one-security-profile-for-the-whole-installation.md), the security profile
- [ADR 0031](0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md),
  the data class of model routes
- Fidonis/papaia#435, the entries of Firecrawl and the knowledge map

## Amendment 1 (2026-12-26): the knowledge map is listed ahead of its release

The text above stands unchanged except the last sentence of decision 2 and the last
negative consequence ("not listed until its tool server offers the standard operations"),
which this amendment lifts (Fidonis/papaia#927).

**Why.** The catalog entry and the pairing of the workplace with the map can be reviewed and
tested ahead of the map's release, and the pin bump follows in the same milestone. Holding
both back until then would leave the pairing and the data protection declaration untested
until the day of the bump.

**Decision.** While the profile `knowledge-map` is on, the catalog lists the map's tool
server as the entry `knowledge-map` (`src/ai/knowledge-map/exposes.yaml`, `knowledge-map` in
`CORE_PROFILES`): kind `mcp`, audience `mcp-knowledge-map`, identity `person`, address
`http://knowledge-map-mcp:8200/mcp`, the address of the chat's own fragment, so the chat
keeps its direct path and the core generates no second server or audience mapper for it. The
audience is served by the profile, so the realm sync counts it as installed and a confirmed
pairing of the workplace (`papaia-work` -> `mcp-knowledge-map`, approved with `papaia-ctl
pairing approve`) is assigned; the map's allow list releases the client with the pairing's
effects (`docs/knowledge-map.md`). The entry declares no `storage`: the routing telemetry the
map keeps has to be treated as personal data, exposes.v1 then demands a per-person export,
and the records are kept per role profile, so none can exist. The operator enters the
telemetry in the record of processing by hand until the kit's contract can say so.

**The standard operations.** The schema demands `describe_access` and `check_access` of a
tool server for persons, and the entry declares them. They are on the map's branch
`releases/0.4.0` (papaia-knowledge-map #19) and come with its release 0.4.0, which is not
published yet. The core pins 0.3.1, so the server does not offer them until the pin moves,
a call of one is refused as unknown, and nothing in the core calls them. The entry
therefore names two operations ahead of the pinned image until the pin bump.

**Consequences.** The map's own reader of the catalog is a kit before 0.4.0
(`NO_WIDGETS_PROFILES`), which the entry respects: it carries no widget and no
`data_class_declared`. The map does not inventory its own entry. The chat now sees the
server `KnowledgeMap` as described by the catalog (data class `internal`), like every other
core server whose address the catalog knows (`lib/chat_tools.py`).

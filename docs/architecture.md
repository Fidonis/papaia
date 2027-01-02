# papAIa Platform — Architecture Specification

| Field | Value |
|---|---|
| **Version** | 1.16.1 |
| **Manager** | papaia-manager 1.14.1 |
| **Date** | 2026-12-30 |
| **Status** | Active — describes the 1.16.1 release as built |
| **Scope** | Platform architecture, add-on contract, workspace topology, deployment model |
| **Author(s)** | Marko Böhm |
| **Maintainer** | [Fidonis GmbH](https://www.fidonis.de) |

---

## 1. Context & Problem Statement

**[Fidonis GmbH](https://www.fidonis.de)** builds and maintains the **papAIa stack**.
Fidonis stands for technological sovereignty: bringing local, modular AI to mid-sized
companies — dependable, secure, and vendor-independent. papAIa is the product form of
that position, and its core promise is **data sovereignty**: all data stays with the
customer.

That promise is not a feature that can be added later. It constrains every structural
decision in this document — where state lives, which component may talk to which,
where an authorization check happens, and what may be replaced without asking a
vendor. Where a trade-off appears below, sovereignty is the axis it was resolved on.

### The problem this architecture solves

Up to 0.7.0 the stack was a **monolithic Compose bundle**: application-specific
services (Paperless + MCP-Paperless, Qdrant-RAG + Ingest, n8n, SearXNG, Firecrawl)
were pulled in via `include:` into `papaia/src/docker-compose.yml`, and their
integration points were **hard-wired into the Core configs**:

- `librechat.yaml` → `mcpServers` / `allowedDomains`
- Keycloak realm clients + audience mappers

Every additional application grew the Core and coupled it to services that not every
customer needs. That scales neither across a fleet of customers nor over time — and it
quietly works against the promise, since a customer who cannot remove what they never
asked for is not sovereign over their own deployment.

### The answer, shipped in 1.0.0

A **Lean Core** (generic platform services only) with **empty, app-agnostic intake
points**, made extensible through a unified **add-on contract** — each add-on
self-contained and version-pinned, addable or removable at any time without modifying
the Core. Fidonis maintains a catalogue of first-party add-ons against exactly the
same contract a customer would use for their own; there is no privileged path.

---

## 2. Target Architecture — Overview

### 3-Tier Model + 4 Cross-cutting Principles

```
                   ┌─────────────── PAPAIA PLATFORM (per customer, one host) ────────────────┐
                   │                                                                            │
  Tier 1: CORE     │  Identity (Keycloak + oauth2-proxy)  Ingress (Nginx Proxy Manager)       │
  (always,         │  AI-Runtime (LibreChat + LiteLLM [+ LocalAI])  Management (papaia-manager) │
  self-sufficient) │  Web search (SearXNG + Firecrawl + servers for chat and workplace, opt-in) │
                   │  Integration Registry = EMPTY, app-agnostic intake points:                │
                   │    mcpServers slot · Realm (base clients) · NPM host                       │
                   │                           ▲     ▲     ▲                                    │
                   │          (4 seams: network · OIDC · MCP · Ingress)                        │
                   └───────────────────────────┼─────┼─────┼──────────────────────────────────┘
                                               │     │     │   unified add-on contract
               ┌───────────────────────────────┘     │     └───────────────────────────────┐
               │                                      │                                      │
  Tier 2: CURATED FIDONIS ADD-ON CATALOG              │   Tier 3: CUSTOMER APPLICATIONS     │
  (Fidonis-maintained, subscribable, own repo each)   │   (bespoke per customer, own repo   │
                                                       │    each, same contract)             │
  • Documents (Paperless + paperless-mcp-rbac)         │   • Pattern A: wrap existing app    │
  • Automation (n8n)                                   │     with MCP server                 │
  • further first-party modules                        │   • Pattern B: ingest customer      │
                                                       │     data into RAG (role-scoped)     │
                                                       │   • Pattern C: hybrid               │
               │                                       │                                      │
               └─────── each add-on: own network, only MCP seam exposed to AI-Runtime ───────┘

  Cross-cutting:
  ① DATA SOVEREIGNTY   — local-first inference, per-user RBAC at the data edge, network isolation
  ② MIXED HOSTING      — self-hosted + Fidonis-managed, same runtime artifact
  ③ FLEET SCALING      — SemVer compat, image-based, idempotent update runs
  ④ REPO INTEGRITY     — repos stay read-only (git pull), all generated output in the config directory
```

---

## 3. Tier 1 — Core: Platform, not App Collection

Only what every instance needs as a generic platform stays in the Core:

| Service group | Components |
|---|---|
| Identity | Keycloak (OIDC provider), oauth2-proxy (forward auth for services without native OIDC) |
| Ingress | Nginx Proxy Manager (NPM) |
| AI-Runtime | LibreChat (chat UI), LiteLLM (LLM gateway), LocalAI (opt-in local inference) |
| Management | papaia-manager (opt-in; dashboard, add-on lifecycle, host health and backup scheduling UI) |
| Web search | SearXNG and Firecrawl; for the chat the Firecrawl MCP bridge and a reranker, for persons of the workplace `mcp-websearch` (opt-in, internal-only) — a generic capability of the chat layer and the workplace, not an application; see [web-search.md](web-search.md) |
| Mail | `smtp-relay`, a Postfix relay (opt-in, profile `smtp`) that holds the mail server's credentials once; Keycloak and the add-ons that attach it send through it without any — see [ADR 0007](adr/0007-outbound-mail-through-an-internal-relay.md) |
| RAG | Qdrant, `qdrant-mcp-rbac` and `qdrant-ingest` (opt-in, profile `rag`) — retrieval is a capability of the chat layer that an installation either wants or does not; see [ADR 0004](adr/0004-rag-system-as-optional-core-profile.md) |
| Knowledge map | `knowledge-map-mcp` (opt-in, profile `knowledge-map`) — a role-trimmed MCP directory of the installation's knowledge sources, rendered from the `knowledge:` declarations of active add-ons and core modules; see [ADR 0013](adr/0013-knowledge-map-as-optional-core-profile.md) / [ADR 0014](adr/0014-knowledge-manifest-key-and-map-format.md) / [ADR 0016](adr/0016-knowledge-map-governance-metadata.md) (governance metadata) and [docs/knowledge-map.md](knowledge-map.md) |

The Core's integration points are hollowed out to **empty, app-agnostic intake
points** — no hard-wired application references. The Core is **self-sufficient**:
it starts and runs fully without any add-on.

### Core intake points

```
librechat.yaml     →  mcpServers: []        (empty, populated by add-ons)
                       allowedDomains: []    (empty, populated by add-ons)
Keycloak realm     →  Base clients          (add-on clients registered additively)
NPM                →  Core hosts            (add-on hosts added additively)
```

---

## 4. Tier 2 — Curated Fidonis Add-on Catalog

Optional modules built and maintained by [Fidonis](https://www.fidonis.de), consumed
as **versioned images** and pinned per installation. They use the **same** add-on
contract as customer apps — one mechanism — but are quality-assured against each Core
release and listed in a catalogue an operator can subscribe to.

Difference from Tier 3 = **ownership / trust / catalogue listing**, not the mechanism.
This is deliberate: a curated catalogue is only worth trusting if nothing in it needs
a capability the contract does not give everyone else. Fidonis maintaining an add-on
buys a customer support and tested upgrade paths, not access to a back door in the
Core.

---

## 5. Tier 3 — Customer Applications

Bespoke per customer, own repo each, same contract. Three recurring patterns:

| Pattern | Description | Example |
|---|---|---|
| **A** — MCP-wrap | Wrap an existing app with an OIDC/RBAC MCP server | CRM system + `mcp-crm-rbac` |
| **B** — RAG ingest | Ingest customer data into the core RAG system (profile `rag`), role-scoped retrieval | Product database → Qdrant |
| **C** — Hybrid | MCP-wrap + RAG ingest combined | ERP with MCP + knowledge RAG |

"Onboarding a new customer app" = create repo from template + add entry to `deployment.yaml`.

---

## 6. The Add-on Contract

### 6.1 Add-on file structure

```
papaia-addons/<name>/
├── papaia-app.yaml          # Manifest: declarative contract (all metadata)
├── docker-compose.yml       # App + associated MCP server, on its OWN network
├── .env.example             # App secrets template (seeded into $PAPAIA_CONFIG_DIR/addons/<name>/.env)
├── integration/             # The 4 seams as fragments (all optional)
│   ├── keycloak/            # OIDC client + audience mapper JSONs
│   ├── librechat/           # mcpServers + allowedDomains fragment (YAML)
│   ├── ai/librechat/agents/  # optional: LibreChat agents (addon_api 4, Seam 3)
│   ├── ai/librechat/prompts/ # optional: LibreChat prompts (addon_api 4, Seam 3)
│   └── nginx/               # Optional ingress snippet
└── README.md                # Self-contained manual integration path (public-clean)
```

> **No `papaia-app.sh` per add-on.** All lifecycle verbs (`install`,
> `start`, `stop`, `remove`, `uninstall`) are executed centrally by `papaia-ctl`
> — no per-add-on delegation script needed.

### 6.2 `papaia-app.yaml` — Manifest schema

```yaml
name: <short-name>                 # Unique identifier (a-z, 0-9, -)
version: <semver>                  # Add-on version: counts changes to the bundle,
                                   # not to the software in it (see `components`)
addon_repo: papaia-addon-<name>    # Canonical add-on name, for catalogue display
requires:
  addon_api: 1                     # Contract generation the add-on is built against
                                   # (integer or list, e.g. [1, 2]);
                                   # checked against the Core's ADDON_API window
  addons:                          # optional (addon_api 4): add-ons this one builds on;
    - <name>                       # each must be installed and active, a mapping adds
    - name: <name>                 # a SemVer range against that add-on's `version`
      version: ">=<semver>"
papaia_compat: ">=<semver>"        # Fallback: SemVer range against the Core version
description: "<description>"

components:                        # optional: the software the add-on packages
  - id: <id>                       # shown by `papaia-ctl addon components` and the manager
    name: <display name>
    role: primary                  # primary | sidecar
    kind: upstream                 # upstream | fidonis
    image_var: <COMPOSE_VAR>       # the compose variable whose default names the image;
                                   # the add-on's .env can pin another tag through it
    version: "<tag>"               # that default's tag (quoted)
    source: https://<project>      # optional link
    pinned: false                  # only for a floating tag such as postgres:18

networks:
  app_network: ${PAPAIA_PROJECT:-papaia}-<name>-net
                                   # Add-on's own bridge network. A literal name
                                   # still works; the ${…} template (addon_api 2)
                                   # is resolved against the core .env by the
                                   # orchestrator so the bridge is scoped per
                                   # deployment. Use the same string in the
                                   # add-on's own compose `networks.<key>.name`.
                                   # PAPAIA_PROJECT (not COMPOSE_PROJECT_NAME):
                                   # the add-on is brought up with `-p <addon>`,
                                   # which pins COMPOSE_PROJECT_NAME during
                                   # compose interpolation.
  attach: [nginx-proxy-manager, librechat]
                                   # Core containers to attach to the app network;
                                   # validated against the Core Compose service names.
                                   # papaia-audit-db and papaia-audit-schema are
                                   # never attachable
                                   # (docs/audit.md)
  join_addons:                     # optional (addon_api 4): services of this add-on
    - addon: <required add-on>     # that join the app network of an add-on listed
      services: [<service>]        # in requires.addons; the others stay isolated.
                                   # Written to overrides/addons/docker-compose.
                                   # <name>-join.override.yml. Single host only: a
                                   # network cannot span two nodes.
      network: ${PAPAIA_PROJECT:-papaia}-<add-on>-modules
                                   # optional (addon_api 17): join this network the
                                   # add-on offers through an exposes entry (internal,
                                   # named, its address.service on it) instead of its
                                   # app network; requires.addon_api names only
                                   # generations from 17 on. Written to overrides/
                                   # addons/docker-compose.<name>-offer-<add-on>.
                                   # override.yml (docs/offered-networks.md)
      optional: true               # optional (addon_api 22): dock onto a module that
                                   # may be absent. Needs `network`; the add-on needs
                                   # no requires.addons entry. Joined only while the
                                   # module is installed, active, running and offering
                                   # the network; otherwise left out without a warning
                                   # (docs/offered-networks.md, "Optional docking")
  egress:                          # optional (addon_api 7): the add-on's way out
                                   # through papaia-egress (docs/egress.md)
    network: ${PAPAIA_PROJECT:-papaia}-<name>-egress
                                   # an internal: true network of the add-on's own
                                   # compose file (checked), named ${PAPAIA_PROJECT}-
                                   # <name>-..., not a core network, not the add-on's
                                   # app_network, not declared by another add-on;
                                   # papaia-egress joins it under the alias
                                   # egress-<name> (overrides/docker-compose.
                                   # <name>.egress.override.yml)
    allow:                         # host:port pairs this add-on may reach; exact
      - host: api.example.org      # names (at least two labels, not egress-*,
        ports: [443]               # papaia-*, *.docker.internal) or IP addresses,
                                   # no wildcards. The protected hosts override the
                                   # list; internal addresses need the operator's
                                   # security/egress-internal-targets.yaml
    operator_hosts:                # optional (addon_api 33): frames of the form
      - "*.example.org"            # *.<suffix> (suffix of two labels or more) inside
                                   # which the operator names exact hosts in
                                   # security/egress-operator-hosts.yaml (port 443;
                                   # docs/egress.md, ADR 0054). No frame, no host
  isolated:                        # optional (addon_api 16): internal networks the
    - network: ${PAPAIA_PROJECT:-papaia}-<name>-reader-net   # core joins with the gateway
      attach: [model-gateway]      # only (32; `litellm` below; ADR 0026); the
                                   # add-on's compose file creates each with
                                   # internal: true (checked); at most 8, scoped like
                                   # app_network, never app_network, the egress
                                   # network, another entry or a core network

client_keys:                       # optional: public keys of the module's own clients
  - client: flow-engine            # a registered client of this module (not public,
    jwks_file: keys/engine.jwks.json  # not bearer-only); the public JWK set the module
                                   # writes below $PAPAIA_CONFIG_DIR/addons/<name>/;
                                   # realm sync registers it with private_key_jwt

client_addresses:                  # optional (addon_api 18): sign-in addresses of the
  - client: flow-console           # module's own confidential clients, at most 8
    host_key: console              # an integration.nginx entry of this add-on; the core
                                   # adds scheme, host name and edge port
    redirects: [/auth/callback]    # exact absolute paths, 1 to 8: no wildcard, query,
                                   # fragment, '..', '//' or percent-encoding
    post_logout: [/]               # optional, at most 8 exact paths
    backchannel_logout: /auth/backchannel-logout   # optional, one exact path
    web_origin: true               # optional (default false): the host as web origin
                                   # (docs/client-addresses.md, ADR 0028)

decision_clients: [flow-console]   # optional: the module's own confidential clients
                                   # that may ask for the scope of its approvals,
                                   # <module>:approval.decide; at most 8 (see "Decision
                                   # clients" below)

revocations: [<service>]           # optional (addon_api 27): services that run the kit's
                                   # check chain; while the profile lifecycle is on the
                                   # core mounts the signed revocation list read-only
                                   # into them (docs/lifecycle.md)

events:                            # optional (addon_api 23): event deliveries between
  send:                            # add-ons (docs/events.md). Provider side:
    - entry: paperless.documents   # an own exposes entry that declares events
      url_env: PAPERLESS_EVENTS_TARGET_URL   # gets the receiver's address
      secret_env: PAPERLESS_EVENTS_SECRET    # gets the signing secret
  receive:                         # Consumer side:
    entry: flow.links              # an own exposes entry with an address, or
                                   # address: {service, port, scheme}
    path: /links/{entry_slug}/events   # {provider} {entry} {entry_slug}
    secret_env_prefix: FLOW_EVENT_SECRET_  # one key per provider entry
    secrets_env: FLOW_EVENT_SECRETS    # optional: every secret in one key
                                   # The core keeps the secret at security/events/
                                   # <entry>/<consumer>/secret (0600, sticky) and
                                   # renders both bundles; `papaia-ctl events list`
                                   # and `events rotate` (docs/events.md)

local_ca_env:                      # optional: env vars pointing at the local
  <service>: [SSL_CERT_FILE]       # Keycloak CA certificate — cleared via override
                                   # when auth_provider=external_oidc

integration:
  keycloak:
    clients: [integration/keycloak/<client>.json]  # imported by hand, unless named below
    client_secrets:                    # optional (addon_api 4): clients `start` creates
      integration/keycloak/<client>.json:
        secret_env: KC_<CLIENT>_CLIENT_SECRET    # GENERATE_SECRET in .env.example
        root_url_env: <APP>_SERVER               # optional, replaces rootUrl
    client_mappers:                # not for an audience of a platform tool server
      librechat: [integration/keycloak/librechat-audience-mapper.json]
  librechat: integration/librechat/<name>.yaml   # optional; none needed for an
                                                  # `exposes` entry of kind mcp
  nginx:     integration/nginx/<name>.conf        # optional; or, since addon_api 12,
                                                  # a list of ingress entries:
  # nginx:
  #   - host_key: <name>           # a-z, 0-9, -; unique within the add-on
  #     service: <compose service> # the add-on's service behind the host
  #     port: 8080                 # 1..65535
  #     websocket: false           # optional
  #     max_body: 10m              # optional request-body limit
  # The core names the hosts (`<host_key>.<domain>`, operator rename INGRESS_HOST_<KEY>;
  # host key `apps` is the app host on INGRESS_APP_DOMAIN), creates the bundled proxy's
  # hosts and attaches the proxy to app_network; `papaia-ctl proxy list` prints them.

env_prompts:                       # optional: metadata per .env.example key
  SOME_URL:
    label: "Human-readable label"  # default: KEY_NAME title-cased
    hint:  "Short info for the operator"
    type:  url                     # text (default) | integer | decimal | url
    secret: true                   # true | false; overrides name heuristic
    min:   1                       # for integer/decimal: lower bound
    max:   65535                   # for integer/decimal: upper bound
    pattern: "^[a-z]+$"           # regex for type: text (HTML + server); `addon install`
                                   # at a terminal checks it for every type
    default: "http://localhost"    # static fallback value
    default_from_core: ENV_KEY     # value from the Core .env (overrides default);
                                   # `<HOST_KEY>_HOST` of one of the add-on's own
                                   # integration.nginx entries is the address the core
                                   # gives it unless the Core .env sets the key. A
                                   # CHANGE_ME key named so needs no default_from_core.
    optional: true                 # a CHANGE_ME / REPLACE_WITH_ value left in this key
                                   # does not stop `addon start` (the add-on copes
                                   # without it); any other key with such a value does.
                                   # At a terminal `addon install` takes an empty answer
                                   # for it and asks again for every other key
  OTHER_API_KEY:
    secret: true
    default_from_addon: "other-addon:OTHER_API_KEY"
                                   # addon_api 4: value from the config bundle of an
                                   # add-on in requires.addons that lists the key under
                                   # `exports`; filled at install, never echoed. Sticky
                                   # like every bundle value: after the other add-on
                                   # rotates it, set the new value in this add-on's
                                   # $PAPAIA_CONFIG_DIR/addons/<name>/.env and run
                                   # `papaia-ctl addon start <name>`. Installing again
                                   # keeps the old value, also after `addon uninstall`,
                                   # which keeps the bundle; only `--purge-data`
                                   # deletes it, with the add-on's volumes.
  AUTO_SECRET:
    secret: true                   # required for GENERATE_* values without _KEY suffix
    label:  "Database password"

exports: [OTHER_API_KEY]           # optional (addon_api 4): bundle .env keys other
                                   # add-ons may read via default_from_addon; no other
                                   # key of this add-on is ever read by another add-on

env_replace_secrets:               # optional: keys replaced by papaia-ctl
  OIDC_CLIENT_SECRET:              # after the Keycloak import
    hint: "Copy from Keycloak"     # hint is shown in the configuration overview

actions:                           # optional (addon_api 4): maintenance actions,
  reset:                           # run by `papaia-ctl addon run <name> reset` as
    service: maintenance           # `docker compose run --rm <service> <args>` in the
    args: ["--reset-existing"]     # add-on's project; fixed arguments only. Give the
    description: "Restore the initial data"  # service a compose profile (e.g.
                                   # `profiles: [actions]`) so `addon start` skips it.
    destructive: true              # optional: callers (papaia-manager) confirm first
  erasure-replay:                  # reserved (addon_api 14): run by `restore`, `rollback`
    service: migrate               # and `recover-snapshot` before the add-on starts, with
    args: ["erasure-replay"]       # PAPAIA_ERASURE_TRIGGER (restore|rollback|
                                   # recover-snapshot) and PAPAIA_CORRELATION_ID; never by
                                   # `addon run`. Its kit row `erasure_replayed`, printed as
                                   # one JSON line on stdout, gives papaia-ctl the counts.
                                   # PAPAIA_ERASURE_TARGET=none: this installation never had
                                   # a journal at the backup target; see lifecycle.md,
                                   # "Restore without the lifecycle profile"
  post-restore:                    # reserved (addon_api 14): the holder's own step after a
    service: migrate               # restore, after erasure-replay
    args: ["post-restore"]
  person-export:                   # reserved (addon_api 15): run by `papaia-ctl person
    service: migrate               # export|erase` for a person without an account, with
    args: ["person-export"]        # PAPAIA_PERSON_SUB (docs/person-requests.md); also
  person-erase:                    # `person-erase` and `transfer-ownership`
    service: migrate
    args: ["person-erase"]
  purge:
    service: maintenance
    args: ["purge"]
    description: "Remove the records this add-on wrote into other add-ons"
    on_uninstall: true             # optional (addon_api 19), at most one action: run by `addon
                                   # uninstall --purge-data` before the add-on's
                                   # containers and volumes are removed. For data the
                                   # add-on wrote outside its own volumes. A non-zero
                                   # exit stops the uninstall before anything is removed;
                                   # `--force` goes on with a warning. Plain `uninstall`
                                   # (data kept) does not run it. After `addon remove` it
                                   # still runs with the add-on's join_addons and ssl-cert
                                   # overrides. Single host only: a distributed
                                   # installation refuses (exit 2) unless `--force`.
                                   # Older cores ignore it.

install_notes:                     # optional: further numbered steps in the checklist,
                                   # a list or a single string; display only. `addon
                                   # upgrade` lists, among the steps still to do by hand,
                                   # the notes the new version adds (the same text is the
                                   # same note), and the dry run names them in its
                                   # plan (`manifest.install_notes_added`).
  - "Set MW_SERVER in the add-on .env when the wiki is not on the default URL."

knowledge:                         # optional (addon_api 6): the knowledge sources
  sources:                         # this add-on contributes to the knowledge-map
    - id: <name>.<source>          # profile — see ADR 0014/0015 and
      system: "<human name>"       # docs/knowledge-map.md for the full field
      coverage: "<what is here>"   # reference. Rendered only while the
      not_covered:                 # knowledge-map profile is active; older
        - { what: "<content class>", instead: <other-source-id> }  # cores ignore it.
      example_queries: ["..."]
      required_roles: [user]
      access:                      # one entry per way to reach the source
        - { via: mcp, target: <name>, key_tools: [...], best_for: "..." }
        - { via: rag, target: Qdrant, collection: <name>, best_for: "..." }
      governance_proposal:         # optional suggestion, never effective on its own;
        classification: internal   # the operator decides in governance.yaml (ADR 0016)
        personal_data: ordinary
        data_subjects: [employees]

work:                              # read by the workplace (profile work)
  work_api: 1                      # the workplace's own keys; the core ignores them
  presets:                         # optional (addon_api 31): presets of the workplace,
    - id: <name>.<preset>          # one file each; see "Workplace presets"
      title: {de: "<Titel>", en: "<title>"}
      file: work/presets/<preset>.yaml
```

#### `.env.example` value markers

`papaia-manager` recognises four special values in `.env.example`:

| Value | Meaning | Behaviour in the install dialog |
|---|---|---|
| Literal | Operational default | Fields pre-filled; change is optional |
| `CHANGE_ME` | Operator must supply a value | Required field, empty |
| `GENERATE_<NAME>` | Value is generated on first `install` | Not required, shown as "generated automatically"; secret enforced |
| `REPLACE_WITH_<NAME>` | Value is set after the Keycloak import | Not required, shown as "enter after Keycloak import"; secret enforced |

Only values that differ from the `.env.example` literal are written to the config bundle `.env` (diff-based submit). `GENERATE_*` and `REPLACE_WITH_*` fields are left empty so that `seed_addon_env` can do its work.

#### Type mapping (`type:`)

| `type:` | HTML `type=` | `inputmode` | `step` | Server coercion |
|---|---|---|---|---|
| `text` (default) | `text` | — | — | `\n`/`\r` rejection only |
| `integer` | `number` | `numeric` | `1` | `int(v)`, `min`/`max` |
| `decimal` | `number` | `decimal` | `any` | `,`→`.`, then `Decimal(v)`, `min`/`max` |
| `url` | `url` | `url` | — | scheme in `{http, https}` and `netloc` present |

`secret: true` takes precedence over `type` for the HTML input type (masked field) but still governs validation and `inputmode`. An unknown `type:` value is silently ignored (fallback: inference from the literal).

> **Compatibility check** (`papaia-ctl addon check` and gates at
> `addon install`, `addon start`, `start`; see
> [ADR 0002](adr/0002-addon-core-compatibility-gating.md)). Precedence per add-on:
>
> 1. `requires.addon_api` present and the Core exposes an
>    `ADDON_API` window → intersection check against `[min..current]`
>    (authoritative).
> 2. Otherwise `papaia_compat` present → SemVer range against the platform
>    version (`VERSION` file). Supported range subset:
>    `>= > < <= == !=`, caret `^`, tilde `~`, comma-AND
>    (`">=0.8.0,<2.0.0"`), pre-releases (`-rc.1`).
> 3. Otherwise → `UNKNOWN`: warning, never hard-fail — a manifest older than
>    the contract does not lock the add-on out.
>
> In addition, all `networks.attach` entries are structurally validated against
> the Core Compose service names; an unknown name is `INCOMPATIBLE`. Each
> `requires.addons` entry must name an add-on that is active in `deployment.yaml`,
> and its manifest `version` must satisfy the entry's range; a missing, inactive
> or too old add-on is `INCOMPATIBLE`, a malformed entry an error. Each
> `networks.join_addons` entry must name an add-on from `requires.addons` and
> list at least one service, and has no fields but `addon`, `services`,
> `network` and `optional`; anything else is a malformed manifest. An entry with
> `network` (generation 17) must name a network the target offers through an
> `exposes` entry, or it is a malformed manifest too (see
> [offered-networks.md](offered-networks.md)). An entry with `optional: true`
> (generation 22) needs `network` and no `requires.addons` entry; a target that is
> absent or does not offer the network is left out with a note, never refused. A `client_addresses` entry
> (generation 18) that names a client the add-on does not own in the names
> register, a core client, a public, bearer-only or exchange-only client, a host
> key outside the add-on's `integration.nginx` list or a path that is not
> absolute and exact is a malformed manifest (see
> [client-addresses.md](client-addresses.md)). Policy:
> hard-fail in production, warning in dev mode
> (`PAPAIA_COMPAT_MODE` → `deployment.yaml → mode:` → default `enforce`);
> `--force` demotes `INCOMPATIBLE`, never a malformed manifest.
>
> **Unknown keys.** A top-level key this core does not read is a warning that names it:
> what the add-on declares there has no effect on this core. `decision_clients` came
> without a generation, so a core before 1.16.0 ignores it (see "Decision clients").
>
> **Generation-gated keys.** From generation 7 on, a manifest key that needs a
> newer core is never silently ignored: a manifest using `exposes` (7),
> `personal_settings` (8), `pki` (11), the ingress-entry list of
> `integration.nginx` (12), `volumes` (13, the backup declaration: a core
> below it would archive a volume the add-on leaves out), `networks.isolated`
> (16), `network` in a `networks.join_addons` entry (17), `client_addresses`
> (18), `optional` in a `networks.join_addons` entry (22), `events` (23),
> `networks.audit` (29) or the name `model-gateway` under `networks.attach` or
> `networks.isolated` (32) is
> `INCOMPATIBLE` on
> a core whose window ends below
> that generation, even when `requires.addon_api` lists an older generation
> the core serves. The reason names every missing generation and its meaning,
> for example against `papaia` v1.8.0 (window `[1..3]`):
> `missing generations 4, …, 12; 12: add-on ingress integration.nginx (ADR 0023)`.
> A key above the generations the manifest declares is a warning; malformed
> ingress entries (unknown field, port outside 1..65535, duplicate `host_key`)
> are a malformed manifest, and so is every `networks.isolated` entry that
> would widen the isolation (a service other than the model gateway, a network that is
> not `internal: true` in the add-on's compose file, the add-on's own
> `app_network`; see [isolated-networks.md](isolated-networks.md)).

#### Contract generations

The `ADDON_API` file at the repository root states the window and the binding
meaning of every generation; `tools/lib/compat.py` (`ADDON_API_GENERATIONS`)
and the contract snapshot `tools/tests/test_contract_surface.py` carry the
same table. All generations are additive, so `min` stays 1. The decision
records for generations 7 to 12 use the numbers reserved in
[`docs/adr/README.md`](adr/README.md). Generation 13 (`volumes[]` with
`backup: include|exclude` and a reason) is described with `backup` in the
README, generation 14 (the reserved actions `erasure-replay` and
`post-restore`) with `restore`, generation 15 (the reserved actions
`person-export`, `person-erase` and `transfer-ownership`) in
[`person-requests.md`](person-requests.md), generation 16 (`networks.isolated`) in
[`isolated-networks.md`](isolated-networks.md), generation 17
(`networks.join_addons[].network`) in [`offered-networks.md`](offered-networks.md),
generation 18 (`client_addresses`) in [`client-addresses.md`](client-addresses.md),
generation 20 (azp allow lists, module audit certificates and suite mode) under "azp
allow lists of the add-on servers" below and in [`audit.md`](audit.md), generation 22
(`networks.join_addons[].optional`) in [`offered-networks.md`](offered-networks.md),
generation 23 (`events`) in [`events.md`](events.md). Generation 24 adds no manifest key:
an add-on that declares one of its roles lists `requires.addon_api: [24]`, because the
realm sync of an older core stops at a role its register does not name. Generation 25
(`checks`) is described in [`alerting.md`](alerting.md). Generation 26 adds no
manifest key: an add-on whose `personal_settings` declaration is of contract 2 and whose
`exposes` entry of kind `me` has an https address lists `requires.addon_api: [26]`, because an
older core hands Mein Bereich no CA for it. Generation 27 (`revocations`) is described in
[`lifecycle.md`](lifecycle.md), "The revocation list". Generation 28 (`module_members` and
the audience `papaia-people` of a service account) is described in
[`people.md`](people.md#module-members): such an add-on lists `requires.addon_api: [28]`,
because the realm sync of an older core refuses the account. Generation 31
(`work.presets`) is described under "Workplace presets" below. It is the one generation whose
manifest key an older core ignores: an add-on runs the same without its presets, so it does
not add 31 to `requires.addon_api` for them and stays installable on such a core.
Generation 33 (`networks.egress.operator_hosts`, [`egress.md`](egress.md#operator-hosts-operators)):
an add-on that declares the key lists `requires.addon_api: [33]` and no older generation,
because the render of an older core stops at the unknown field, for every add-on. `addon check`
refuses such an add-on on an older core only while it lists no generation below 33.
Generation 34 (`client_keys` of `mcp-paperless` or `mcp-espocrm`, row "Preferences readers"):
an add-on that declares one of these keys lists `requires.addon_api: [34]` and no older
generation, because the realm sync of an older core refuses the whole run over the
declaration. It adds no manifest key, so `requires.addon_api` is what `addon check` reads.

| Gen. | Meaning | ADR |
|---|---|---|
| 1 | Base contract: `networks.app_network`, `networks.attach`, `integration.<service>` fragments, Keycloak clients, `env_prompts`, `requires.addon_api` | 0002 |
| 2 | `networks.app_network` may be the `${PAPAIA_PROJECT:-papaia}-<name>-net` template | — |
| 3 | `smtp-relay` (profile `smtp`) attachable | 0007 |
| 4 | `requires.addons`, `networks.join_addons`, `exports`, `env_prompts.<key>.default_from_addon`, `actions`, LibreChat agents and prompts, managed Keycloak clients | — |
| 5 | `speaches` and `chatterbox` (profile `voice`) attachable, render target `ai/voice/chatterbox.yaml` | 0011 |
| 6 | `knowledge:` | 0014 |
| 7 | `exposes:` (also `exposes.yaml` of core profiles), rendering of `services.json` and `groups.json`, declared roles, exchange scopes `aud-<addon>`, service accounts, `models.needs`; `keycloak`, `litellm`, `papaia-audit`, `papaia-egress` attachable | 0017, 0018 |
| 8 | `personal_settings:`; `me-web` and `prefs` attachable | 0020 |
| 9 | `connect` (core profile `connect`) attachable, registry client | 0021 |
| 10 | Install-time approval hook: approval at install up to the highest declared class | 0017 (addendum) |
| 11 | `pki:`, internal TLS under the `kritis` security profile | 0019, 0022 |
| 12 | Add-on ingress `integration.nginx` | 0023 |
| 13 | `volumes[]` with `backup: include\|exclude` and a reason, read by `backup` | — |
| 14 | Reserved `actions` `erasure-replay` and `post-restore`, run by `restore` before the add-on starts | — |
| 15 | Reserved `actions` `person-export`, `person-erase` and `transfer-ownership`, run by `papaia-ctl person export\|erase` | — |
| 16 | `networks.isolated`: internal add-on networks only `litellm` joins | 0026 |
| 17 | `networks.join_addons[].network`: join the internal network a required add-on offers through an `exposes` entry instead of its `app_network` | 0027 |
| 18 | `client_addresses`: the realm sync sets the sign-in addresses of a client the add-on owns as exact paths on its own interface | 0028 |
| 19 | `actions.<name>.on_uninstall`: the one action `addon uninstall --purge-data` runs before the add-on's containers and volumes are removed | — |
| 20 | azp allow lists, module audit certificates and suite mode: the core writes the allow list of every audience an add-on declares in `exposes` (`security/addon-azp/<audience>/`), issues the audit client certificate of a module add-on (`infra/audit/clients/<add-on>/`) before it starts, sets `PAPAIA_MODE=suite` for add-ons and creates the clients of the names the papaia-kit 0.1.1 register adds (`papaia-flow-use`, `papaia-flow-me`) | — |
| 21 | Soft docking onto the chat: an add-on that attaches a service of the profile `librechat` stays compatible while the profile is off, without a warning; what it brings for the chat (its network, tool server entry, chat content and audience mappers) lies unused until the profile is switched on; `papaia-work-bff` (profile `work`, the workplace) attachable | — |
| 22 | Optional docking: `networks.join_addons[].optional` joins the network an add-on offers only while that add-on is installed, active and offering it; the target needs no `requires.addons` entry, and its absence is no warning | 0027 |
| 23 | Event signing secrets: `events.send` and `events.receive`; the core keeps one secret per provider entry and receiver (`security/events/<entry>/<consumer>/`) and renders it with the receiver's address into both bundles | — |
| 24 | Module roles of the papaia-kit 0.4.0 register: an add-on may declare `espocrm-user`, `espocrm-admin`, `paperless-user` and `paperless-admin` in `exposes[].roles`, and the realm sync creates them; the tool server client `mcp-espocrm` and its exchange scope `aud-mcp-espocrm` come from the same register; every exchange scope carries the flat `roles` claim, so a tool server can check the module role of an exchanged token; every `mcp-*` audience of the register is an audit source | — |
| 25 | `checks:` ([`alerting.md`](alerting.md)): an add-on declares health checks, each a command run in the running container of one of its services; the core runs them on an interval and mails the operator when one fails | 0007 (addendum) |
| 26 | Personal area of kind `me` over https: the core hands Mein Bereich the CA of the service a `personal_settings` declaration of contract 2 names through its `exposes` entry of kind `me` (`personal-settings/module-ca/<add-on>.pem`, as for the `endpoint` of contract 1) | 0044 |
| 27 | `revocations:`: the services of an add-on that run the kit's check chain; while the profile `lifecycle` is on the core mounts the signed revocation list read-only into them at `/var/lib/papaia-security-state` and sets `PAPAIA_REVOCATIONS_DIR` | 0043 |
| 28 | A service account in `exposes[].service_accounts[]` may name the audience `papaia-people`, and `module_members.fields` the fields of a person it needs: after `papaia-ctl addon members allow` it lists the persons who hold a role of its add-on ([`people.md`](people.md#module-members)) | — |
| 29 | `networks.audit`: an internal network of the add-on for its audit rows, which only `papaia-audit` joins, next to the services the entry names ([`audit.md`](audit.md#an-audit-network-of-the-add-ons-own)) | — |
| 30 | Roles, service accounts and audiences the platform register does not list, confirmed by the operator ([`addon-names.md`](addon-names.md)) | 0049 |
| 31 | `work.presets`: presets for the workplace, rendered into `platform/presets.json`; ignored by an older core | — |
| 32 | `model-gateway`, the neutral name of the model gateway: `networks.attach` and `networks.isolated` may name it, `http://model-gateway:4000` answers on every add-on network the core attaches the gateway to, and `PAPAIA_MODEL_GATEWAY_URL` carries its address ([model-gateway.md](model-gateway.md#the-name-of-the-gateway)) | 0026 (addendum) |
| 33 | `networks.egress.operator_hosts`: frames `*.<suffix>` inside which the operator names exact hosts for the add-on's allow list in `security/egress-operator-hosts.yaml`, port 443 ([`egress.md`](egress.md#operator-hosts-operators)) | 0054 |
| 34 | `client_keys` for the tool server clients `mcp-paperless` and `mcp-espocrm`: with an approved pairing to `papaia-prefs` the tool server exchanges a token it received for one that reads the person's preferences | 0046 |

This table fixes what each generation means. The rendering and runtime
behaviour behind generations 7 to 12 arrive with their own changes; until a
part is in place, the generation number already lets add-ons declare it and
lets older cores refuse them.

### 6.3 Example A: `papaia-addon-paperless`

```yaml
name: paperless
version: 1.0.0
addon_repo: papaia-addon-paperless
requires:
  addon_api: 2
papaia_compat: ">=0.8.0"
description: "Paperless-ngx document management + OIDC/RBAC MCP server"
networks:
  app_network: ${PAPAIA_PROJECT:-papaia}-paperless-net
  attach: [nginx-proxy-manager, librechat]
local_ca_env:
  paperless: [REQUESTS_CA_BUNDLE]
  paperless-mcp: [SSL_CERT_FILE]
integration:
  keycloak:
    clients: [integration/keycloak/paperless.json, integration/keycloak/mcp-paperless.json]
    client_mappers:
      librechat: [integration/keycloak/librechat-audience-mapper.json]
  librechat: integration/librechat/paperless.yaml
  nginx:     integration/nginx/paperless.conf
```

**Data sovereignty:** `mcp-paperless` validates the Keycloak bearer token + audience and
forwards requests as `X-Papaia-Remote-User` — Paperless enforces its own per-user RBAC.
No admin credential in the MCP layer.

#### Header identity: the proxy side of the Paperless gate

Because Paperless trusts `X-Papaia-Remote-User`, the header must reach it from the MCP
server only. The add-on puts a gate (`paperless-gate`) into Paperless' network namespace;
Paperless listens on its container's loopback, and the gate passes a request only when
`X-Papaia-Gate` carries the secret of one of its callers. Every caller has its own secret.
The core holds the proxy's and meets this contract (`tools/lib/paperless_gate.py`):

| Part | Core behaviour |
|---|---|
| Header strip | `npm-provision` writes `more_clear_input_headers "X-Papaia-Remote-User" "X-Papaia-Gate";` as a managed block into the proxy manager's `server_proxy.conf` (included in every proxy host, also hand-made ones), through the proxy container; core-created hosts carry the line themselves. `proxy_set_header` at server level is ignored by the proxy manager's own `location /` and is not used |
| Paperless route | While the add-on `paperless` is active and `PAPERLESS_PUBLIC_URL` (add-on bundle `.env`) is a host name without a port: proxy host to `paperless:8001` (the gate, reached through the Paperless service name), advanced configuration with its own `location /` that blanks the identity header (`proxy_set_header X-Papaia-Remote-User "";`) and includes `/run/papaia/paperless-gate/nginx.conf`. Both act on the proxied request only, never with headers-more on the client request: the core start gate's `auth_request` subrequest works on a copy of the request's header list, and the server-wide strip removing a header that headers-more had put there crashed the proxy's nginx workers (assertion of headers-more 0.39, Fidonis/papaia#630). An existing host for that name with other settings is corrected; `npm-provision` also rewrites an include of an older form from the stored secret and reloads the proxy. Without a valid secret the route is not created and `npm-provision` exits 1 |
| Secret | `setup` generates it once (sticky): `$PAPAIA_CONFIG_DIR/secrets/paperless-gate/proxy/secret` (raw value, for the gate) and `nginx.conf` (`proxy_set_header X-Papaia-Gate "…";`), directory 0700, files 0600. 32–512 characters of `A-Z a-z 0-9 . _ ~ + / = -`; a file that is a symbolic link, larger than 4 KiB or not of that form is refused and never passed on. The proxy mounts the directory read-only at `/run/papaia/paperless-gate`; no other core service mounts it. It ships with the proxy to its node in a distributed installation |
| Rotation | `papaia-ctl secrets rotate paperless-gate/proxy`: new value in both files, reload of the running proxy; the gate reads the new value when the add-on starts again |
| App-host writes | `npm-provision` also writes the refusal of writes from Studio app hosts (`tools/lib/edge_guard.py`): maps and the audit log format into `http_top.conf`, `access_log`, `add_header` and `return 403` for a non-`GET`/`HEAD`/`OPTIONS` request with an app-host `Origin` into `server_proxy.conf` after the header strip and the core start gate (when the `lifecycle` profile is on); `nginx -t` before the reload, rollback when it fails. Audit lines in `/data/logs/papaia-audit.log` |
| Audit | One row of the host's audit journal `audit/papaia-ctl.jsonl` (`papaia.host-journal/1`) for the creation (`paperless_gate_secret_created`) and each rotation (`paperless_gate_secret_rotated`), with the correlation id and the target, never the value |
| Networks | For `paperless`, only `nginx-proxy-manager` joins the add-on's `app_network`. Every other core service in `networks.attach` joins `${PAPAIA_PROJECT:-papaia}-paperless-front` (external in the core override); the add-on side (`overrides/addons/docker-compose.paperless-front.override.yml`, applied at `addon start`) creates that network with `paperless-mcp` on it. Without `paperless-mcp` in the add-on's compose file the other services are not attached at all |

The gate's port (8001), the mount of the secret directory into the gate and the MCP
server's own secret belong to the add-on.

### 6.4 Example B: `papaia-addon-qdrant-rbac`

> Illustration of a vector-store add-on. The RAG system the stack ships itself is the
> core profile `rag` since 1.5.0 ([ADR 0004](adr/0004-rag-system-as-optional-core-profile.md));
> the manifest below shows the shape for a customer's own store.

```yaml
name: qdrant-rbac
version: 0.1.0
addon_repo: papaia-addon-qdrant-rbac
requires:
  addon_api: 1
papaia_compat: ">=0.8.0"
description: "Qdrant vector DB + OIDC/RBAC MCP server for RAG workloads"
networks:
  app_network: papaia-qdrant-net
  attach: [librechat]
integration:
  keycloak:
    clients: [integration/keycloak/qdrant-rbac.json]
    client_mappers:
      librechat: [integration/keycloak/librechat-audience-mapper.json]
  librechat: integration/librechat/qdrant-rbac.yaml
```

**Data sovereignty:** `mcp-qdrant-rbac` validates the bearer token + audience and scopes
Qdrant queries to the collections the user has access to (JWT per collection ACL).

---

## 7. The 4 Seams (Add-on Integration Points)

All 4 seams are **standardised**, not hand-wired. Which seams an add-on uses
is optionally declared in the manifest.

### Seam 1 — Network: "Core attaches to app"

The add-on defines its own bridge network. The orchestrator automatically generates
a **Compose override** (`$PAPAIA_CONFIG_DIR/overrides/docker-compose.<name>.override.yml`)
that references the app network as `external: true` and attaches the Core containers
listed under `attach:` (e.g. `nginx`, `librechat`) to the app network.
The Core Compose remains unchanged.

When `networks.app_network` is a `${PAPAIA_PROJECT:-papaia}-<name>-net` template
(addon_api 2), the orchestrator resolves it against the rendered core `.env` before
writing the override, so each deployment on a shared host gets its own add-on bridge.
`PAPAIA_PROJECT` mirrors `COMPOSE_PROJECT_NAME` (`papaia`, or `papaia-<env>`) under a
key `docker compose` does not special-case, so the name still scopes correctly when
the add-on is brought up with `-p <addon>`. The default `papaia` resolves to the
legacy `papaia-<name>-net`, so single-deployment hosts are unaffected.

```yaml
# Example: generated override for paperless
services:
  librechat:
    networks:
      - papaia-paperless-net
  nginx-proxy-manager:
    networks:
      - papaia-paperless-net
networks:
  papaia-paperless-net:
    external: true
```

An override whose network does not exist yet — the add-on has never been started —
is skipped rather than failing the Core start. `papaia-ctl start --addons` brings
the add-ons up first, so the networks exist by the time the overrides are applied.

**Services of confirmed pairings.** A pairing lets a core client exchange a person's token
for an add-on's audience, so the client's own service has to reach the add-on's server.
The same override therefore also lists, next to `attach:`, the service of every pairing the
realm sync counts (confirmed; a self-approved write pairing only while four eyes are off)
whose client is a sign-in client of a core profile that is on — `papaia-me` → `me-web`,
`papaia-work` → `papaia-work-bff` — and whose audience an active add-on declares in
`exposes`. Such a service joins like an attached one: the add-on's `app_network`, or the
front network of Paperless. The chat relay is not among them; it follows the chat opt-in
(`docker-compose.chat-relay-<addon>.override.yml`). A pairings file the realm sync would
refuse adds no service (the render warns; the realm sync fails on it).

**Joins are declarative.** The core never connects a container to an add-on network by
hand: the networks are part of the service definitions `docker compose` gets, so every
`up` that recreates a core service with the core's override files (`start`, `addon start`,
`upgrade`, a restore) puts the service back on them. The override is written again at
every render (`setup`, `start`, `addon install`/`start`/`upgrade`) and removed by
`addon stop`/`remove`, and the realm sync's commands write it again from the pairings as
they stand:

- `addon start` recreates the running core services its override names, then runs
  `npm-provision` and the role and realm sync.
- `keycloak-role-sync` and `realm sync` (not `--check`) write the overrides of the active
  add-ons again and bring the running core services named in one of them, before or after,
  up with every usable core override (after the image check `start` runs). Compose
  recreates only a service whose networks differ from its container's: one paired since the
  last render joins, one whose pairing was revoked leaves, one recreated without the
  override files gets its networks back. On one host only; a distributed installation
  does it at the next `start`.
- A core service recreated by a plain `docker compose up` without the override files
  loses the add-on networks until one of these commands runs; recreate core services with
  `papaia-ctl start` (or run `papaia-ctl keycloak-role-sync` afterwards).

The optional mail relay is attachable like any other core service. An add-on that lists
`smtp-relay` under `attach:` can send mail to `smtp-relay:587` — plain SMTP, no login, no
TLS, from an address in the configured sender domain — and needs no credentials of its own.
The service exists from `ADDON_API` generation 3, so such an add-on declares
`requires.addon_api: 3`; an older core reports it incompatible instead of failing on an
unknown service. The profile `smtp` has to be on for the service to exist, and every
container on an attached network can use the relay, so attach it only to add-ons you trust.

**Isolated networks (addon_api 16).** Next to `app_network`, an add-on may declare up to
eight internal networks under `networks.isolated`; the override puts exactly the services
listed in each entry's `attach` on that network, and only the model gateway may be listed
(`model-gateway`, or `litellm` for a core before 32; `ISOLATED_ATTACHABLE`,
[ADR 0026](adr/0026-isolated-add-on-networks-that-reach-only-the-model-gateway.md)).
A service of the add-on that only joins such a network shares it with the model gateway
alone and has no route out of the host. Every other attachment, the ingress proxy and the
egress attachment included, stays as without the key; without the key the override is
byte-identical. Author's guide and refusals: [isolated-networks.md](isolated-networks.md).

**Audit network (addon_api 29).** `networks.audit` names one more internal network of the
add-on, which the override puts `papaia-audit` on and nothing else, so the audit store
reaches the tool server without reaching the rest of the add-on
([`audit.md`](audit.md#an-audit-network-of-the-add-ons-own)).

### Seam 2 — OIDC

Client JSONs from `integration/keycloak/` are registered **additively and
idempotently** in the Keycloak realm (via the Keycloak Admin REST API or a
bootstrap script), including audience mappers for the MCP token flow. Base:
the existing idempotent Keycloak client sync in `papaia/src/infra/keycloak/bootstrap.sh`.

**Managed clients (addon_api 4).** A client listed under `clients` and named
under `client_secrets` with its `secret_env` is created without the Admin UI:
`addon install`
generates the secret like any `GENERATE_SECRET` value, and `papaia-ctl start`
(the `keycloak-role-sync` step after `docker compose up`), `papaia-ctl addon
start <name>` and `papaia-ctl addon upgrade <name>` create the client from its
export when the realm lacks it, with that secret and, when `root_url_env` names
a set key, that root URL. An existing client only gets its secret aligned with
the add-on `.env`, as core clients do, so a secret changed there takes effect on
the next start. Nothing else about an existing client is changed. A secret that
is still a placeholder in the add-on `.env` (`GENERATE_*`, `REPLACE_WITH_*`,
`CHANGE_ME`, empty), as an install from before the add-on named its client
there carries, is generated and written to the `.env` before the `.env` reaches
the add-on's checkout, so the add-on's containers start with the value the
client gets. `addon start` and `addon upgrade` wait only a few seconds for
Keycloak; when it is not up, they say so and `start` or `papaia-ctl
keycloak-role-sync` creates the client later. Within `start --addons`, the
add-ons start before Keycloak may be up, so the clients are left to the
`keycloak-role-sync` step that follows. Clients not named under
`client_secrets` keep the manual import, and with `auth_provider=external_oidc`
nothing is created. A core without this step ignores `client_secrets` and shows
the manual import for the same clients, so an add-on can use it without raising
`addon_api`.

In a distributed installation, `keycloak-role-sync` runs on Keycloak's node
with that node's bundle, which carries only the add-ons placed on that node.
The clients of add-ons placed on other nodes are therefore not created by
`start`; until that is supported, import them by hand as before. The install
checklist of such an add-on lists its clients as the manual import (with the
step to enter the client secrets in the bundle `.env`) and says why, instead of
claiming `start` creates them, and when `addon start` or `addon upgrade` cannot
create them it names that import instead of `papaia-ctl keycloak-role-sync`,
which would not create them either. A single host and an add-on on Keycloak's
node see no change.

### Realm sync of declared clients

The core is the only writer of realm-wide objects. `papaia-ctl realm sync` (also the
last part of every `keycloak-role-sync` step, so of every `start`) reconciles the
`papaia` realm with three sources, and, where add-ons brought names of their own, with the
installation register (below):

- the naming register `tools/lib/names_register.json`, a snapshot of the platform kit's
  register (release and commit in its `source`, written by `tools/kit_snapshot.py` from
  the vendored release): every client, audience, role and
  service account with its owning repository and whether a client may exchange tokens,
  and the exchange scope of every registered audience as the vendored kit's
  `exchange_scope()` builds it (`exchange_scopes`, read by `tools/lib/kit_names.py`; the
  sync never assembles a scope name itself);
- the `exposes:` sections of the active add-ons (generation 7): the module is the
  add-on's name in `deployment.yaml`, and the manifest's `name` must be the same (an
  add-on installed as `foo` whose manifest says `papaia-flow` is refused); its `roles`, the
  `audience` of each entry, `ui[].visible_for_roles`, `widgets[].visible_for_roles`, `delegation` and `service_accounts`.
  A module declares a role, a service account, `client_keys` or `client_addresses` of a
  client, and gets the clients of the register managed, only for entries it may declare:
  the owner is the accountable repository, and an entry may name the modules allowed to
  declare it (`modules`, Fidonis/papaia-kit#75), for example
  `modules: [paperless, paperless-connect]` for names owned by the component
  `paperless-mcp-rbac`. An entry without `modules` is declared only by the module named
  like its owner. Any other module is refused (exit 2) with the owner and the allowed
  modules in the message. When two allowed modules are installed at once, the clients of
  the entry are claimed twice and the sync is refused as well;
- `$PAPAIA_CONFIG_DIR/security/pairings.yaml`, which client may exchange tokens for
  which audience. The file grants exchange rights: it and its directory must belong to
  the user running `papaia-ctl` (or root) and must not be writable by group or others; a
  symbolic link is refused:

```yaml
format: papaia.pairings/1
pairings:
  - client: flow-engine        # a registered client with token exchange
    audience: mcp-paperless    # a registered audience
    effects: [r, w]            # r read, w write, d delete, x module interface
    state: confirmed           # or pending: waiting for approval, assigns nothing
    requested_by: host:anna    # who asked for it (host account; optional for a read pairing)
    confirmed_by: host:bert    # who confirmed it
```

`papaia-ctl` writes this file (see "Pairing approval" below); edited by hand, it is read
the same way. A confirmed pairing with effect `w` or `d` (a write pairing) must name two
different host accounts in `requested_by` and `confirmed_by`; otherwise the file is
refused (exit 2) and nothing is changed. Both fields are `host:<login>`.

#### Names of installed add-ons

`$PAPAIA_CONFIG_DIR/security/names/names-installation.json` holds the confirmed names an
add-on brings outside the platform register: roles, service accounts and audiences (ADR
0049). The sync reads them beside the naming register, never from a manifest, and so do
the allow lists, the pairing and chat commands, the platform catalog and the audit source
certificates. An installed audience gets a bearer-only client without token exchange, and
a service account of such an add-on gets roles of its own module and `prefs-read` and
audiences of its own namespace, and foreign audiences only through a service grant
(below); the rest is left out and named in the output. It serves
no platform audience the register does not give it by name, neither in the realm nor as the
source of an audit certificate.

- The register is missing and nothing records a confirmation: the platform register alone
  counts.
- It cannot be read, is a link, is writable by group or others, holds an entry outside
  the rules, or is missing although `security/addon-provenance.json` records confirmed
  names: the sync refuses and changes nothing (exit 2). Commands that only read warn, name
  the file and know no installed name until it is restored.
- A run as root (`sudo`) also refuses a register where the configuration directory is a
  link, or where group or others may write it or `security/`, which is how `setup` leaves
  them under `umask 002` (`chmod go-w` on both). Without a register such a run behaves as
  before.
- The manifest of an add-on no longer declares exactly its confirmed names: the sync plans
  that add-on from its confirmed names, leaves its service accounts and the policies of its
  audiences as they are, creates nothing from the new declarations and warns. Installing or
  upgrading the add-on again confirms what it declares.

A recorded pairing with the audience of an add-on that is gone stays in `pairings.yaml`,
assigns nothing and is removed with `papaia-ctl pairing revoke`. papaia-connect mounts
`security/names/` read-only and nothing else of `security/`.

#### Pairing approval

The confirmation of the pairings at installation (security 1.4): the signed bill of
materials of the checkout (`compat/suite-<version>.yaml`) may list the pairings the suite
ships with (`pairings:` with `client`, `audience`, `effects`). `setup` verifies the file
against the pinned release key, shows each pairing (client, audience, effects, read or
write, recorded state) and the sha256 of the list, and asks once. The digest is
`sha256` over a format line `papaia.pairing-list/1` followed by one line
`<client> <audience> <effects>` per pairing, sorted, effects in the order `rwdx`.

- Confirming the list (the question, or `setup --approve-pairings=<sha256>`, also
  `papaia-ctl pairing confirm --approve-pairings=<sha256>`) confirms every read pairing
  (no `w`, no `d`) and records every write pairing as `pending`, with the confirming host
  account as `requested_by`. While `approvals.four_eyes` is `off` it approves instead, as
  that account (`requested_by` and `confirmed_by`, audit `detail.selbstfreigabe`), each
  write pairing of the list whose audience serves no data class from `confidential` up,
  also one it requested before that still waits; the others wait, and `setup` and
  `pairing confirm` print the `pairing approve` command of each for the second person.
  A digest of another list confirms nothing.
- `-y` never confirms: `setup -y` without `--approve-pairings` completes, assigns nothing
  of the list and prints the command with the digest.
- `upgrade` asks for what a new suite brings, with the same list, digest and option
  (`pairing-open` reads the target's bill of materials, checked against the installed
  release key, and the target's naming register). The first phase asks; the second writes
  the decision before it starts the stack and never asks.
- A pairing the file already holds is left as it is, in whatever state; a second
  confirmation of the same list changes nothing. That holds as well where the list gives
  the pair other effects than the file (a later suite that adds `w` to a pair confirmed
  for `r`): replacing the pairing would take away what is confirmed until a second person
  approves. `pairing list` shows such a pair with its recorded effects (`confirmed with r`,
  `recorded_effects` in `--json`), and `pairing list` and `pairing confirm` name the
  command that gives it the listed ones: `pairing approve --effects=...`, preceded by
  `pairing revoke` where the list names effects the file does not hold. The
  realm sync assigns only confirmed
  pairings, so a write pairing of the bill of materials reaches no client until
  `papaia-ctl pairing approve` is run by another host account than the one that
  requested it. The same person is refused while `approvals.four_eyes` is `on` (always
  in profile `kritis`); while it is `off` (the default) the person who asked approves it, flagged `detail.selbstfreigabe`, whatever data class the audience serves ([ADR 0042](adr/0042-let-the-requester-approve-a-write-pairing-where-four-eyes-is-off.md), [ADR 0047](adr/0047-let-approvals-four-eyes-decide-every-host-approval.md)).
  The realm sync honours such a self-approval only while the setting is `off`; otherwise
  it waits for a second person again and `pairing list` shows it as waiting. Every reader
  of `pairings.yaml` counts it the same way (`realm_sync.counted_pairings`).
- `pairing approve --client --audience --effects` for a pairing outside the bill of
  materials: a read pairing is confirmed, a write pairing is recorded as `pending` with
  the caller as `requested_by` and needs a second person as well. `pairing revoke`
  removes a pairing in any state.
- `pairing approve --effects=...` with a strict subset of the effects of a recorded pairing
  narrows it without a revocation, for example the `r` an add-on recommends for a pairing
  the bill of materials lists with `rwdx`. A waiting pairing narrowed to `r` and `x` is
  confirmed by the person who runs the command; one that still writes or deletes keeps the
  second person (where the requester narrows it, it waits again with the narrower
  effects). A confirmed pairing stays confirmed. A pairing whose effects are fixed
  (`papaia-me` -> `papaia-connect`) is not narrowed, and effects the file does not hold
  need `pairing revoke` first.
- `pairing approve ... --roles=<role>,...` records the realm roles of the person that may
  reach the audience in a token the client exchanges ([ADR 0040](adr/0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md)):
  at most 16 realm role names, never `papaia-admin`, `offline_access`,
  `uma_authorization` or `default-roles-*`. They are part of the pairing and approved with
  it (a write pairing with roles waits for a second person, who confirms them unchanged);
  other roles for a recorded pairing are refused until it is revoked. `pairing list` shows
  them, also for recorded pairings outside the bill of materials. The roles are no part of
  the bill of materials and of the digest of its list. Keycloak leaves a scope that maps
  roles out of the token of an account that holds none of them: a declared service account
  of the same audience gets no `aud` then, and the server answers `401`. `pairing approve`
  and `realm sync` warn and name the account; to give the audience back, revoke the pairing
  and run `realm sync` (Fidonis/papaia#1131).

The acting person is the host account that runs `papaia-ctl` (`host:<login>`; as root,
the `SUDO_USER` that called `sudo`, which is believed only then); running `papaia-ctl` on
the host is the `papaia-admin` role of the installation. A host account that cannot be
named decides nothing. Every change is one `papaia.audit/1` row in the core's audit
outbox, writer `papaia-ctl/pairing`, event `exchange_right_changed`, operation
`pairing.confirm`, `pairing.request`, `pairing.approve` or `pairing.revoke`, object
`pairing` `<client>/<audience>`, `sub` the host account and the time, and one row more
per role of the pairing (object `pairing_role` `<client>/<audience>/<role>`); rows of the
installation step carry the digest of the list (`detail.statement_hash`). A refused
attempt is a row too (`result: denied`, `list_digest_mismatch` or `same_person`). A
decision takes effect with the next realm sync (`papaia-ctl start` runs it). Approval in
the manager is not part of this release.

The second host account runs `sudo tools/papaia-ctl pairing approve ...` (a sudoers rule
that allows exactly this checkout's `tools/papaia-ctl`), because `pairings.yaml` belongs to
the account that owns the configuration directory ([ADR 0034](adr/0034-let-a-second-account-approve-a-pairing-as-root.md)):

- Without root nothing differs: `pairings.yaml` and `security/` must belong to the user
  running `papaia-ctl` (or root) and must not be writable by group or others.
- As root, the `pairing` commands (`list`, `confirm`, `approve`, `revoke`) open the
  configuration directory without following a symbolic link; it must not be writable by
  group or others, and its owner (uid and gid) is the owner of what root writes.
  `security/` and `pairings.yaml` are trusted when they belong to root or to that owner and
  group and others cannot write them; a third owner and a symbolic link are refused.
- Root reads and writes only relative to the opened directories (`O_NOFOLLOW`): the new
  `pairings.yaml` is written next to the old one, handed to the owner (`fchown`, mode
  `0600`) and renamed over it; the lock file `security/.pairings.lock` and the audit outbox
  (`audit/outbox/papaia-ctl.jsonl` and its counter), and with `--test-trust-anchor` the
  host's audit journal, are opened the same way. A missing file or folder is created and
  handed to the owner; an existing file must be a regular file of the owner with one link.
  No file or folder below the configuration directory belongs to root afterwards, so the
  owner's realm sync reads the file at the next `start`.
- The realm sync, the federation file and the Paperless name list keep their rule (owned by
  the running user or root): only the pairing commands trust the owner as root.
- The decision rules do not change: a write pairing is confirmed only by another named host
  account than the one that requested it (as root, `SUDO_USER`, believed only then); the
  same person is refused and audited (`same_person`) while `approvals.four_eyes` is on
  (ADR 0042); the realm sync refuses a confirmed write pairing that does not name both
  accounts and honours one naming the same account twice only while four eyes is off
  (ADR 0047). The audit row of the approval names the
  second account.

The limit of the control: the account that owns the configuration directory holds the
identity provider's admin credentials (`infra/keycloak/.env`) and may edit `pairings.yaml`;
it can grant an exchange right without a second person. The second approval is an
organisational control with audit evidence (the `pairing.approve` row of the second
account), not a barrier against that account.

Task sources ("My tasks", `GET /api/v1/me/tasks[/summary]`, read with the person's
token) are pairings like any other: Me (`papaia-me`) on `flow` and `papaia-studio`;
Studio (`papaia-studio-gateway`) on `flow` and `papaia-data`; Flow's console
(`flow-console`) on `papaia-data` and `papaia-studio`. A task route only reads, so a
task source carries the effect `r` and is no write pairing: the bills of materials of
suites 1.10.1 to 1.11.1 list `flow-console` -> `papaia-data` with `r`, the one task-source
pairing a bill of materials up to 1.15.0 names. Suite 1.16.0 lists `papaia-me` -> `flow` and
`papaia-me` -> `papaia-studio` with `r`, but no pairing of Data, so an operator who runs Flow
and Data adds that one with `papaia-ctl pairing approve --client=flow-console
--audience=papaia-data --effects=r` (one host account confirms it). A pair that serves a
module API for Me as well holds that API's effects too, because a client and audience
pair is listed once (as `papaia-me` -> `papaia-data` below). The module serving the
audience limits a task-source pairing to these two routes (any other route is answered
with 403). There is one exception: Studio from 0.3.0 on answers `flow-console` one more
read, the list of the apps the person may open (`GET /api/v1/apps/catalog?limit=200`: id,
name and description of each), for the choice of the Studio app of an approval step in
Flow; the pairing `flow-console` -> `papaia-studio` opens that read as well.
`flow-console` may be paired with these two audiences and with `papaia-prefs` (below)
only; a pairing on any other audience (a connection `mcp-*` included) refuses the file.

Data serves its module API for Me under its own audience `papaia-data` as well, and a
client and audience pair is listed once. The pairing `papaia-me` -> `papaia-data`
therefore holds the effects of that module API, `r` (summary and export), `w` (Data's
settings) and `d` (erasure of the person's projects), as the bill of materials of suite
1.11.1 lists it; suites from 1.12.0 on list no pairing of Data, so an operator who installs
Data adds it with `papaia-ctl pairing approve --client=papaia-me --audience=papaia-data
--effects=rwd` (a second host account approves it). Data 0.1.0 serves no task routes:
Me's task list leaves Data out and shows the kit's hint line for it.

Mein Bereich at the connection registry (profiles `me` and `connect`) is a pairing of the
bill of materials as well: `papaia-me` -> `papaia-connect` with the effects `r` (list the
person's accounts, mandates and uses) and `d` (end a mandate). It deletes, so it waits after
the confirmation until a second host account approves it. A `pairings.yaml` that gives this
pair any other effect (`w`, `x`) is refused (`realm_sync.PAIRING_EFFECTS`). The rest of the
wiring (client certificate of `me-web`, `papaia-connect-net`, `papaia-me` in
`CONNECT_PERSON_CLIENTS`) exists only while both profiles are on
(`tools/lib/me_connect.py`).

Mein Bereich keeps a person's own documents in the search server (profiles `me` and `rag`,
qdrant-mcp-rbac 0.7.0, Fidonis/papaia-me#100): the pairing `papaia-me` -> `mcp-qdrant` holds
exactly the effects `r` (list, search and export the person's documents), `w` (add one) and
`d` (delete one), fixed in `realm_sync.PAIRING_EFFECTS` like the registry's pair, because the
search server does not limit the operations of a client either. It writes, so it waits for a
second host account while `approvals.four_eyes` is on. The bill of materials lists it since
suite 1.15.0. Me reaches `qdrant-mcp` on `papaia-net`.

The ingester of the profile `rag` reads the source credentials it owns at the registry as
the service account `svc-rag-ingest` (Fidonis/papaia#879, papaia-connect#27). The same
override adds `papaia-manager` to `CONNECT_PERSON_CLIENTS` while the profile `manager` is on,
for the administrators who manage the accounts a service owns, and adds `svc-rag-ingest=rag`
to `CONNECT_SERVICE_CLIENTS` and `rag` to `CONNECT_PERSON_TOKEN_SERVICES` once the core's
naming register lists `svc-rag-ingest` as a service account of `papaia-rag`; the registry
refuses to start with a service client the register does not list. The realm client, its
credential and the client certificate of the ingester are described in
[rag.md](rag.md#source-credentials-from-the-connection-registry).

The manager reaches the registry while the profiles `manager` and `connect` run on the same host
(Fidonis/papaia#1067): the same override puts `papaia-manager` on `papaia-connect-net` and mounts
its client certificate of the platform PKI (`src/manager/pki.yaml`) with the paths
`CONNECT_TLS_CA_FILE`, `CONNECT_TLS_CERT_FILE` and `CONNECT_TLS_KEY_FILE`, which papaia-manager
reads from 1.14.1 on. The exchange right is the pairing `papaia-manager` -> `papaia-connect` with
exactly the effects `r`, `w` and `d` (`realm_sync.PAIRING_EFFECTS`), an ordinary write pairing of
the bill of materials from suite 1.16.1 on, not a platform pairing. The client belongs to the
realm template, so the sync keeps this one scope on it and nothing else
(`me_connect.template_pairs`). The registry itself lets only a person with the role
`connect-admin` manage accounts of a service.

The manager reads a person's language and appearance at `prefs` (profile `me`): the pair
`papaia-manager` -> `papaia-prefs` with the effect `r` is a platform pairing like the one
with `papaia-audit`, set by the realm sync (`me_area.platform_pairings`; the manager's client
belongs to the realm template, so the sync keeps this one optional scope `aud-papaia-prefs`
on it and nothing else of the client). `pairings.yaml` may name the pair for further effects:
the manager's write of its footer and account menu is a `w` pairing that waits for a second
host account like any other write. `prefs` lists the manager with the union of both. Service
accounts that declare the audience `papaia-prefs` while it is installed are listed with the
effect `read` and no other, whatever effects they declare; they never write preferences.

The workplace (profile `work`, papaia-work 0.3.0 and later) reads and writes a person's
language, appearance and time zone at `prefs` as well, at `http://prefs:8080`. It has no
platform pairing: `papaia-work` -> `papaia-prefs` is a pairing of the bill of materials. Suite
1.12.0 lists it with `r`, so the workplace only reads; its footer and account menu write,
which is the effect `w` and waits for a second host account. A bill of materials that lists
the pair with `r` and `w` records it as waiting on a new installation, so the workplace reads
nothing at `prefs` until the second person approves; an installation that confirmed `r`
keeps that pairing until the operator revokes it and approves `rw` (see "Pairing approval").

Flow's console reads and writes a person's language and appearance at `prefs` too (profile
`me`), with the person's own token exchanged for `papaia-prefs`. It has no platform pairing
either: `flow-console` -> `papaia-prefs` with `r` and `w` is a write pairing and is approved
like any other. The bill of materials of suite 1.16.0 lists it. An operator who does not
confirm it with the list approves it with `papaia-ctl pairing approve --client=flow-console
--audience=papaia-prefs --effects=rw`; before that the exchange is refused and the choice made
in Flow's frame is not stored. `prefs` does not limit a pairing to single fields: with `w` the
exchanged token changes every field of the signed-in person's own record, notification channel
and quiet hours included, and may send the test mail to their own address. It writes nothing for
another person and no welcome hint of a surface.

A tool server of an add-on reads the signed-in person's preferences with the token it
receives ([ADR 0046](adr/0046-let-a-tool-server-exchange-a-received-token-for-reading-preferences-only.md)).
The naming register marks its resource client `prefs_reader` (`mcp-paperless` and
`mcp-espocrm`); such a client stays the audience of its server. Its one pairing is
`mcp-<system>` -> `papaia-prefs` with the effect `r`, no other audience, effect or `roles`:
`papaia-ctl pairing approve --client=mcp-paperless --audience=papaia-prefs --effects=r`.
The realm sync sets the client up for the exchange (row "Preferences readers") only while
that pairing is confirmed, `prefs` and the server are installed and the add-on that serves
the audience declares the client's public key in `client_keys`. Without one of these the
client stays bearer-only and the identity provider refuses the exchange; the run notes what
is missing. Taking one of them away takes the exchange back with the next sync. The chat
relay keeps refusing an audience whose client exchanges tokens; a preferences reader does
not count as one.

What the sync manages:

| Object | Rule |
|---|---|
| Clients | Every register client of an installed module and the resource-server client of each registered audience a module declares. Attribute `papaia.managed=true` (a fixed value, no wildcard), `papaia.owner=<module>`, `fullScopeAllowed: false`, no implicit flow, no password grant; `standard.token.exchange.enabled` only where the register grants it; PKCE S256 on every managed client (the client policy `papaia-hardening` refuses an update of a managed client without it). Resource servers are bearer-only. A client-level mapper that adds an audience (audience mapper, audience resolve, any mapper writing `aud`) is removed: audiences come only from `aud-*` scopes. So is a client-level mapper that adds a role whatever the token scope says (hardcoded role, role name mapper, script mappers, any other mapper writing `roles`, `realm_access` or `resource_access`); Keycloak's own realm and client role mappers stay, they only show roles already in the token scope. Keycloak puts a client's own client roles, with their composites, into its token scope whatever `fullScopeAllowed` says; module roles are realm roles, so a client role of a managed client may include only other roles of that client, and every other composite (a realm role, a `realm-management` role) is removed, one audit row each. |
| Exchange scopes | One client scope `aud-<audience>` with exactly one audience mapper per audience of a confirmed pairing whose two sides are installed (an audience is installed while an active add-on or core profile serves it: the servers the conflict check of `addon install` counts, the tool server of the profile `rag` with `mcp-qdrant` included, whose client stays the one of the realm template); protocol `openid-connect`, `include.in.token.scope=true`, `display.on.consent.screen=false`. Every exchange scope (sign-in scopes such as `aud-assist-api` and `aud-flow` and the scopes of service accounts included) also carries the `roles` mapper of `papaia-person` (the realm roles of the token scope, flat): a server running the kit's check chain, the assistant's API among them, reads a person's module roles only from that claim, and its tokens come from clients without `papaia-person` (a sign-in client asking for the scope, or `papaia-me` and `papaia-work` exchanging for it). The claim names exactly the roles `realm_access` names and the mapper maps no role, so no token gets a role it would not have had. A scope an earlier core created without the mapper gets it on the next sync (one row `mapper roles set`, event `exchange_right_changed`); a changed `roles` mapper is removed and set again. Any other mapper of an exchange scope is removed; the two scopes of Studio and the scope of the search server of `rag` carry one more of their own (row "Groups for Studio and the search server"). An exchange scope maps no role but its pairing roles: Keycloak adds a scope's mapped roles that the person holds to every token issued with it, also an exchanged one, by every client holding the scope. The sync therefore maps the realm roles that every client able to widen its tokens with the scope declares in its confirmed pairing (`roles`; managed clients, clients of the realm template and sign-in clients count, service accounts do not), once they exist, never `papaia-admin` and never a role whose composite reaches beyond that set or into client roles ([ADR 0040](adr/0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md)); every other realm or client role mapped into a managed `aud-*` scope is removed. One audit row per role mapped or removed, object `client_scope` `<scope>/<role>`. An existing `aud-*` scope (for example from a module's own setup) is adopted, marked `papaia.managed=true` and stripped of its role mappings in the same run. A managed client's optional scopes are exactly its confirmed pairings (and the sign-in scopes `aud-flow` of `flow-console` and `flow-cli` and `aud-assist-api` of `assist-api`), at most 12; an `aud-*` scope is never a default scope. It is also removed from the realm's default and optional scopes for new clients and from every unmanaged client that can obtain a token (pairings name only register clients, which are managed once their module is installed). A managed `aud-*` scope without a confirmed pairing is removed. |
| Groups for Studio and the search server | papaia Studio decides by the person's groups which apps a person may see and which reviews a person may do, and `papaia-me` and `papaia-work` read its task and app lists (the workplace also calls its builder server) with tokens they exchange. Neither maps groups, so the scopes `aud-papaia-studio` and `aud-papaia-studio-builder-mcp` also carry a `groups` mapper configured as that of `papaia-person`, whichever client exchanges for them, but for the access token and introspection only: the ID token and userinfo, which are the asking client's own, get no group from these scopes. **The form is the full path** (`/sales/purchasing`, a top level group `/purchasing`), as in every token of `flow-console`, which keeps its `groups` from `papaia-person` and names each group once. A person without a group gets no `groups` claim. **The search server of `rag`** (`mcp-qdrant`) checks a person's rights on collections against the grants of the person's groups (`group:/<path>`) and the `acl_groups` of the documents, and reads the groups from the same claim; Me, the workplace and Flow's engine reach it with tokens they exchange, and the manager through its platform pair `papaia-manager` -> `mcp-qdrant`; the chat names the server through a mapper of its own client and gets no group. So `aud-mcp-qdrant` carries the same mapper (Fidonis/papaia#992); without it a group's grant had no effect, and nothing was shown to the wrong person. `aud-mcp-qdrant-ingest` gets none. No other exchange scope maps groups, and `papaia-me` and `papaia-work` get no such mapper of their own, so a token they obtain for another audience names none. A `groups` mapper an operator added to one of these two clients is left in place; remove it: it names the groups to every audience the client obtains a token for, and Keycloak joins both mappers in one claim, so one without full paths puts the short names beside the paths. **Level of qualification (0 to 4)**: it reaches these tokens as the group `papaia-studio-q<level>`, a top level group, which papaia Studio 0.3 reads from the `groups` claim (of several, the highest counts). The user attribute `ty_qual` is not mapped into the exchange scopes. An exchanged token therefore names the level of the group, never the one of the attribute, and none where the level is given only as the attribute: give it as the group, or keep both in step. An existing realm gets the mapper on the next sync (one row `mapper groups set` per scope, event `exchange_right_changed`). |
| `offline_access` | Only `flow-engine` and `assist-gate`, and only while Flow (`flow.*`) or the assistant (`assist.*`) is installed and declares `delegation` with purposes of its own. It is removed from every other client that can obtain a token, including a holder client whose module is not installed, and from the realm's default scopes for new clients. A manifest of any other module that declares `delegation`, or a purpose of the other holder, is refused. |
| Roles | The declared module roles (registered, owned by the declaring module) and the platform roles `papaia-admin`, `papaia-auditor`, `papaia-confirm`, `papaia-legal-hold`. Each declared `<module>-admin` role joins the composite `papaia-admin`, add-on roles such as `espocrm-admin` and `paperless-admin` included, and is marked with the role attribute `papaia.admin-composite=added` (one audit row, operation `mark_admin_composite`); a role already in the composite without the mark gets it. A marked role that is not in the composite was taken out by hand: the sync leaves it out and `realm sync` and `--check` name it in a note (no deviation); added back in Keycloak, it is a member again and kept ([ADR 0003](adr/0003-per-service-admin-roles.md), addendum). `papaia-auditor`, `papaia-operator`, `papaia-legal-hold` and the admin role of a module that is gone are taken out of it, marked or not; the sync clears the mark of an admin role it takes out, so the module's admin role joins again when the module is installed again. |
| Token scope | A sign-in client's token carries its module's roles, every existing role of a `visible_for_roles` of a page, the roles the widgets of a module name among its own and `papaia-confirm`. `papaia-admin` never enters a module client's scope (it is a composite of every module's admin role and of `realm-management` roles); an admin gets the module's own admin role through it. A role whose composite reaches outside that set or into client roles is left out and named in a note, and client roles are removed from a module client's scope, so an admin's token of a module client carries nothing of `realm-management` and no other module's admin role. A `visible_for_roles` entry of a module that is not installed waits until its role exists. |
| Shared scopes | Keycloak's default scopes (`basic`, `acr`, `profile`, `email`, `roles`, `web-origins`) and `offline_access`, which every managed client gets, map no role; `offline_access` maps only its own role, and that role is no composite. Any other role mapping, a composite of `offline_access`, a role-adding mapper and a mapper that adds an audience (audience mapper, any mapper writing `aud`; event `exchange_right_changed`) on these scopes are removed: they would put the role or a fixed audience into the token of every managed client, also an exchanged one. Keycloak's own audience resolve mapper of `roles` stays: it only adds clients whose client roles are in the token, and no client role reaches a managed client's token scope. Clients of the realm template share these scopes; apart from the realm hardening their own settings are not changed. |
| Exactly one audience | Per pair `(x, y)` of `aud-*` scopes that one managed client holds, a realm client policy `papaia-one-aud-<x>-<y>` (`x < y`): conditions `client-scopes` (type Optional) `aud-<x>` and `client-scopes` (type Optional) `aud-<y>`, no grant-type condition, profile `papaia-reject` with Keycloak's `reject-request` executor. A sign-in (authorization request, code, refresh, client credentials) or an exchange that asks for two or three `aud-*` scopes, with or without `audience`, is refused; a single one passes. With the task sources this gives (`aud-flow`, `aud-papaia-data`), (`aud-flow`, `aud-papaia-studio`) and (`aud-papaia-data`, `aud-papaia-studio`). The set is derived from the confirmed pairings on every run: missing policies are added, those of a revoked pairing removed (before its scope), at most 12 scopes per client (66 policies). The `scope` claim of an exchanged token is no source of rights; servers check `aud` only. `downscope-assertion-grant-enforcer` is not used. |
| Chain exchange | Only Studio → Data → connection. `papaia-data` is the chain holder: it signs nobody in and carries the client attribute `papaia.chain-holder=true`; the sync sets it there and removes it from every other client, whatever its value (`--check` reports such a client as `fail`, `realm sync` removes the attribute, event `exchange_right_changed`). While `papaia-data` is installed, the policy `data-chain` (conditions: grant type token exchange and `client-attributes` `papaia.chain-holder=true`, no scope condition) applies to every token exchange of the holder: `jwt-claim-enforcer` on the subject token, `azp` must match `upstream_origins` and `aud` must be exactly `papaia-data` (a multi-audience token is refused). `upstream_origins` is a list of client ids on Data's `exposes` entry (default and, in this release, only value `papaia-studio-gateway`); `assist-gate`, `flow-engine`, a Data client or any other client is refused, as is `downstream` or `upstream_origins` declared by any module but Data. A token of Data itself (a third hop) is refused too. |
| Data's own interface | `papaia-data-ui` signs persons in for Data's own interface (code flow with PKCE S256): confidential, client authentication `private_key_jwt` (Keycloak's `client-jwt`; the public key comes from Data's `client_keys` file, see "Client keys"; without a declaration the sync leaves a registered key in place), token exchange only for its own tokens, never an audience, no `offline_access`, no `aud-*` default scope. The policy `data-self` (conditions: token exchange, `papaia.owner=data`, and not `papaia.chain-holder=true`) admits as subject token only one with `azp` = `papaia-data-ui` whose `scope` carries no `aud-*` scope: its own session token, exchanged in one hop to `aud-mcp-*` or `aud-papaia-studio`; a token it got from an exchange and a token it received are refused. With a pairing on `aud-papaia-studio`, `data-handover` (conditions: token exchange, `papaia.owner=data`, `client-scopes` `aud-papaia-studio`) admits the handover to Studio only with a subject token of `papaia-data-ui`. The chain holder never re-exchanges a token of `papaia-data-ui`. Should the holder's attribute be missing, both Data clients fall under `data-self` and the chain is refused (fails closed). |
| Person-only audiences | Data (`papaia-data`), the knowledge map (`mcp-knowledge-map`), every module API for Me (`kind: me`) and every audience whose entry declares `identity: [person]`. Two policies each, condition `client-scopes` of type Any (also a default scope): `papaia-person-<a>-client-credentials` (`client_credentials` → `reject-request`) and `papaia-person-<a>-exchange` (token exchange → `jwt-claim-enforcer` `sid` present; service tokens carry no `sid`). Both have mode STRICT: a condition that abstains counts as not met. `grant-type` abstains on the code-to-token request and on every token response, where in the default mode `client-scopes` alone would decide, so a person's own code-flow sign-in with `aud-<a>` would be refused (`invalid_grant`); with STRICT the two policies apply only to a `client_credentials` request and a token exchange, and a sign-in or refresh with the scope passes. A policy whose mode differs is replaced. A manifest that lists `service` for Data, the knowledge map or a Me module API is refused; `identity` must be distinct values out of `person`, `service`. Because a `kind: me` entry makes its whole audience person-only, that audience is also refused when another entry, or a server of the core, declares it for services: a module whose tools serve service accounts gives its personal area an audience of its own from the name register ([ADR 0045](adr/0045-give-the-personal-area-of-a-module-an-audience-of-its-own.md)). With an external identity provider the sync sets no client policy and does not refuse a shared audience. |
| Flow's console | `flow-console` signs persons in (code flow, PKCE S256) and exchanges only its own tokens: it is never an audience, so a token issued for `flow` by another client cannot be exchanged with its credentials (403 `access_denied`). Client authentication `private_key_jwt` (`clientAuthenticatorType: client-jwt`); the key pair is Flow's. Declared in Flow's `client_keys`, the sync registers the public keys of Flow's key file (see "Client keys"); without a declaration it leaves a registered key in place. Its sign-in addresses come from Flow's `client_addresses` (see "Sign-in addresses"); without a declaration the sync sets none. Its default scopes are `papaia-person` and Keycloak's `roles`: Flow reads module roles from `realm_access`, which only `roles` writes (no client role reaches the console's token scope, so `resource_access` and the audience resolve mapper add nothing). `aud-flow` is an optional scope it asks for at sign-in, assigned from the declaration while Flow serves `flow` (no pairing); its other optional scopes are its task-source pairings and its pairing with `papaia-prefs`. |
| Flow's command line | `flow-cli` is the one public client: device flow with PKCE S256, no client secret, no token exchange, no `offline_access`. `aud-flow` is an optional scope it asks for at sign-in, assigned from the declaration while Flow serves `flow` (no pairing), and its only `aud-*` scope. It is never an audience itself, and the `azp` allow-list of `flow` names only the clients of confirmed pairings. |
| The assistant's API | `assist-api` signs persons in (code flow) and is its own audience: the assistant's session check accepts only a token whose `aud` is `assist-api`. `aud-assist-api` is an optional scope it asks for at sign-in, assigned from the declaration while the assistant serves `assist-api` (no pairing); it is never a default scope. `assist-api` exchanges no token, so it holds no other `aud-*` scope and no pair policy applies; as a person-only audience it has the two `papaia-person-assist-api-*` policies, in mode STRICT, so its own code-flow sign-in with `aud-assist-api` passes. The `azp` allow-list of `assist-api` still names only the clients of confirmed pairings. Because `aud-assist-api`, like every exchange scope, also writes the flat claim `roles`, the assistant's role check sees the person's module roles after its own sign-in and in a token that `papaia-me` exchanged for it; those are the roles of the asking client's token scope, the same ones `realm_access` names. |
| `papaia-person` | The shared person claims, a default scope of `flow-console` beside `roles`: `sub`, `auth_time` (Keycloak's `basic` mappers), `person_id` (= `sub`), `roles` (the realm roles of the token scope, flat), `groups` (full paths), `email`, `email_verified`; Keycloak adds `sid` itself, so the person-only policies accept the console's tokens. Exactly these mappers and no role mapping: any other mapper is removed (event `exchange_right_changed` if it adds an audience or takes claims from the request, `config_changed` otherwise), a changed one is replaced. Group ids (`group_ids`) have no Keycloak mapper and are not set. |
| `person_id` | Modules name the person of a token by `person_id`, the Keycloak user id (Flow answers 403 without it). A standard token exchange maps the claims of the exchanging client (its own mappers and default scopes), not those of the subject token, so every managed client that issues tokens for persons (the sign-in clients, the public `flow-cli`, the exchange-only `papaia-data` and `papaia-chat-relay`) carries one client mapper `person_id`: user property `id`, claim `person_id`, String, in the access token and the introspection answer, not in the id token or userinfo. A token that `papaia-me` exchanges for `papaia-flow-me` therefore names the person. `flow-console` gets the claim from `papaia-person` and carries no such mapper. No other managed client carries a mapper that writes the claim, whatever its name: bearer-only clients issue no token, and a declared service account's token would name the account's own user and carry `client_id` as well, which a module refuses as both person and service. No managed client but a declared service account has a service account. A missing mapper is added, a different one replaced, a misplaced one removed (event `config_changed`); `--check` reports each first. An installation synced by an earlier core gets the mapper on the next realm sync, which `papaia-ctl start` and `papaia-ctl keycloak-role-sync` run. Of the clients of the realm template only `librechat` maps it, in the template itself: the chat sends its own access token to Flow's tool server, and Flow finds the workflows of a person only with the claim. An existing installation gets that mapper with the next `papaia-ctl start`, a signed-in person with the next access token. It tells no recipient anything new, because `sub` of the same token holds the same id. `papaia-manager`, `oauth2-proxy`, `litellm` and `localai` are not changed, so their tokens carry no `person_id`. |
| `aud-*` default scopes | No client with token exchange holds an `aud-*` scope as a default scope: a managed client gets none, a declaration that would plan one is refused, and the scope is removed from every other client with `standard.token.exchange.enabled` (bearer-only included); `--check` reports it as `fail`. |
| Never an audience | No exchange client of the register but `papaia-data` is an audience: a client scope `aud-<client>` (for example `aud-flow-engine` or `aud-flow-console`) is removed, and so is every audience mapper naming such a client, on any client scope and any unmanaged client. LibreChat's fixed audience mappers on resource servers stay. |
| Preferences readers | A client the register marks `prefs_reader`, while its pairing with `papaia-prefs` is assigned: no longer bearer-only, `standard.token.exchange.enabled`, client authentication `private_key_jwt` with the keys of the add-on's `client_keys` file, `aud-papaia-prefs` as its only optional `aud-*` scope and no `aud-*` default scope, no sign-in of any kind (no code flow, redirect, service account, `client_credentials`, device or CIBA grant, refresh token) and no role in its token scope; attributes `papaia.prefs-reader=true` and `papaia.prefs-read-client=<client>`. Two client policies per reader. `prefs-read-<client>` (conditions: grant type token exchange and `client-attributes` `papaia.prefs-read-client=<client>`): `jwt-claim-enforcer` on the subject token, `azp` is a running chat client or a client with a confirmed pairing with the reader's own audience (never the reader, so its own tokens are refused; nothing matches while there is no such caller) and `sid` is present (a person's token). That the reader is an audience of the subject token is the identity provider's own rule of the token exchange; `aud` is not matched by the policy, because the enforcer refuses a claim with several values and a chat token names several audiences. `prefs-read-<client>-scope` (same conditions and `client-scopes` `aud-papaia-prefs` negated, mode STRICT, profile `papaia-reject`) refuses an exchange without that scope; another `aud-*` scope is refused as one the client does not have. The policies are written before the exchange is switched on. When the reader is no longer set up, the sync switches the exchange off, removes the registered keys, the attributes, the scope and the policies; the two attributes are removed from any other client. `realm keys apply <module>` only rotates the keys of a reader the sync has set up; for a reader that is still set up at the identity provider but that pairing, key file or profile no longer allow, it changes nothing at that client, asks for `realm sync` and exits 1. |
| Claims parameter | A `oidc-claims-param-token-mapper` takes claims from the caller's request; on a managed client or a shared scope it is removed (event `exchange_right_changed`). |
| Realm hardening | Realm settings of the security profile `PAPAIA_SECURITY_PROFILE` (`standard` or `kritis`; see [configuration.md](configuration.md#security-profile-and-realm-hardening-variables)): `sslRequired`, access tokens 240 s, refresh-token rotation, brute-force protection, no username change, no self-registration, offline-session limits from the delegation lifetime of the installation (`delegations.idle_days` / `delegations.max_days`, default 90 / 180 days, set with `papaia-ctl delegations lifetime` up to 365 days each; `kritis` 7 / 30 days as default and upper bound; see [configuration.md](configuration.md#delegation-lifetime)), maximum age always on. Every client that can obtain a token: no password grant, no implicit flow, PKCE S256 if public with the code flow, no `standard.token.exchange.enabled` if public; redirect URIs, web origins and post-logout redirects of the realm template's sign-in clients from their configured hosts, of other clients only entries with a fully named host and a wildcard at most at the end of the path (Keycloak's own clients keep their relative URIs). Client profile and policy `papaia-hardening` (condition `client-attributes` `papaia.managed=true`; executors `pkce-enforcer`, `reject-implicit-grant`, `reject-ropc-grant`), written last in a run, after every managed client carries PKCE S256; the realm's other client profiles and policies stay. The rendered realm of a new installation carries the same target (`tools/lib/realm_hardening.py`) and no account with a fixed password: no test user, `admin` with the generated `KC_REALM_ADMIN_PASSWORD` as a temporary password. |
| Template accounts | With the master admin: an `admin` or `testuser` of an earlier realm template (its user name and e-mail address, the password unchanged since the account was created, no password change pending) gets `KC_REALM_ADMIN_PASSWORD` as a temporary password (`admin`) or is disabled (`testuser`, and `admin` without that value). One audit row each (`realm_sync.reset_template_password`, `realm_sync.disable_template_user`), never with the password. |
| Client keys | A module declares `client_keys` in its manifest (top level, next to `exposes`) for clients it owns: `client` and `jwks_file`, a path relative to its add-on configuration folder `$PAPAIA_CONFIG_DIR/addons/<module>/`. The module writes only its public JWK set there (0644; the private key stays in the module's own volume). The sync sets `clientAuthenticatorType: client-jwt`, `use.jwks.string=true`, `use.jwks.url=false` and `jwks.string` to exactly the keys of the file, for `flow-engine` too. Accepted: EC P-256 (`ES256`, point on the curve) or RSA of 3072 to 8192 bits (`RS*`, `PS*`), `use: sig`, a `kid`, one or two keys (old and new during a rotation); a private member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`), a symmetric key, an unknown member or field, a symbolic link, anything but a regular file, a file or folder that cannot be read or is writable by group or others, or contents that are not well formed: such a file is not used, whatever its fault. Its client counts as having no key, exactly as with the file missing (the sync removes the registered keys, the client cannot sign in); the sync warns, names the client and the reason, and applies the rest. A refused declaration refuses the run (exit 2, nothing changed): one for a client of another owner (Flow declaring `assist-gate`), an unregistered or unmanaged client, a public or bearer-only client, a client declared twice, or a path with `..`. For a preferences reader (row "Preferences readers") the add-on that serves its audience declares the key also while the client is bearer-only, the file is checked like any other, and the key is registered only with the pairing; with a refused file the sync takes the reader's exchange back. A changed file is applied by the next `realm sync` or by `papaia-ctl realm keys apply <module>`; Keycloak drops the old key with the update, so it is refused within 60 s. One audit row per change (`realm_sync.set_client_key`, `realm_sync.rotate_client_key`; event `config_changed` until the kit's `papaia.audit/1` schema carries `client_key_rotated`), never with key material. `--check` reports as `fail`: a declared client without a usable key file, registered keys that differ from the file, and `client-secret` authentication of a declared client; with the file missing the sync removes the registered keys (the client cannot sign in). No step writes a realm admin token to disk; the sync uses its own account (`manage-clients`, `manage-realm`), no module gets an account with write access to the Admin API. |
| Sign-in addresses | A module declares `client_addresses` in its manifest (top level, addon_api 18) for confidential clients it owns: `client`, `host_key` (one of its `integration.nginx` entries), `redirects` (1 to 8 paths), optional `post_logout` (up to 8 paths), `backchannel_logout` (one path) and `web_origin` (true or false). Every path is absolute and exact: no wildcard, query, fragment, `..`, `.` or empty segment, no percent-encoding. The sync puts the public URL the installation gives that interface (scheme, host name and port of the edge, lib/ingress.py) in front of each path and sets exactly these as `redirectUris`, `webOrigins`, `post.logout.redirect.uris` and `backchannel.logout.url`, with the marker `papaia.sign-in-addresses=declared`; the hardening step takes them as the client's configured hosts, so it keeps them and removes every other entry. When the declaration goes (entry or key removed, add-on removed or disabled), every address of a marked client and the marker go; an uninstalled add-on's clients are deleted with them. A client without a declaration keeps what it has. Refused before any write (exit 2, `compat` reports a malformed manifest naming the entry): a client of another owner, a core client (`papaia` or a core profile), a public, bearer-only or exchange-only client, an unregistered client, an unknown host key, a path outside the rules, more than 8 entries, redirects or post-logout paths. Without host names (`no_proxy`) the client gets no address and the run notes it; the `kritis` profile refuses a plain-http edge. One audit row per change (`realm_sync.harden_client`). See [client-addresses.md](client-addresses.md), ADR 0028. |
| Decision clients | A module declares `decision_clients` in its manifest (top level) for confidential clients it owns, its delegation holder excepted: a list of client names, at most 8. The sync creates the client scope `<module>:approval.decide` (`flow:approval.decide` for `papaia-flow`; without mapper, audience or role) and gives it to exactly these clients as an optional scope, so a token carries it only where the client asks for it. The scope is removed from every other client, managed or not, and from the scopes of new clients; it goes once no installed add-on declares it. A scope of that name created by hand is adopted; one of the form `*:approval.decide` that no add-on declares and the sync never managed is left as it is. Whether a person may decide stays the check of the add-on. Refused before any write, and by `compat` as a malformed manifest: a client of another owner or of the core, a public, bearer-only, exchange-only or unregistered client, and a delegation holder, which acts while the person is away. Without the declaration nobody can decide an approval of an add-on that asks for the scope. A core before 1.16.0 ignores the key. |
| Service accounts | One client `svc-<module>-<purpose>` per entry of `service_accounts[]` (see "Declared service accounts" below): a service account and nothing else, `private_key_jwt`, only the declared audiences and roles. Undeclared accounts are reported by `--check` and removed by the sync. |
| Paperless name list | `$PAPAIA_CONFIG_DIR/security/paperless-gate/users.json`, see "Name list of the Paperless gate" below. |
| Add-on allow lists | `$PAPAIA_CONFIG_DIR/security/addon-azp/<audience>/azp-allowlist.json`, one per audience of an active add-on, see "azp allow lists of the add-on servers" below. |

Every input is checked before the first write: a refused declaration or pairings file
changes nothing (exit 2). A second run reports 0 changes. `--check` lists each deviation
as `fail: ...` and exits 1; it also prints the realm's current offline-session limits. An
unknown security profile or an offline-session value above the profile's limit refuses
the sync (exit 2). A managed client whose module is gone is reported and left in
place. Clients of the realm template (LibreChat, LiteLLM, oauth2-proxy, LocalAI, the
manager, the RAG resource servers) are not managed here until their modules declare
themselves.

Credentials. Every `realm sync` and every `--check` reads `KC_ADMIN_PASSWORD` (master
realm) from the Keycloak `.env` and signs in with it: it checks the sync account and,
with `realm sync`, creates it or realigns its rights and secret. The `keycloak-role-sync`
step before it on every `start` uses the master admin as well. The changes derived from
declarations and pairings are then made as the service account `svc-papaia-realm-sync`
of the `papaia` realm (client secret `KC_REALM_SYNC_CLIENT_SECRET` in the same `.env`),
not with a master token. That is what the dedicated account limits: the reconcile code
holds no token for the master realm or other realms, and its audit rows carry an identity
of their own. It does not keep the master password off the start path.

The account holds the `realm-management` roles `manage-clients` and `manage-realm` of the
`papaia` realm and nothing in the master realm. This is **not** a narrow right:
`manage-realm` is needed to create roles, add composites and map roles into a client's
scope, and it also allows a partial import, through which the account can give itself
`realm-admin` of the `papaia` realm. Its secret is therefore a second persistent secret
with `realm-admin` reach over `papaia`, usable with `client_credentials` from anywhere
that reaches Keycloak; treat it like `KC_ADMIN_PASSWORD`. Every run checks with the
master admin that the account holds exactly these two roles, in its role mappings and in
its token scope, with no full scope and no other realm or client role, that its user is
in no group and that Keycloak's `service_account` scope (shared by every service-account
client) maps no role; `--check` reports a deviation as `fail`, `realm sync` removes it.
First, before any write, the composites of its target roles (`default-roles-papaia` and
the two roles) are expanded: a `realm-management` role reached through them beyond these
two fails `--check` and stops `realm sync` without any write (the role definitions are
not changed). Keycloak 26.7.0 refuses changes to the
composites of its own `realm-management` roles (HTTP 403, also for the master admin), so
in practice this catches a grown `default-roles-papaia`.

Open maintainer decision on this trade-off. The security condition of the ticket asks
for "a dedicated admin service account with realm-management rights only for the papaia
realm". Alternatives:

- (a) Keep it as described: a separate audit identity and a papaia-realm token for the
  reconcile, against a second secret with `realm-admin` reach.
- (b) Keep the account, but check it only in `papaia-ctl setup` and a doctor step, not on
  every run: the realm sync then reads no master password on `start`. This only pays off
  if `keycloak-role-sync` also stops using the master admin on `start`.
- (c) Drop the separate account and run the realm sync with the master token the run
  already holds: one secret fewer, no separate audit identity, and the reconcile code
  holds a master-realm token. This departs from the ticket's condition and needs that
  decision.
- (d) Split: do role, composite and role scope writes with the master token, and give the
  sync account only `manage-clients` (its own reach to be measured before), or keep no
  persistent sync secret at all.

Every write is one `papaia.audit/1` line (submission form; `source`, `seq` and
`prev_hash` are set by `papaia-audit`) in `$PAPAIA_CONFIG_DIR/audit/outbox/papaia-ctl.jsonl`
(mode 0600; papaia-ctl delivers it to papaia-audit itself as the source `papaia-ctl`, see
[audit.md](audit.md#certificates-of-the-sources)) with one UUIDv7 correlation id per run,
the host account that ran
`papaia-ctl` as `sub`, and `result: error` for a write Keycloak refused
(`http_<status>`) or one that failed on the way (`transport`; Keycloak may have applied
it); event `exchange_right_changed` for exchange scopes (also their role mappings),
audience mappers, `offline_access` and client policies and profiles, `config_changed`
otherwise. Keycloak replaces the whole list of client policies (or profiles) on each
write, so each policy or profile change is one write of the list and one row. The sync
owns the policies named `papaia-one-aud-*`, `papaia-person-*`, `data-chain`,
`data-self` and `data-handover` and the profiles `papaia-reject`, `papaia-person-subject`,
`data-chain`, `data-self` and `data-handover`; every other policy or profile of the realm is left unchanged. The gapless
`source_seq` is counted in `papaia-ctl.seq`
next to the outbox, locked for the whole run, so a second run waits and the counter
does not restart when the outbox has been delivered. The run opens the outbox for
appending before the first change; if a row still cannot be written after Keycloak
applied a change, the run stops and reports a failed sync. A change that names a client
scope Keycloak does not know (on a managed client, an unmanaged one or the sync account)
is skipped with a note, `realm sync` then ends with exit 1 ("incomplete") and `--check`
keeps reporting it. No client secret is printed or written.

### Service grants

`$PAPAIA_CONFIG_DIR/security/service-grants.yaml` (`papaia.service-grants/1`) holds what the
operator confirmed for service accounts: (account, audience, effects), each `confirmed` or
`pending` or `revoked`, with `requested_by` and `confirmed_by` (ADR 0060). It lies beside `pairings.yaml`
and follows its rules: the same lock, owner and mode checks, atomic replacement, handling as
root for a second host account, and one `exchange_right_changed` audit row for every change
and every refusal. No file grants nothing.

```yaml
format: papaia.service-grants/1
grants:
  - account: svc-acme-sync     # a registered service account
    audience: papaia-connect   # served for services by another module or a core profile
    effects: [r]               # letters of rwdx the audience's operations declare
    state: confirmed           # or pending, or revoked
    requested_by: host:anna    # a grant with w or d names both persons
    confirmed_by: host:bert
    served_by: papaia-connect  # the module that served the audience when it was confirmed
```

A grant is recorded only for an audience whose `exposes` entry lists `service` in `identity`
(and is not a personal area), that exchanges no tokens, has no path of its own for accounts
(`mcp-qdrant`, `papaia-people`, `papaia-audit`, and `mcp-paperless`, whose accounts
`paperless-gate approve` admits), is not person-only and is not the control
plane (`papaia-manager-api`), with effects the entry's operations declare. Today that is
`papaia-connect` (`r`, `w`, `d`), `papaia-prefs` (`r`) and the audiences of installed add-ons
that list `service`. The realm sync checks all of it again; a grant that fails, waits for its
approval, is revoked, or whose account or audience is not installed or registered any more
assigns nothing and is named in the output (`service grant ...: ...`). Such a row is inactive,
never an error: the sync, `revoke` and the uninstall still run. A grant is also bound to the
module that served the audience when it was confirmed (`served_by`): while another one serves
it, the grant assigns nothing until `approve` decides again. The account of an installed
add-on is released for no more than the effects its manifest declares now, also where the
recorded grant holds more. One plan decides: a grant that is active there gives all four
results below, any other none.

What a confirmed grant changes, with the next `realm sync`:

| Where | Change |
|---|---|
| The account's client | The optional scope of the audience (`aud-<audience>`), as for a declared audience. |
| `security/addon-azp/<audience>/azp-allowlist.json` | The account with the effects of the grant. |
| `azp` of the catalog entry | The account, rendered by the command that changed the grant (not as root; then the next `start` or `realm sync`). |
| `CONNECT_SERVICE_CLIENTS` of the registry (audience `papaia-connect`) | `<account>=<service>`, the service being the module that owns the account (an add-on's name, or a platform owner without `papaia-`); `start` writes the override again. The registry has no effects to set: a read grant gives the account what the registry allows a client of that service, which includes stored credentials (sealed for the call) of the accounts persons and teams let that service use and of those held for the service account. The statement the operator confirms says so. |

The list of `prefs` is `security/azp/azp-allowlist.json` (see "Mein Bereich"): the preference
store releases a service account with `read` alone, whatever the grant holds.

The registry reads the names of the add-ons at each of its starts and does not start with a
service client they no longer list. `addon uninstall`, `upgrade` and `rollback` therefore
recreate a running registry from the override they rendered (on one host, once a grant was
ever recorded); where they cannot, and in a distributed installation, they say to run
`papaia-ctl start` before it restarts.

Where the request comes from:

- A module's registered account is granted an add-on's audience by the operator command alone;
  the module's manifest does not name it.
- The service account of an installed add-on may name a foreign audience in `audiences`.
  `addon install`, `upgrade` and `rollback` list it under "service grants asked for" (also in
  `--json` as `service_grants`), do not refuse it when it can be granted, and record it when
  the confirmation of the names is given in that run (`--accept-names`). The grant counts
  only while the add-on's manifest still names the audience. Any other foreign audience is
  still refused (exit 2). The names and the grants of a version are recorded together: where
  a grant cannot be recorded, neither is, and the next run asks again.
- `addon upgrade` and `rollback` remove the grants of accounts and to audiences the new
  version no longer declares and name them; the automatic way back of a failed upgrade puts
  them back. `addon uninstall` removes the grants of every account the add-on may declare
  (those of the platform register too) and those to what it serves.

Effects follow the operations: `read` gives `r`, `write` gives `w`, `delete` gives `d`,
`check` gives `x`; an operation with the effect `send` cannot be released, so it is not
grantable. A grant with `w` or `d` is confirmed by a second host account, or by the one that
asked while `approvals.four_eyes` is off (ADR 0042, ADR 0047); a self-approval waits again
while the setting is on.

A revocation (row kept as `revoked`) takes effect with the next `realm sync` (`start` runs it);
a token the account holds stays valid for up to the access-token lifetime (240 s). The
catalog is not rendered again by a command run as root; `papaia-ctl start` makes everything
effective now. A revoked grant is not brought back by an add-on's request at an upgrade or rollback, under
the same or another account name (the revocation binds to the add-on and the audience), only by
`service-grant approve`; an upgrade or rollback keeps the revoked rows. The uninstall removes
the revoked rows of the add-on's own accounts; those of other accounts to what it served stay,
so the refusal also holds when it is installed again. An audience served by the core is
grantable only if it is on a short list in the code (`papaia-connect`, `papaia-prefs`).

`papaia-ctl doctor` checks that every pairing of the installed suite is recorded. A grant has no
list in the signed bill of materials to compare with, so `doctor` shows none;
`papaia-ctl service-grant list` is the view of the grants, and `realm sync` names each one it
does not assign.

### azp allow lists of the add-on servers

Every server of a module checks each token with the platform kit's check chain (contract
`authz.md`): it admits only a calling client (`azp`) that its allow list names for its own
audience, and only the effects the list releases for that client. The core writes one list
per audience that an active add-on declares in `exposes` (the `audience` of an entry), in
the kit's format and with that audience alone:

```text
$PAPAIA_CONFIG_DIR/security/addon-azp/<audience>/azp-allowlist.json
```

```json
{"version": 1, "audiences": {"papaia-data": {"papaia-studio-gateway": ["read", "check"]}}}
```

- A list releases every client of a confirmed pairing with its audience that the realm
  sync assigned (the scope `aud-<audience>` is one of the client's optional scopes), with
  the pairing's effects (`r` read, `w` write, `d` delete, `x` check). A pairing that waits
  for approval, or whose two sides are not both installed, is not on it. No other client
  is released on the strength of a pairing, the chat client `librechat` included. The chain holder `papaia-data` is
  released like any other client; a server that accepts it must configure its upstream
  origin (the kit refuses a list that releases the chain holder without one).
- Besides the pairings, a list releases the service accounts the operator granted the audience (see "Service
  grants"), while the sync assigns them the scope, with the effects of the grant.
- The render (`setup`, `start`, `addon install`, `addon start`) creates the folder of
  every such audience (mode 0755) before the containers start and, while there is no list
  yet, writes an empty one (mode 0644): the server starts and refuses every token until
  the realm sync has written the pairings. Compose never creates the folder as root.
- The realm sync rewrites a list after the realm is in line: a pairing is released once
  its scope is assigned and withdrawn in the same run that revokes it. `realm sync --check`
  reports a list that differs as `fail: file security/addon-azp/<audience>/...`.
- When no active add-on declares an audience any longer (the add-on was switched off or
  uninstalled), the render and the realm sync remove its list, and its folder once that is
  empty. A folder that holds anything else stays.
- Every write and every removal is one `papaia.audit/1` row without the list's content
  (operation `addon_azp_allowlist.write` or `addon_azp_allowlist.delete`; writer
  `papaia-ctl/addon-azp` from the render, `papaia-ctl/realm-sync` from the realm sync).
- With an external identity provider no realm is synced; the same step of `realm sync`
  (run by `setup`, `start` and the add-on commands) writes the lists from the confirmed
  pairings whose two sides are both installed, as for the list of prefs and as `azp` of
  the catalog names them. Whether the provider lets the client exchange for the audience
  stays the operator's step; the list is the second lock behind it (ADR 0048 decision 11).
- The core profiles `work` (audience `papaia-work-me`) and `rag` (audience `mcp-qdrant`,
  the client effects of the search server, `RBAC_CLIENT_EFFECTS_FILE`) read their lists
  from the same place.

The add-on mounts the **folder** of each audience it serves read-only, never the file: the
list is replaced by rename, and a file mount would keep showing the old one. A server
that serves two audiences mounts two folders. One file per audience, as for the knowledge
map: a server refuses the whole file when one entry fails its checks, so a shared file
would let a fault in one list lock out every server, and each server sees only the
clients released for it. The lists hold no secret.

### The audience of a personal area

An entry of `exposes:` of kind `me` is the module's interface for Mein Bereich. It admits
persons only, and the realm sync binds that to the audience, not to the entry: no token
reaches the audience without a person behind it. So no entry that lists `service` in
`identity` may use the same audience, in the same module, in another one or as a server of
the core ([ADR 0045](adr/0045-give-the-personal-area-of-a-module-an-audience-of-its-own.md)).
An entry for persons only may share it.

A module whose tools serve service accounts gives its personal area an audience of its own,
named `mcp-<system>-me` (a module of the core: `papaia-<module>-me`):

- One service may serve both, on its own port or base path, with one check chain per
  audience. It mounts both allow list folders, `security/addon-azp/mcp-<system>/` and
  `security/addon-azp/mcp-<system>-me/`.
- Mein Bereich reaches the personal area through the pairing
  `papaia-me -> mcp-<system>-me`.

The rule holds from generation 29 on: every core that serves generation 29 or later refuses
a shared audience in the realm sync (`papaia` 1.15.0 is the first release with the rule).
From `papaia` 1.17.0 on `papaia-ctl addon check` and the gates of `addon install`, `start`,
`upgrade` and `rollback` name the two entries before anything is written, with the text of
the realm sync; `--force` does not lift it. With an external identity provider the sync sets
no client policy, so `addon check` only warns.

One service with tools that service accounts use and a personal area, each with its
audience (names outside the platform register, [`addon-names.md`](addon-names.md)):

```yaml
name: acme
version: 1.0.0
requires:
  addon_api: [30]
revocations: [acme-mcp]
exposes:
  - id: acme.records
    kind: mcp
    title: {de: "Akten", en: "Records"}
    address: {service: acme-mcp, port: 8080, path: /mcp}
    audience: mcp-acme
    identity: [person, service]
    standard_operations: [check_access]
    operations:
      - name: check_access
        version: 1
        title: {de: "Rechte prüfen", en: "Check access"}
        via: tools
        effect: check
        retry: safe
        input_schema: {type: object, properties: {id: {type: string}}}
        output_schema: {type: object}
        data_class_max: internal
        resource: {type: record, id_field: id}
        rights_check: server
  - id: acme.me
    kind: me
    title: {de: "Meine Akten", en: "My records"}
    address: {service: acme-mcp, port: 8081, path: /me}
    audience: mcp-acme-me
    identity: [person]
```

### Name list of the Paperless gate

Paperless takes the identity of a request from the header `X-Papaia-Remote-User` and
creates an account for a name it does not know. The gate in front of Paperless
(`paperless-gate`, part of the Paperless add-on) therefore passes the header only for
names on a list that the realm sync writes on every run, also on every `start`:

```json
{
  "format": "papaia.paperless-users/1",
  "users": ["anna", "ben"]
}
```

- Who is listed: the user name of every active account of the `papaia` realm that holds
  a role declared by the module serving the audience `mcp-paperless`, directly, through a
  group or through a composite role (Keycloak's effective realm roles). Deactivated
  accounts and service accounts are never listed (approved service accounts go to
  `services.json`, see "Service accounts at the Paperless gate" below). A user name that cannot be compared
  with a header value safely (anything outside letters, digits and `._@+-`, a leading
  separator, more than 255 characters) is left out and named in a note by account id.
- When it changes: an account that is deleted, deactivated or loses the role is gone
  from the list after the next run. The list is compared before the clients are
  reconciled, so a reconcile that stops does not keep a removed account on it. After a
  run that changed the realm it is compared once more: when an add-on brings a new role,
  that run puts it into `papaia-admin`, and the administrators are on the list right
  after it. An unchanged list is not rewritten; `--check` reports a stale list as
  `fail: file security/paperless-gate/users.json: ...`.
- A Paperless module that declares no role leaves the list empty (the gate then admits
  no name) and the run says so in a note. When no module serves `mcp-paperless` any
  more, the list is removed.
- Before the first sync: `addon start` of the add-on serving `mcp-paperless` (also within
  `start`, where the add-ons come up before Keycloak is ready for the sync) creates the
  directory and, when it holds no list yet, an empty one in the same format, with one
  audit row (`realm_sync.paperless_users.write`). The gate mounts the directory and Docker
  refuses a bind source that does not exist; the empty list admits no name until the sync
  writes the real one. An existing list is never touched there.
- Where: the directory `security/paperless-gate/` (mode 0755, created by the sync or the
  step above) holds
  only `users.json` (mode 0644): the gate runs under a user of its own and must read it;
  only the user running `papaia-ctl` (or root) may be able to change the directory, a
  symbolic link or a directory writable by group or others stops the sync. The list is
  written beside the old one and renamed into place, so the gate reads either the old or
  the new list, never a part. The add-on mounts the **directory** read-only (for example
  `${PAPAIA_CONFIG_DIR}/security/paperless-gate:/run/paperless-gate:ro`); a bind mount of
  the single file would keep showing the replaced file.
- Credentials: reading accounts needs `view-users`, which the sync account does not
  hold; the accounts and their effective roles are read with the master admin the run
  already signs in with. Nothing else reads accounts.
- Audit: each write or removal of the list is one `papaia.audit/1` row (operation
  `realm_sync.paperless_users.write` or `.delete`, `object_ref` type `file`, `azp`
  `admin-cli`), with the run's correlation id and without any user name.
- External identity provider (`AUTH_PROVIDER=external_oidc`, Fidonis/papaia#615): there
  is no realm to read, so the list follows the names the operator keeps in
  `security/paperless-gate-users.yaml` (`format: papaia.paperless-gate-users/1`, `users`;
  `tools/lib/paperless_gate_users.py`). The file grants access like `pairings.yaml`: it
  and its directory must belong to the user running `papaia-ctl` (or root) and must not be
  writable by group or others, a symbolic link is refused, and a name must pass the same
  header-safety rule (an unusable entry refuses the run, exit 2, nothing changed). The
  external path of the sync (`setup`, `start`, the add-on commands, `realm sync`) writes
  `users.json` from it while a module serves `mcp-paperless` and removes it otherwise;
  `--check` reports a stale list. While the operator file does not exist, the names of an
  existing `users.json` (kept by hand under older cores) are taken over into it first
  (`paperless_gate_users.create`, host account, no names in the row); a `users.json` the
  core cannot read completely stops the run without a change. The audit rows of these
  writes name the host account (`host: true`), not the master admin. `doctor
  paperless_gate` reports a missing, unreadable, stale (external) or empty list.

### Service accounts at the Paperless gate

A module's service account with the audience `mcp-paperless` is declared like any other
(`service_accounts[]`, below), but the declaration alone never admits it to the gate
(Fidonis/papaia#619). The admission is an explicit decision of two host accounts, recorded
in `$PAPAIA_CONFIG_DIR/security/paperless-gate-services.yaml`:

```yaml
format: papaia.paperless-gate-services/1
admissions:
  - account: svc-flow-events
    effects: [read]
    state: approved            # requested | approved
    requested_by: host:anna
    approved_by: host:ben      # another host account; the same one only while four eyes are off
```

- Decisions: `papaia-ctl paperless-gate approve --account=...` by a first host account records
  the admission as `requested`; by a second one it becomes `approved`. While
  `approvals.four_eyes` is on the same account is refused (audit row
  `paperless_gate.approve`, result `denied`, error `same_person`); while it is off the first
  run approves it (`approved_by` equals `requested_by`, audit `selbstfreigabe`), and the
  realm sync takes such an admission as waiting once the setting is on (ADR 0047).
  `revoke` removes an admission. The only effect is `read`; `write` and `delete` are refused
  until the approval of destructive operations exists (Fidonis/papaia-kit#77). The account
  must be a service account of the naming register.
- The file is trusted like `pairings.yaml` (owner, no write for group or others, no symbolic
  link) and written only by these commands, under the lock of the pairing commands. As root
  they write through descriptors and hand what they create to the owner of the configuration
  directory, as the pairing commands do. The realm sync reads it before its first write; a
  file it refuses stops the run with exit 2 and changes nothing.
- The list: the realm sync (bundled Keycloak) writes
  `security/paperless-gate/services.json` beside `users.json`, with the same rules for the
  directory, the mode (0644) and the atomic replacement:

  ```json
  {
    "format": "papaia.paperless-services/1",
    "services": [
      {"name": "service-account-svc-flow-events", "account": "svc-flow-events", "effects": ["read"]}
    ]
  }
  ```

  `name` is the user name Keycloak gives the account's service-account user, the name its
  tokens carry as `preferred_username`: an account with `mcp-paperless` as an installed
  audience also gets the default scope `profile`, since the Paperless MCP server names
  the caller by that claim and refuses a token without it. Listed is every approved admission whose account an active module declares
  with `mcp-paperless` as an installed audience, with the approved effects the account also
  declares; an account approved for an effect it does not declare is left out with a note.
  Without such an admission, or when no module serves `mcp-paperless`, the file does not
  exist. A revocation removes the account on the next run; `--check` reports a stale list.
- `users.json` keeps the format `papaia.paperless-users/1`: a gate that does not read
  `services.json` admits every person as before and no service account. Admitting a listed
  account (only GET and HEAD for `read`) and a Paperless account for it are the add-on's part.
- With an external identity provider the core creates no service accounts and writes no
  `services.json`.
- Audit: every decision is one `papaia.audit/1` row of the host account (writer
  `papaia-ctl/paperless-gate`, event `approval_changed`, operation `paperless_gate.request`,
  `.approve` or `.revoke`, `object_ref` type `service_account`); every write or removal of
  `services.json` one row of the realm sync (`realm_sync.paperless_services.write` or
  `.delete`, `object_ref` type `file`), without any user name.

### Declared service accounts

A module declares each service account it needs in `service_accounts[]` of an `exposes`
entry, one account per purpose (security 1.9, kit schema `exposes.v1`):

```yaml
service_accounts:
  - id: svc-flow-events              # registered in the naming register, owned by the module
    purpose: {de: Rechnungseingang, en: Incoming invoices}
    owner_sub: ${FLOW_EVENTS_OWNER}  # responsible person; ${NAME} comes from the add-on's .env
    deputy_sub: ${FLOW_EVENTS_DEPUTY}
    roles: []                        # realm roles, e.g. prefs-read
    audiences: [mcp-paperless]
    effects: [read]                  # read, write, send, delete, check
    realm_management_roles: []
    credential: private_key_jwt
```

Every field is checked before the first write; an unknown field, a credential other
than `private_key_jwt`, a platform role (`papaia-*`) or an admin role (`*-admin`), an
audience that exchanges tokens, an audience whose module accepts only persons
(`identity` without `service`; one exception below), an account declared twice or owner and
deputy being the same person refuse the sync (exit 2, nothing changed).
`realm_management_roles` must be empty: a module's account with `realm-management` rights
needs a confirmation at installation, which the core does not offer yet.

**One account that reads the knowledge base (Fidonis/papaia#1000).** The search server
admits persons only. Flow's account `svc-flow-knowledge`, which reads documents in
workflows, may hold its audience `mcp-qdrant` all the same, while it declares
`effects: [read]` and no role, and while the server of the core's profile `rag` serves the
audience. Every other account, any other effect or a role for this one and every other
audience of persons are refused as above. The servers of the add-ons `qdrant` and
`qdrant-connect` have no client effects: where one of them serves the audience, the sync
assigns the account nothing and says so. The client policy that refuses `client_credentials`
for `mcp-qdrant` leaves out the client with the attribute `papaia.read_only_account`, which
the sync sets on this account alone. The server limits the account to reads a second time,
through its list of client effects, and gives it only the collections it holds a grant on
([rag.md](rag.md#workflows-that-read-the-knowledge-base),
[ADR 0048](adr/0048-separate-the-rag-system-by-network-key-and-route-class.md)).

The realm sync creates one client per account and keeps it to the declaration:

| Setting | Value |
|---|---|
| Flows | service account (`client_credentials`) only: no code flow, no implicit flow, no password grant, no token exchange, `fullScopeAllowed: false` |
| Client authentication | `private_key_jwt` (`client-jwt`, ES256). Keycloak holds the public key as a JWK set in the client (`jwks.string`); the private key is in `$PAPAIA_CONFIG_DIR/security/service-accounts/<id>/private-key.pem` (mode 0600, folder 0700) and nowhere else. A missing key file gets a new key pair; any other registered key is removed. |
| Audiences | One optional scope `aud-<audience>` per declared audience whose module is installed. The account asks for it with `client_credentials` and `scope=aud-<audience>`; an audience it does not declare is not assigned, and Keycloak refuses it (`invalid_scope`). Default scopes: `basic`, `roles` and Keycloak's own `service_account`; an account with the installed audience `mcp-paperless` or `mcp-qdrant` also `profile`, for `preferred_username` (the name the Paperless gate admits, see "Service accounts at the Paperless gate", and by which the search server tells a service account from a person). |
| Roles | The declared realm roles that exist, in the client's token scope and in the service-account user's role mappings, and nothing else: no client role (so no `realm-management` role), no group, no role whose composite reaches further. |
| Record | Attributes `papaia.owner_sub`, `papaia.deputy_sub`, `papaia.purpose`, `papaia.effects`, `papaia.rotation_days` (90) and `papaia.key_rotated_at`. |
| Last use | Keycloak stores `CLIENT_LOGIN` events while any account is declared (added to the event types an operator chose; kept 180 days when the realm stored no events before). |

Before the first sync: `addon start` (also within `start`), `addon upgrade`, `addon
rollback` and a restore that starts add-ons create the key folder of every account the add-on declares that does not exist
yet, empty, with the mode and owner of a folder the sync makes (a run as root hands it to
the owner of the folder it makes it in), and one audit row per folder
(`realm_sync.service_account_folder.write`). A service may mount the folder, Docker
refuses a bind source that does not exist, and the sync runs after the containers are
started; it puts the key in on its first run, so the service has to wait for the key. An
existing folder is left alone.

Clients with an active service account are exactly the declared ones and the sync
account. A managed account that no installed module declares any more (its module is
removed or deactivated, or the declaration is gone) is reported by `--check` and deleted
by the sync together with its key folder; another client's undeclared service account is
turned off. The registered accounts that a module's own setup still creates outside the
`svc-<module>-<purpose>` rule (`flow-directory`, `flow-control`) are named in a note and
left as they are. The service-account users' role mappings, groups and the event
settings are changed with the master admin: the sync account cannot (HTTP 403 in Keycloak
26.7.0), and it gets no `manage-users`.

`papaia-ctl service-account list [--json]` shows each account with module, owner,
deputy, the user id of the account (the `sub` of its tokens), audiences, roles, effects, the
last key rotation (marked due after 90 days) and the last use.
`papaia-ctl service-account rotate <id> [--grace=SECONDS]` replaces the key pair: the new
public key is registered (with `--grace`, at most 60 s, the old one stays registered as
well), the new key file replaces the old one, then only the new key remains registered. The command checks with Keycloak that the new key signs in and that
the old key is refused, at the latest 60 s after the rotation began; otherwise it exits 1.
Measured against Keycloak 26.7.0: the old key is refused as soon as it is no longer
registered. Every change is one `papaia.audit/1` row (`service_account_rotated` for key
changes); the module reads its key file again after a rotation.

The core's own account `svc-papaia-lifecycle` (profile `lifecycle`) is not declared in
`service_accounts[]`: the realm sync keeps it in `lib/lifecycle_account.py`, with
`view-events` and an admin permission on the group `papaia-persons` instead of
`manage-users`; the realm sync leaves it and Keycloak's `admin-permissions` client out of
the undeclared accounts. See [lifecycle.md](lifecycle.md).

Likewise `svc-papaia-people` (profile `people`) is kept by `lib/people_account.py` with
`realm-management` `query-users`, `view-users` and `query-groups` only; under the same
profile the realm sync serves the core audience `papaia-people` (persons only) and accepts
a pairing for it from `assist-gate` (people lookup) and `papaia-studio-gateway` (group
members for share notices) alone, effect `x`. See [people.md](people.md).

A declared account whose `audiences` name `papaia-people` asks to list the persons of its
module. The realm sync assigns it that audience only after `papaia-ctl addon members
allow <module>`, and takes it, and only it, out of the refusal of `client_credentials` for
the audience; without the confirmation it names the account in its notes. See
[Module members](people.md#module-members).

### Seam 3 — LibreChat-MCP

The `mcpServers` and `allowedDomains` fragment from `integration/librechat/`
is **merged at render time** into the effective `librechat.yaml` in the config
directory. Render process: base template + sum of active add-on fragments +
the entries generated from the platform catalog + customer overlay.

**Entries from the catalog.** A tool server declared in `exposes:` with
`kind: mcp` needs no fragment and no audience mapper of its own. The core
derives both from its catalog entry (`lib/chat_servers.py`), so address,
audience and title are the catalog's. LibreChat refuses its whole configuration
for a server title with anything but letters, digits, spaces, hyphens and
apostrophes, or one that does not begin with a letter or digit; the title is
reduced to that ("Workflows in the chat (Flow)" becomes "Workflows in the chat
Flow"), and the audience stands in when nothing is left:

- Only entries with `trust: platform` (a module of the suite matrix, or a core
  profile), identity `person`, an address and an audience qualify. LibreChat
  sends one token that carries the audience of every such server; a server
  outside the suite never receives it. A server that checks tokens with the
  kit's check chain admits that token only as a `trust: platform` server and
  only from the client `librechat`, which its azp allow list releases (the
  knowledge map: `AUTHZ_TRUST=platform`, [docs/knowledge-map.md](knowledge-map.md#who-may-call-the-map)).
- A tool server outside the suite (`trust: addon`) reaches the chat only
  through the core chat relay `papaia-chat-relay`, after the operator allowed
  that add-on: the relay exchanges the chat token for a token with exactly the
  add-on's audience, and the add-on never receives the shared token. Path, token
  scope, opt-in, audit and the rejected alternatives:
  [ADR 0029](adr/0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md);
  the relay, its client in the realm, its limits and its audit rows:
  [docs/chat-relay.md](chat-relay.md).
- The `mcpServers` entry is named after the audience (`mcp-<system>`) and
  calls the catalog address with the person's token (`startup: false`); its
  origin joins `mcpSettings.allowedDomains`. It is generated only for a module
  that ships no `integration/ai/librechat/librechat.yaml`: a shipped fragment
  stays that module's description until the module drops it. The overlay can
  still change or remove a generated entry.
- The audience mapper `<audience>-audience` (`oidc-audience-mapper`, access
  token only) is added to the `librechat` client of the rendered realm unless
  that client maps the audience already. `start` creates it on an existing
  realm (`keycloak-role-sync`, additive); each mapper it creates is one
  `papaia.audit/1` row (`keycloak_role_sync.protocol_mapper_create`, master
  administrator). With the bundled Keycloak the add-on checklist no longer
  lists a `client_mappers.librechat` export for such an audience; with an
  external identity provider it names the audiences to map by hand. Removing
  the add-on removes entry and mapper from the rendered files; a mapper in the
  live realm stays until it is deleted by hand.

**Agents and prompts (addon_api 4).** An add-on may ship LibreChat agents and
prompts in the same formats as `LIBRECHAT_AGENTS_DIR` / `LIBRECHAT_PROMPTS_DIR`
(`src/ai/librechat/agent.yaml.example`, `prompt.md.example`):

```
<addon>/integration/ai/librechat/agents/<file>.yaml
<addon>/integration/ai/librechat/prompts/<file>.md
```

Every render copies the files of the active add-ons to
`$PAPAIA_CONFIG_DIR/ai/librechat/addon-agents/` and `addon-prompts/` as
`<addon>__<file>` and writes `overrides/docker-compose.librechat-addons.override.yml`.
That override mounts both directories into LibreChat and labels the service with a
hash of their content, so the next `papaia-ctl start` recreates LibreChat whenever
the content changes, the add-on is removed included. On start, `agents-init.js` and
`prompts-init.js` upsert the files and store them with `papaia_managed_by: <addon>`:

- **Tombstones:** An agent or prompt whose add-on no longer provides it is deleted,
  together with its access entries and project links. Agents and prompts created in
  the UI or from the operator directories are never touched. `addon remove` and
  `addon uninstall` of an add-on with agents or prompts run both init scripts once in a
  one-off `librechat` container (`compose run --no-deps`, the compose files of `start`),
  so its agents and prompts disappear without restarting LibreChat. Not the running
  container: the render replaced the content directories, and the running container
  still mounts the old, now empty one, which would read as "no add-on content" and
  delete the agents of every other add-on. While LibreChat is down, and in a distributed
  installation, its next start does it.
- **Validation at render:** An agent that names an MCP server the rendered
  `librechat.yaml` does not define is skipped with a warning, because it would
  appear without its tools. So is a file that is not valid UTF-8 or YAML, or whose
  `mcpServers` is not a list of server names; the rest of the render goes on.
- **Tools:** LibreChat equips a stored agent from its `tools` list alone;
  `mcpServers` adds no tools by itself. An empty `tools` next to `mcpServers`
  therefore means every tool of those servers: the wildcard key of each server
  (`sys__all__sys_mcp_<server>`) is stored for it. A non-empty list is stored as
  written, so an agent can carry single tools (`<tool>_mcp_<server>`), which
  keeps the tool prompt small for small local models.
- **Operator files win:** An agent in `LIBRECHAT_AGENTS_DIR` with the id of an
  add-on agent replaces it: the add-on file is skipped with a warning, and the
  stored agent loses its add-on mark, so removing the add-on keeps it. Operator
  prompts never take over an add-on prompt of the same name.
- **Overwritten edits:** Changes made in the UI to an add-on agent or prompt are
  overwritten on the next start.
- **Ids:** Agent ids are stored with the `agent_` prefix, so links use
  `?agent_id=agent_<id>`. Add-on prompts are keyed by add-on and `command`.
- **Distributed installation:** The node that runs LibreChat gets the override and
  both directories in its bundle, with its own paths, at the next `start`.

### Seam 4 — Ingress (optional)

Optional NPM proxy host entry for the add-on UI. Added additively via the
Nginx fragment mechanism (or NPM API).

### Platform catalog (`platform/services.json`, `platform/groups.json`)

Modules learn which services, user interfaces and groups the installation offers from
two files under `${PAPAIA_CONFIG_DIR}/platform`. Each module mounts that directory
read-only; the core is their only writer.

- **Declarations.** An add-on declares its surfaces in `exposes:` of its
  `papaia-app.yaml` (contract generation 7). A core profile declares them in
  `exposes.yaml` next to its compose file (`src/ai/rag/exposes.yaml`,
  `src/ai/mcp-firecrawl/exposes.yaml` while the profile `librechat-websearch` is active,
  `src/ai/websearch/exposes.yaml` while `web-search-mcp` is,
  `src/ai/knowledge-map/exposes.yaml` while `knowledge-map` is,
  `src/infra/connect/exposes.yaml`, `src/infra/work/exposes.yaml`). A core profile with
  settings or data of a person in Mein Bereich ships its `personal_settings:` section as
  `personal-settings.yaml` beside it (`src/infra/work/`), which names its entry of kind
  `me`; while the profile is on, the module list of Mein Bereich has it
  (`tools/lib/me_area.py`). Mein Bereich is no
  module declaration but a page of the core for every signed-in person: the core lists
  the entry of `src/infra/me/catalog.yaml` itself, in the catalog's own form with
  `visible_for_roles: []`, while the profile `me` is on. Its `ui` item `me` is what the
  page frame of papaia-kit links in its account menu ("My area"), from the brand and in
  the switcher. Mein Bereich's `exposes.yaml` with the REST offer `prefs` is read by the
  realm sync only. The manager is the second such page (`src/manager/catalog.yaml`, while
  the profile `manager` is on): modules link its pages for modules (`manager:modules:-`),
  accounts (`manager:users:-`, left out with an external identity provider, where the manager
  serves no such page) and the audit log (`manager:audit:-`, with `module` for one
  module's rows) through it, and its `visible_for_roles` names the roles the manager admits
  beyond `user`, so only their holders find it in a switcher. A module's frame reads those
  roles from the ID token of its own sign-in client, so a client whose token scope does not
  hold them offers the links but no switcher entry. A `ui` item of the core needs a public
  https address (`WORK_PUBLIC_URL`, `ME_PUBLIC_URL`, `MANAGER_PUBLIC_URL`); without one its
  entry stays out of the catalog, with a note. Every section is
  checked against the papaia-kit schema `exposes.v1`, vendored under
  `tools/schemas/kit` with the digests of `snapshot.json`. `addon check`, `addon
  install`, `addon start` and `addon upgrade` refuse an invalid section, name the field
  and the reason, and leave the catalog unchanged. An operation with a `resource` names
  the input field that identifies the object in `resource.id_field`; only a create
  (`effect: write` with `retry: at_most_once`) may leave it out, since it names no
  existing object yet (kit 0.1.0, `exposes.v1` 1.3.0). The catalog schema
  `platform-services.v1` states the same rule for the rendered entry.
- **Widgets.** An entry of kind `mcp` or `rest` that serves persons may declare start page
  widgets in `widgets[]` (papaia-kit `contract/exposes.md`, Widgets). Besides the schema the
  core requires an id that is unique within the entry, an `operation` of the same entry with
  effect `read` and no other effect, roles that the section declares in `roles[]` and an
  `input` that has a JSON form. `input` against the operation's `input_schema` and
  `link_target` are checked by the kit's manifest check, not by the core. A widget that fails
  one of these rules is left out of the catalog with a warning and does not stop anything,
  since releases that did not render widgets accepted it; `addon check` names it, and
  `addon install` of a new version and `addon upgrade` refuse it, `upgrade --addon-path` before
  anything changes. The catalog carries each
  widget with `input` and `refresh` filled with their defaults and both languages of the
  title; it is part of the entry's `content_hash`. A reader with a papaia-kit before 0.4.0
  refuses the whole catalog for a widget, so no widget is rendered while such a reader is
  installed: a core profile whose pinned server vendors one (none since papaia-knowledge-map
  0.4.0), or an active add-on known to vendor such a kit (`papaia-data`, `papaia-assist` before 0.2.0,
  `papaia-studio` before 0.3.0, `papaia-flow` before 0.2.0; `NO_WIDGETS_PROFILES` and
  `OLD_READER_ADDONS` in `tools/lib/catalog.py`). The render warns and names the profile or the
  add-on; an installation without such a reader keeps its widgets. The rule goes by the
  registration, not by the running containers: after `addon remove` without a stop, or after
  `addon upgrade --no-restart`, an old reader that still runs refuses the catalog until it is
  stopped or recreated. The roles the widgets name are in the token scope of the sign-in clients
  ([Realm sync](#realm-sync-of-declared-clients)).
- **`services.json`** (`papaia.platform-services/1`). `papaia-ctl catalog render`
  writes it, and so does every render (`setup`, `start`, every `addon` command) and
  `addon stop` and `stop --addons`. It holds one entry per declared id, sorted by id,
  with `state` (`running` or `stopped`), `trust` (`platform` for core profiles and
  for add-ons of the suite matrix, otherwise `addon`), the resolved internal address,
  the public URL of each user interface (`<HOST_KEY>_HOST`, https only; without the
  key the address the core gives the add-on's `integration.nginx` entry, else the
  add-on's own https `<NAME>_PUBLIC_URL` from its `.env`, such as Paperless'
  `PAPERLESS_PUBLIC_URL`; an entry whose interface has none of them is left out with a
  warning, and the render goes on) and a
  `content_hash` (sha256 over the RFC 8785 form of the entry). `azp` of an entry with an
  `audience` names its approved callers: the clients of the pairings with that audience
  that the realm sync counts and assigns (confirmed, a self-approved write pairing only
  while `approvals.four_eyes` is off, both sides installed; also with an external
  identity provider), sorted, at most 100, never from a manifest and absent without such a
  pairing. `pairing approve`, `pairing revoke` and the realm sync render the catalog again
  (ADR 0048 decision 11). Branding comes from
  the overlay file `platform/branding.yaml` (`name`, `suffix`, `contact`; logo
  `platform/brand-logo`, a PNG, JPEG or WebP image that each module serves under
  `/_kit/brand/logo`); without a `name` there the catalog carries the product name
  `papAIa` with the suffix `by Fidonis GmbH`, unless the overlay sets a suffix.
  `approvals.four_eyes` from `platform/approvals.yaml` (default
  `off`, always `on` in security profile `kritis`); `papaia-ctl settings` writes both
  and renders the catalog. `platform_notices` carries the test-mode notice. A
  stopped add-on stays listed with `state: stopped`; its hash changes, and the
  hashes of the other entries do not. An id declared twice, an address without its
  compose service or a user interface without its public host stops the render.
  `addon install`, `addon start`, `addon upgrade` and `addon rollback` therefore build
  the catalog of the installation they are about to save first and refuse such an
  add-on with exit 2, leaving `deployment.yaml` and the catalog unchanged. The
  installation has no catalog while the core serves no generation 7 or `OIDC_ISSUER`
  is not an https address.
- **Data class ceilings.** A provider declares the highest class of each operation
  without knowing what an installation holds (Paperless: `professional_secret` for
  every content operation). The operator may lower it for one entry or one of its
  operations in `security/class-ceilings.yaml` (`papaia.class-ceilings/1`,
  lib/class_ceiling.py): `papaia-ctl catalog ceiling request --entry=ID
  [--operation=NAME] --class=CLASS --justification=TEXT` records it as waiting, `approve`
  confirms it, `revoke` removes it, `list [--json]` shows them. While
  `approvals.four_eyes` is on (always in profile `kritis`) only another host account than
  the one that requested it can approve; while it is off (the default) the requester can
  too, audited as `selbstfreigabe`, and such a ceiling counts only while the setting
  stays off (ADR 0047). The render gives each operation the lower of its declared
  `data_class_max` and the confirmed ceilings naming it (an entry's ceiling also lowers
  its events), never a higher one, and adds one notice `class-ceiling.<id>` (level
  `info`) per entry it lowered; consumers read the effective class unchanged. What is
  lowered also carries `data_class_declared`, the class the provider declared. A reader
  with a papaia-kit before 0.4.0 refuses the whole catalog for that field, so the render
  leaves it out, with a warning, while such a reader is installed: the
  add-ons `papaia-data`, `papaia-assist` before 0.2.0, `papaia-studio`
  before 0.3.0 and `papaia-flow` before 0.2.0 (`NO_WIDGETS_PROFILES` and `OLD_READER_ADDONS` in
  `tools/lib/catalog.py`). The lowered class applies either way. A waiting ceiling, one
  for an entry or operation the catalog does not hold and one not below the declaration
  have no effect; a malformed file stops the render. At most 16 entries carry a ceiling.
  Every decision and every refused attempt is one audit row (writer
  `papaia-ctl/class-ceiling`, `class_ceiling.request|approve|revoke`, event
  `config_changed`, object `class_ceiling` `<entry>`, `data_class` the ceiling,
  `detail.statement_hash` the sha256 over entry, operation, class, justification and the
  requesting account). The justification stays in the file: the audit trail carries no
  text. The file follows the folder rules of `pairings.yaml` (also under `sudo`, ADR
  0034). Responsibility: lowering a class is the operator's statement about the content
  of the installation; a ceiling that is too low lets operations reach model routes and
  consumers meant for less sensitive data. The account that owns the configuration
  directory can edit the file by hand, as it can `pairings.yaml`; the approval (by a
  second person while four eyes is on) is an organizational control with evidence, not a
  technical barrier against that account.
- **`groups.json`** (`papaia.platform-groups/1`). `realm sync` reads the groups of
  the realm through the master administrator and writes `id`, `path`, `display_name`
  (group attributes `papaia.display_name.de` and `.en`, else the name) and `technical`
  (attribute `papaia.technical`). The file holds no members and no other personal
  data. Until the first sync the render writes an empty list.
- **Writes.** Both files are written atomically (temporary file, then rename), mode
  0644 in a 0755 directory, and only when their content changed (`generated_at`
  aside). Every write, the brand logo included, adds one `papaia.audit/1` row
  (`catalog.services_write`, `catalog.brand_logo_write`, `catalog.brand_logo_delete`,
  `platform_groups.write`) to the outbox, attributed to the host.
- **Chat.** LibreChat's tool servers and their audience mappers are derived from
  the catalog entries (Seam 3, "Entries from the catalog").
- **`knowledge:` and `exposes`.** A module that declares `exposes` names only its
  own operations in `knowledge.sources[].access[].key_tools`. `addon check` and
  `addon install` refuse another name (axis `knowledge`), and the knowledge map
  refuses one in a core profile's `knowledge.yaml`. The key `knowledge:` itself
  stays (generation 6).

### Workplace presets (`platform/presets.json`)

A preset is a ready-made assistant of the workplace: instructions, a selection of tools and a
model. Add-ons and the operator provide them; the core checks them and renders them into
`$PAPAIA_CONFIG_DIR/platform/presets.json`, which `papaia-work-bff` reads through the same
read-only mount as the platform catalog (`WORK_PRESETS_FILE`). The workplace decides who sees
a preset; a preset grants no right. The files an add-on ships for LibreChat under
`integration/ai/librechat/` are not converted.

**Declared by an add-on** (contract generation 31), one entry and one file per preset:

```yaml
# papaia-app.yaml
work:
  presets:
    - id: paperless.invoice-check
      title: {de: "Rechnungsprüfung", en: "Invoice check"}
      file: work/presets/invoice-check.yaml      # inside the add-on directory
```

```yaml
# work/presets/invoice-check.yaml
version: "1"                                     # any change means "new version"
description: {de: "Prüft Rechnungen.", en: "Checks invoices."}
instructions:
  de: |
    Prüfe die Rechnung gegen den Lieferschein.
  en: |
    Check the invoice against the delivery note.
tools: [paperless.documents]                     # optional: catalog entries of kind mcp
model: papaia-chat                               # optional: a model alias
roles: [work-user]                               # optional: who the preset is meant for
examples: {de: ["Prüfe die letzte Rechnung."]}   # optional
```

**Placed by the operator:** one file per preset in
`$PAPAIA_CONFIG_DIR/overlay/platform/presets/*.yaml`, with the same fields plus `id` and
`title`. Then run `papaia-ctl catalog render` (or `start`).

The workplace offers a new preset only once its administrator has enabled it. New content of an
enabled preset, from an operator file or an add-on update alike, applies there once the
administrator takes the new version; `roles` are taken at the first import only. Another module
links a preset as `work:preset:<key>`, the id with `-` for each `.`, because a link key takes
no dot (`work:preset:paperless-invoice-check`).

| Field | Rule |
|---|---|
| `id` | `^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$`, at most 120 characters, unique in the installation. The operator's ids start with `operator.`, those of add-ons never do |
| `version` | a string of 1 to 40 characters |
| `title`, `description`, `instructions` | `de`, `en` or both; at most 120, 500 and 20000 characters |
| `tools` | at most 20 ids of catalog entries of kind `mcp` |
| `model` | a model alias; whether the installation has it is not checked |
| `roles` | at most 20 realm role names |
| `examples` | `de`, `en`: at most 6 each, 200 characters each |
| all | at most 200 presets and 1 MiB in `presets.json`, 256 KiB per source file; unknown fields, YAML aliases and NUL characters are refused |

**The file** holds `{"schema_version": 1, "presets": [...]}`, sorted by `id`; each preset
carries the fields above and `source`: `{"type": "addon", "name": "<add-on>"}` or
`{"type": "operator"}` (schema `tools/schemas/presets.v1.schema.json`). It is written like the
catalog (atomically, one audit row `catalog.presets_write`), and only once an installation has
a preset; after the last one goes it holds an empty list.

**Checks.** `addon install` and `addon upgrade` refuse a version whose presets break a rule of
the table, use an id that is taken, or name a tool that neither the add-on itself, an installed
add-on nor a core profile declares; nothing is changed then, and `--force` does not pass it.
A tool of a core profile that is off is accepted with a note. The render, which `start`,
`upgrade` and `addon uninstall` run too, never fails over a preset: it leaves out one that does
not pass, or whose tool is not declared by an installed add-on or an active core profile, with
a warning, and renders it again once that is mended. `addon check` names what is left out of
an add-on, and `catalog render` exits with status 3 while a preset of the operator is left out.
A stopped add-on keeps its presets; its catalog entries say `state: stopped`. After `addon
remove` and `addon uninstall` they are gone.

**Distributed installations.** The workplace runs on the controller only, which renders the
file from the manifests of all add-ons, whichever node they are placed on.

---

## 8. Inversion of Control — Orchestrator `papaia-ctl`

The orchestrator lives in `papaia/tools/papaia-ctl` and is therefore part of
the public Core repo (community-usable). It reads the **deployment manifest**
(`$PAPAIA_CONFIG_DIR/deployment.yaml`) and invokes the appropriate
`docker compose` command for each add-on in the correct order.

**New add-on = clone the repo at a release tag + `papaia-ctl addon install <name> --path=../papaia-addons/<name>`.**
No Core changes required. For the add-ons of the platform the tag is the one the bill of
materials of your core names (`compat/suite-<version>.yaml`, `repos`, `papaia-addons`):
`git clone --branch v<version> https://github.com/Fidonis/papaia-addons.git`. The branch
`main` may already hold the next release. In the manager, set the ref of the platform catalog
to that tag for the same reason.

**Names of the suite.** Some add-on names carry what the suite gives a module: the audiences
reserved for it, its names in the register and, for a module of the compatibility matrix,
`trust: platform`. These are `qdrant`, `qdrant-connect`, `qdrant-ingest`, `paperless`,
`paperless-connect`, `espocrm` and the modules with a repository of their own, `papaia-flow`,
`papaia-assist`, `papaia-studio`, `papaia-data` and `papaia-knowledge-map`; and every other
name the platform's naming register gives as owner or declarer, the image repositories among
them (`paperless-mcp-rbac`). An add-on carries such a name on one of two grounds (`tools/lib/provenance.py`):

- **The files of a release.** A signed bill of materials of the core's suite, or of the suite
  before it, names the repository and commit, `compat/addon-files.yaml` lists the files of
  the add-on at that commit with their checksums, and the add-on directory holds exactly
  these. The directory may be a Git checkout, a snapshot of the manager or a plain copy.
- **Files the operator confirmed**, for a module with a repository of its own that no
  verified bill of materials lists: with suite 1.16.0 `papaia-data`, and an add-on named
  `papaia-knowledge-map` (the suite ships the knowledge map as a profile of the core; its
  bill of materials lists that image under `papaia`, and no repository of that name).
  `--accept-unlisted-images` of `addon install`, of `addon upgrade` and, naming the module,
  of `upgrade` shows what the name brings with the checksum of the files, and confirms exactly
  the files it showed: when they changed in between, it refuses and confirms nothing. The
  confirmation is kept in `security/addon-files-confirmed.json` with an audit row
  (`addon_files_confirmed`), holds for the last five confirmed versions, so that `addon
  rollback` works, and ends with the next changed file or with `addon uninstall`
  (`addon_files_forgotten`). It never gives `trust: platform`. A bill of materials that does
  not verify lists nothing and confirms nothing.

Not counted are `.env` files (but `.env.example`), the executable bit, `.DS_Store`,
`Thumbs.db` and `desktop.ini`, and the add-on's data: the directories the Compose file mounts
writable as it is shipped, and one the add-on's `.env` names instead only below `data/`, written
`./data/<name>` and reached without a symbolic link. A directory at or below `integration/` always
counts, and so does one that is mounted read-only. Studio's data files lie outside the add-on's
folder for that reason, by default in `addon-data/papaia-studio/file-sources` of
`PAPAIA_WORKSPACE_DIR`; an `.env` that still names `./file-sources` in
`PAPAIA_STUDIO_FILE_SOURCES_HOST_DIR` puts them inside, where they count.

On neither ground the add-on is **withheld**. `addon install`, `addon upgrade` and `addon
rollback` refuse such files. An add-on that is already installed keeps its containers and its
data, but the catalog render, "Mein Bereich" and the realm sync leave it out: it has no entry, no
audience and no trust, and the clients and service accounts the realm sync made for it are
switched off, with keys and assignments kept, until it is on one of the two grounds again. Two
things stay on by intent. The clients the add-on brings as `integration/keycloak/client-*.json`
and the sync does not manage (`paperless`, `espocrm`, `qdrant-ingest-ui`) sign persons in to the
add-on's own pages, which keep running; they open no other module. And its certificate for the
audit trail is still issued, so that its audit rows keep arriving and the certificate can be
revoked. `doctor` (`addon_files`) names the add-on with the files and what to do.

The records of processing and the requests of persons keep a withheld add-on. It is asked like
any other, but what it answers rests on files nobody has checked: an erasure therefore ends
`partial` and the person's account stays, until the add-on is on one of the two grounds and a new
request is filed. An information request is complete when the add-on answered, with a note; for an
add-on that declares no answer (`qdrant`, `qdrant-connect`, `qdrant-ingest`) it ends `partial`.

An add-on that carries its name but declares an audience of another module, or a service account
with a role its module may not declare, is left out of the realm sync the same way; the rest of
the realm is synchronized. The render of the catalog, and so `start`, still refuses the foreign
audience. An add-on left out for a role keeps its entry in the catalog and in "Mein Bereich", but
no other module may call it and its own accounts are off, so its calls fail. `doctor`
(`addon_files`) names the add-on. `addon install`, `addon upgrade` and the preflight of `upgrade`
refuse such a declaration; an upgrade from 1.15.0 has no such preflight, so run `papaia-ctl doctor
addon_files` after it.

`upgrade` stops before a target core would withhold
an installed add-on (from the upgrade after 1.16.0 on: the check is part of the installed
release). The names of the core, the manager and the core's profiles are never an add-on's.

A test installation may list add-ons in `PAPAIA_UNVERIFIED_SUITE_ADDONS` in the root `.env`
(comma separated): they carry their name without the check. Every install, upgrade and
rollback of them writes the audit event `unverified_suite_addon_installed`, every render of
the catalog that offers them `unverified_suite_addon_offered`, and under the security profile
`kritis` the add-ons the key names are withheld. On a pre-release core, a command given
`--test-trust-anchor` reads the core's own bill of materials with that key
([ADR 0030](adr/0030-accept-a-test-trust-anchor-for-pre-release-cores.md)); a later command
without it withholds the add-ons only that bill lists. Under `kritis` that key vouches for no
add-on: a candidate withholds the modules only its bill lists, and you can confirm their files,
without `trust: platform`. Your own add-on under a name of its
own needs none of this.

### Available verbs

| Command | What happens |
|---|---|
| `papaia-ctl setup` | Create config directory, seed `.env`, generate secrets, render configuration, write `deployment.yaml` |
| `papaia-ctl start [--addons] [--profiles=LIST]` | Copy Core `.env` from config bundle into checkout → render config → start Core. With `--addons`: also start active add-ons, and gate the start on their compatibility. |
| `papaia-ctl stop [--clean-up] [--addons]` | `docker compose stop` (stop containers, do not remove). With `--clean-up`: `docker compose down` (remove containers, keep volumes). With `--addons`: same for active add-ons. |
| `papaia-ctl upgrade [--version=X.Y.Z] [--dry-run]` | Move the installation to a release: check active add-ons against the target, take a restore point, check out the tag, re-execute from the new tree, run the pending migrations, re-render, start. Downgrades are refused. |
| `papaia-ctl backup [--retention-period-days=N] [--only=SEL[,SEL]]` | Hot backup of `$PAPAIA_CONFIG_DIR`, every Core volume, and every add-on volume and data bind mount into a timestamped restore point. `--only` (`module:`, `addon:` or `volume:` selectors, as for `restore`) archives just those units — never the config directory — and records the scope in the restore point; a selector that matches nothing exits 2 and writes no archive. A scoped restore point is restored with `restore-scoped`; a plain `restore` of it is refused. |
| `papaia-ctl backup-delete --restore-point=ID [...]` | Delete specific restore points — the snapshot directory and its `backup.yaml` entry. Repeatable / comma-separated; every id is validated before anything is removed; only catalogued directories inside the backup directory are touched; the stack is not stopped |
| `papaia-ctl restore [--restore-point=ID] [--list] [--only=SEL[,SEL]]` | Restore a catalogued restore point. Containers are removed and recreated around the restore, not merely stopped. `--only` (`module:`, `addon:` or `volume:` selectors) scopes both the teardown and the restart to the selected units, leaving everything else running; it reads the `version: 2` manifest and is refused with `--restart-clean`, a config-directory selection, or the `manager` profile. The next realm sync reports where the add-on names in the realm and in the records of the core differ, and deletes nothing (ADR 0049). |
| `papaia-ctl uninstall [--clean-up] [--addons]` | Core `down` → permanently delete `$PAPAIA_CONFIG_DIR`. With `--clean-up`: also delete volumes. With `--addons`: also stop active add-on containers. Warning + confirmation required. |
| `papaia-ctl npm-provision` | Provision the bundled Nginx Proxy Manager's proxy hosts from the rendered configuration |
| `papaia-ctl keycloak-role-sync` | Reconcile the bundled Keycloak's realm roles, composites and protocol mappers against the rendered realm template (additive; a realm role in `papaia-admin` is marked `papaia.admin-composite=added`, a `realm-management` right in it is listed in the attribute `papaia.admin-composite-client-roles` of `papaia-admin`, and a member taken out by hand stays out), and grant `papaia-admin` to every holder of the legacy `admin` role, then run the realm sync. Runs on every `start`; no-op with an external OIDC provider. As a command on one host, it then writes the core overrides of the active add-ons again and recreates the running core services whose add-on networks changed (Seam 1) |
| `papaia-ctl catalog render` | Write `platform/services.json` from the `exposes` declarations of the installed add-ons and the active core profiles (see "Platform catalog"). Every render does it as well. Exit 3 when the catalog cannot be rendered; the previous file stays |
| `papaia-ctl settings show\|set\|unset` | Contact point, brand and the four-eyes rule `approvals.four_eyes` in `overlay/platform/` (README, `settings`). Each change is audited (`four_eyes_changed` with old and new value for the rule) and renders the catalog. Exit 1 when profile `kritis` refuses switching four eyes off |
| `papaia-ctl privacy-pack [--out=DIR] [--check]` | Write the records of processing `docs/de/datenschutz/vvt/<module>.md` from the `storage` declarations of the core profiles; only the part between the `privacy-pack` markers is generated, text around it is kept. `--check` writes nothing and exits 1 when a generated part differs from the declarations, a module file is missing or stale, a generated table has an empty cell, or a claim of a technical lock in the package names no acceptance criterion (a test runs it in CI). An entry without a `storage` declaration is listed as such and warned about |
| `papaia-ctl privacy-pack --installation --out=FILE --backup-retention=DAYS [--format=html\|pdf\|md] [--offsite=PLACE --offsite-retention=DAYS]` | Write the data protection package of this installation as one document (default HTML): the processors it actually sends data to (the hosted model route, the mail server behind the relay, the host service provider), the places that keep copies with their deadlines (backup target, copy off site), and the records of every active core profile and installed add-on. One `papaia.audit/1` row (`privacy_pack.installation_write`) |
| `papaia-ctl person find --name=NAME\|--email=MAIL` | The `sub`, status and days of a person by user name or mail address, also of a deleted account: the input is hashed on the host (HMAC of `erasure-hmac`) and looked up in the name index and tombstones of `papaia-lifecycle`. One audit row with the count ([person-requests.md](person-requests.md#find-a-person)) |
| `papaia-ctl person export --sub=SUB --requested-by=SUB --confirmed-by=SUB` | Files a request for the data of a person whose account is gone in `papaia-audit` and prints its id; nothing runs until the second person confirms it in the manager. Exit 2 when refused ([person-requests.md](person-requests.md)) |
| `papaia-ctl person erase --sub=SUB --now --requested-by=SUB --confirmed-by=SUB [--transfer-to=SUB]` | Files a request for the erasure; as `export` |
| `papaia-ctl person status\|run\|handover REQUEST`, `papaia-ctl person sweep` | The state of a request; the run of a confirmed request (`person-export` of every module into one archive in `state/person-export/` encrypted to the passphrase of the confirmation, or `transfer-ownership` then `person-erase` with the check of the erasure journal), with one audit row per module call and the request id as correlation id, exit 1 partial, 2 refused; the deletion of an archive after its hand-over or after 14 days |
| `papaia-ctl realm sync [--check]` | Reconcile the clients, roles, exchange scopes and service accounts the installed modules declare and `security/pairings.yaml` confirms, write the name list of the Paperless gate (see "Realm sync of declared clients") and the group list `platform/groups.json`. `--check` changes nothing and exits 1 on any deviation. Exit 2 when a declaration is refused; nothing is changed then |
| `papaia-ctl realm keys apply <module>` | Register the public keys the module wrote to the files of its `client_keys` (see "Realm sync of declared clients", row "Client keys") without a full sync; every declaration is checked as for `realm sync`. Exit 2 when the module declares no `client_keys` or a declaration is refused (nothing changed), 1 when a client does not exist yet, a key file of the module is not used (the keys registered for its client are removed, the other files are applied) or a preferences reader is still set up that is no longer allowed |
| `papaia-ctl pairing list [--json]` | Read-only. The pairings of the signed bill of materials with read or write, their state in `security/pairings.yaml` (with the recorded effects where they differ from the list's), their roles and the sha256 of the list, and the recorded pairings outside the bill of materials (see "Pairing approval"). Exit 2 when the bill of materials does not verify |
| `papaia-ctl pairing confirm --approve-pairings=SHA256` | The confirmation step of `setup`: confirms the read pairings of the list with this digest and records its write pairings as waiting for approval; while `approvals.four_eyes` is `off` it approves them as the confirming account (ADR 0042, ADR 0047) and prints the `pairing approve` command of each one that waits. Exit 2 for another list; nothing is changed then |
| `papaia-ctl pairing approve --client=NAME --audience=NAME [--effects=rwdx] [--roles=ROLE,...]` | Confirm a pairing; a write pairing (`w` or `d`) is confirmed only by a second host account, the first one records it as waiting. `--roles` names the realm roles of the person that reach the audience in an exchanged token ([ADR 0040](adr/0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md)). The second account runs it with `sudo` in the owner's configuration directory (see "Pairing approval"). Fewer effects than recorded narrow the pairing. Exit 2 when refused (same person, effects the pairing does not hold, other roles, a forbidden role, a name the register does not allow, a file or folder root must not trust) |
| `papaia-ctl pairing revoke --client=NAME --audience=NAME` | Remove a pairing; the next realm sync removes its scope |
| `papaia-ctl service-grant list [--json]` | Read-only. The service grants in `security/service-grants.yaml` with their state (see "Service grants") |
| `papaia-ctl service-grant approve --account=NAME --audience=NAME [--effects=rwdx] [--accept-grant=SHA256]` | Let a service account reach an audience another module serves for services. Shows the grant with its hash; without a terminal or the hash it stops with exit 4. A grant with `w` or `d` is confirmed by a second host account (or by the one that asked while `approvals.four_eyes` is off) |
| `papaia-ctl service-grant revoke --account=NAME --audience=NAME` | Revoke a grant (its row stays as `revoked`); the next realm sync removes the scope and the entry on the allow list |
| `papaia-ctl service-account list [--json]` | Read-only. The declared service accounts with module, owner, deputy, user id, audiences, roles, effects, last key rotation (due after 90 days) and last use (see "Declared service accounts") |
| `papaia-ctl service-account rotate <id> [--grace=SECONDS]` | Replace an account's key pair; the old key is refused at the latest 60 s after the rotation began (checked against Keycloak, exit 1 otherwise). `--grace` (0 to 60, default 30) keeps the old key registered that long. Exit 2 for an account that is not declared |
| `papaia-ctl status [--json] [--profiles=LIST] [--addons]` | Read-only. Match the services the Compose files declare for the active profiles against the containers Docker reports, per `de.fidonis.module` and per profile. A declared service without a container is `missing` ("not deployed"); an unreachable Docker daemon is reported as such, not as an outage. |
| `papaia-ctl doctor [--json] [--skip=CHECK[,CHECK]]` | Read-only preflight and diagnostics: Docker/Compose version, disk space, what Docker's data takes (`docker_usage`, a report that never `warn`s or `fail`s), memory, CPU load, GPU (for a LocalAI GPU variant), the native LocalAI of a Mac (`localai_native`), published ports, DNS, clock synchronization, certificate expiry, the mail relay and its mail server (`smtp`, only while the `smtp` profile is on), add-on compatibility and container health, each `pass`, `warn`, `fail` or `skip`. Exit 2 if any check fails. Works before `setup`. |
| `papaia-ctl addon install <name> --path=` | Seed config bundle → register in `deployment.yaml` → generate override → render Core → print Keycloak checklist. **Starts nothing.** |
| `papaia-ctl addon components [<name>] [--json]` | Read-only. List the software each registered add-on bundles (the manifest's `components`: name, version, role, image variable), with the tag the add-on's `.env` pins instead of the catalog's marked as overridden. |
| `papaia-ctl addon check [--target-core=PATH]` | Evaluate all active add-ons against the current — or a candidate — Core and print OK / INCOMPATIBLE / UNKNOWN. Exit 2 if any are incompatible. |
| `papaia-ctl addon start <name>` | Copy `.env` from config bundle into checkout → render Core → `docker compose up -d` → on one host with the core running: recreate the running core services the add-on attaches and those of confirmed pairings with its audiences (after the image check) → `npm-provision` → `keycloak-role-sync` (each failure a warning) |
| `papaia-ctl addon upgrade <name> --path=DIR [--dry-run [--json]]` | Move the add-on to the version in `DIR`: preconditions → compatibility gate → plan (`--dry-run` stops here) → values for new `CHANGE_ME` keys → add-on scoped restore point → seed the new keys, repoint `path`/`version`, keep the old ones as `previous` → render → if it was running: `docker compose up -d --remove-orphans`, then the core services, `npm-provision` and `keycloak-role-sync` as after `addon start` (each failure a warning). Nothing changes before the restore point; a failed start is not rolled back. Realm roles the new version no longer declares are listed before the restore point and deleted after the connect step, only once confirmed or with `--delete-roles` (ADR 0049). |
| `papaia-ctl addon rollback <name> [--restore-data [--identity=FILE\|-]]` | Repoint to `previous` (the gate runs against the current core), forget it, recreate the add-on and connect it to the core as after `addon start`. With `--restore-data`: also restore the restore point the upgrade took (`restore-scoped`), opened with the key from `--identity`, which is checked first. Realm roles the previous version does not declare are handled as with `addon upgrade`. |
| `papaia-ctl addon list [--json]` | Read-only. Every registered add-on with path, version, components, compatibility verdict and `previous`. |
| `papaia-ctl addon stop <name>` | `docker compose stop` (stop containers, do not remove) |
| `papaia-ctl addon stop <name> --clean-up` | `docker compose down` (remove containers, keep volumes) |
| `papaia-ctl addon remove <name>` | Remove override → re-render Core → `active: false` in manifest. **Containers untouched, config bundle kept.** |
| `papaia-ctl addon uninstall <name>` | `docker compose down` → revoke the model key (it leaves the bundle `.env`) → remove override + deployment entry. **Config bundle and volumes kept**, so a later `install` uses both again. The module name stays held (`security/names-tombstones.json`); the clients and service accounts of the add-on leave the realm, imported export clients included (`security/addon-clients.json` lists what is still to go); the realm roles of the module are listed before anything is removed and deleted after the realm sync, once confirmed or with `--delete-roles` (ADR 0049). |
| `papaia-ctl addon forget <name>` | Check that the realm holds no role or client of the uninstalled module → for a module with service accounts, `remove-service` of papaia-connect (dry run, confirmed removal, second dry run that finds nothing; the name stays held while that cannot be done) → delete config bundle, audience allow-lists and service account keys → release the name (the record stays, marked as lifted). Asks first, `-y` without a terminal. |
| `papaia-ctl addon uninstall <name> --purge-data` (formerly `--clean-up`) | Run the action marked `on_uninstall: true` (if any, also after `remove`, with the add-on's overrides; a failure, or a distributed installation, stops here unless `--force`) → like `uninstall` + delete its volumes, also those a restore created without Compose's labels + delete config bundle; a volume that stays is named and stops the command (exit 3, the add-on stays installed) |

The Compose calls above run with `-p <project>`, the add-on's `docker-compose.yml` and the
core `.env`. `addon install` records the project in the add-on's entry of `deployment.yaml`
(`project`): the add-on's name, or in an environment of its own (`setup --env=dev`) the name behind
the core's project (`papaia-dev-<name>`). It never changes afterwards, because the volumes carry it:
an entry of an earlier core keeps the bare name in a named environment too, and an add-on uninstalled
with its data kept gets the project it had (`addons/<name>/compose-project`). An entry without the
field keeps the name of its directory, under which its containers and volumes exist (a re-install
records it). The directory name is not used for a new add-on, because the suite modules all ship
`deploy/papaia-addon`. An add-on whose project another registered add-on or the core already has is
refused at install.

Another installation on the host may have recorded the same project. When containers of it, running or
stopped, were started from the configuration of another installation, `addon start`, `stop`,
`upgrade`, `rollback`, `uninstall` and a first `install`, `restore` and `rollback` are refused before
they change anything, and `start` and `stop` of the stack leave that add-on out
(`tools/lib/addon_owner.py`). A configuration directory whose `.env` names the same
`COMPOSE_PROJECT_NAME` is the same installation: a copy, or the directory this one was moved from. A
volume does not say whose it is: when two installations record one project and the other one has only
volumes left, nothing is refused. Two cases are refused for a volume alone:

- a first `install` when the project has volumes already and the configuration has no settings of the
  add-on, so also after `addon uninstall` and `addon forget` while the volumes exist;
- a restore (`restore`, `rollback`, `addon rollback --restore-data`) of a point that holds the add-on
  under another project than the one recorded now, when a volume it would write is there. If the
  volumes belong to this installation, set `project` in the entry of the add-on back to that project
  first.

A distributed installation makes none of these checks.

When the compose file is missing (a deleted or half-written add-on directory), Compose cannot build
the project, and with the core `.env` in play it would act on the core project instead of the add-on.
`stop` and `down` (so `addon stop`, `addon uninstall` and the add-on part of `stop --addons` and
`restore`) therefore run as `docker compose -p <project> stop|down` alone, without `-f`, `--env-file` or the
caller's `COMPOSE_*` variables, and address the containers, networks and (with `-v`) volumes labelled with
that project. `addon start` and every other verb that needs the file are refused with an error.

### Upgrading an add-on

An upgrade does not write into the directory the add-on is registered at. The new version is a
directory of its own (`--path`; for an add-on without a recorded `project`, installed by an earlier
core, the same directory name as before, because its project is that name), and `addon upgrade` repoints `path` and `version` in `deployment.yaml` and keeps the
entry it replaced as `previous` (`path`, `version`, and the id of the restore point taken for the
upgrade). `addon rollback` repoints back and clears `previous`, so one step back is possible and the
files it needs are still on disk. The decision and its trade-offs are in
[ADR 0008](adr/0008-upgrade-add-ons-by-repointing-to-immutable-snapshots.md).

What an upgrade does is decided by a pure function of the two manifests, the two `.env.example`
files and the configuration bundle (`tools/lib/addon_upgrade.py`), so `--dry-run --json` shows what
the real run will do ([`tools/schemas/addon-upgrade.schema.json`](../tools/schemas/addon-upgrade.schema.json)):

- **Keys.** A key the bundle lacks is new and is classified by its value in the candidate's
  `.env.example`: `GENERATE_*` becomes a fresh secret, `CHANGE_ME` is a value to supply (a
  default from `env_prompts` or from the core counts as supplied, everything else is in
  `needs_input` and blocks the upgrade until a prompt or `--answers-file` answers it),
  `REPLACE_WITH_*` or a key under `env_replace_secrets` is a Keycloak client secret to copy in
  after the client is imported, and anything else is copied as shipped. Values already in the
  bundle are never changed; keys that disappeared stay.
- **Images named in the bundle.** The exception to the rule above (`tools/lib/addon_image_pins.py`,
  plan: `image_pins`): an image value that still is what an installed version shipped follows the
  new version, or is removed when the new `.env.example` does not set it. A value the operator set
  stays, with a warning. For an add-on outside the catalogue: name an image only as the default of
  the compose file (`image: ${WIKI_IMAGE:-ghcr.io/example/wiki:1.2@sha256:…}`) and as a comment in
  `.env.example`.
- **Components and manifest.** The `components` delta by id, and the changes in `version`,
  `requires.addon_api`, `networks.attach`, new `env_replace_secrets` and new Keycloak clients and
  mappers.
- **Compatibility.** The verdict of the gate against the current core; a refused plan is printed
  with `"blocked": true` and exits 2.

The restore point is `backup --only=addon:NAME`: the add-on's volumes and writable data
directories, never the configuration directory. Rolling back with `--restore-data` replaces them
through `restore-scoped`.

An add-on that keeps writable data in its own directory instead of a named volume does not carry
that data to the new directory. `tools/lib/addon_data.py` finds such folders from the compose file
and the `.env` the version runs with, and `addon upgrade` and `addon install --path` refuse while
there is one (plan: `data`, not forcible). For an add-on outside the catalogue: put data in a named
volume, or name the folder with a variable (`${DATA_DIRECTORY:-./data}:/data`) so that it can be
moved.

### Config bundle seeding at `addon install`

`addon install` reads the add-on's `.env.example` and **non-destructively inserts missing
keys** into `$PAPAIA_CONFIG_DIR/addons/<name>/.env` (sticky reuse — existing values are
preserved). Secret keys (pattern `SECRET|PASSWORD|KEY|TOKEN`) with a placeholder
automatically receive a random value (`secrets.token_urlsafe`), so that the Keycloak
client secret and the app share the same value (one source).

`addon start` copies the config bundle (`.env`) into the add-on checkout so that
`docker compose` can read variables via `env_file: ./.env`. The checkout stays
git-pristine; the source of truth lives in the config directory. Before that copy exists
(the image check of `addon install` on a fresh checkout), the image listing stands in an
empty `.env` while it runs and removes it again, also on an error or a signal; an
existing `.env` is never touched. The short form `env_file: ./.env` therefore works from
a fresh checkout; the long form with `required: false` needs a newer Docker Compose than
the core's minimum.

### Keys the core owns

The core owns six keys that add-ons read and must not set themselves; `setup` writes the
first five into the root `.env` (`tools/lib/addon_core_env.py`, the one list):

| Key | Value |
|---|---|
| `PAPAIA_PROJECT` | the core's Compose project (`papaia`, `papaia-<env>`); scopes the add-on networks |
| `PAPAIA_CONFIG_DIR` | the configuration directory the add-ons mount from |
| `PAPAIA_PKI_DIR` | the platform PKI, always `<PAPAIA_CONFIG_DIR>/pki` ([pki.md](pki.md)) |
| `PAPAIA_SECURITY_PROFILE` | `standard` or `kritis` ([configuration.md](configuration.md#security-profile-and-realm-hardening-variables)); empty means `standard` |
| `PAPAIA_MODE` | `suite`: every add-on of the core's installation runs in the suite (with it, a module of the platform kit refuses to start without what the suite gives it, such as the halt folder); a value the operator sets in the root `.env` replaces it |
| `PAPAIA_MODEL_GATEWAY_URL` | where model calls go, `http://model-gateway:4000` unless the root `.env` names another address ([the name of the gateway](model-gateway.md#the-name-of-the-gateway)). A core before 32 does not pass it: an add-on that installs there too writes `${PAPAIA_MODEL_GATEWAY_URL:-http://litellm:4000}` |

A module's `.env.example` may name them for its own operation without the core. In the
core's installation they always come from the root `.env`:

- `addon install` and `addon upgrade` do not seed them into the bundle `.env` and ask for
  none of them;
- every `docker compose` of an add-on (`addon start`, `stop`, the image check, a node of a
  distributed installation) passes a third env file after the root `.env` and the bundle
  `.env`, with these six keys alone and the core's values. A key the root `.env` lacks is
  passed empty (`PAPAIA_MODE` as `suite`, `PAPAIA_MODEL_GATEWAY_URL` as the neutral
  address), so an add-on's `.env` can neither shadow nor
  blank any of them; where the
  core resolves an add-on's compose file itself (the bind directories of a backup, the
  subnet pool, the data directories on a node) it takes them the same way;
- the copy of the bundle `.env` in the add-on checkout carries the core's value for each of
  them it names, for a service that reads it with `env_file: ./.env`.

A bundle `.env` an earlier core seeded keeps its lines for these keys (also a
`PAPAIA_CONFIG_DIR=CHANGE_ME` never answered); they win nowhere and nothing asks for them.
Before, papaia-assist's `PAPAIA_PKI_DIR=` blanked the PKI directory, so Compose bound
`./pki` next to the bundle and the assistant ran without the certificates the core issued.

---

## 9. Workspace Topology

### Directory structure

```
[workspace-root]/
│
├── papaia-addons/                       # Tier 2 and Tier 3 add-ons
│   ├── paperless/
│   │   ├── papaia-app.yaml
│   │   ├── docker-compose.yml
│   │   ├── .env.example
│   │   └── integration/
│   │       ├── keycloak/
│   │       ├── librechat/
│   │       └── nginx/
│   │
│   └── <name>/
│       ├── papaia-app.yaml
│       ├── docker-compose.yml
│       ├── .env.example
│       └── integration/
│           ├── keycloak/
│           └── librechat/
│
├── papaia/                              # Tier 1 — Core repo (Fidonis/papaia, public-bound)
│   ├── docs/                            # Architecture docs, ADRs, add-on spec
│   ├── VERSION                          # Platform SemVer
│   ├── ADDON_API                        # Contract-generation window (current / min)
│   ├── src/                             # Core implementation
│   │   ├── docker-compose.yml           # Lean Core (mounts exclusively from $PAPAIA_CONFIG_DIR)
│   │   ├── .env.example                 # Core env template
│   │   ├── ai/                          # LibreChat, LiteLLM, LocalAI, MCP bridge, reranker
│   │   ├── infra/                       # Keycloak realm template, NPM, oauth2-proxy, mail relay
│   │   ├── manager/                     # papaia-manager (optional Core service)
│   │   └── services/                    # SearXNG, Firecrawl base config
│   └── tools/                           # Orchestrator
│       ├── papaia-ctl                   # setup · start · stop · upgrade · backup · restore · addon …
│       ├── deployment.template.yaml     # Template for deployment.yaml in config directory
│       ├── migrations/                  # Release migrations run by `upgrade`
│       └── lib/
│           ├── render_core.py           # 3-layer merge → config directory
│           ├── gen_override.py          # Generate Seam-1 override → config directory
│           ├── compat.py                # ADDON_API / papaia_compat evaluation
│           ├── backup.py · upgrade.py   # Restore points, release migration runs
│           └── …                        # secrets · resolve · addons · deployment · …
│
└── papaia-config/                       # Config directory (per customer/env, NOT a repo, gitignored)
    ├── deployment.yaml                  # SSOT: active add-ons + versions + Core profiles
    ├── .env                             # Secrets + env vars (gitignored, seeded at setup)
    ├── addons/                          # Add-on config bundles (canonical source, backed up)
    │   └── <name>/
    │       └── .env                    # Add-on secrets (seeded at install, sticky)
    ├── ai/librechat/librechat.yaml      # GENERATED (base + add-ons + overlay)
    ├── ai/litellm/config.yaml           # GENERATED
    ├── infra/keycloak/realm-import/     # GENERATED (secrets baked in, always render-owned)
    ├── manager/                         # papaia-manager state: catalogs · installed · tiles · jobs
    ├── certs/                           # GENERATED certificates only (local CA, Keycloak, edge CA, trust bundle); mounted into services
    ├── keys/                            # GENERATED keys of the local CA and of Keycloak (0700); only keycloak.key is mounted, into Keycloak
    ├── migrations/applied.json          # Which release migrations have run
    ├── overrides/                       # GENERATED docker-compose.<name>.override.yml (marker line first)
    ├── changes/                         # answers.json (upgrade answers), drift-baseline.json
    ├── overlay-archive/                 # Files `overlay archive` put aside, per time (0700)
    └── overlay/                         # Customer overlay (hand-authored, survives re-render)
        └── ai/librechat/librechat.yaml
```

### Repo mapping

| Workspace path | GitHub repo | Visibility |
|---|---|---|
| `papaia/` | `Fidonis/papaia` | public-bound |
| `papaia/tools/` | Part of `Fidonis/papaia` | public-bound |
| `papaia-addons/<name>/` | `Fidonis/papaia-addons` | public-bound |
| `papaia-config/` | — (no repo) | gitignored, per customer/env |

Add-ons are registered explicitly by path — there is no auto-discovery — so the
directory name above is a convention, not a requirement. What matters is the
`path:` recorded in `deployment.yaml`.

### Distributed installations

> The distributed mode has been validated by hand on a two-node split with a firewall
> between the nodes; the [two-node validation](distributed-validation.md) describes the run that is recorded
> on its tracking issue. Mind the [limits](distributed.md#limits) that hold by design.

By default an installation is one host. A distributed installation spreads the core services
over several machines (nodes), described by the `topology` block of `deployment.yaml` (§12,
ADR 0009). One node is the **controller**: it runs `papaia-ctl`, holds the configuration
tree, the CA keys and the SSH keys, and runs papaia-manager and the RAG system. Every other
node holds only its **bundle**, which every render writes to
`$PAPAIA_CONFIG_DIR/nodes/<name>/bundle/`: the env files, rendered configuration and
certificates of the services placed there.

```
controller (internal)                         edge node
papaia-config/                                /srv/papaia-node/
├── link-ca/ca.key, ca.crt     (never leaves) ├── checkout -> releases/<version>
├── nodes/edge/ssh/id_ed25519  (never leaves) ├── releases/<version>/   (git archive)
├── nodes/edge/link/node.key   ── bundle ──>  ├── config/               (the bundle)
└── nodes/edge/bundle/         ── bundle ──>  │   └── link/haproxy.cfg, node.pem, ca.crt
                                              ├── audit.log
                                              └── .ssh/authorized_keys (forced command)
```

**Control channel** (ADR 0010). The controller reaches a node over SSH as the unprivileged
user `papaia`. The node's `authorized_keys` entry forces `papaia-ctl node-shell`, which
accepts only an allowlist of verbs and checks every name against the node's bundle:
`ping`, `version`, `status`, `doctor`, `compose-up|down|stop|restart|ps|pull|logs`,
`bundle-put`, `checkout-put`, `image-load`, `hook`, `startgate-state` (the state of the core
start gate after a restore, [`lifecycle.md`](lifecycle.md)), `startgate` (opening the gate
without jobs that cannot run,
[`lifecycle.md`](lifecycle.md#jobs-that-cannot-run-in-this-installation)),
`audit-outbox-read` and `audit-outbox-drop` (the audit rows of a node,
[`audit.md`](audit.md#rows-of-other-nodes)) and `retained-volumes` (the volumes of a
switched-off model gateway, for `backup`). Bundles and releases travel as archives
over the same channel, and the node needs neither Git nor access to GitHub. The controller
runs its own node through the same shim (the `local` executor).

**Link gateway** (ADR 0010). Each node runs one HAProxy container (`src/infra/link-gateway/`,
profile `link-gateway`, never loaded on a single host). For a service that runs on another
node, it carries the service's name as a network alias and listens on its usual port, so
`litellm:4000`, `keycloak:8443` and `librechat:3080` keep working everywhere. It wraps the
connection in mutual TLS with a certificate of the link CA (separate from the Keycloak CA)
and hands it to the target node's link port. That port routes by SNI and lets each client
node reach only the services the edge table in `tools/lib/link.py` allows. The inner
protocol is passed through untouched, and a peer that is down means a refused connection.
`papaia-ctl topology firewall` lists the connections between nodes that this opens.

**Operations** (`tools/lib/cluster.py`). A distributed installation is set up once, as a new
installation (`setup --topology=distributed`); `setup` never changes the shape of an existing
one. `start` renders the bundles, hands each node its release and bundle, and starts the link
gateways first and then the services in groups: Keycloak and the mail relay, LiteLLM, the
application services, and the Nginx Proxy Manager last. `stop` runs backwards. The
provisioning steps (`npm-provision`, `keycloak-role-sync`) run on the node of their service.
`status` merges every node's report and adds `node` per module and container, plus `nodes`.
`doctor` checks the controller's own node and adds `nodes` (version skew, clock deviation,
each node's own checks), `links` (a TLS handshake per link, certificate expiry) and
`file_modes` (the config dir keeps the mode 600 of the link keys). The JSON
schemas grow additively and `schema_version` stays 1.

**Data** (`tools/lib/cluster_data.py`). A restore point of a distributed installation lives on
the controller, in the one catalogue. It holds the controller's configuration directory and
every node's volumes, remote state and add-on data, streamed through the node's executor; each
artifact records its `node`, and `node:NAME` selects one node for `backup --only` and
`restore --only`. An **upgrade** moves every node at once: all nodes answer, a restore point is
taken, a lock (`upgrade.lock`, plus any node on another release) blocks everything but the
upgrade and the way back, every node gets the release, and each migration runs on the node of
the service it names (`# papaia-migration: runs-with=<service>`), recorded with its node in the
ledger. An **add-on** runs on one node: `addon install --node`, and the compatibility gate
refuses an add-on that attaches to core services on two nodes. The operator guide is
[distributed.md](distributed.md).

---

## 10. Naming Conventions

### Add-ons

| Context | Name schema | Example |
|---|---|---|
| Canonical add-on name (`addon_repo:`) | `papaia-addon-<name>` | `papaia-addon-paperless` |
| Workspace directory | `papaia-addons/<name>/` | `papaia-addons/paperless/` |
| Manifest field `name:` | `<name>` (short name) | `paperless` |
| `deployment.yaml` → `path:` | path as passed to `addon install` | `../papaia-addons/paperless` |
| Docker network | `${PAPAIA_PROJECT:-papaia}-<name>-net` | `papaia-paperless-net` (default env) |
| Config bundle | `$PAPAIA_CONFIG_DIR/addons/<name>/` | `.../addons/paperless/.env` |

### Config directory

The config directory is named **`papaia-config`** and defaults to a sibling of the
checkout. It is selected **per invocation with a flag**, not through the
environment:

```bash
tools/papaia-ctl setup --config-dir=/srv/fidonis/papaia-prod/config   # absolute path
tools/papaia-ctl start --config-dir=/srv/fidonis/papaia-prod/config
```

`papaia-ctl` is flag-driven: exporting `PAPAIA_CONFIG_DIR` in a shell has no effect
on the CLI. The variable exists inside the generated `.env` files, where Compose
reads it to resolve the bind-mount sources. It must be an **absolute path** —
Compose resolves relative paths in `include:`d files against each file's own
directory.

### Internal structure

| Area | Path | Contents |
|---|---|---|
| Core implementation | `papaia/src/` | Compose, base templates, realm template |
| Orchestrator | `papaia/tools/` | `papaia-ctl`, render libraries, migrations |
| Add-on | `papaia-addons/<name>/` | Manifest, Compose, integration fragments |
| Config directory | `papaia-config/` | Generated configs, secrets, overlay, add-on bundles |

---

## 11. Cross-cutting Principles

### ① Data sovereignty (core promise)

This is the principle [Fidonis](https://www.fidonis.de) exists to deliver, and the one
the other three serve. It is claimed here in four enforceable parts rather than as a
posture:

- **State on customer infrastructure**: all data in named volumes on the customer host;
  also in Fidonis-managed operation it is single-tenant — Fidonis holds no customer data.
- **Local-first inference**: LocalAI as the default backend via LiteLLM; external
  LLM APIs are **opt-in** and centrally disableable at exactly one point (LiteLLM)
  → "nothing leaves the building" is enforceable and auditable (one egress point).
  Everything else that leaves goes through the single exit `papaia-egress` (always on,
  [docs/egress.md](egress.md)): one allow list per add-on, protected hosts that override
  every list, one audit line per connection.
  On an Apple Silicon Mac, LocalAI can run as a host process on the Apple GPU instead of a
  container ([ADR 0012](adr/0012-serve-local-inference-on-apple-silicon-through-a-native-localai.md));
  it is still reached only through LiteLLM.
  Every model route carries the highest data class it may receive (default `internal`,
  a hosted test model never above it); the catalog publishes it, modules refuse content
  above it, and LiteLLM refuses a module request above it before any backend call
  ([ADR 0031](adr/0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)).
  The optional voice engines (profile `voice`) process audio locally and sit behind
  the same point; their one outbound exception is the first-start model download
  from huggingface.co (telemetry disabled), documented in the README.
- **Authorization at the data edge, not only in the UI**: MCP servers validate the
  Keycloak bearer token + audience and scope **every** request:
  - `mcp-qdrant-rbac` → Qdrant JWT per collection ACL (role-scoped retrieval)
  - `mcp-paperless` → `X-Papaia-Remote-User` → native Paperless RBAC
- **Network isolation**: each add-on on its own bridge network; only the MCP seam
  is exposed to the AI-Runtime; the reverse proxy strips trust headers from external
  traffic (defense-in-depth).

### ② Mixed hosting (same runtime artifact)

| Operating model | Who acts | Path |
|---|---|---|
| **Self-hosted** | Customer, or a guided installation | `papaia/README.md` + `papaia-ctl` |
| **Fidonis-managed** | Fidonis operates the installation single-tenant per customer | The same `papaia-ctl` commands, run by Fidonis rather than by the customer |

Both models produce the same runtime artifact from the same repos, driven by the same
published commands. The difference is who operates the installation, not what is
installed — and that is the point: a customer who starts on the managed model can take
over their own installation later, or hand it to someone else, without a migration and
without Fidonis's cooperation. Sovereignty that depends on the vendor's goodwill is not
sovereignty, so the architecture is built so that it does not.

### ③ Fleet scaling & maintainability

- **Two-axis compatibility contract**: the Core publishes a contract generation
  (`ADDON_API` window) alongside the SemVer platform version (`VERSION` file);
  add-ons declare `requires.addon_api` (authoritative) and
  `papaia_compat: ">=x.y.z"` (fallback). The orchestrator rejects incompatible
  combinations at `install`/`start` and answers with
  `papaia-ctl addon check --target-core=PATH` the update question **before** the
  switch (see [ADR 0002](adr/0002-addon-core-compatibility-gating.md)).
  This makes fleet updates safe.

  > **SemVer quick reference:** `MAJOR.MINOR.PATCH` — MAJOR breaks backwards
  > compatibility (add-ons must be explicitly updated), MINOR adds functionality
  > in a backwards-compatible way, PATCH fixes bugs without API changes.
  > `papaia_compat: ">=0.8.0"` means: this add-on runs on any Core version from
  > 0.8.0 upwards, as long as MAJOR stays at 0.

- **Image-based distribution**: first-party add-ons as pinned images published by
  [Fidonis](https://www.fidonis.de) under `ghcr.io/fidonis/...`, not as source.
  Upgrade = `papaia-ctl addon upgrade` against the new version's directory; rollback =
  `papaia-ctl addon rollback`, one step back to the previous directory (see
  [ADR 0008](adr/0008-upgrade-add-ons-by-repointing-to-immutable-snapshots.md)).
- **Per-customer deployment manifest**: `deployment.yaml` in the config directory
  is the **single source of truth** per installation (Core profiles + active
  add-ons + versions + hosting type). Drives the orchestrator and update runs.
- **Idempotency throughout**: `setup`, `start` and `addon install` are re-runnable
  without side effects; rendering produces byte-identical output for unchanged
  inputs → unattended fleet updates possible. `papaia-ctl upgrade` exits 0 when the
  installation already runs the target release, so it is safe to schedule.
- **Lean Core = less maintenance**: decoupled lifecycles — Core upgrades
  independently of add-ons, add-ons independently of the Core (within the
  compat range).

### ④ No repo changes at the customer (config directory externalisation)

This is the **load-bearing pattern** for the customer upgrade path:

- **Repos = read-only at deploy time**: Core repo, add-on repos, tooling —
  no mutation through install / deploy / update runs. `git pull` always stays
  conflict-free.
- **`$PAPAIA_CONFIG_DIR` = everything materialised**: rendered effective configs,
  generated overrides, generated `papaia-realm.json` (secrets baked in),
  deployment manifest, `.env`, customer overlay, add-on config bundles.
- **Core Compose mounts exclusively from `$PAPAIA_CONFIG_DIR/...`**.
- **No generated artifact lives in the repo tree** (`.gitignore` discipline).

---

## 12. Deployment Manifest (`deployment.yaml`)

The manifest in the config directory is the **only** declarative source for the
state of an installation.

### Schema

```yaml
customer: <name>                    # Unique identifier for the installation
platform_version: 1.0.0            # Active Core version
hosting: self-hosted | managed      # Operating model

core:
  profiles:                         # Active Docker Compose profiles
    - keycloak
    - oauth2-proxy
    - nginx
    - librechat
    - litellm
    - manager
  inference: local-first | external # LLM inference mode
  addon_api: 1                      # ADDON_API window served by this installation

addons:
  - name: paperless                 # Short name (= manifest field name:)
    path: ../papaia-addons/paperless   # Path as passed to `addon install --path=`
    version: 1.0.0                  # Pinned version
    active: true                    # false = installed but not integrated
    previous:                       # written by `addon upgrade`, cleared by `addon rollback`
      path: ../snapshots/5d07e8c4/paperless
      version: 0.9.0
      restore_point: 2026-10-25_10-00-00   # absent when no restore point was taken
      image_pins:                   # images of the add-on's .env the upgrade moved, if any
        PAPERLESS_IMAGE:
          from: ghcr.io/example/paperless:2.0@sha256:…   # absent: was not set
          to: ghcr.io/example/paperless:2.1@sha256:…     # absent: was removed
  - name: qdrant-rbac
    path: ../papaia-addons/qdrant-rbac
    version: 0.1.0
    active: false                   # deactivated
```

### Topology (distributed installations)

An optional `topology` block describes an installation that runs on more than one machine.
Without it — the default, and every installation that existed before it — the installation
is a single host.

```yaml
topology:
  mode: single | distributed
  controller: <node>                # runs papaia-ctl; config tree, CA keys, SSH keys
  link:
    port: 7443                      # the port each node's link gateway listens on
  nodes:
    <name>:
      address: <ip or host>
      executor: local | ssh         # local only for the controller
      ssh: {user: papaia, port: 22, host: <optional>}
      root: /srv/papaia-node        # node directory; config dir <root>/config
      bind_ip: <optional>           # HOST_IP on that node (default 127.0.0.1 behind the proxy)
      ingress_ip: <optional>        # edge ports on the proxy's node (default: its address)
      gpu: none | nvidia | amd | intel | vulkan   # optional hint for LocalAI
      npm_admin_host: <url>         # admin UI of this node's proxy, for every proxy
                                    # after the first (several proxies only)
  placement:                        # catalogue service -> node; default: the controller
    <service>: <node>
    nginx: <node> | [<node>, ...]   # the proxy alone may run on several nodes;
                                    # the first is the default proxy
  ingress:                          # optional, several proxies: host name -> proxy node
    <host name>: <node>
```

The unit of placement is a service of the catalogue in `tools/lib/topology.py`: a service is
one or two Compose profiles and everything they always bring along. On each node
`COMPOSE_PROFILES` names what starts there, while `PAPAIA_ACTIVE_MODULES` keeps the profiles
of the whole installation for what is decided cluster-wide (realm clients, proxy hosts, the
mail relay). In distributed mode the render projects one bundle per node into
`$PAPAIA_CONFIG_DIR/nodes/<name>/bundle/` with only that node's env files, configuration,
certificates and overrides. The decision is recorded in ADR 0009.

With several proxies every public host name is served by exactly one of them
(`tools/lib/proxies.py`): the proxy on the node of its service or add-on, else the default
proxy, unless `ingress` names another. Each proxy node's bundle carries `ingress-proxy.json`
with its share, and `npm-provision` runs once per proxy node (docs/distributed.md, "Several
proxies").

### Active set

The orchestrator derives the active set (which add-ons participate in render and
`docker compose up`) from `active: true` entries. The manifest itself is never
deleted by `install`/`remove` — only the `active` flag and `version` are updated. `upgrade`
and `rollback` change `path` and `version` and write or clear `previous`.

---

## 13. Customer Overlay — 3rd Render Layer

The config directory contains an optional `overlay/` directory for customer-specific
customisations. Overlay files are **never overwritten by `papaia-ctl`** and survive
every re-render.

### 3-layer merge

```
Repo base  (papaia/src/<target>)
  + sum of active add-on fragments  (<addon-path>/integration/<target>/)
  + customer overlay  ($PAPAIA_CONFIG_DIR/overlay/<target>/)
  ───render──▶  effective config in $PAPAIA_CONFIG_DIR/<target>
```

Structured files (YAML / JSON) are deep-merged, with lists appended and
de-duplicated; any other file type is taken wholesale from the highest layer that
provides it. The overlay always wins. Rendering runs on `setup`, on every `start`,
and on every `addon` operation — there is no separate render command.

A layer that does not parse (a typo in a hand-edited overlay) stops the render with one
`ERROR:` line that names the file and the position, and a structured layer must have a
mapping at the top level, because anything else would replace the whole configuration. The
render stops before `docker compose up`, so a running stack is not touched.

**Applying an overlay means recreating the services that read it.** A render replaces each
target with a new file, and most targets are bind-mounted single files, so a running
container keeps the one it was created with. `papaia-ctl stop --clean-up --profiles=<profile>`
followed by `start` recreates the group; a restart is not enough. LiteLLM needs no `stop`: every
render labels it with a hash of its configuration
(`overrides/docker-compose.litellm-config.override.yml`), so a `start` that includes the
`litellm` profile recreates it when that configuration changed.

**Previewing a draft.** `python3 -m lib.cli --repo-root R --config-dir C render-preview
--target=<path> --overlay-file=<file>` merges a draft overlay onto the same layers `render`
uses, in memory, and prints one JSON document: `{"ok": true, "target", "structured",
"current", "preview", "changed"}`, where `current` is the effective text with the overlay on
disk and `preview` the text with the draft, or `{"ok": false, "error", "line", "column"}`
when the draft does not parse. Nothing is written. Only the file targets of the render list
qualify. `papaia-manager` uses it for the effective-result view of its overlay editor.

### Drift from the standard

`papaia-ctl overlay drift [--json]` (lib/overlay_drift.py, ADR 0039) compares each overlay
file and each Compose override the operator added with the **standard**: the same target
without the operator's layer. A render target's standard is what the render writes without
`overlay/<target>` (the "current" text above); a Compose project's is its base files with the
generated overrides merged over them, read from the files so that stage 0 of an upgrade can
compute it before the target's environment files exist. Generated overrides start with the
marker line `# papaia-ctl: generated override, do not edit` and are never compared; every other
file in `overrides/` and `overrides/addons/` is the operator's.

Each file is cut into units (mapping keys, list items by the render's identity, Compose
variables, ports by their identity, volumes by target) and each unit is `redundant`,
`overriding`, `conflicting`, `additive` or `orphaned`. The last two need
`changes/drift-baseline.json`, which `setup` and a completed upgrade write: the sha256 of the
standard's value at every path an operator file touches, never the value.

Three places use it:

- `doctor overlay_drift` warns for redundant, conflicting and orphaned keys and fails for the
  last two under the security profile `kritis` (a row of the table in
  `tools/lib/security_profile.py` and [configuration.md](configuration.md)).
- Stage 0 of `upgrade` (lib/overlay_upgrade.py) adds the conflicting and orphaned units as
  `info` entries `drift/<file>#<path>` to the walk-through of the change manifests and offers
  to archive the redundant ones (`drift/archive`); `change-record` archives after restore
  point R0 and writes one audit row per acknowledgment. The baseline moves when the upgrade
  completes.
- `papaia-ctl overlay archive FILE [--redundant-only]` (lib/overlay_archive.py) moves a file,
  or writes it without its redundant units, into
  `$PAPAIA_CONFIG_DIR/overlay-archive/<timestamp>/<path>`. It deletes nothing, needs a yes and
  writes one audit row (`overlay_archive`).

### Typical overlay use cases

**Additional LLM endpoint** (`overlay/ai/librechat/librechat.yaml`):
```yaml
endpoints:
  custom:
    - name: "Customer LLM Gateway"
      apiKey: "${CUSTOMER_LLM_API_KEY}"
      baseURL: "https://llm.customer.internal/v1"
      models:
        default: ["gpt-4o"]
```

Conversation titles of chats and agents on this endpoint follow LibreChat's default
title prompt, which produces English titles. The shipped `Private-LLM` endpoint sets
a `titlePrompt` that asks for the title in the user's language; copy it from
`src/ai/librechat/librechat.yaml` into the new endpoint to get the same. Leave
`endpoints.all` unset: when it is set, LibreChat takes the title settings of every
endpoint from it and ignores the per-endpoint ones.

**Enable the LibreChat memory agent** (`overlay/ai/librechat/librechat.yaml`). The
base config ships no memory model, and automatic extraction is opt-in. The overlay
adds the agent to the base `memory` section; the model must exist in LiteLLM:
```yaml
memory:
  agent:
    enabled: true
    provider: "Private-LLM"
    model: "my-chat-model"
```

**Web search against a SearXNG, Firecrawl or Jina on another private address**
(`overlay/ai/librechat/librechat.yaml`, plus the URL in `ai/librechat/.env`). LibreChat
blocks web-search connections to private addresses unless the exact `host:port` is
exempted; the base config already exempts the bundled services and the overlay list is
appended to it:
```yaml
webSearch:
  allowedAddresses:
    - "10.0.0.5:8080"
```

**SearXNG engine tuning** (`overlay/services/searxng/settings.yml`):
```yaml
search:
  default_lang: de
```

---

## 14. papaia-manager — Web-based Add-on Management

### Motivation

`papaia-ctl` is a CLI orchestrator — ideal for administrators, but not an
accessible way for non-technical users to browse, try out, or install add-ons.
The **papaia-manager** provides a web UI based on the same orchestrator logic.

### Role: optional Core service (not an add-on)

The manager manages add-ons — it must not itself be an add-on (circular
dependency). It is an **optional Core service** in `papaia/src/docker-compose.yml`
behind a Compose profile (`manager`).

### Stack

| Layer | Choice | Rationale |
|---|---|---|
| Backend | FastAPI (Python) | Imports `lib.*` from the checkout directly — no reimplementation |
| Frontend | HTMX + Jinja2 | No build step; stays in the Python ecosystem |
| Docker API | `docker.sock` + `papaia-ctl` subprocess | The CLI stays the single implementation of every verb |
| Catalogue | `catalogs.yaml` in the config directory | Git-backed sources, resolvable offline once fetched |
| Auth | Native OIDC (realm client `papaia-manager`) | Role-gated in the backend; no sidecar to keep in step |
| Ingress | Nginx fragment | Analogous to add-on ingress rules |

### Distribution

The manager is **not built from this repo**. `src/manager/` carries only its
`docker-compose.yml` and `.env.example`; the application itself ships as the pinned
image `ghcr.io/fidonis/papaia-manager:<version>` from its own repository. Bumping
the manager is therefore an image-tag change in the Core, decoupled from the
platform release cadence.

### Path parity

The manager imports `lib.*` from `${PAPAIA_WORKSPACE_DIR}/papaia/tools` and forwards
paths to `papaia-ctl` as subprocess arguments. Both sides must therefore agree on
what a path means, which rules out the usual `-v host:/container` remapping:

```yaml
papaia-manager:
  image: ghcr.io/fidonis/papaia-manager:<version>
  profiles: [manager]
  volumes:
    - /var/run/docker.sock:/var/run/docker.sock          # compose operations
    - ${PAPAIA_WORKSPACE_DIR}:${PAPAIA_WORKSPACE_DIR}    # host path === container path
    - ${PAPAIA_CONFIG_DIR}:${PAPAIA_CONFIG_DIR}
    - ${PAPAIA_BACKUP_DIR}:${PAPAIA_BACKUP_DIR}          # restore-point catalogue
    - ${PAPAIA_CONFIG_DIR}/certs:/certs:ro               # certificates only (local CA)
  user: "${UID}:${GID}"                                  # writes match setup's owner
  group_add: ["${DOCKER_GID}"]                           # access to docker.sock
```

`DOCKER_GID` must match the GID owning `/var/run/docker.sock` inside the container;
`setup` reads it from the host socket on Linux and stamps `0` under Docker Desktop
on macOS, whose socket proxy is owned by root. The container itself runs as a
non-root user.

Path parity decides where the `manager` profile runs: on Linux hosts, and on Docker
Desktop for macOS, which shares `/Users` with its VM under the same path. Docker
Desktop on Windows cannot present a host path unchanged inside the container, so
the mounts above cannot be satisfied there. Every other profile is unaffected —
`--no-manager` leaves an otherwise identical stack.

Mounting the Docker socket grants the container root-equivalent access to the host.
That is inherent to an orchestration UI; the mitigations are role gating on every
route, an audit log, and keeping `MANAGER_ADMIN_ROLE` a host-administrator role.
The core ships the broker `papaia-docker-gate` (docs/docker-gate.md) on the internal
network `papaia-docker-gate-net`, shared with the manager alone: it allows the status
and `start`/`stop` of the installation's own containers and refuses `exec`, `create`
and every other call with an audit row. Once the manager reaches Docker only through
it, the socket mount above goes away.

### Catalogues and snapshot pinning

A catalogue is a source of add-ons — a Git repository or a local directory —
registered at runtime in `catalogs.yaml`, not shipped with the Core. Each is scanned
for top-level `papaia-app.yaml` manifests.

Installing materialises a **pinned snapshot at a specific commit** rather than
tracking a branch, so refreshing a catalogue never moves code out from under a
running container. Upgrading is an explicit operation and the manager does not implement it
itself: it stages the candidate commit as a snapshot of its own (a new directory, never an
overwrite), shows what `papaia-ctl addon upgrade --dry-run --json` reports — new settings,
component changes, compatibility — asks for the values the new version needs, and applies it
with `papaia-ctl addon upgrade`. Rolling back is `papaia-ctl addon rollback`. This is the
add-on-side counterpart to `papaia-ctl upgrade` for the Core — same principle, same
guarantee that nothing changes underneath a running installation without a deliberate
step. It needs a core that has these verbs (1.8.0 or newer); an older core shows the action
with a hint instead.

### State

The manager keeps its state in `$PAPAIA_CONFIG_DIR/manager/`, so it is covered by
`papaia-ctl backup` like everything else:

| File | Contents |
|---|---|
| `catalogs.yaml` | Configured add-on sources (`type: git`, URL, ref, enabled) |
| `installed.yaml` | Which add-on came from which catalogue, at which commit — catalogue provenance on top of `deployment.yaml` |
| `tiles.yaml` | Dashboard tiles, grouped, with per-tile `visibility: all \| admin` |
| `settings.yaml` | The manager's own settings, one section per topic: branding (name, second line) and the host-monitoring interval |
| `branding/` | The uploaded logo |
| `preferences.yaml` | The interface language each account chose, keyed by its OIDC subject; kept apart from `settings.yaml` so an account changing its language never makes an administrator's save fail as stale. A damaged file reads as "no preference" and is never overwritten |
| `schedule.yaml` | The backup schedule |
| `notifications.yaml` | The notification recipients and the events each receives (mode 0600: a webhook URL can carry a secret) |
| `notifications-state.json` | What the notification checks already reported, so a restart repeats nothing |
| `overlay-history/` | The previous versions of the overlay files edited in Settings > Overlay (the latest 20 per file, readable by the owner only) |
| `jobs/` | Records of long-running operations (install, start, upgrade) |
| `audit.log` | Who triggered which operation |

`deployment.yaml` stays the single source of truth for the *installation*;
`installed.yaml` only records catalogue provenance on top of it.

The RAG pages keep their data elsewhere (see *RAG management* below): in the catalog files and
the staged uploads of the `rag` module under `$PAPAIA_CONFIG_DIR/ai/rag/`, which the ingester
reads from the same place.

### Roles

| Variable | Default | Grants |
|---|---|---|
| `MANAGER_ADMIN_ROLE` | `manager-admin` | Full access except Users — add-ons, catalogues, jobs, dashboard, host, models, backup, mail, settings (modules and overlay), nodes, the AI map and, while the `rag` profile is active, the RAG pages |
| `MANAGER_USER_ROLE` | `user` | Dashboard only; admins hold it implicitly |
| `MANAGER_IDENTITY_ADMIN_ROLE` | `papaia-admin` | The Users page and `/api/v1/users`, `/api/v1/roles`: the accounts, their roles and sessions, and the realm's roles themselves. A tier above the admin role: `manager-admin` alone is not enough |

All three name **realm roles**; the backend reads them from the access token's `roles`
claim.

The Users page has no credential of its own: the manager calls Keycloak's Admin API with the
access token of the signed-in account, so Keycloak applies that account's rights. That is why
`papaia-admin` carries `manage-users`, `view-users`, `query-users`, `view-realm`,
`manage-realm`, `query-clients` and `view-clients` of the `realm-management` client as composites (realm template for a new install, the role sync for an
existing one). The two client rights serve the delegation overview of the Modules page, which
counts the offline sessions at `flow-engine` and `assist-gate`. See
[ADR 0006](adr/0006-manage-accounts-with-the-signed-in-users-token.md) and its amendment 1.

### Integration with the 4 seams

| Seam | Manager integration |
|---|---|
| Seam 4 (Ingress) | `manager.${PAPAIA_HOST}` → Nginx forward to the container port |
| Seams 1, 2, 3 | Not used — the manager is a Core service, not an add-on. It registers its own realm client through the Core realm template, not through an add-on fragment. |

### Status model

Each add-on resolves to one of five states, merged from the catalogue scan,
`deployment.yaml`, and live Docker container labels:

| State | Meaning |
|---|---|
| `available` | Present in a catalogue, not installed |
| `installed` | Registered in `deployment.yaml`, containers not running |
| `running` | Active and up |
| `inactive` | `active: false` — bundle and secrets kept, out of the render |
| `unmanaged` | An operator-managed checkout outside the manager's snapshot directory |

`unmanaged` is what keeps the CLI and the UI from fighting over the same add-on: a
checkout installed by hand with `papaia-ctl addon install --path=…` is surfaced and
reported, but the manager does not claim ownership of its source tree.

### Add-on components and removal

An add-on's own version counts changes to its bundle, not to the software in it. When the
catalogue's manifest lists the bundled `components` (see the add-on contract), the gallery card
names the primary ones and the detail page lists all of them with their role, the version an
update brings and the tags an operator pinned in the add-on's `.env`. The manager reads the
manifest and that file itself, so the pages need no particular core; `papaia-ctl addon components`
prints the same facts on the command line.

*Remove* takes the add-on's containers down (`addon stop --clean-up`, the volumes stay) before
`addon remove` marks it inactive, because the latter alone leaves them running; if the stop
fails the add-on stays active. It is refused while the add-on's `docker-compose.yml` is missing:
a core before 1.7.0 aims its Compose call at the core project then (see the add-on lifecycle table
above), so a manager on such a core could take its own stack down.

### Add-on requirements and maintenance actions

The manager reads `requires.addons` and `actions` from the manifest itself and leaves the decision
to `papaia-ctl`. Each required add-on is shown with its state (active, inactive, missing, too old,
or unchecked when a version or range cannot be read), and *Install* is disabled while one is unmet,
unless the compatibility mode is `warn`, where `papaia-ctl` installs anyway. The other direction,
the active add-ons that require an add-on, is shown as *Required by*; while there is one, *Remove*
and *Uninstall* answer 409 in every compatibility mode, and the queued job checks again before it
takes anything down, since an install queued ahead can add a dependent. A declared maintenance
action is a button that queues exactly `papaia-ctl addon run <add-on> <action>`: the request
carries the action's name only, never a command or an argument, `run` is not one of the generic
verbs, and an undeclared action or an inactive add-on is a 404. Destructive actions ask for a
confirmation; on a distributed installation actions are refused, as `addon run` is single-host.
Both need a core with these manifest fields (1.9.0 or newer).

### Long-running operations

Installs, upgrades and lifecycle verbs shell out to `papaia-ctl` and can take minutes
(image pulls, container starts). They run as queued jobs processed by a single
worker, with live status and streamed log output.

`restore` is the exception. `papaia-ctl restore` tears the Core down before unpacking
archives, and the manager is a service of that same stack — an in-process run would
be killed by its own teardown step. It therefore runs in a **detached container cloned
from the manager's own container spec** (same image, binds, user and groups, so path
parity holds by construction), started without `--rm` so its status and log survive
for the recreated manager to read. Stack-wide stop and restart use the same mechanism
for the same reason.

### Host health and scheduled backups

**Host health.** The Host page and the host row of the sidebar status row read the
machine underneath the deployment, not the containers. The manager measures nothing
itself: it runs the Core's read-only `papaia-ctl doctor --json` (the `memory`, `cpu`,
`gpu`, `time_sync`, `disk_space` and `certs` checks, and `docker_usage` in a run of its
own, because sizing every volume costs the daemon real work) and shows the Core's
verdicts and thresholds, so the page and a shell on the host cannot disagree. A Core
without `doctor` — detected by the absence of `lib/doctor.py` in the workspace, not by
comparing versions — leaves the host out, and the page says so instead of reporting a
problem. A reading is cached for a configurable interval (10 seconds to 60 minutes,
60 seconds by default) and shared between everyone who has a page open. The host's
counts reach every role through the sidebar status row; names, paths and certificate
details stay on the admin-only page.

**Scheduled backups.** The Backup page can start `papaia-ctl backup` on a schedule held
in `$PAPAIA_CONFIG_DIR/manager/schedule.yaml` and run by a scheduler inside the manager
process, so the host needs neither a cron job nor a systemd timer. A scheduled run takes
the same path as the *Create backup* button (same job, log and audit entry); while a
restore, an upgrade or another job is running it is held back and retried. After a
restart a missed run is made up, and the retention period is only passed on while the
newest successful restore point is recent, so a series of failed backups cannot prune
every usable one.

### Modules and overlay

Settings has three tabs: *Manager* (the manager's own configuration), *Modules* and *Overlay*.
The last two keep no second source of truth; both drive the core.

**Modules.** The tab is the one place in the manager that switches the optional modules
(LocalAI with its accelerator variant, web search, the RAG system, voice, the mail relay, the
knowledge map and the connection registry) on and off. Mein Bereich is a mandatory component:
`module-info` reports it with `mandatory: true`, the tab shows it as always on, and `setup
--no-me` and `module-purge --module=me` are refused.
It stores the choice with the core's own `setup`, so validation, sticky values and generated
secrets stay in one implementation, and starts the module's profile. Which volumes a module owns,
what its settings consist of and which questions `setup` still needs answered when the module is
switched on (the public URL of LocalAI and of Qdrant, the relay's mail server) come from the core's
read-only `module-info`; deleting a module's data (its volumes) and/or its settings is the core's
`module-purge`, offered only for a module that is switched off, with the module's name typed back
as confirmation. The files an operator wrote by hand for a module (the knowledge map's
declarations, governance records and gold set) are neither data nor settings: they go only when
`module-purge --operator-files` asks for them, a separate choice that is off by default. Both are internal commands of the core's Python entry point, not `papaia-ctl`
verbs, and the manager passes them typed options only: one module, never `--force`, `--env` or any
other part of the configuration. A core without them (before 1.6.0) still switches LocalAI and web
search and switches modules off keeping everything.

**Overlay.** The tab edits the files under `$PAPAIA_CONFIG_DIR/overlay/` for LibreChat, LiteLLM,
SearXNG and Chatterbox, the speech synthesis of the `voice` profile
([§13](#13-customer-overlay--3rd-render-layer)). The effective result shown next to the
draft is the core's `render-preview`: the draft merged in memory, nothing written. *Apply* saves
the file and recreates the services that read it as a queued job. Before every Apply, Discard and
roll-back the previous file is copied to `$PAPAIA_CONFIG_DIR/manager/overlay-history/` (the latest
20 per file), and if the services do not start with the new file the previous one is put back
automatically. A file changed on the host after it was opened is detected by its revision and
refused instead of overwritten.

### Mail and notifications

The Mail page (System) has two tabs. *Mail Server* edits the mail server behind the optional relay
of the `smtp` profile ([ADR 0007](adr/0007-outbound-mail-through-an-internal-relay.md)). Saving is
a queued job that runs the core's own `setup` with the values; the password reaches that child
process in its environment only, never in an argument or the log. While the relay is on, it is
recreated and the Keycloak realm gets it as its mail server (`papaia-ctl keycloak-role-sync`), which
is what lets the Users page offer a mailed link. *Notifications* belongs to the manager: recipients
(an email address or a webhook URL) choose which events they receive — a failed job, an overdue
backup, a service that stopped or turned unhealthy, an available update, an expiring certificate,
a new or changed high finding of the AI map that no exception covers.
The checks run on an interval and after every job, each event is reported once per occurrence
(`notifications-state.json` keeps what was reported), email goes through the relay and a webhook
gets a JSON `POST`. A notification carries no job log and no error text.

### Language

The interface is available in English and German. Every account chooses *Automatic*, *English* or
*Deutsch* in the account menu at the bottom of the sidebar, and the choice is stored on the server
by the account's OIDC subject (`preferences.yaml`), not in the browser, so it is the same on every
computer the account signs in from. *Automatic*, which is also what an account has before it
chooses, follows the browser's language and falls back to `MANAGER_DEFAULT_LOCALE` (English unless
set). A language is one catalogue file in the manager's image; the code does not change for a new
one. Log lines, the audit log, job logs and the emails and webhooks of notifications stay in
English.

### Dashboard widgets

The default tiles (LibreChat, LiteLLM, Keycloak, NGINX Proxy Manager and Qdrant) show an icon that
ships inside the manager image, so nothing is loaded from another site; a tile of an older
`tiles.yaml` without an icon picks the bundled one up by its name, and an icon set on the tile
always wins. The logos stay the property of their owners.

Besides links, a dashboard group can hold widgets: cards that show one piece of live state and
link to the page that explains it (the installed release, the age of the newest backup, free disk
space, running services, open warnings, the nearest certificate expiry). They are `type: widget`
tiles in `tiles.yaml`; a tile without a `type` is a link, so an existing file reads as before. A
widget reads what the manager already holds (the backup catalogue, the host check, the container
snapshot, the last upgrade check) instead of measuring again, refreshes on its own and honours the
tile's `visibility` on the server, so a widget set to administrators is absent for the user role.

### RAG management

While the core's optional `rag` profile is active ([ADR 0004](adr/0004-rag-system-as-optional-core-profile.md)),
the manager is the interface of the RAG system ([ADR 0005](adr/0005-manage-the-rag-ingester-from-papaia-manager.md)):
`qdrant-ingest` has had no web interface of its own since 1.0.0. Administrators get a *RAG*
category in the sidebar with four pages and a computed *Qdrant* tile on the dashboard. The
pages are reached through the same admin dependency as every other surface and then answer
404 on a deployment without the profile.

| Page | What it manages |
|---|---|
| *Connections* | The vector databases the system works with. The connection `default`, the integrated Qdrant with the stack's api-key, is created by the manager itself. |
| *Collections* | Qdrant collections and the realm roles that may read or write each of them, stored in the format `qdrant-mcp-rbac` reads, so the MCP server enforces them unchanged. |
| *Embedding* | Files put into a collection through the ingester, from an upload or from the documents folder, as *add and update* or *replace the collection*. |
| *Ingest Jobs* | The ingester's jobs, their runs file by file, the credentials of remote sources (stored encrypted) and the catalog file. |

The manager does not run ingestion itself. It writes the ingester's own catalog in
`$PAPAIA_CONFIG_DIR/ai/rag/catalog/` (`connections.yaml`, `jobs.yaml`, `secrets.yaml`) with a
compare-and-swap write, asks it to reload, checks that it serves what was written and starts
and follows runs through its REST API; the ingester mounts the directory read-only. Files for
the Embedding page are staged in `$PAPAIA_CONFIG_DIR/ai/rag/documents/uploads/` and deleted
after a run that succeeded without a failed document. Without the `manager` profile there
is no interface and the catalog files are edited by hand.

### Models and usage

The *Models & Usage* page (`/models`, administrators only) shows which models LiteLLM serves
and what they consumed: tokens, spend and requests per day and per model, for a window of UTC
days. It reads LiteLLM's HTTP API at `LITELLM_URL` (`http://litellm:4000` on the stack network)
with GET requests to three routes only (`/health/readiness`, `/model/info`,
`/user/daily/activity`), so it cannot change LiteLLM; models, prices, teams and keys stay in
LiteLLM's own Admin UI. The master key is read from `$PAPAIA_CONFIG_DIR/ai/litellm/.env` when a
request needs it, like the RAG secrets, so the core needs no change and the key is never a
setting of the manager. A LiteLLM that is down or a key it refuses is a message on the page.

### Nodes

On a [distributed installation](distributed.md) ([ADR 0009](adr/0009-place-services-on-nodes-with-a-topology-block.md),
[ADR 0010](adr/0010-connect-nodes-through-ssh-and-an-mtls-link.md)) the manager runs on the
controller and reaches the other nodes only through the core's Python CLI: read-only questions
and the `compose-up` / `compose-stop` of a node go through `lib.cli node-exec`, and the commands
that change the set of nodes (`node-register`, `node-unregister`, `node-pin`, `node-join-bundle`,
`node-push`) through their own sub-commands. Keys and pinned host keys stay in the configuration
directory, managed by the core; the manager has no raw `docker` or Git on a node. The image
carries an SSH client, and its entrypoint names the host's user id, which OpenSSH needs, since
the container runs as the host's `UID`.

A *Nodes* page lists the machines with their services, address, status, version and link
health. Adding and removing a node, handing it its bundle and confirming a host key need a fresh
sign-in at Keycloak (`prompt=login`, valid for five minutes) on top of the admin role, and are
audited. The other pages follow the placement: the service snapshot comes from the core's merged
`status --json --addons`, a group action and a module, overlay or mail change name the node with
`--node=` (a `start` then also visits the nodes of the proxy and of Keycloak, whose provisioning
steps it needs), backups take `--only=node:NAME` and a restore can pick a remote node as a whole.
The core's `upgrade.lock` and each node's `state.json` drive a banner and the same refusals the
core would make. Switching a module off keeps its data, because the core does not delete volumes
across nodes. Without a topology in `deployment.yaml` none of this runs, and a single host
behaves as before.

### AI map

The *AI map* page (`/knowledge-map`, administrators only) is the management view of the
[knowledge map](knowledge-map.md) ([ADR 0013](adr/0013-knowledge-map-as-optional-core-profile.md)).
It computes no rule of its own: the rendered map and `lints.yaml` come from the configuration
directory, as the core's render wrote them, and the server's own view, usage, gold-set runs and
mined refinements from the map server's admin API at `KNOWLEDGE_MAP_URL`
(`http://knowledge-map-mcp:8200` on the stack network) with the bearer `KM_ADMIN_TOKEN`, read
from `$PAPAIA_CONFIG_DIR/ai/knowledge-map/.env` when a request needs it. The only check it adds
is a live comparison of the model tiers against LiteLLM (findings with `origin: manager`). Every
change, an entry, an override of a declared entry, an operator file or a governance record under
`overlay/knowledge-map/`, is a queued job that checks the file, writes it, renders the map and
puts the previous file back when the render refuses it. A routing test or an entry probe asks
the map server without recording anything. High findings that no exception covers feed the
notifications. The module itself is switched in the Modules tab; deleting its operator files is
the separate `module-purge --operator-files` choice described above.

---

## 15. Roadmap

| Phase | Content | Status |
|---|---|---|
| **Phase 0** — Spec & blueprint | Architecture spec, add-on contract schema, ADR definition; validate manifest schema against existing examples | Completed |
| **Phase 1** — Lean Core + pilot Paperless | Decouple app-specific includes + hard-wired configs from Core; `paperless` as first companion add-on; `papaia-ctl` verbs; end-to-end verification | Completed (1.0.0) |
| **Phase 2** — Harden tooling | Full add-on lifecycle in `papaia-ctl addon`; merge helpers (YAML merge, Keycloak registration, override network generation); per-customer deployment manifest drives composition; compat gating via `ADDON_API`; `upgrade` with release migrations; `backup` / `restore` | Completed (1.0.0) |
| **Phase 3** — Catalog + customer apps + fleet | Migrate the remaining first-party modules into the catalogue (automation, search; RAG became the optional core profile `rag` instead, see ADR 0004); companion app template repo for customers (patterns A + B); fleet update distribution (version pinning, compat gating, rollback) | In progress — `papaia-manager` ships the catalogue UI; per-module migration ongoing |

---

## 16. Open Items

| Item | Description | Recommendation |
|---|---|---|
| Add-on visibility | Generic Tier 2 add-ons public-bound or private? | **Decided**: public-bound (`Fidonis/papaia-addons`) |
| MCP reachability | East-west (librechat on the app network) vs. via ingress | **Decided**: east-west via the Seam-1 `attach:` list; ingress remains optional per add-on |
| `PAPAIA_CONFIG_DIR` default | Sibling `<repo>-config` as today vs. `/srv/fidonis/<env>/config` | **Decided**: sibling by default, any absolute path via `--config-dir` |
| Compat policy strictness | Warn vs. hard-fail on compat violation | **Decided** ([ADR 0002](adr/0002-addon-core-compatibility-gating.md)): hard-fail in production, warn in dev mode; `--force` as escape hatch |
| Add-on catalogue source | Where the manager reads available add-ons from | **Decided**: git-backed catalogues in `$PAPAIA_CONFIG_DIR/manager/catalogs.yaml`; the manager fetches and installs from them |
| Pre-release channels | `>=x.y.z-rc` or separate channel for beta add-ons | Open — `upgrade --version` already accepts a pre-release tag; there is no channel concept yet |
| Rollback granularity | Restore point vs. per-add-on rollback | Partly addressed — `restore --only=` scopes a restore to selected modules, add-ons or volumes; a bad upgrade is still undone by restoring the point `upgrade` took beforehand, now optionally only for the units it broke |

---

## 17. Verification Checklist

### Architecture validation

- [x] **Contract reality check**: the Paperless and Qdrant integrations are expressed
  without loss as `papaia-app.yaml` + fragments.
- [x] **Mapping dry-run**: the formerly hard-wired entries (`librechat.yaml
  mcpServers`, realm clients) are documented as target fragments.

### End-to-end verification

| Check | Expected result |
|---|---|
| `papaia-ctl setup` | Creates `papaia-config/`, seeds `.env` + `deployment.yaml`, generates secrets |
| `papaia-ctl addon install paperless --path=../papaia-addons/paperless` | `papaia-config/addons/paperless/.env` created; repos unchanged |
| Hash `papaia/` + `papaia-addons/` before/after install | **Identical** (repo-pristine proof) |
| `papaia-ctl addon start paperless` | `.env` present in checkout; the add-on's containers running |
| Render (×2) | Identical outputs (idempotency) |
| Overlay applied | `papaia-config/overlay/ai/librechat/librechat.yaml` appears in the rendered output |
| `docker compose -f papaia/src/docker-compose.yml config` | Valid; Core services only; no Paperless |
| Seam-1 override active | `librechat` + `nginx-proxy-manager` attached to `papaia-net` **and** `papaia-paperless-net` |
| Config bundle seeding | Add-on client secret (random) + app keys present; a second `install` changes nothing |
| `papaia-ctl start --profiles=keycloak` | Only Keycloak + its database start |
| `papaia-ctl start --addons` | Core profiles + add-on containers + overrides active |
| `papaia-ctl addon check` | OK for every active add-on; exit 0 |
| `papaia-ctl upgrade --dry-run` | Prints current version, target version, and the migrations that would run |
| `papaia-ctl backup` then `restore --list` | The restore point appears in the catalogue with result `ok` |
| `papaia-ctl stop --clean-up --addons` | All containers removed; volumes kept |

### Self-sufficiency audit

The published artifact has to stand on its own — a reader with this repository and
nothing else must be able to deploy and operate papAIa. Before a release:

- [ ] Every deployment and operations step is reachable from `README.md` alone
- [ ] No document depends on a resource the reader cannot obtain
- [ ] All seams described in purely technical terms (LibreChat `mcpServers`, OIDC client, NPM)
- [ ] Every command named in the docs exists in `tools/papaia-ctl`

---

## 18. Maintainer

papAIa is developed and maintained by **[Fidonis GmbH](https://www.fidonis.de)** —
technological sovereignty for mid-sized companies: local, modular AI that is
dependable, secure, and vendor-independent.

The architecture above is the technical expression of that position. Fidonis publishes
the platform under the MIT license, maintains the first-party add-on catalogue, and
operates installations for customers who prefer not to run one themselves — using the
same commands and the same artifact documented here.

**[www.fidonis.de](https://www.fidonis.de)**

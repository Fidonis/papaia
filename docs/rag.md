# RAG system: networks, keys and data classes

The profile `rag` ([README](../README.md#rag-system),
[ADR 0004](adr/0004-rag-system-as-optional-core-profile.md),
[ADR 0005](adr/0005-manage-the-rag-ingester-from-papaia-manager.md)) runs Qdrant, the search
server `qdrant-mcp`, the ingester `qdrant-ingest` and its text extractors. This page describes
how the services are separated from each other and from the outside, which key they call the
model gateway with, and how the data class of a collection meets the route class of the model
that reads it.

## Networks

| Service | Networks | Route out of the host |
|---|---|---|
| `qdrant` | `papaia-net` | yes (it opens none: telemetry is off) |
| `qdrant-mcp` | `papaia-net`, `papaia-audit-ingest-net`, `papaia-rag-extract-net` | yes, for the signing keys of the public issuer |
| `qdrant-ingest` | `papaia-net`, `papaia-rag-extract-net` | yes, for the issuer and its remote sources |
| `qdrant-ingest-tika` | `papaia-rag-extract-net` | no |
| `qdrant-ingest-docling` (profile `rag-docling`) | `papaia-rag-extract-net` | no |

`papaia-rag-extract-net` is an internal network (`internal: true`): Docker gives it no route out
of the host. The text extractors read foreign documents, so they share it only with their two
callers, the ingester and the search server; they reach no other service of the stack and
nothing outside. `papaia-ctl doctor rag` fails when an extractor runs on a network that is not
internal. The search server joins it for the text of a person's own documents
([below](#text-of-personal-documents)); docling-serve has no key, so the search server could
reach it there too, but it calls Tika only.

The other services keep `papaia-net` for now:

- **The search server and the ingester** validate the tokens of the chat against the public
  issuer (`OIDC_ISSUER`): the pinned releases read its discovery document and signing keys
  from the public URL, which an internal network does not reach. The profile already hands
  both the internal address of the signing keys, `OIDC_JWKS_URL` of the root `.env`
  (`OIDC_JWKS_URL` for the search server, `QI_OIDC_JWKS_URL` for the ingester); the `iss`
  of a token is still checked against the public issuer. qdrant-mcp-rbac 0.7.0 and the
  ingester release after 1.1.3 read it, the pinned ones ignore it (Fidonis/papaia#864). With
  an external identity provider (`AUTH_PROVIDER=external_oidc`) the override
  `docker-compose.ssl-cert.override.yml` clears both, and the servers read the provider's
  discovery document. Once the new releases are pinned, the two servers can move onto an
  internal network with the gateway and the identity provider as their peers.
- **The ingester** also fetches the documents of its remote sources (WebDAV, S3, SFTP and the
  others). Its sources are kept in the catalog the manager writes, not in a manifest, so an
  allow list for the single exit ([egress.md](egress.md)) would have to follow the catalog;
  that is a later step.
- **Qdrant** is reached by the edge (its dashboard), by papaia-manager, by the link gateway of a
  distributed installation and, with direct port access, through a published port; Docker
  publishes no port of a container that is on internal networks only.

## Model keys

The search server and the ingester embed through the model gateway with module keys of their
own, `papaia-rag-search` and `papaia-rag-ingest` ([model-gateway.md](model-gateway.md),
[ADR 0031](adr/0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)
amendment 2). The keys hold every embedding route of the gateway, because each collection
names its embedding model, and declare `internal` for each. The class guard therefore judges
every embedding: a route whose class is below `internal` (a hosted route the operator set to
`public`) refuses it with `class_exceeded` and one audit row.

**Routes of the configuration only.** A route is what the gateway configuration lists: the
shipped aliases, the models of LocalAI and the entries of
`$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml`. A model added in LiteLLM's Admin UI is
not one, and an overlay entry under a name other than `papaia-embed` is an embedding route only
with `model_info.mode: embedding` (or `embeddings` in `model_info.papaia_features`). Without an embedding route no key is made,
`QDRANT_MCP_EMBEDDING_API_KEY` and `QI_EMBEDDING_API_KEY` stay empty and nothing is embedded or
searched; `papaia-ctl start` and `papaia-ctl doctor rag` say so.

See [Embedding models at the upgrade](#embedding-models-at-the-upgrade) for an installation
whose collections embed with a model of the Admin UI.

Up to search server 0.6 and ingester 1.1 the images send no class per request, so every
request counts as `internal`, the default class of a collection. From search server 0.7.0
and ingester 1.2.0 on they name the class of the collection in `x-papaia-data-class`; the
keys then declare `professional_secret` for every embedding route, and the gateway judges
each request by the collection it embeds for against the class of the route
(Fidonis/papaia#864). A collection above `internal` is therefore embedded only on a route
of at least its class: set `papaia_max_class` of a local embedding route in the overlay (see
below) or `PAPAIA_MODEL_MAX_CLASS`. `start` and `doctor model_gateway_classes` keep
judging the keys by `internal` (`personal` for the personal model), the class every
installation sends.

**Personal collections.** From qdrant-mcp-rbac 0.7.0 on the search server keeps one
collection per person (`add_personal_document`), embedded with `PERSONAL_EMBEDDING_MODEL`, set
to the gateway's local embedding alias `papaia-embed`, and with the class `personal` in
`x-papaia-data-class`. From that pinned release on, the need of `papaia-rag-search` for
`papaia-embed` declares `personal`, so `papaia-ctl start` and `papaia-ctl doctor
model_gateway_classes` name the route while its class is below `personal`; the gateway would
refuse those requests with `class_exceeded`. Give the route that class only when it stays
inside the installation:

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: papaia-embed
    model_info:
      papaia_max_class: personal
```

`papaia-ctl doctor rag` warns while `QDRANT_MCP_EMBEDDING_API_KEY` or `QI_EMBEDDING_API_KEY`
in `ai/rag/.env` still holds the gateway's master key; `papaia-ctl start` replaces it.

### Embedding models at the upgrade

Up to 1.14 the search server and the ingester embedded with the gateway's master key, which
reaches every model of the gateway, also one added in LiteLLM's Admin UI. From 1.15 their
module keys hold the embedding routes of the configuration only. A collection whose model is
none of them can no longer be searched or filled; its vectors are not changed.

What notices it:

- `papaia-ctl doctor rag` reads the model each collection records (the meta collection,
  `EMBEDDING_META_COLLECTION`) inside the running search server and fails when one is no
  embedding route of the rendered gateway configuration. The message names the models and
  their collections.
- `papaia-ctl upgrade` from 1.15 on makes the same check against the target release's
  configuration before it changes anything. It stops only for a model the upgrade itself would
  take the route from: the installed gateway configuration serves it as an embedding route and
  the target's does not. For a model that had no route before the upgrade either it warns with
  the model, its collections and the repair, and goes on; `doctor rag` keeps failing until the
  route exists. It also stops where the state before the upgrade is not known: the installed
  gateway configuration cannot be read, or the RAG services still hold the gateway's master
  key; `papaia-ctl start` settles both, repeat the upgrade after it. With the master key,
  add the overlay entries (below) **before** that `start`: it
  replaces the key with module keys, so a model that worked through the master key and has no
  entry is no longer reached, and the repeated upgrade only warns about it. While migrations
  of the core are due it only warns, as it does for a refused render, since a migration may
  change the overlay.
- Both only warn when the search server does not run or cannot read Qdrant, so a stopped
  installation can still be upgraded; check the models by hand then. A distributed
  installation is not checked by `upgrade`.
- In a distributed installation `doctor rag` compares only where the host of the search
  server also holds the rendered gateway configuration. With the search server on a node
  other than the controller and LiteLLM elsewhere it makes no comparison and does not say
  so: check the models by hand.
- A job that never ran has no entry in the meta collection and is not checked: compare the
  embedding model of every job in the manager with the routes as well.
- `papaia-ctl start` still notices only the lack of any embedding route.

**From 1.14.** The upgrade from 1.14 runs the checks of 1.14, which do not know this one; it
shows the note of the change manifest and asks for an acknowledgement. Before the upgrade,
compare the embedding model of every job in the manager with the models added in LiteLLM's
Admin UI and with the entries of the overlay:

- An overlay entry that serves embeddings under a name of its own, on a model server inside
  the stack, needs `model_info.mode: embedding`. Add it before the upgrade.
- A model of the Admin UI on a server outside the stack can go into the overlay only after
  the upgrade: 1.14 refuses an overlay entry that leaves the stack, also in the upgrade's
  own check. Upgrade, add the entry as below, run `papaia-ctl start` and then
  `papaia-ctl doctor rag`. Until then the collections of that model are not searched or
  filled.

**The overlay entry.** Add the model under the name the collection records, with
`model_info.mode: embedding`. A model server outside the stack must be declared
([model-gateway.md](model-gateway.md#an-inference-host-of-your-own); single-host
installations only) and reachable over `https`, or over plain `http` at a private address of
the LAN (below). For a model `bge-m3` that the Admin UI sent to a vLLM server:

```
# $PAPAIA_CONFIG_DIR/.env
PAPAIA_MODEL_TRUSTED_ENDPOINTS=https://inference.example.lan:8443
```

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: bge-m3
    litellm_params:
      model: hosted_vllm/bge-m3
      api_base: https://inference.example.lan:8443/v1
      api_key: os.environ/INFERENCE_HOST_EMBED_KEY
    model_info:
      mode: embedding
```

The key goes into `$PAPAIA_CONFIG_DIR/ai/litellm/.env` as `INFERENCE_HOST_EMBED_KEY=...`; a
server without authentication takes `api_key: none`. Take `model` and `api_base` from the
entry in the Admin UI, then remove that entry so that the overlay is the only definition of
the name. `papaia-ctl doctor rag` shows whether every collection has its route again.

**An embedding server with plain `http` only.** A server in the LAN without TLS can keep
serving its collections when the Admin UI reached it at a private IP address (`10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`). Declare it with `http://` and that address,
not a name ([Plain http in the LAN](model-gateway.md#an-inference-host-of-your-own)):

```
# $PAPAIA_CONFIG_DIR/.env
PAPAIA_MODEL_TRUSTED_ENDPOINTS=http://10.20.0.15:8080
```

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: bge-m3
    litellm_params:
      model: hosted_vllm/bge-m3
      api_base: http://10.20.0.15:8080/v1
      api_key: none
    model_info:
      mode: embedding
```

Such a route receives at most `internal`, whatever the overlay or `PAPAIA_MODEL_MAX_CLASS`
say: a collection above `internal` cannot embed with it, and the gateway refuses those
requests. `papaia-ctl start` warns on every run and `papaia-ctl doctor model_endpoints`
reports `warn` while the route exists. A server reached by name, or one whose collections
are above `internal`, needs TLS in front of it and an `https` declaration.

## Route class of the chat

The search server returns hits only from collections whose data class is at most the route
class it is given in `X-Papaia-Route-Class` (without the header it takes
`RBAC_DEFAULT_ROUTE_CLASS`, `internal` by default; it never accepts more than
`RBAC_MAX_ROUTE_CLASS`). The chat calls the gateway with one key and offers every model the
gateway routes, and LibreChat sends the same headers to an MCP server whichever model a
conversation uses. So the render gives the chat's MCP entry `Qdrant` one static header: the
**lowest** route class among the models of the gateway
([model-gateway.md](model-gateway.md#data-class-of-a-route)).

- One hosted model at `public` lowers the class for the whole chat: from then on the chat
  finds only `public` collections. Keep hosted models in a separate installation, or set the
  header yourself (below) knowing that every model of the chat then reads what it returns.
- An endpoint of the chat that does not lead to the gateway (a provider section with its own
  key or address, a `custom` entry with another address) has no route class: the header is
  then `public`. So it is without the profile `litellm` or without any route.
- The header follows the gateway configuration of the same render: `papaia-ctl start` after a
  change of a route class sets it again.

The operator may set the header in the overlay of the chat configuration:

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/librechat/librechat.yaml
mcpServers:
  Qdrant:
    headers:
      X-Papaia-Route-Class: confidential
```

A value off the scale stops the render. A value above the computed one is rendered, and both
the render and `papaia-ctl doctor rag` warn about it, because collections up to that class
then reach every model of the chat. The change of the overlay is a configuration change like
any other and belongs in the change record of the installation.

**Follow-up.** LibreChat binds MCP servers to model specs (`modelSpecs.list[].mcpServers`). A
later step can offer the search server only in model specs whose models all have a route at
or above the class of the collections, with one header per spec, instead of one header for the
whole chat. That needs a key of its own for the chat and is not part of this release.

## Search test and tuning in the manager

The manager's search test, gold-set runs, tuning wizard and knowledge-map drafts call the
search server with the signed-in person's token, exchanged by `papaia-manager` for the
audience `mcp-qdrant`, so the person's grants apply as in the chat. While the profile is on,
the realm sync sets that exchange right itself: the platform pairing
`papaia-manager -> mcp-qdrant` (effect r) and the optional scope `aud-mcp-qdrant` of the
manager's client (`lib/rag_manager_access.py`). Without it Keycloak refuses the exchange and
those pages report that the manager could not sign in at the search server.

## Web search beside the RAG system

The profile `librechat-websearch` gives the chat a web search and a scraper (`FirecrawlMCP`),
which fetch pages from outside. A conversation can use them and the search server together.
While both run and the chat's route class is above `public`, `papaia-ctl doctor rag` warns.
Keep the web search in an installation whose collections are `public`, or set the header to
`public` while it runs.

## Audit rows of the search server

From qdrant-mcp-rbac 0.6.0 on the search server writes one `papaia.audit/1` row per access
decision (reads it refuses, changes of grants and of the data class of a collection) as the
audit source `mcp-qdrant` ([audit.md](audit.md)). The profile prepares it already:

- `start` issues the client certificate of `mcp-qdrant` into
  `$PAPAIA_CONFIG_DIR/infra/audit/clients/mcp-qdrant/`, mounted read-only at
  `/run/papaia/audit` (`AUDIT_TLS_DIR`);
- the outbox lies on the named volume `qdrant-mcp-audit` at `/var/lib/qdrant-mcp-rbac`
  (`AUDIT_OUTBOX_PATH`); `qdrant-ingest-init` hands it to 999:999, the user of the image,
  before the server starts, so a volume made while 0.5.3 ran is writable for 0.6.0;
- `qdrant-mcp` joins `papaia-audit-ingest-net` to reach `papaia-audit:8443`
  (`AUDIT_INGEST_URL`), as `AUDIT_SOURCE=mcp-qdrant`.

The same release reads `RBAC_DEFAULT_ROUTE_CLASS=internal`, `RBAC_MAX_ROUTE_CLASS=
professional_secret` and `RBAC_FENCE_RESULTS=true`, and offers the administrator operation
`set_collection_class`, which sets `data_class` of a collection in `_collection_meta`
(catalog entry `qdrant.collections`). The pinned 0.5.3 ignores all of these settings and does
not offer the operation; they take effect with the pin of 0.6.0 (Fidonis/papaia#864).

## Operations of the search server

The catalog entry `qdrant.collections` (`src/ai/rag/exposes.yaml`) declares every operation of
the search server; its `operations.json` is generated from that file. Besides the operations
of 0.5.x and `set_collection_class` of 0.6.0, it declares those of qdrant-mcp-rbac 0.7.0:

| Operation | Effect | Highest data class | What it does |
|---|---|---|---|
| `search_my_collections` | read | `confidential` | one text query over every collection the person may read, or the ones named |
| `search_collection_by_keyword` | read | `confidential` | full-text match on the stored text of one collection, paged |
| `read_document` | read | `confidential` | the pieces of one document in order, paged |
| `upsert_documents` | write | `confidential` | writes documents as text; the server embeds them with the collection's model |
| `add_personal_document` | write | `personal` | stores a text in the person's own collection |
| `list_personal_documents`, `search_personal_documents`, `export_personal_documents` | read | `personal` | lists, searches and exports the person's own documents |
| `delete_personal_document` | delete | `personal` | deletes one of the person's own documents |
| `export_personal_data`, `erase_personal_data` | read, delete | `personal` | the personal collection of one person, by `sub`; collection administrators only |

Mein Bereich calls the personal operations with the person's token exchanged for
`mcp-qdrant`, through the pairing `papaia-me` -> `mcp-qdrant` with exactly the effects r, w
and d (a write pairing; Fidonis/papaia-me#100). The personal operations take no collection name: the server derives the collection
(`personal-<SHA-256 of sub>`) from the token, and no operation that names a collection reaches
it, not even for an administrator. The pinned 0.5.3 does not offer any of these operations
and refuses a call as unknown; they take effect with the pin of 0.7.0 (Fidonis/papaia#864).

**Pairings for the next bill of materials.** The pairings come from the signed bill of
materials of a suite; the core proposes these with the pin of 0.7.0 (Fidonis/papaia#864):

| Pairing | Effects | Why |
|---|---|---|
| `papaia-me` -> `mcp-qdrant` | `r`, `w`, `d` (fixed, `realm_sync.PAIRING_EFFECTS`) | Mein Bereich keeps the person's own documents (Fidonis/papaia-me#100) |
| `flow-engine` -> `mcp-qdrant` | `r` | a workflow searches a collection as the delegating person (Fidonis/papaia-flow#69) |

**Approved callers and client effects** (ADR 0048 decision 11, Fidonis/papaia#880). The
catalog names in `azp` of `qdrant.collections` the clients of the pairings with `mcp-qdrant`
that the realm sync counts and assigns: confirmed (a self-approved write pairing only while
`approvals.four_eyes` is off) and both sides installed. Flow derives its run-token targets
from it (Fidonis/papaia-flow#69): a workflow acts as the person on the search server only
while `flow-engine` is listed. `pairing approve`, `pairing revoke` and the realm sync render
the catalog again; with `sudo` (the second person) it follows with the next `start`.

The search server reads the same pairings as its client effects
(Fidonis/qdrant-mcp-rbac#127): a calling client (`azp`) may use only the effects of its
pairing, whatever the person holds.

| Setting | Value | Meaning |
|---|---|---|
| `RBAC_CLIENT_EFFECTS_FILE` | `/run/papaia/client-effects/azp-allowlist.json` | the list of `mcp-qdrant` (`security/addon-azp/mcp-qdrant/`, lib/addon_azp.py), the folder mounted read-only; the realm sync replaces the file by rename |
| `RBAC_CLIENT_EFFECTS` | `librechat=rwdm` | the chat holds the audience through its audience mapper, not a pairing; `m` keeps the break-glass role `qdrant-admin` usable in the chat |
| `RBAC_CLIENT_EFFECTS_STRICT` | not set | an unknown client reads only (`r`), until every caller is paired |

The file holds the clients with the effects of their pairing in the kit's format, for
example `{"version": 1, "audiences": {"mcp-qdrant": {"flow-engine": ["read"]}}}`; `start`
writes an empty list before the first realm sync. With an external identity provider the
list follows the confirmed pairings whose sides are both installed. The pinned 0.5.3 ignores
the file and both settings: until the release with Fidonis/qdrant-mcp-rbac#127 is pinned, a
token for `mcp-qdrant` reaches every operation within the person's rights, whatever the
letters of its pairing.

**TLS bridge in front of the search server** (ADR 0048 decision 14, Fidonis/papaia#882).
qdrant-mcp-rbac has no TLS listener, and a module sends a person's token only over TLS (Flow's
link bridge never sends a run token in clear text). The profile therefore runs
`qdrant-mcp-tls`: HAProxy in TCP mode (the pinned image of the link gateway) that ends TLS on
port 8443 with a server certificate of the platform PKI for the name `qdrant-mcp-tls`
(`src/ai/rag/pki.yaml`, issued in both security profiles) and passes the bytes on to
`qdrant-mcp:8000`. It reads no request, holds no token and keeps nothing; the search server
checks every token itself. The search server is unchanged.

- **Catalog.** `qdrant.collections` names `https://qdrant-mcp-tls:8443/mcp`. The chat keeps
  `http://qdrant-mcp:8000/mcp` (its MCP entry is rendered from the profile's fragment, not
  from the catalog).
- **Mein Bereich** calls the entry at that address under every security profile. Under
  `standard` it trusts no platform CA, so the render copies the bridge's `ca.crt` to
  `personal-settings/module-ca/qdrant.collections.pem`, the CA Me trusts for that entry alone
  (`me_area.CORE_ENTRY_CAS`); every run of the PKI writes it again.
- **Flow.** The bridge joins Flow's network `${PAPAIA_PROJECT:-papaia}-papaia-flow-p-link`,
  where Flow's token-sending `provider-link` runs, not Flow's app network, while the pairing
  `flow-engine` -> `mcp-qdrant` counts (confirmed, both sides installed), written into the core override of `papaia-flow`
  (`gen_override.PAIRED_CORE_SERVERS`), and leaves it when the pairing goes. The plain search
  server never joins an add-on network this way. Flow's link bridge must trust the platform
  CA for the name `qdrant-mcp-tls` and reach the address from its own network; that is
  Flow's side.
- **Renewal.** HAProxy reads the certificate at start. After `papaia-ctl pki renew` restart
  it (`docker restart <project>-qdrant-mcp-tls-1`) within the 30 days before the old
  certificate ends, as for the other services that do not watch `generation`
  ([pki.md](pki.md)).
- **Distributed installations:** the bridge runs on the controller, like every service of the
  profile `rag`, and so do Mein Bereich and, without `--node`, papaia Flow: both reach it
  there without a route of the link gateway. Flow installed on another node cannot reach it;
  the render then leaves the bridge off Flow's network and warns (ADR 0048 decision 18,
  [distributed.md](distributed.md#add-ons)).

**Not declared yet:** a start page widget listing the person's collections (Fidonis/papaia#869).
The kit contract allows widgets (Fidonis/papaia-kit#104), but three parts are missing:

- the core's catalog does not copy `widgets[]` into `services.json` yet, and a workplace with
  an older kit refuses a catalog that carries them;
- the workplace does not render widgets yet (Fidonis/papaia-work#34);
- no operation of `qdrant.collections` answers in a shape a widget reads (`count`, or `items`
  with `title`): `list_collections` answers with `collections`, and the search over all of a
  person's collections is still open (Fidonis/qdrant-mcp-rbac#109).

The widget is declared once all three are released; until then the start page shows nothing for
the profile `rag`.

## Documents from other modules

papaia-manager offers `rag.uploads/put_document@1` (Fidonis/papaia-manager#332): another
module, such as a Flow workflow with its service token or a person's delegated token, puts one
document into the folder of an ingest job, and the job runs. The core wires it while the profile
`manager` is on (ADR 0048 decision 16, Fidonis/papaia#881):

- **Catalog.** `src/manager/exposes.yaml`, a copy of the manager's `catalog/exposes.yaml`,
  declares the entry `rag.uploads` (kind `rest`, `http://papaia-manager:8000`, audience
  `papaia-manager-api`, persons and services, effect `write`, `data_class_max: confidential`).
- **Allow list.** The manager checks every token with the kit's check chain against
  `security/manager-api/azp-allowlist.json`, which it reads through its mount of the
  configuration directory. `start` writes it empty before the first realm sync, so the manager
  refuses every token; the realm sync names the clients of confirmed, assigned pairings with
  their effects (`flow-engine` with `w` becomes `{"flow-engine": ["write"]}`) and takes a
  revoked one out on the same run. The list goes with the profile.
- **Realm.** Once the naming register lists `papaia-manager-api` (the kit release with
  Fidonis/papaia-kit#120), the realm sync keeps its bearer-only client and gives paired clients
  the exchange scope `aud-papaia-manager-api`. Before that release the realm sync refuses a
  pairing with the audience as unregistered.
- **Network.** While a pairing of an add-on's client with the audience counts, `papaia-manager`
  joins that add-on's network, so `papaia-manager:8000` resolves there (for Flow:
  `flow-engine -> papaia-manager-api` with `w`, proposed for the next bill of materials).
- **Approval per job.** The manager admits a client for a job only after an administrator
  approves it on the job's Overview tab; the pairing alone puts no document anywhere.

Open: the address is `http`. A caller that sends a person's token only over TLS (Flow's link
bridge for run tokens) needs a TLS address, as the search server got with `qdrant-mcp-tls`.

## Source credentials from the connection registry

A job of the ingester may name a credential of the connection registry
(`${connect:<account>}`, Fidonis/qdrant-ingest#83) instead of a stored secret. The ingester then
asks the registry with the service account `svc-rag-ingest` for the accounts that account owns,
never for a person's account (ADR 0048 decision 17, Fidonis/papaia#879):

- **Account.** While `rag` and `connect` are on and the core's naming register lists
  `svc-rag-ingest` for `papaia-rag`, the realm sync keeps the client: client credentials only,
  audience `papaia-connect` and nothing else, no role, no group. It authenticates with
  `QI_CONNECT_CLIENT_SECRET` from `ai/rag/.env`, which the sync generates once and never
  replaces. Without one of the profiles or the register entry the client goes; the value stays.
- **Registry.** Under the same condition the registry gets `svc-rag-ingest=rag` in
  `CONNECT_SERVICE_CLIENTS` and `rag` in `CONNECT_PERSON_TOKEN_SERVICES`.
- **Not rendered yet:** the ingester's client certificate, its join of `papaia-connect-net`,
  `QI_CONNECT_URL`, `QI_CONNECT_TOKEN_URL` and a CA file for both the registry and the token
  endpoint. Until they are, keep source credentials in the ingester's own `secrets.yaml`.

The register entry comes with the kit release that contains Fidonis/papaia-kit#120; the core
and papaia-connect must both vendor it.

## Text of personal documents

Mein Bereich uploads a person's own PDF, DOCX or ODT file to the search server
(`add_personal_document` with `file: {name, content_base64, media_type}` instead of `text`,
Fidonis/papaia-me#101, Fidonis/qdrant-mcp-rbac#129); the search server extracts the text and
stores it in the person's collection. Me itself gets no extraction and no new network: it
calls the operation of the catalog as before, and offers files only while the catalog entry
declares `file`, which `src/ai/rag/exposes.yaml` does.

| Setting of `qdrant-mcp` | Value | Meaning |
|---|---|---|
| `RBAC_EXTRACT_URL` | `http://qdrant-ingest-tika:9998` | Tika on `papaia-rag-extract-net`, the same extractor as the ingester's |
| `RBAC_EXTRACT_MAX_BYTES` | `20971520` (20 MiB) | a larger file is refused before Tika sees it |

The search server joins `papaia-rag-extract-net` for it. The network stays internal: no route
out of the host, and the extractors still reach nothing but their callers. A file that makes
Tika fail harms Tika, not the search server, which only receives the text.

**Not active yet.** The pinned qdrant-mcp-rbac 0.5.3 has no personal collection and ignores
both settings; the join of the network is the only change it sees. They take effect with the
pin of the release that accepts a file in `add_personal_document` (Fidonis/papaia#864).

## Encryption at rest

The vectors in Qdrant carry the texts of the documents in their payload, and the ingester
keeps its state and cache in named volumes. They lie under Docker's data root
(`docker info --format '{{.DockerRootDir}}'`, usually `/var/lib/docker`). papaia does not
encrypt the host's disks; put that folder on dm-crypt/LUKS or on an encrypted ZFS dataset.
`papaia-ctl doctor rag_encryption` reads the device under the data root (`findmnt`, `lsblk`,
`zfs get encryption`) and warns when it finds no encryption. It cannot see encryption below
the operating system (a self-encrypting disk, an encrypted virtual disk of the hypervisor);
there the warning stays and the operator records the reason.

## Layout extraction with docling

`papaia-ctl setup --rag-docling` switches the profile `rag-docling` on (it needs `rag`;
`--no-rag-docling` or `--no-rag` switches it off). It runs docling-serve 1.40.0 (CPU image)
as `qdrant-ingest-docling` beside Tika: it reads the layout, tables and reading order of PDFs
and office files and returns Markdown, which the ingester chunks itself. `setup` writes
`QI_DOCLING_URL=http://qdrant-ingest-docling:5001` into `ai/rag/.env`, and a job selects it
with `extraction.engine: docling`.

It is set up like the other extractors: only on `papaia-rag-extract-net`, no published port,
every capability dropped, `no-new-privileges`, a read-only root file system with its scratch
space and `/tmp` in memory (2 GB each), at most 6 GB of memory and one worker. Callbacks,
remote services, external plugins and the web interface are off, results are deleted after
they were fetched once (30 s later at the latest), and one document may take 900 s, 100 MiB
and 1000 pages. It has no API key: the ingester is its only peer. `papaia-ctl doctor rag`
fails when it runs on a network that is not internal.

**Not used yet.** The pinned ingester 1.1.3 does not read `QI_DOCLING_URL` and never calls
docling-serve; the profile costs memory and nothing else until the release that does is
pinned (Fidonis/papaia#864). Leave it off until then.

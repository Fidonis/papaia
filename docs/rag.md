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
| `qdrant` | `papaia-rag-net` | no |
| `qdrant-mcp` | `papaia-rag-net`, `papaia-audit-ingest-net`, `papaia-rag-extract-net` | no |
| `qdrant-mcp-tls` | `papaia-rag-net`, `<project>-papaia-rag-work` (with profile `work`) | no |
| `qdrant-ingest` | `papaia-rag-net`, `papaia-rag-extract-net`, `<project>-papaia-rag-egress` | only through papaia-egress, to the hosts of its catalog |
| `qdrant-ingest-tls` | `papaia-rag-net`, `<project>-papaia-rag-work` (with profile `work`) | no |
| `qdrant-ingest-tika` (also profile `work`) | `papaia-extract-net`, `papaia-rag-extract-net` | no |
| `qdrant-ingest-docling` (profile `rag-docling`) | `papaia-rag-extract-net` | no |

Every network above is internal (`internal: true`): Docker gives it no route out of the host
(ADR 0048 decisions 19 and 20).

- **`papaia-rag-net`** holds Qdrant, the search server, the ingester and their TLS bridges. The
  services that call into the profile, or that it calls, join it through the generated
  override `overrides/docker-compose.rag-net.override.yml` (lib/rag_network.py), each only
  while its profile runs on the host: Keycloak (the signing keys at `OIDC_JWKS_URL`; `iss` is
  still checked against the public issuer), LiteLLM (embeddings, reranking), LibreChat,
  papaia-manager, me-web, the edge proxy (Qdrant's dashboard) and the link gateway. No other
  service joins it.
- **`<project>-papaia-rag-work`**: the two TLS bridges and the workplace's backend
  `papaia-work-bff`, nothing else. The override writes it while the profiles `rag` and `work`
  run on the host. The workplace calls the addresses the catalog names
  (`https://qdrant-mcp-tls:8443/mcp`, `https://qdrant-ingest-tls:8443/mcp`) with the person's
  token and checks the certificate against the platform CA; the servers check the token. It
  does not join `papaia-rag-net`, so this network opens neither Qdrant nor the ingester's plain port.
  The ingester's bridge passes the whole port, so its REST API (`/v1`, with a static token of
  its own that the workplace does not hold) and `/health` answer on it too. `papaia-ctl doctor
  rag` names the opening and warns while the workplace or a bridge is not on the network. An
  installation with an address pool needs one more block
  ([network.md](network.md#address-range-of-the-networks)).
- **`papaia-rag-extract-net`**: the text extractors read foreign documents, so they share it
  only with their two callers, the ingester and the search server. `papaia-ctl doctor rag`
  fails when an extractor runs on a network that is not internal. The Tika server also reads
  files for the workplace ([extraction.md](extraction.md)): it runs for the profiles `rag` and
  `work`, once for both, lies on the workplace's internal `papaia-extract-net` and joins this
  network through the override below while `rag` runs on the host. Its OCR engine is used for
  the workplace only; the ingester and the search server read files as without it. The four
  parser processes are shared, so a file of the workplace can wait for an ingestion run, and
  `papaia-ctl stop --profiles=rag` stops the server until the next `papaia-ctl start`.
- **`<project>-papaia-rag-egress`**: the ingester and papaia-egress, nothing else. The
  ingester's `HTTPS_PROXY` points to the proxy (`egress-papaia-rag:3128`); names inside the
  stack are in `NO_PROXY`. See [the ingester's way out](#the-ingesters-way-out).

`doctor rag` fails when Qdrant, the search server, its bridge or the ingester sits on a
network with a route, apart from what the operator chose below.

**Direct port access** (`no_proxy`): published ports need a network with a route, so Qdrant
and the ingester also join `papaia-net` then; `doctor rag` warns.

**External identity provider** (`AUTH_PROVIDER=external_oidc`): the override
`docker-compose.ssl-cert.override.yml` clears `OIDC_JWKS_URL`, and the two servers read the
provider's discovery document and keys from the outside. They therefore also join
`papaia-net` with such a provider; `doctor rag` warns. Qdrant and the bridge stay internal.

## The ingester's way out

The ingester alone reads remote sources. It reaches them through papaia-egress
([egress.md](egress.md)) as the source `papaia-rag`:

- **Allow list from the catalog.** `start` renders the hosts the job catalog
  (`ai/rag/catalog/jobs.yaml`, edited in papaia-manager) names: the URL of a WebDAV or
  http source, the endpoint of an S3 source (`<bucket>.s3.<region>.amazonaws.com`,
  `s3.<region>.amazonaws.com` and `s3.amazonaws.com` without one), `<account>.blob.core.windows.net`,
  Google's API hosts for Google Drive, `graph_url` and `login_url` for SharePoint and OneDrive,
  the host and port of an sftp (22), smb (445), ftp (21) or imap source (993, 143 with
  STARTTLS), plus `RAG_INGEST_EGRESS_ALLOW` of the root `.env` (`host:port,host:port`, a range
  as `host:first-last` with at most 64 ports).
- **After a new source.** A source added or changed in the manager is reachable once the
  list is rendered again: `papaia-ctl rag egress` does that alone (the proxy reads the new
  list within seconds, nothing restarts), `start` does it as well. Until then a run fails
  with the error `egress_refused: not_allowed <host>:<port>: ...`, which papaia-manager shows
  with the run together with this step, and the proxy writes an audit row `not_allowed` with
  the source `papaia-rag` and the host. An internal address that is not opened fails with
  `egress_refused: blocked_address` instead (next point).
- **Sources in the company network.** papaia-egress refuses every address that is not global
  (RFC 1918 and the like) unless the operator opens its range. A Nextcloud in the LAN, the
  common case, needs one entry in `$PAPAIA_CONFIG_DIR/security/egress-internal-targets.yaml`:

  ```yaml
  - name: nextcloud-lan
    ranges: [192.168.10.20/32]
    addons: [papaia-rag]
  ```

  then `papaia-ctl rag egress`. Open the single address, not the whole LAN. A range inside
  the subnet pool of the stack (`PAPAIA_SUBNET_POOL`) is refused.
- **Tunnels only.** The proxy only tunnels (`CONNECT`), and a tunnel carries any TCP
  protocol. Sources over WebDAV, S3, Azure Blob, Google Drive, SharePoint, OneDrive and http
  reach it over https. **sftp, ftp, smb and imap** sources pass it too: the ingester (from
  qdrant-ingest 1.4.0) dials the tunnel itself, with TLS of imap end to end inside it
  ([ADR 0048](adr/0048-separate-the-rag-system-by-network-key-and-route-class.md)
  decision 23). A file server in the LAN, the usual place of an SMB share, needs its address
  opened like the Nextcloud above:

  ```yaml
  - name: fileserver-lan
    ranges: [192.168.10.30/32]
    addons: [papaia-rag]
  ```

  Name the server by its full name (`fs01.firma.local`) or its address, not by a NetBIOS
  name (`FS01`): a name of one label is a service name of the stack to the allow list and is
  refused (`doctor rag` names it).
- **ftp in passive mode** opens its data connections to ports the server announces. Set the
  server's passive range to at most 64 ports and add it:
  `RAG_INGEST_EGRESS_ALLOW=ftp.firma.local:50000-50031`. `doctor rag` names an ftp source
  without such an entry.
- **Plain http** cannot pass the proxy. Either reach the same files over https, or set
  `RAG_INGEST_DIRECT_ROUTE=true` in the root `.env` and run `start`: the ingester then also
  joins `papaia-net`, which has a route out of the host. `doctor rag` warns while it does,
  and names every catalog source that cannot pass the proxy while it does not.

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

Up to search server 0.5 and ingester 1.1 the images send no class per request, so every
request counts as `internal`, the default class of a collection. From search server 0.7.0
and ingester 1.4.0 on they name the class of the collection in `x-papaia-data-class`; the
keys then declare `professional_secret` for every embedding route, and the gateway judges
each request by the collection it embeds for against the class of the route
(Fidonis/papaia#864). A collection above `internal` is therefore embedded only on a route
of at least its class: set `papaia_max_class` of a local embedding route in the overlay (see
below) or `PAPAIA_MODEL_MAX_CLASS`. `start` and `doctor model_gateway_classes` keep
judging the keys by `internal` (`personal` for the personal model), the class every
installation sends.

**Personal collections.** From qdrant-mcp-rbac 0.7.0 on the search server keeps one
collection per person (`add_personal_document`) with the class `personal` in
`x-papaia-data-class`. A new collection records the model in `PERSONAL_EMBEDDING_MODEL` and is
filled and searched with that name from then on. `start` sets it to the **model behind
`papaia-embed`** (for example `nomic-embed-text`), so another `PAPAIA_DEFAULT_EMBED_MODEL` later
does not mix vectors of two models in one collection. It stays `papaia-embed` where

- no single embedding route has the same `litellm_params` as the alias, or
- the route of the model takes a lower class than the alias, up to `personal`: set
  `papaia_max_class` for the model, not only for the alias.

From that pinned release on, the need of `papaia-rag-search` for `papaia-embed` and for that
model declares `personal`, so `papaia-ctl start` and `papaia-ctl doctor model_gateway_classes`
name each of the two routes while its class is below `personal`; the gateway would refuse those
requests with `class_exceeded`. Give a route that class only when it stays inside the
installation. The alias copies the entry of the model, with its class; an overlay entry
replaces the generated one, so it repeats the parameters. One that holds only `model_info`
leaves the model, or the alias it names, without parameters. Take the whole `litellm_params`
of the model from the rendered `$PAPAIA_CONFIG_DIR/ai/litellm/config.yaml`:

```yaml
# $PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml
model_list:
  - model_name: nomic-embed-text      # the model PAPAIA_DEFAULT_EMBED_MODEL names
    litellm_params:                   # every key of the rendered entry
      model: <model>
      api_base: <api_base>
      api_key: <api_key>
    model_info:
      mode: embedding
      papaia_max_class: personal
```

A collection that already records `papaia-embed` keeps that name. While one exists
(`papaia-ctl doctor rag --json` lists the model of each collection), keep the alias on the
model that filled it: a model with the same vector size is not noticed, and the search then
compares vectors of two models. A collection that records the name of a model needs that
route as long as it exists: keep the model in the gateway after another one became the
default (`papaia-ctl doctor rag` fails for a recorded model without a route).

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
([model-gateway.md](model-gateway.md#an-inference-host-of-your-own); in a distributed
installation only with LiteLLM on the controller node) and reachable over `https`, or over
plain `http` at a private address of the LAN (below). For a model `bge-m3` that the Admin UI
sent to a vLLM server:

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
conversation uses. So the render gives the chat's MCP entry of the search server one static
header: the **lowest** route class among the models of the gateway
([model-gateway.md](model-gateway.md#data-class-of-a-route)).

The search server may come from the profile `rag` or from an add-on, and the value and the
rules of this section are the same for both. Only the name of the entry differs:

| Search server | MCP entry of the chat |
|---|---|
| profile `rag` | `Qdrant` |
| add-on `qdrant` or `qdrant-connect` | `mcp-qdrant`, generated from the platform catalog and named after the audience |

No other tool server gets the header. A search server older than qdrant-mcp-rbac 0.7.0 does
not read it.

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
  Qdrant:        # mcp-qdrant with the search server of an add-on
    headers:
      X-Papaia-Route-Class: confidential
```

A value off the scale stops the render. A value above the computed one is rendered, and both
the render and `papaia-ctl doctor rag` warn about it, because collections up to that class
then reach every model of the chat. With the search server of an add-on and the profile `rag`
off, `doctor rag` reports this route class while the profile `librechat` is on, and leaves out
the checks of the profile `rag`. The
change of the overlay is a configuration change like any other and belongs in the change
record of the installation.

**Follow-up.** LibreChat binds MCP servers to model specs (`modelSpecs.list[].mcpServers`). A
later step can offer the search server only in model specs whose models all have a route at
or above the class of the collections, with one header per spec, instead of one header for the
whole chat. That needs a key of its own for the chat and is not part of this release.

## Reranking

The text searches of the search server (`search_collection_by_text` and the search of the
personal collection) fetch `RERANK_CANDIDATES` hits (50) and let a reranker order them
(ADR 0048 decision 21):

- **Route.** The alias `papaia-rerank` maps onto `PAPAIA_DEFAULT_RERANK_MODEL` of the root
  `.env`. The shipped model is `bge-reranker-v2-m3` (multilingual, about 440 MB, LocalAI's
  llama.cpp backend, `src/ai/localai/models/bge-reranker-v2-m3.yaml`); naming it adds its
  download to LocalAI's list. `setup --local-ai` names it when the variable is empty, and
  `--no-local-ai` drops it again; a reranker the operator named stays. Another reranker is an entry of the LiteLLM overlay with
  `model_info.mode: rerank`.
- **Key.** The search server's module key holds every route of mode `rerank`, with the class
  of its embeddings; `/v1/rerank` is a route module keys may call. The generated
  override `docker-compose.rag-net.override.yml` sets the search server's `RERANK_MODEL` to
  `papaia-rerank` only while that route exists; without it the search server does not
  rerank.
- **Class.** Every rerank request names the class of its collection in
  `x-papaia-data-class`. The class guard refuses texts above the class of the reranker's
  route (`class_exceeded`, one audit row of the source `litellm`); the search answers in its
  own order then. A hosted reranker at `public` never sees an internal or confidential
  text. The shipped reranker runs on the host, yet its route starts at `internal` like every
  route (ADR 0031: only the operator raises a class), so confidential collections are
  searched without reranking until the operator raises it, for example in
  `overlay/ai/litellm/config.yaml`:

  ```yaml
  model_list:
    - model_name: papaia-rerank
      litellm_params:
        model: hosted_vllm/bge-reranker-v2-m3
        api_base: http://localai:8080/v1
        api_key: os.environ/LOCALAI_API_KEY
      model_info:
        mode: rerank
        papaia_max_class: confidential
  ```

  or for every route with `PAPAIA_MODEL_MAX_CLASS`.
- The kit names no feature `rerank`, so the catalog does not list a reranker; no other
  module finds it there.

## Search test and tuning in the manager

The manager's search test, gold-set runs, tuning wizard and knowledge-map drafts call the
search server with the signed-in person's token, exchanged by `papaia-manager` for the
audience `mcp-qdrant`, so the person's grants apply as in the chat. While the profile is on,
the realm sync sets that exchange right itself: the platform pairing
`papaia-manager -> mcp-qdrant` (effect r) and the optional scope `aud-mcp-qdrant` of the
manager's client (`lib/rag_manager_access.py`). Without it Keycloak refuses the exchange and
those pages report that the manager could not sign in at the search server.

## Workflows that read the knowledge base

A workflow that starts without a person, for example on a changed document, reads the
knowledge base as Flow's service account `svc-flow-knowledge`. It is the one account that
may hold the audience `mcp-qdrant`, for reads only (Fidonis/papaia#1000;
[architecture.md](architecture.md#declared-service-accounts)). The realm sync creates it
once the installed Flow release declares it. While the profile `rag` is on, it assigns the
account the audience and lists it with the effect `read` in the client effects of the search
server. The search servers of the add-ons `qdrant` and `qdrant-connect` have no client
effects, so their audience stays closed to the account.

Two steps stay with the administrator:

1. **Pair Flow with the search server**, as for workflows that act as a person:
   `papaia-ctl pairing approve --client=flow-engine --audience=mcp-qdrant --effects=r`.
   Flow asks for a token of this audience only while the pairing stands. The pairing does
   not open or close the audience for the account in the realm; to take the access away,
   revoke its grants.
2. **Grant the account read access per collection.** The account holds no role, so the grant
   names the account itself: `user:<user id>`, with access `r`. The user id is shown by
   `papaia-ctl service-account list`. In papaia-manager, add a holder of the type *person*
   with that id to the access rights of the collection; through the tools, a collection
   administrator calls `grant_access` with `role: user:<user id>`. The name
   `service-account-svc-flow-knowledge` as a holder is read as a role and grants nothing.

The grant names the id, not the name: after the account was removed and created again, for
example by uninstalling and installing Flow, grant it again. On a collection filtered by
identity, the account sees only the documents whose persons name
`service-account-svc-flow-knowledge`. Flow names no route class, so the search server
applies its default, `internal`, and refuses a collection above it. That is what Flow sends,
not a limit on the account: grant only collections that the workflows may read.

While the account holds the audience, the scope `aud-mcp-qdrant` maps no role that a pairing
names (`--roles`,
[ADR 0040](adr/0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md)), for no client:
a mapped role would reach the account's token if the account holds it, and would take the
audience from that token if it does not. `papaia-ctl realm sync` names the roles it leaves
out. A collection that persons reach through the workplace only by such a role needs a grant
that names the person (`user:<user id>`) or a role the workplace's tokens carry anyway.

## Web search beside the RAG system

Web search gives the chat a search and a scraper (`FirecrawlMCP`, profile `librechat-websearch`),
which fetch pages from outside. A conversation can use them and the search server together.
While both run and the chat's route class is above `public`, `papaia-ctl doctor rag` warns.
Keep the web search in an installation whose collections are `public`, or set the header to
`public` while it runs.

The render keeps the two apart where a new chat starts (Fidonis/papaia#862): a model spec
that names the search server (`Qdrant`, or `mcp-qdrant` of an add-on), itself or through
`chat.default_mcp_servers`, gets no web search and no scraper from the installation defaults
while the header of that entry is above `public`; without a header the search server's
default class `internal` applies, so they are left out too. A spec that sets `webSearch: true` or names `FirecrawlMCP` itself keeps
them; the warning of `doctor rag` stays. A person can still switch the web search on in a chat:
LibreChat offers every tool of the configuration, so the preselection is a default, not a
barrier.

## Audit rows of the search server

From qdrant-mcp-rbac 0.7.0 on the search server writes one `papaia.audit/1` row per access
decision (reads it refuses, changes of grants and of the data class of a collection) as the
audit source `mcp-qdrant` ([audit.md](audit.md)). The profile prepares it already:

- `start` issues the client certificate of `mcp-qdrant` into
  `$PAPAIA_CONFIG_DIR/infra/audit/clients/mcp-qdrant/`, mounted read-only at
  `/run/papaia/audit` (`AUDIT_TLS_DIR`);
- the outbox lies on the named volume `qdrant-mcp-audit` at `/var/lib/qdrant-mcp-rbac`
  (`AUDIT_OUTBOX_PATH`); `qdrant-ingest-init` hands it to 999:999, the user of the image,
  before the server starts, so a volume made while 0.5.3 ran is writable for 0.7.0;
- `qdrant-mcp` joins `papaia-audit-ingest-net` to reach `papaia-audit:8443`
  (`AUDIT_INGEST_URL`), as `AUDIT_SOURCE=mcp-qdrant`.

The same release reads `RBAC_DEFAULT_ROUTE_CLASS=internal`, `RBAC_MAX_ROUTE_CLASS=
professional_secret` and `RBAC_FENCE_RESULTS=true`, and offers the administrator operation
`set_collection_class`, which sets `data_class` of a collection in `_collection_meta`
(catalog entry `qdrant.collections`). They take effect from 0.7.0 on; the core pins 0.8.0
(Fidonis/papaia#864).

## Group rights from the workplace and Mein Bereich

The search server checks a person's rights on a collection against the grants of the
person's groups (`group:/<path>`, set in the manager) and the `acl_groups` of the documents,
both as full paths (`/sales/purchasing`). It reads the groups from the claim `groups` of the
token. The workplace, Mein Bereich and Flow's engine call it with a token they exchange for
`mcp-qdrant`, and none of these clients maps groups, so the realm sync gives the scope
`aud-mcp-qdrant` the `groups` mapper of the shared person claims, in the access token and
the introspection answer only (`realm_sync.GROUP_AUDIENCES`, Fidonis/papaia#992). An
installation of an earlier core gets it on the next realm sync (`mapper groups set`). Before,
a person whose group holds a grant found nothing; a missing claim counts as no group, so
nobody saw what was not theirs. Grants of groups apply from that sync on, `rw` and manage
grants included. The ingester's scope `aud-mcp-qdrant-ingest` gets no groups.
`acl_groups` must name the groups with their full paths as Keycloak does.

The manager holds the same scope through the platform pair `papaia-manager` -> `mcp-qdrant`,
so its search counts the grants of the person's groups too. The chat gets no groups: its
token names `mcp-qdrant` through a mapper of its own client, not through this scope, so a
group's grant has no effect in the chat.

## Operations of the search server

The catalog entry `qdrant.collections` (`src/ai/rag/exposes.yaml`) declares every operation of
the search server; its `operations.json` is generated from that file. Besides the operations
of 0.5.x and `set_collection_class`, it declares those of qdrant-mcp-rbac 0.7.0 and, marked
below, two of 0.8.0:

| Operation | Effect | Highest data class | What it does |
|---|---|---|---|
| `search_my_collections` | read | `confidential` | one text query over every collection the person may read, or the ones named |
| `search_collection_by_keyword` | read | `confidential` | full-text match on the stored text of one collection, paged |
| `read_document` | read | `confidential` | the pieces of one document in order, paged |
| `outline_document` | read | `confidential` | the headings of one document in order, from qdrant-mcp-rbac 0.8.0 on |
| `check_quotes` | read | `confidential` | whether quotations stand in one document word for word, from qdrant-mcp-rbac 0.8.0 on |
| `upsert_documents` | write | `internal` | writes documents as text into a shared collection; the server embeds them with the collection's model |
| `add_personal_document` | write | `personal` | stores a text in the person's own collection |
| `list_personal_documents`, `search_personal_documents`, `export_personal_documents` | read | `personal` | lists, searches and exports the person's own documents |
| `delete_personal_document` | delete | `personal` | deletes one of the person's own documents |
| `export_personal_data`, `erase_personal_data` | read, delete | `personal` | the personal collection of one person, by `sub`; collection administrators only |

From qdrant-mcp-rbac 0.8.0 on the searches take further, optional parameters, and their
operations have version 2. `mode` (`hybrid` or `dense`) and `rerank` choose how
`search_collection_by_text` searches, `max_per_document` (also `search_my_collections`)
limits the hits of one document, and `phrase` makes `search_collection_by_keyword` find the
words side by side in their order. `phrase` needs a full-text index made for phrases; a
collection without one answers `phrase_not_supported`.

The operations that write into a shared collection, `upsert_documents` and `upsert_points`,
have the highest data class `internal` (before core 1.16.0 `confidential`). A module that
goes by the class of the catalog, such as the workplace, refuses such a write from a
conversation above `internal`. The class of the collection does not change this, and a
ceiling of the operator can only lower it further. The search server does not check this
class itself, and the chat (LibreChat) does not go by it: there a person with a write grant
writes as before. Reading, the person's own documents and the jobs of the ingester are as
before.

Mein Bereich calls the personal operations with the person's token exchanged for
`mcp-qdrant`, through the pairing `papaia-me` -> `mcp-qdrant` with exactly the effects r, w
and d (a write pairing; Fidonis/papaia-me#100). The personal operations take no collection name: the server derives the collection
(`personal-<SHA-256 of sub>`) from the token, and no operation that names a collection reaches
it, not even for an administrator. The pinned 0.8.0 offers them (Fidonis/papaia#864).

**Pairings of the search server and the ingester.** The signed bill of materials of suite
1.16.0 lists these; `papaia-ctl pairing list` shows them with the sha256 to confirm:

| Pairing | Effects | Why |
|---|---|---|
| `papaia-work` -> `mcp-qdrant` | `r`, `w`, `d`, `x` | the workplace offers the search server's tools to the person |
| `papaia-me` -> `mcp-qdrant` | `r`, `w`, `d` (fixed, `realm_sync.PAIRING_EFFECTS`) | Mein Bereich keeps the person's own documents (Fidonis/papaia-me#100) |
| `flow-engine` -> `mcp-qdrant` | `r` | a workflow searches a collection as the delegating person (Fidonis/papaia-flow#69) |

It lists no pairing with `mcp-qdrant-ingest`: the ingester admits only persons with the role
`qdrant-ingest-operator`, and a bill of materials cannot name roles. To let the workplace or
Flow call it, see [The ingester's tool server](#the-ingesters-tool-server).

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
list follows the confirmed pairings whose sides are both installed. The pinned 0.8.0 reads
the file and both settings (Fidonis/qdrant-mcp-rbac#127): a token for `mcp-qdrant` reaches
only the operations of the letters of its pairing.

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
- **The ingester's tool server** gets the same bridge, `qdrant-ingest-tls` (Fidonis/papaia#868):
  `https://qdrant-ingest-tls:8443/mcp` in front of `qdrant-ingest:8300`, with a server
  certificate for that name (`src/ai/rag/pki.yaml`). The catalog entry `qdrant.ingest` names
  it; the chat keeps `http://qdrant-ingest:8300/mcp` (`chat_servers._CHAT_ADDRESSES`). It passes
  the whole port through, not only `/mcp`: the ingester's REST API (`/v1`, its own static token)
  and `/health` answer on the bridge too, on every network it joins. It joins
  Flow's `papaia-flow-p-link` while the pairing `flow-engine` -> `mcp-qdrant-ingest` counts.
  Renewal and placement as for `qdrant-mcp-tls`; Mein Bereich does not call the ingester, the
  workplace does over `<project>-papaia-rag-work`.
- **Workplace.** The bridge joins `<project>-papaia-rag-work`, the network it shares with
  `papaia-work-bff` while `rag` and `work` run ([networks](#networks)).
- **Distributed installations:** the bridge runs on the controller, like every service of the
  profile `rag`, and so do Mein Bereich, the workplace and, without `--node`, papaia Flow:
  they reach it there without a route of the link gateway. Flow installed on another node cannot reach it;
  the render then leaves the bridge off Flow's network and warns (ADR 0048 decision 18,
  [distributed.md](distributed.md#add-ons)).

## Start page widget

The entry `qdrant.collections` declares one widget for the start page of the workplace
(Fidonis/papaia#869, kit contract `exposes.md`, section Widgets):

| Field | Value |
|---|---|
| `id` | `my-documents` (known as `qdrant.collections/my-documents`) |
| `title` | "Meine Dokumente" / "My documents" |
| `operation` | `list_personal_documents`, with `input: {limit: 1000}` |
| `content_type` | `count`: the answer's `count` |
| `refresh` | 300 seconds (the default) |
| `visible_for_roles` | `rag-user` |

- **The number is capped.** `list_personal_documents` counts the documents of one page, and
  1000 is the largest page the operation takes: a person with more documents would see 1000.
  The workplace also refuses an answer larger than its result limit (256 KiB by default),
  which the listing reaches at several hundred documents; the widget then shows its error
  state. A true total needs a counting operation of the search server.
- **The role `rag-user`** ("Use the knowledge base") is declared in `roles[]` of the same
  entry. It decides only whether the start page shows the widget; the search server still
  checks the person on every call against its grant list. The realm sync creates it while the
  profile `rag` is on, as a role of `papaia-rag` (`realm_sync.CORE_PROFILE_ROLE_OWNERS`), and
  puts it into the token scope of the module clients like the role of a module's widget. It
  is no composite and joins neither `papaia-admin` nor the default roles: operators assign
  it, like `work-user`. With an external identity provider, create it there (`setup` names
  it). The profile has no module of its own: the sync plans only its roles, the clients
  `mcp-qdrant` and `mcp-qdrant-ingest` stay the realm template's.
  The sync creates roles and does not delete them: once the profile is off again, the role
  stays in the realm with its assignments, out of every token scope; delete it there if it is
  no longer wanted.
- **The call.** The workplace calls the operation as the person who looks at the start page,
  with the person's token exchanged for `mcp-qdrant`. Without a confirmed pairing
  `papaia-work` -> `mcp-qdrant` with at least the effect `r`, the widget shows its error state.
- **The data class of the call.** A personal collection holds data of class `personal`, so the
  call needs a route class of at least `personal` (header `X-Papaia-Route-Class`); without the
  header the server applies `RBAC_DEFAULT_ROUTE_CLASS` (`internal`) and refuses it with
  `class_exceeded`. papaia-work sends the header with a widget call from 0.6.0 on, with no more
  than the maximum class an administrator approved the search server with. Approved up to
  `internal`, the widget shows 0 to a person without documents and its error state to a person
  who has some: raise the class to `personal` in the workplace (*Verwaltung › Werkzeuge*).
- **Rendering.** The catalog carries the widget while the profile is on, except while a
  reader of an older kit is installed that refuses a catalog with widgets: a core
  profile with such a pinned image (`catalog.NO_WIDGETS_PROFILES`, none today) or an active add-on
  such as Data, Assist before 0.2.0, Flow before 0.2.0 or Studio before 0.3.0
  (`catalog.OLD_READER_ADDONS`). Then the core leaves every widget out. The workplace shows
  widgets from papaia-work 0.6.0 on.

A widget listing the person's collections needs an operation that answers in a shape a widget
reads (`items` with `title`); `list_collections` answers with `collections`.

## Documents from other modules

papaia-manager offers `rag.uploads/put_document@1` (Fidonis/papaia-manager#332): another
module, such as a Flow workflow with its service token or a person's delegated token, puts one
document into the folder of an ingest job, and the job runs. The core wires it while the profile
`manager` is on (ADR 0048 decision 16, Fidonis/papaia#881):

- **Catalog.** `src/manager/exposes.yaml`, a copy of the manager's `catalog/exposes.yaml`,
  declares the entry `rag.uploads` (kind `rest`, `https://manager-tls:8443`, audience
  `papaia-manager-api`, persons and services, effect `write`, `data_class_max: confidential`).
- **TLS bridge.** The manager has no TLS listener and a caller sends a person's token only
  over TLS, so the profile `manager` runs `manager-tls`, built like the bridge of the
  search server (HAProxy in TCP mode, `src/manager/manager-tls/haproxy.cfg`), with a
  server certificate of the platform PKI for that name (`src/manager/pki.yaml`, Fidonis/papaia#952).
  It sits on the core network, where the manager is, and passes the whole port through: the
  manager's pages (behind their own sign-in) and `/health` answer on it as well. The manager's
  own pages stay behind the edge proxy at `MANAGER_PUBLIC_URL`. After `papaia-ctl pki renew`
  restart it (`docker restart <project>-manager-tls-1`) within the 30 days before the old
  certificate ends. With `PAPAIA_PKI_MODE=external` supply the certificate below
  `pki/external/core/manager-tls/` ([pki.md](pki.md)).
- **Allow list.** The manager checks every token with the kit's check chain against
  `security/manager-api/azp-allowlist.json`, which it reads through its mount of the
  configuration directory. `start` writes it empty before the first realm sync, so the manager
  refuses every token; the realm sync names the clients of confirmed, assigned pairings with
  their effects (`flow-engine` with `w` becomes `{"flow-engine": ["write"]}`) and takes a
  revoked one out on the same run. The list goes with the profile.
- **Realm.** The naming register of the vendored kit 0.6.0 lists `papaia-manager-api`, so the
  realm sync keeps its bearer-only client and gives paired clients the exchange scope
  `aud-papaia-manager-api`.
- **Network.** While a pairing of an add-on's client with the audience counts,
  `manager-tls` joins that add-on's network, so the catalog address resolves there; the
  manager itself joins no add-on network. For Flow it is the network `papaia-flow-p-link` of its
  link bridge (`flow-engine -> papaia-manager-api` with `w`, in the bill of materials since
  1.15.0). Flow's link bridge must trust the platform CA for the name `manager-tls`
  and reach the address from its own network; that is Flow's side.
- **Approval per job.** The manager admits a client for a job only after an administrator
  approves it on the job's Overview tab; the pairing alone puts no document anywhere.

## The ingester's tool server

The catalog lists the ingester as `qdrant.ingest` (`src/ai/rag/exposes.yaml`, the entry of the
ingester's `docs/catalog.md`, Fidonis/papaia#868) at `https://qdrant-ingest-tls:8443/mcp`, the
TLS bridge above: its jobs and runs, `trigger_reindex`, the
standard operations `describe_access` and `check_access`, and the events `document.added`,
`document.updated` and `document.removed`. The chat reaches it through the server the core
generates from that entry (`mcp-qdrant-ingest`); the profile's chat fragment names only the
search server. Every operation needs the realm role `qdrant-ingest-operator`.

The workplace and Flow reach it only through a pairing you approve by hand, because the bill of
materials lists none. Name the role with it, or the exchanged token does not carry it and the
ingester refuses the call:

```sh
papaia-ctl pairing approve --client=papaia-work --audience=mcp-qdrant-ingest --effects=r \
    --roles=qdrant-ingest-operator
papaia-ctl start
```

For Flow, use `--client=flow-engine`. If both are paired, name the role in both: only roles that
every pairing with the audience names take effect. A token carries the role only if the person
holds it. A pairing recorded without the role has to be revoked first
(`papaia-ctl pairing revoke`). The ingester does not check which client calls it, so `r` does
not keep a paired client from `trigger_reindex`; the person's role decides there.

## Source credentials from the connection registry

A job of the ingester may name a credential of the connection registry
(`${connect:<account>}`, Fidonis/qdrant-ingest#83) instead of a stored secret. The ingester then
asks the registry with the service account `svc-rag-ingest` for the accounts that account owns,
never for a person's account (ADR 0048 decision 17, Fidonis/papaia#879):

A person with the role `connect-admin` adds such an account in the management panel. It needs
papaia-manager 1.14.1, the profiles `manager` and `connect` on the same host, and the confirmed
pairing `papaia-manager` -> `papaia-connect` (`r`, `w` and `d`), which the bill of materials lists
from suite 1.16.1 on. In 1.16.0 the panel cannot add them: keep the source credentials in
`secrets.yaml` there.

- **Account.** While `rag` and `connect` are on and the core's naming register lists
  `svc-rag-ingest` for `papaia-rag`, the realm sync keeps the client: client credentials only,
  audience `papaia-connect` and nothing else, no role, no group. It authenticates with
  `QI_CONNECT_CLIENT_SECRET` from `ai/rag/.env`, which the sync generates once and never
  replaces. Without one of the profiles or the register entry the client goes; the value stays.
- **Registry.** Under the same condition the registry gets `svc-rag-ingest=rag` in
  `CONNECT_SERVICE_CLIENTS` and `rag` in `CONNECT_PERSON_TOKEN_SERVICES`.
- **Wiring.** While the registry runs on the host as well, lib/rag_network.py puts the
  ingester and the registry on the internal network `<project>-papaia-rag-connect` (the
  ingester never joins `papaia-connect-net`, which has a route out), mounts the ingester's
  client certificate of the platform PKI (src/ai/rag/pki.yaml, issued while `connect` is on)
  and a CA file with the platform CA and the local CA (`ai/rag/connect-trust/ca.pem`), and
  sets `QI_CONNECT_URL=https://connect:8080`, `QI_CONNECT_TOKEN_URL` (the bundled Keycloak)
  and the paths. Only with the bundled identity provider.

The register entry comes with papaia-kit 0.5.0 and later; the core and the pinned papaia-connect
both vendor such a release.

## Text of personal documents

Mein Bereich uploads a person's own PDF, DOCX or ODT file to the search server
(`add_personal_document` with `file: {name, content_base64, media_type}` instead of `text`,
Fidonis/papaia-me#101, Fidonis/qdrant-mcp-rbac#129); the search server extracts the text and
stores it in the person's collection. Me itself gets no extraction and no new network: it
calls the operation of the catalog as before, and offers files only while the catalog entry
declares `file`, which `src/ai/rag/exposes.yaml` does.

| Setting of `qdrant-mcp` | Value | Meaning |
|---|---|---|
| `RBAC_EXTRACT_URL` | `http://qdrant-ingest-tika:9998` | Tika on `papaia-rag-extract-net`, the same server as the ingester's and the workplace's |
| `RBAC_EXTRACT_MAX_BYTES` | `20971520` (20 MiB) | a larger file is refused before Tika sees it |

The search server joins `papaia-rag-extract-net` for it. The network stays internal: no route
out of the host, and the extractors still reach nothing but their callers. A file that makes
Tika fail harms Tika, not the search server, which only receives the text.

The pinned qdrant-mcp-rbac 0.8.0 reads both settings and accepts a file in
`add_personal_document` (Fidonis/papaia#864).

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

The pinned ingester 1.5.0 reads `QI_DOCLING_URL` (Fidonis/papaia#864).

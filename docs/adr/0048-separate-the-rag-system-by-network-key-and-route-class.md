---
adr: 0048
title: Separate the RAG system by network, key and route class
status: Proposed
date: 2026-12-18
deciders:
  - WilhelmSebastian
tags:
  - security
  - rag
  - model-gateway
supersedes: null
superseded_by: null
---

# 0048. Separate the RAG system by network, key and route class

## Context

The profile `rag` ([ADR 0004](0004-rag-system-as-optional-core-profile.md)) runs Qdrant, the
search server `qdrant-mcp`, the ingester `qdrant-ingest` and the text extractor Tika. Until
1.14 all of them shared `papaia-net`, which has a route out of the host; the two servers
called the model gateway with its master key, so the class guard of
[ADR 0031](0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)
judged none of their embeddings; and the chat handed the search server no route class, so
the search server could not tell which collections the models of the chat may receive.

Collections now carry a data class (`_collection_meta.data_class`, default `internal`, the
scale of the kit), and the search server returns only collections whose class is at most the
route class in the header `X-Papaia-Route-Class` (qdrant-mcp-rbac 0.7.0).

## Decision

1. **Extraction network.** The text extractors sit on `papaia-rag-extract-net`, an internal
   network whose only other member is the ingester. They reach no other service and nothing
   outside the host. `doctor rag` fails when an extractor is on a network that is not
   internal. The search server, the ingester and Qdrant keep `papaia-net` for now (reasons in
   `docs/rag.md`).
2. **Module keys.** The search server and the ingester embed with module keys of their own
   (ADR 0031, amendment 2).
3. **Route class of the chat.** The render gives the chat's MCP entry of the search server one
   static header `X-Papaia-Route-Class` with the lowest route class among the models of the
   gateway, `public` when the chat has an endpoint outside the gateway or no route. One
   hosted route at `public` therefore lowers the class for the whole chat. The operator may
   set the header in the overlay; a value off the scale stops the render, a value above the
   computed one is rendered and reported by the render and by `doctor rag`. Binding the
   search server to model specs, with one header per spec, is a later step that needs a key
   of the chat's own.
4. **Web search.** While the chat's web search or scraper runs beside a route class above
   `public`, `doctor rag` warns. The two are not separated technically in this release.
5. **Encryption at rest.** `doctor rag_encryption` warns when Docker's data root, where the
   volumes of the profile lie, is neither on dm-crypt/LUKS nor on an encrypted ZFS dataset.
6. **Layout extraction.** docling-serve is offered as the profile `rag-docling`, on the
   extraction network with the hardening of decision 1 and without connections of its own.
7. **Audit rows of the search server.** The profile issues the audit certificate of the
   source `mcp-qdrant`, the audience it serves itself, and gives the search server an outbox
   volume and the audit network; the search server writes rows from 0.7.0 on.
8. **Personal collections.** The search server embeds the personal collections of 0.7.0 with
   the gateway's local embedding alias `papaia-embed` (`PERSONAL_EMBEDDING_MODEL`). The class
   its module key declares for that alias follows the pinned release: `internal` while the
   pinned release sends no class header, at least `personal` from 0.7.0 on, so that `start`
   names a route below `personal`. The core never raises the class of the route itself; the
   operator decides whether the model may receive personal data (ADR 0031). From 1.16.0 on the
   core names the model behind the alias instead, where one embedding route has the same
   deployments and takes the class of the alias up to `personal`: a collection records the name
   it was embedded with, and behind an alias another model of the same vector size would go
   unnoticed (Fidonis/papaia#984). Collections that record the alias keep it.
9. **Internal signing keys.** Both servers get the internal address of the identity
   provider's signing keys (`OIDC_JWKS_URL` of the root `.env`), cleared for an external
   provider. The issuer is still checked against the public URL.
10. **Mein Bereich as a client of the personal collection.** The pair `papaia-me` ->
    `mcp-qdrant` holds exactly the effects r, w and d (`realm_sync.PAIRING_EFFECTS`): the
    search server does not limit the operations of a client, so a narrower pairing would
    grant the same token and only skip the second person a write pairing needs. The pairing
    comes from the bill of materials of the release that pins 0.7.0.
11. **Approved callers and client effects follow the pairings.** `catalog render` names in
    `azp` of every entry with an `audience` the clients of the pairings with that audience
    that the realm sync counts and assigns: confirmed (a self-approved write pairing only
    while `approvals.four_eyes` is off), both sides installed, sorted, at most 100; never
    from a manifest, and no `azp` without such a pairing (Fidonis/papaia#880). The plan is
    built offline (`realm_sync.installation_plan`), so with an external identity provider the
    same rule applies: the confirmed pairings whose sides are both installed. The add-on
    allow lists (`lib/addon_azp.py`) now follow the same rule there too, instead of staying
    empty; whether the provider lets a client exchange stays the operator's step. `pairing
    approve`, `pairing revoke` and the realm sync render the catalog again; as root
    (`sudo`, the second person) the catalog follows with the next `start`. The search server
    reads the same pairings as its client effects: the list of `mcp-qdrant` in
    `security/addon-azp/mcp-qdrant/`, mounted read-only as a folder and replaced by rename
    (`RBAC_CLIENT_EFFECTS_FILE`, Fidonis/qdrant-mcp-rbac#127). The chat is set with
    `RBAC_CLIENT_EFFECTS=librechat=rwdm`: it holds the audience through its audience mapper,
    not through a pairing, and `manage` keeps the break-glass role `qdrant-admin` usable in
    the chat. Strict mode (`RBAC_CLIENT_EFFECTS_STRICT`) stays off: an unknown client reads
    only, until every caller of the search server is paired.
12. **Source of the ingester's events.** The core renders `QI_EVENTS_SOURCE` as
    `urn:papaia:addon:<entry slug>` (`urn:papaia:addon:qdrant-ingest`), the source Flow
    derives from the entry and the only one its receiver accepts; the rule is the same for
    add-ons and core profiles (`docs/events.md`, Fidonis/papaia#882).

13. **The search server extracts personal documents.** Mein Bereich hands a person's own
    file to the search server (`add_personal_document` with `file`), not to an extractor:
    Me gets no extraction and joins no network of the profile (Fidonis/papaia-me#101). The
    search server joins `papaia-rag-extract-net` and calls Tika there (`RBAC_EXTRACT_URL`),
    with a size limit set by the core (`RBAC_EXTRACT_MAX_BYTES`, 20 MiB). The network stays
    internal; its members are the two callers and the extractors. This amends decision 1,
    whose only peer of the extractors was the ingester.

14. **A TLS bridge in front of the search server.** The core has no link bridge of its own;
    it combines two patterns it has: the HAProxy of the link gateway and a server
    certificate of the platform PKI requested in a core `pki.yaml`. The profile runs
    `qdrant-mcp-tls`, HAProxy in TCP mode that ends TLS on 8443 with the certificate for
    `qdrant-mcp-tls` and passes the bytes to `qdrant-mcp:8000`; it parses nothing and holds
    no token. The catalog entry `qdrant.collections` names
    `https://qdrant-mcp-tls:8443/mcp` under both security profiles; the chat keeps the plain
    address. Mein Bereich trusts the bridge's CA through
    `personal-settings/module-ca/qdrant.collections.pem`. The bridge joins the network of
    the add-on whose client is paired with `mcp-qdrant` while that pairing counts (papaia
    Flow's `flow-engine`), never the plain search server. The search server is unchanged;
    a listener of its own was not chosen, so that the server keeps one way of serving and
    the certificate handling stays in the core.
    *Amended:* for papaia Flow the bridge joins `${PAPAIA_PROJECT:-papaia}-papaia-flow-p-link`
    instead of Flow's app network: Flow sends a person's token only from its component
    `provider-link`, which is on that network alone (Fidonis/papaia-flow#69). The bridge
    stays the only core service there (`gen_override.PAIRED_SERVER_NETWORKS`); an add-on
    without such an entry keeps the bridge on its app network.
    *Amended (Fidonis/papaia#868):* the ingester's tool server gets the same bridge,
    `qdrant-ingest-tls` in front of `qdrant-ingest:8300`, with its own server certificate.
    The catalog entry `qdrant.ingest` names `https://qdrant-ingest-tls:8443/mcp`; the chat
    keeps the plain address. It joins Flow's `papaia-flow-p-link` while the pairing
    `flow-engine -> mcp-qdrant-ingest` counts. Mein Bereich does not call the ingester, so no
    module CA is written for it.
15. **The ingester reaches Flow's event receiver.** While the core send of `rag` counts,
    the core override of the add-on that receives events at an own service puts
    `qdrant-ingest` on the internal networks with a name that this service joins, without
    the add-on's app and egress networks: for Flow `papaia-flow-modules`, where
    `flow-link-in` listens. The ingester sends signed events there; the relay passes them to
    Flow's ingress, which checks the signature. The direction is the core's: a core profile
    has no manifest with `networks.join_addons`, and the receiver stays unchanged.
16. **Other modules put documents through the manager.** The profile `manager` declares the
    manager's service routes in the catalog (`src/manager/exposes.yaml`, a copy of the
    manager's `catalog/exposes.yaml`): `rag.uploads/put_document@1`, audience
    `papaia-manager-api`. While the naming register lists the audience, the realm sync keeps
    its bearer-only client (the realm template has none) and assigns `aud-papaia-manager-api`
    to the clients of confirmed pairings. The manager's azp allow list lies in a folder of its
    own, `security/manager-api/azp-allowlist.json`, the path the manager reads through its
    mount of the configuration directory; the core writes it like the add-ons' lists: empty
    before the first realm sync, with the effect names of the pairings afterwards
    (`w` -> `write`). The manager joins the network of an add-on whose client is paired with
    the audience, as the TLS bridge does for `mcp-qdrant`. No read-only mount of its own:
    the manager runs `papaia-ctl` itself and writes the configuration directory, so a
    read-only folder would stop its own realm sync, and it gains no right it does not have.
    *Amended (Fidonis/papaia#952):* the catalog names the manager over TLS,
    `https://manager-tls:8443`, a bridge like the one of decision 14 in front of
    `papaia-manager:8000`. The bridge, not the manager, joins the network of a paired
    add-on. Unlike the bridges of the RAG system it sits on the core network, where the
    manager is: the manager is not part of that system (decision 19 does not cover it),
    what reaches the manager there gains nothing by the bridge, and a network of its own
    would take a block of the address pool from every installation with a manager.
17. **The ingester's account at the connection registry authenticates with a client
    secret.** While `rag` and `connect` are on and the naming register lists
    `svc-rag-ingest` (owner `papaia-rag`), the realm sync keeps it as a core account
    (`CORE_ACCOUNTS`, lib/rag_ingest_account.py): client credentials only, exactly one
    audience mapper for `papaia-connect`, no role, no group. Declared service accounts use
    `private_key_jwt` (docs/architecture.md); this one takes a client secret,
    `QI_CONNECT_CLIENT_SECRET` in `ai/rag/.env`, generated once by the sync, because the
    ingester's registry client knows no other method. The sync account
    `svc-papaia-realm-sync` is the precedent. The secret reaches nothing but a token for the
    registry, which also demands a client certificate of the platform CA and admits the
    account only for the accounts it owns (`CONNECT_PERSON_TOKEN_SERVICES` with `rag`).
18. **In a distributed installation the bridge is reached on the controller, not through the
    link gateway.** Its callers are Mein Bereich and papaia Flow. The profiles `rag` and `me`
    are controller-only, so me-web dials `qdrant-mcp-tls:8443` on its own node. Flow is an
    add-on, which the link gateway does not serve (its routes join catalogue services), and
    whose network exists on its node only; without `--node` it is installed on the
    controller. The render joins a server of `PAIRED_CORE_SERVERS` to an add-on's network
    only on the server's node and otherwise warns with the pairing, instead of naming a
    service the node does not run. A gateway route for add-ons would need a placement rule
    for add-on callers first. (Since [ADR
    0062](0062-carry-the-networks-of-an-add-on-over-the-link.md) the link carries the joined
    server to Flow on another node.)
19. **Qdrant, the search server, its bridge and the ingester have no route out of the host.**
    With the pins that read the internal signing keys (decision 9) they leave `papaia-net`
    for `papaia-rag-net`, an internal network of the fragment. A generated override
    (`docker-compose.rag-net.override.yml`, lib/rag_network.py) attaches exactly the peers
    that call into the profile or that it calls, and only while their profile runs on the
    host: Keycloak, LiteLLM, LibreChat, papaia-manager, me-web, the edge proxy and the link
    gateway. `doctor rag` fails when one of the four services sits on a network with a
    route, apart from what the operator chose (decision 20, direct port access).
    *Amended (Fidonis/papaia#868):* the workplace calls the catalog addresses of the
    profile, which are the two TLS bridges of decision 14, and had no network with them
    once the bridges left `papaia-net`. It does not become a peer on `papaia-rag-net`,
    which would open Qdrant and the plain ingester to it as well. While `rag` and `work` run
    on the host, the override puts `papaia-work-bff`, `qdrant-mcp-tls` and
    `qdrant-ingest-tls` on an internal network of their own, `<project>-papaia-rag-work`.
    Its members are exactly these three; both profiles are controller-only, so the network
    never has to cross a node.
20. **The ingester reaches its sources through papaia-egress, and only those.** It gets an
    internal network of its own with the proxy (alias `egress-papaia-rag`) and
    `HTTPS_PROXY`; its allow list is rendered from the hosts the job catalog names, plus
    `RAG_INGEST_EGRESS_ALLOW`. The render runs with `start` and with `papaia-ctl rag
    egress`, which the operator runs after a source was added in the manager; the proxy
    reads the new list within seconds. Internal addresses (a Nextcloud in the company LAN,
    the common case) stay refused until the operator opens their range for the source
    `papaia-rag` in `security/egress-internal-targets.yaml`, as for any add-on. The proxy
    only tunnels; sources that speak no HTTP pass it as decision 23 describes. Plain-http
    sources cannot: the operator moves them to https or sets `RAG_INGEST_DIRECT_ROUTE=true`,
    which puts the ingester on `papaia-net` as well; `doctor rag` warns while it does and
    names every catalog source that cannot pass the proxy while it does not.
21. **Reranking goes through the gateway, judged by the class of the collection.** The
    search server's module key holds every route of LiteLLM's mode `rerank` with the class
    of its embeddings (`RERANK_NEEDS`), and `/v1/rerank` is a route a module key may call.
    The alias `papaia-rerank` maps onto `PAPAIA_DEFAULT_RERANK_MODEL`; the shipped model is
    `bge-reranker-v2-m3` (multilingual) on LocalAI's llama.cpp backend, reached with
    LiteLLM's `hosted_vllm` provider so the route counts as local. `start` hands the search
    server `RERANK_MODEL=papaia-rerank` only while that route exists. Each rerank request
    names the class of the collection in `x-papaia-data-class`, so the class guard keeps
    confidential texts off a reranker whose route is below their class (a hosted one at
    `public`); a refused rerank leaves the search order as it is and is one audit row.
    The shipped reranker runs on the host, but the core does not raise its route: ADR 0031
    leaves every route class above `internal` to the operator (overlay or
    `PAPAIA_MODEL_MAX_CLASS`). Until the operator raises `papaia-rerank` to `confidential`,
    confidential collections are searched without reranking.
    The kit names no `rerank` feature, so a reranker is not listed in the catalog.
22. **The ingester meets the connection registry on a network of their own.** The registry's
    network `papaia-connect-net` has a route out, so the ingester does not join it; instead
    the override puts both on the internal `<project>-papaia-rag-connect`, mounts the
    ingester's client certificate of the platform PKI (src/ai/rag/pki.yaml, issued while
    `connect` is on) and a CA file with the platform CA and the local CA (the token endpoint
    is the bundled Keycloak), and sets `QI_CONNECT_URL` and `QI_CONNECT_TOKEN_URL`. All of
    it only while the naming register lists `svc-rag-ingest`, i.e. once the core vendors
    the kit release with it, and only with the bundled identity provider.
23. **sftp, ftp, smb and imap sources pass the same tunnel; the ingester dials it.** A
    `CONNECT` tunnel of papaia-egress carries any TCP protocol, and the proxy decides it by
    `host:port` whatever runs inside. The limit was the clients, not the proxy: from
    qdrant-ingest 1.4.0 the ingester dials the tunnel itself for the sources that speak no
    HTTP (rclone's `http_proxy` option for sftp and ftp; for smb, whose rclone backend has
    no proxy option, a loopback relay inside the ingester that opens one tunnel to
    `host:445` per connection for the duration of the sync; for imap the session's socket,
    with TLS or STARTTLS end to end inside the tunnel and the certificate checked against
    the source's host). The render puts exactly the source's `host:port` on the allow list:
    sftp its `port` (22), smb 445, imap its `port` or 993 (`tls`) / 143 (`starttls`), ftp
    its `port` (21). Passive ftp opens data connections to ports the server announces; the
    operator adds that range to `RAG_INGEST_EGRESS_ALLOW` as `host:first-last` (at most 64
    ports), and `doctor rag` names an ftp source without one. Everything else stays as for
    https sources: internal addresses need their range opened for `papaia-rag`, every
    tunnel is one audit row, `papaia-ctl rag egress` follows a source change without a
    restart, and no network with a route is added. A refusal of the proxy fails the run
    with the ingester's error code `egress_refused`, the proxy's reason and the operator's
    step, which the manager shows with the run.

    Rejected: a narrow direct route per source in the manner of the SQL uplink (a routed
    network of its own plus host rules in `DOCKER-USER`). It needs a root step after every
    source change, while sources change in the manager at any time; its rules drop
    forwarded traffic to the listed ports for the whole host (445 and 993 are common
    ports); it is IPv4 only and logs no decision per connection. A second, TCP mode of the
    proxy (one listening port per target) would need the ingester to rewrite host names and
    the TLS checks of imap, and gains nothing over the tunnel. `RAG_INGEST_DIRECT_ROUTE`
    stays as the operator's way out for plain http.

## Consequences

- A fresh installation keeps working: the module keys declare `internal`, the default class of
  a collection and of a route.
- An installation with a hosted route at `public` finds only `public` collections in the chat
  until the operator raises the header and accepts that every model of the chat reads them.
- Decisions 3, 6 and 7 take effect with the pins of qdrant-mcp-rbac 0.7.0 and of the ingester
  that reads `QI_DOCLING_URL` (Fidonis/papaia#864); until then the settings are ignored.
- With the pins of qdrant-mcp-rbac 0.7.0 and qdrant-ingest 1.4.0 the search server and the
  ingester have no route out of the host (decisions 19 and 20). A source added in the
  manager is reachable after `papaia-ctl rag egress` or the next `start`; a source in the
  company LAN needs its range opened once. sftp, smb, ftp and imap sources pass the tunnel
  (decision 23); a NetBIOS name of a file server is a single label, which the allow list
  refuses as a service name of the stack, so such a source names the server by its full
  name or address. An older ingester behind the sealed network cannot dial the tunnel for
  them; the core pins 1.4.0, so only an operator's own pin is affected.
- Decisions 8 and 9 take effect with the pin of qdrant-mcp-rbac 0.7.0 and of the ingester
  release after 1.1.3 (Fidonis/papaia#864). Until the operator raises the route of
  `papaia-embed` to `personal`, the gateway refuses the embeddings of personal documents.
- Known gap: an add-on may still attach Tika (`networks.attach`), which puts it on a network
  of the add-on beside the extraction network; `doctor rag` then fails. Closing it means
  adding Tika to `compat.NEVER_ATTACHABLE`, a change of the add-on contract that refuses
  add-ons attaching it today. docling-serve is not attachable from the start.
- `papaia-rag-extract-net` takes a block of the address pool only while `rag` is on, so the
  upgrade never makes a pool too small for an installation without the profile.
- Decision 11: `azp` is rendered now, and Flow derives run-token targets from it
  (Fidonis/papaia-flow#69). The client effects take effect with the pin of the first
  qdrant-mcp-rbac release that contains Fidonis/qdrant-mcp-rbac#127; 0.5.3 ignores the file
  and the settings, so until then a token of `flow-engine` for `mcp-qdrant` can still write
  within the person's rights. With that release the `r` of `flow-engine` limits the token,
  and decision 10's fixed letters for `papaia-me` hold at the server as well.
- Decision 14 replaces the open point of a TLS address for the search server
  (Fidonis/papaia#882): the address is `https` now. Flow's link bridge must trust the
  platform CA for the name `qdrant-mcp-tls`. HAProxy reads the certificate at start, so a
  renewal needs a restart of the bridge, as for the other services that do not watch
  `generation`. In a distributed installation the link gateway carries no route to the
  bridge yet. Decision 12 takes effect once the ingester sends events and its entry
  `qdrant.ingest` is declared (Fidonis/papaia#868).
- Decision 13 takes effect with the pin of the search server release that accepts a file
  (Fidonis/papaia#864); 0.5.3 ignores both settings. docling-serve has no key, so the
  search server can reach it on the same network; it calls Tika only.
- Decision 15 writes nothing until the ingester's entry `qdrant.ingest` declares its events
  (Fidonis/papaia#868, Fidonis/papaia#864). On that network the ingester also reaches Flow's
  relay `flow-module-relay`, which checks every call against a token.
- Decision 16 (Fidonis/papaia#881): the entry is listed and the empty list written now, so
  the manager refuses every token. Pairings with `papaia-manager-api` work once the core
  vendors the kit release that registers the audience (Fidonis/papaia-kit#120's release);
  until then the realm sync refuses a pairing with it as unregistered. The address is
  `https` since Fidonis/papaia#952 (amendment to decision 16); Flow's link bridge must
  trust the platform CA for the name `manager-tls` and reach it from its network.
- Decision 16 lets the manager's whole port 8000 be reached from the network of a paired
  add-on, through the bridge since its amendment. The manager holds the Docker socket; its routes check a session or, for the service
  routes, a token of the check chain, and the per-job approval in the manager stays the
  second lock.
- Decision 17 waits for three releases: the kit release with the register entry (the core
  vendors it, so the account and the registry's service list appear), papaia-connect with
  that kit (it refuses an unlisted service client) and an ingester that reads the
  registry. The ingester's side of the wiring is not rendered yet: its client certificate
  (a `client` request in `src/ai/rag/pki.yaml` with `with_profiles: [connect]`), the join of
  `papaia-connect-net`, `QI_CONNECT_URL`, `QI_CONNECT_TOKEN_URL` and one CA file that
  trusts both the platform CA (registry) and the identity provider (token endpoint). Until
  then a job that names `${connect:...}` fails to load. Moving the account to
  `private_key_jwt` needs the ingester to sign a client assertion.

## Amendment 1 (2026-12-23): the Tika server also reads files for the workplace

The text above stands unchanged; this amendment changes who else reaches the text extractor.

**Context.** The workplace needs text extraction without the profile `rag`
([ADR 0050](0050-extract-document-text-for-the-workplace-with-tika-behind-a-gate.md)).

**Decision.** `qdrant-ingest-tika` runs for the profiles `rag` and `work`, as the `-full` image
with OCR off unless a request asks for it. It sits on `papaia-extract-net`, an internal network
with `papaia-extract` and the workplace's backend; the generated override
`docker-compose.rag-net.override.yml` joins it to `papaia-rag-extract-net` while `rag` runs on
the host. Of decision 1, the network stays internal and keeps the ingester and the search
server as callers; the extractor is no longer on that network alone.

## Amendment 2 (2026-12-26): one account without a pairing reads the knowledge base

The text above stands unchanged; this amendment adds a caller of the search server beside the
pairings and the chat (decision 11).

**Context.** A workflow that starts without a person, for example on a changed document, reads
the knowledge base. The search server admits persons only, and no pairing can express a
service account that acts for none (Fidonis/papaia#1000).

**Decision.**

1. The declared service account `svc-flow-knowledge` of the module `papaia-flow` may hold the
   audience `mcp-qdrant` with `client_credentials`. No other account or client, and no other
   audience of persons, gets such an exception.
2. It applies only while the account declares `effects: [read]` and no role, and while the
   search server of the core's profile `rag` serves the audience. The servers of the add-ons
   `qdrant` and `qdrant-connect` have no client effects; their audience stays closed to it.
3. The client effects of the search server list the account with the effect `read`, without a
   pairing. The catalog's `azp` still names the clients of pairings only.
4. A grant per collection is the administrator's decision and names the account by its user
   id (`user:<sub>`).

**Consequences.** The client policy that refuses `client_credentials` for `mcp-qdrant` leaves
out the client with the attribute `papaia.read_only_account`, which the realm sync sets on
this account. A realm administrator could set it on another client; the next sync turns off
the service account of every client no module declares.

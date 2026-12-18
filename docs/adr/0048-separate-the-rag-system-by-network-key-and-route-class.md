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
route class in the header `X-Papaia-Route-Class` (qdrant-mcp-rbac 0.6.0).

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
   volume and the audit network; the search server writes rows from 0.6.0 on.
8. **Personal collections.** The search server embeds the personal collections of 0.7.0 with
   the gateway's local embedding alias `papaia-embed` (`PERSONAL_EMBEDDING_MODEL`). The class
   its module key declares for that alias follows the pinned release: `internal` while the
   pinned release sends no class header, at least `personal` from 0.7.0 on, so that `start`
   names a route below `personal`. The core never raises the class of the route itself; the
   operator decides whether the model may receive personal data (ADR 0031).
9. **Internal signing keys.** Both servers get the internal address of the identity
   provider's signing keys (`OIDC_JWKS_URL` of the root `.env`), cleared for an external
   provider. The issuer is still checked against the public URL.
10. **Mein Bereich as a client of the personal collection.** The pair `papaia-me` ->
    `mcp-qdrant` holds exactly the effects r, w and d (`realm_sync.PAIRING_EFFECTS`): the
    search server does not limit the operations of a client, so a narrower pairing would
    grant the same token and only skip the second person a write pairing needs. The pairing
    comes from the bill of materials of the release that pins 0.7.0.

## Consequences

- A fresh installation keeps working: the module keys declare `internal`, the default class of
  a collection and of a route.
- An installation with a hosted route at `public` finds only `public` collections in the chat
  until the operator raises the header and accepts that every model of the chat reads them.
- Decisions 3, 6 and 7 take effect with the pins of qdrant-mcp-rbac 0.6.0 and of the ingester
  that reads `QI_DOCLING_URL` (Fidonis/papaia#864); until then the settings are ignored.
- The search server and the ingester still have a route out of the host; moving them onto an
  internal network needs the releases that read the internal address of the issuer's signing
  keys (decision 9) to be pinned.
- Decisions 8 and 9 take effect with the pin of qdrant-mcp-rbac 0.7.0 and of the ingester
  release after 1.1.3 (Fidonis/papaia#864). Until the operator raises the route of
  `papaia-embed` to `personal`, the gateway refuses the embeddings of personal documents.
- Known gap: an add-on may still attach Tika (`networks.attach`), which puts it on a network
  of the add-on beside the extraction network; `doctor rag` then fails. Closing it means
  adding Tika to `compat.NEVER_ATTACHABLE`, a change of the add-on contract that refuses
  add-ons attaching it today. docling-serve is not attachable from the start.
- `papaia-rag-extract-net` takes a block of the address pool only while `rag` is on, so the
  upgrade never makes a pool too small for an installation without the profile.

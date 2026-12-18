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
| `qdrant-mcp` | `papaia-net` | yes, for the signing keys of the public issuer |
| `qdrant-ingest` | `papaia-net`, `papaia-rag-extract-net` | yes, for the issuer and its remote sources |
| `qdrant-ingest-tika` | `papaia-rag-extract-net` | no |

`papaia-rag-extract-net` is an internal network (`internal: true`): Docker gives it no route out
of the host. The text extractors read foreign documents, so they share it with the ingester
alone; they reach no other service of the stack and nothing outside. `papaia-ctl doctor rag`
fails when an extractor runs on a network that is not internal.

The other services keep `papaia-net` for now:

- **The search server and the ingester** validate the tokens of the chat against the public
  issuer (`OIDC_ISSUER`): they read its discovery document and signing keys from the public
  URL, which an internal network does not reach. Both take the issuer from one setting only;
  once they can be given the internal address of the signing keys (`OIDC_JWKS_URL`, which the
  root `.env` already holds for the bundled Keycloak), they can move onto an internal network
  with the gateway and the identity provider as their peers.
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

The pinned images send no class per request, so every request counts as `internal`, the
default class of a collection. Once they name the class of the collection in
`x-papaia-data-class`, the declared class rises to `professional_secret` and the gateway
judges each request by the collection it embeds for (Fidonis/papaia#864).

`papaia-ctl doctor rag` warns while `QDRANT_MCP_EMBEDDING_API_KEY` or `QI_EMBEDDING_API_KEY`
in `ai/rag/.env` still holds the gateway's master key; `papaia-ctl start` replaces it.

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
- An endpoint of the chat that does not lead to the gateway (an `openAI` section, a `custom`
  entry with another address) has no route class: the header is then `public`. So it is
  without the profile `litellm` or without any route.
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

## Web search beside the RAG system

The profile `librechat-websearch` gives the chat a web search and a scraper (`FirecrawlMCP`),
which fetch pages from outside. A conversation can use them and the search server together.
While both run and the chat's route class is above `public`, `papaia-ctl doctor rag` warns.
Keep the web search in an installation whose collections are `public`, or set the header to
`public` while it runs.

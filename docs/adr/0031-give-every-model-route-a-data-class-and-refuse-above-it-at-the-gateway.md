---
adr: 0031
title: Give every model route a data class and refuse requests above it at the gateway
status: Accepted
date: 2026-11-25
deciders:
  - WilhelmSebastian
tags:
  - model-gateway
  - data-classes
  - security
  - audit
supersedes: null
superseded_by: null
---

# 0031. Give every model route a data class and refuse requests above it at the gateway

## Context

Modules reach language models only through the model gateway (LiteLLM), by alias and with a
key of their own ([`model-gateway.md`](../model-gateway.md)). Which data may go to which
model is not decided anywhere in the stack today:

- The platform catalog always renders an empty `models` block (`tools/lib/catalog.py`),
  although the kit schema `platform-services.v1` defines `ModelAlias` with a `max_class`.
- A module need's `max_class` (`exposes[].models.needs`) is checked against a name pattern
  only (`tools/lib/model_gateway.py`) and used nowhere afterwards.
- The gateway's hooks (`src/ai/litellm/papaia_hooks.py`) hide routes from the listings and
  enforce the platform halt; nothing compares a request with the route it goes to.

The modules are required to refuse content above the class of the route their alias maps
onto, and to read that class from the catalog. The security test T61 additionally requires
that a request above the route never reaches the model, which only the gateway can prove,
because it is the one point every module call passes. The scale of data classes is the
kit's: eight levels, ordered, one list for every module (PLT-06).

A route can lead to a model on the host (LocalAI, the default) or, in the test stack only,
to a hosted model that may see synthetic data alone
([`hosted-test-model.md`](../hosted-test-model.md)).
The class a route may receive is the operator's decision about that model; it must have a
safe value when the operator has not made it.

## Decision

**1. Route class.** Every alias in the rendered gateway configuration carries exactly one
data class of the kit scale `public` < `internal` < `partner_contact` < `personal` <
`employee` < `confidential` < `special` < `professional_secret`: the highest class the route
may receive. The render takes it, per alias,

- from `model_info.papaia_max_class` of the alias's entry in the operator overlay
  (`$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml`);
- otherwise from the root setting `PAPAIA_MODEL_MAX_CLASS` (root `.env`, documented in
  `.env.example`), which applies to every alias without an overlay value;
- otherwise `internal`: without a decision of the operator the ceiling stays low, so the
  default fails closed for every class above it.

Further rules of the render:

- A value outside the scale (unknown name, other spelling or case, empty, surrounding or
  trailing text) stops the render with the alias and the value; it never falls back to the
  default.
- Only the overlay may set the value. A `model_info.papaia_max_class` written by the repo
  base, a profile or an add-on fragment is dropped and reported, the same rule as for
  `test_backend`: an add-on cannot raise the class of a route.
- A hosted test backend (an entry the render marks `test_backend: true`) is capped at
  `internal` whatever the overlay or the root setting says, and the render reports the cap
  (synthetic data only, M-04).
- An alias that reaches more than one deployment (several entries with the same name, or
  `fallbacks`, `context_window_fallbacks` and `content_policy_fallbacks` that lead to another
  model) gets the lowest class of all deployments it can reach, so no request can end at a
  model whose ceiling is lower than the one the alias shows.
- The render writes the result, alias to class, into the route file
  `$PAPAIA_CONFIG_DIR/ai/litellm/model-routes.json` (format version, generation time, the
  routes; no secret, no key), mounted read-only into the gateway container. `papaia-ctl
  start` writes one `config_changed` row for every alias whose class changed (5., row 2),
  into its host journal like the module key rows.

**2. Catalog.** The `models` block of the platform catalog lists every alias of the rendered
configuration as a kit `ModelAlias` with `alias`, `features`, `context`, `max_class` and
`test_backend`. `max_class` is the route class of 1. `features` follow the alias's purpose
(`papaia-chat`: `chat`, `tools`, `stream`; `papaia-structured`: `chat`, `json_schema`,
`json_object`, `stream`; `papaia-embed`: `embeddings`) unless the overlay names them in
`model_info.papaia_features`; `context` comes from `model_info.papaia_context`, otherwise
from the `context_size` of the shipped LocalAI model the entry names, otherwise `4096`, the
smallest context of a shipped model. Names that are not aliases (`papaia-<purpose>`) are not
listed. Without the gateway profile the block stays empty. Modules take the route class from
this block only, never from their own configuration, an answer of the gateway or a default
of their own, and they refuse content above it before they call (the first line).

**3. Request class at the gateway.** A new pre-call hook of the gateway (the class guard),
registered right after the platform halt, judges every model call made with a key other
than the gateway's master key. A module key reaches the routes the class guard judges and
no other:

- **Key route allowlist.** The core makes every module key with an explicit route allowlist
  (LiteLLM's `allowed_routes` of the key): the model call routes `/v1/chat/completions`,
  `/v1/completions` and `/v1/embeddings` with their unversioned twins, on which the class
  guard runs, and the listing `/v1/models` (`/models`), which sends nothing to a model;
  every other route is refused for a module key before any handler runs (file upload,
  batches, fine-tuning, assistants, responses, audio, images, rerank, realtime and the
  pass-through routes among them). A route joins the list only together with the proof
  that the class guard runs on it. If the pinned LiteLLM does not enforce the list for a
  key, the gateway's own authentication step refuses every other route for a module key;
  without either, the implementation does not ship.
- **Request class.** A module may name the class of a request in the header
  `x-papaia-data-class`: exactly one value of the scale, lower case, ASCII, at most 32
  characters, the header present once. Without the header, the request class is the
  `max_class` the module declared for that alias, which the core stores with the module's
  key as `metadata.papaia_need_classes` (alias to class; with several needs for one alias,
  the highest of them). A key without declared classes, without a class for that alias, or
  with a stored value outside the scale counts as the highest class of the scale. The class
  is never taken from the request body (`metadata`, `user` or any other field).
- **Route class.** The class of the requested alias in the route file of 1.
- **Refusals, before any backend call**, with the error body
  `{"error": {"code": "<code>", "message": "<German / English text>"}}` and the response
  header `x-papaia-correlation-id`:

  | Case | Status | `error.code` |
  |---|---|---|
  | request class above the route class | 403 | `class_exceeded` |
  | header above the key's declared class for that alias | 403 | `class_exceeded` |
  | header empty, repeated, a list, too long, not ASCII or not on the scale | 400 | `invalid_data_class` |
  | route file missing, unreadable, malformed or of another format version; alias missing from it; a class in it outside the scale | 503 | `route_class_unknown` |

  A request at or below both classes passes unchanged; the hook removes nothing and adds
  nothing to it. The route file is read again only when its file identity changes (one
  `stat` per request, as for the halt file); a file that cannot be read is treated as
  missing. The check fails closed: no state of the route data, the key metadata or the
  header lets a judged request through without a class. While the platform halt is active,
  its `platform_halt` refusal comes first and the class is not judged.
- Modules recognise the refusals by `error.code`, never by the status alone or by words of
  the message: `class_exceeded` maps onto the error class `class_exceeded`,
  `invalid_data_class` onto `invalid_input`, `route_class_unknown` onto
  `upstream_unavailable`.
- The key metadata and the route allowlist are written by the core alone, with the master
  key inside the gateway container; a module key reaches no management route of the gateway
  (T60). When a module's declaration changes, its key is replaced like a key whose aliases
  changed.
- **Keys made before the class guard.** A module key without `metadata.papaia_need_classes`,
  with stored classes that differ from the module's declaration, or without the route
  allowlist is stale: `papaia-ctl start` and `papaia-ctl addon start` replace it like a key
  whose declaration changed (revocation and `key_replaced` row as today), so no module runs
  on the update with a key that counts as the highest class or reaches unjudged routes.

**4. Start rule.** A module need whose `max_class` is above the route class of its alias is
reported by `papaia-ctl addon start` and by `papaia-ctl doctor` (module, alias, both
classes). The key is still made: the module may filter its content itself, and the gateway
then judges each request. `papaia-ctl doctor` fails when the route file is missing or does
not match the rendered configuration.

**5. Audit.** Every refused request is one `papaia.audit/1` row that passes the ingest schema
(`audit.v1.schema.json`, form `submission`); a request that passes writes none (the module
records its own operation). The row is an `operation` row, so it fills every field the
schema requires of one: writer `litellm/class-guard`, role `server`, `identity_kind`
`service`, `sub`, `azp` and `service_account` the key alias (`module-<name>`; a gateway key
carries no token subject), `catalog_id` `litellm.model_request`, operation `model.request`,
effect `check`, `object_ref` `model_alias`/`<alias>`, `data_class` the request class (`null`
for `invalid_data_class`), `result` `denied`, `error_code` the refusal code and `detail`
`null`. The schema's `detail` takes only its fixed keys, so the route class, the declared
class and where the request class came from (`header`, `declared` or `highest`) are not in
the row: the route class of the moment is in the route file and its `config_changed` rows,
the declared class in the key's metadata. Adding them to the row would extend `detail` in
the schema, a contract change this decision does not make. Row 1, a refusal:

```json
{"format": "papaia.audit/1", "time": "2026-11-25T10:15:30.125Z", "source_seq": 42,
 "correlation_id": "3f2c9a1e-7b4d-4e8a-9c0f-1a2b3c4d5e6f", "writer": "litellm/class-guard",
 "role": "server", "sub": "module-flow", "identity_kind": "service",
 "service_account": "module-flow", "azp": "module-flow", "aud": null,
 "catalog_id": "litellm.model_request", "operation": "model.request", "effect": "check",
 "object_ref": {"type": "model_alias", "id": "papaia-chat"}, "data_class": "confidential",
 "result": "denied", "error_code": "class_exceeded", "detail": null, "event": "operation"}
```

The correlation id is the request's `x-papaia-correlation-id` when it is valid (at most 64
characters of `[A-Za-z0-9-]`, not shaped like a key), otherwise a new one, which the
response returns. The row carries no message content, no header value that is not on the
scale, no key and no key hash. The gateway writes it into an outbox of its own
(`$PAPAIA_CONFIG_DIR/audit/outbox/litellm.jsonl`, mounted read-write into the gateway
alone) and delivers it as source `litellm` with an ingest certificate of its own, like
every source ([`audit.md`](../audit.md)). The refusal never waits for the row: a row that
cannot be written leaves the request refused and logs the reason code without content.

Row 2, a changed route class written by `papaia-ctl start` (1.), is a `config_changed` row
with writer `papaia-ctl`, operation `model_route.class`, effect `write`, `object_ref`
`model_alias`/`<alias>`, `data_class` the new class and `detail` `null`. The old class is the
`data_class` of the previous row of the same alias; the first start with route classes
writes one row per alias.

```json
{"format": "papaia.audit/1", "time": "2026-11-25T10:00:00.000Z", "source_seq": 7,
 "correlation_id": "9d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6", "writer": "papaia-ctl",
 "role": null, "sub": null, "identity_kind": null, "catalog_id": null,
 "operation": "model_route.class", "effect": "write",
 "object_ref": {"type": "model_alias", "id": "papaia-chat"}, "data_class": "confidential",
 "result": "allowed", "error_code": null, "detail": null, "event": "config_changed"}
```

## Security assessment

- **Second line, server-side.** The module's own refusal stays the first line; the gateway
  judges every module request again from data the module cannot change: the route file
  rendered by the core and the key metadata written by the core. Neither the catalog a
  module reads nor a field of the request body is the control.
- **Fail-closed defaults.** No operator decision: `internal`. Hosted test backend: never
  above `internal`. Several deployments or fallbacks: the lowest class. Unknown class in the
  configuration: no render. No declared class: the highest class of the scale. Malformed
  header: `400 invalid_data_class`, never the default. Route data missing or unreadable,
  alias unknown: `503 route_class_unknown` for every module call. A route the class guard
  does not judge: refused for a module key by the key route allowlist, so no module request
  reaches a model past the check. A key made before the class guard: replaced at the next
  start, and until then judged as the highest class. The gateway fails closed in each of
  these states; no fallback lets a module request reach a model unjudged.
- **Before any backend call.** The hook runs before LiteLLM routes the request, so a
  refused request leaves no trace at a backend (T61: the recording of the test model stays
  empty) and none in the spend logs.
- **Input at the boundary.** The header is checked for count, length, character set and
  membership of the scale; the alias is looked up in the route file, never interpreted.
  Values that fail are not written anywhere.
- **No contents.** The hook reads the alias, one header and the key metadata; it never
  reads, logs or stores message content. The no-content settings of the gateway stay as
  they are, and the callback list grows by the class guard alone.
- **Least privilege.** One read-only route file, one outbox file and one ingest certificate
  for the gateway; no new client, role, scope or port. The gateway joins
  `papaia-audit-ingest-net` to deliver its rows, as every audit source does.
- **Remaining risk.** The header is the module's own statement: the gateway cannot check
  the content against it, so a module that names a lower class than its content has is
  caught only by its own refusal (the header can never raise a request above the module's
  declared class). Requests of the chat (LibreChat) are made with the master key, carry no
  module declaration and are outside this rule until the chat has a key of its own (M-02);
  which models the chat may use for which content stays the operator's decision. A route
  class is the operator's statement about a model and is not verified against the model.

## Consequences

- **Positive**: The class of every route is visible in one place (the catalog) and enforced
  at the one point every module passes. T61 becomes provable at the gateway. A new model,
  local or hosted, starts at `internal` until the operator raises it. Every refusal is
  traceable by module, alias, class and correlation id.
- **Negative**: Modules that do not send the header are judged by their declared class, so
  a module that declares a high class must send the header for low-class requests on a
  low-class route. One `stat` and one dictionary lookup per request. The gateway becomes an
  audit source with a certificate of its own. Operators who route confidential data to the
  local model must now raise the class explicitly. Module keys lose every gateway route
  outside the allowlist; a module that needs one waits until the class guard covers it.
  The first start after the update replaces every module key once (keys without stored
  classes); a module that keeps an old key until then is judged as the highest class and
  refused on every route below `professional_secret`.
- **Neutral**: The decision adds no network path to a model and changes no alias. The
  implementation follows in two steps: route classes, route file and catalog block first,
  then the hook. Until then the `models` block stays empty and the gateway judges nothing.

## Alternatives considered

- **Check the class in the modules only.** Rejected: there would be no second line, a
  defect in one module would send content to a model that must not see it, and T61 could
  not be proven at the gateway, where every request passes.
- **One gateway per class.** Rejected: several gateway services, keys and networks per
  installation for the same result, with more to operate and no gain in safety over one
  check against one route file.
- **Classify the content at the gateway.** Rejected: the gateway would have to inspect, and
  for a model-based check store or forward, the content it is not allowed to keep (the
  no-content rule of the gateway), and a classifier can misjudge in both directions.

## References

- [`docs/model-gateway.md`](../model-gateway.md) (aliases, module keys, no stored contents)
- [`docs/hosted-test-model.md`](../hosted-test-model.md) (`test_backend`, test stack only)
- [`docs/halt.md`](../halt.md) (the platform halt hook)
- [`docs/audit.md`](../audit.md) (`papaia.audit/1`, ingest sources)
- `tools/lib/catalog.py`, `tools/lib/model_gateway.py`, `src/ai/litellm/papaia_hooks.py`
- `tools/schemas/kit/platform-services.v1.schema.json` (`ModelAlias`, `DataClass`)
- ADR 0029 (the data class cap of a tool server outside the suite)

## Amendment 1 (2026-12-02): the remaining uses of the master key

The text above stands unchanged; this amendment names the calls it leaves unjudged.

**Context.** The class guard spares every call made with the gateway's master key (3.): such
a call carries no module declaration, so its content class is not judged. The security
assessment names the chat; the other places that hold the key or call with it were not
listed, and nothing kept a new one from joining unnoticed.

**Decision.** The master key has the uses below and no other.
`tools/tests/test_master_key_uses.py` lists them with the same reasons and fails on a new
one: a new setting of another service that receives the key, or a new file of the shipped
code that names it outside a comment. A new use joins only together with an entry here.

Settings of other services that receive the key (`secrets.SECRET_ALIASES`); a container
holds it only while its profile is on:

| Setting | Profile | Reason |
|---|---|---|
| `LITELLM_API_KEY` of `ai/librechat` | `librechat` | the chat's model calls; the chat has no key of its own yet (M-02) |
| `LITELLM_API_KEY` of `ai/jinaai` | `librechat-websearch` | the reranker of the chat's web search calls the rerank route, which is not on the route list of a module key |
| `QDRANT_MCP_EMBEDDING_API_KEY` of `ai/rag` | `rag` | embeddings of the search server's queries; a core service without a key of its own |
| `QI_EMBEDDING_API_KEY` of `ai/rag` | `rag` | embeddings of the ingested documents; the same |
| `KM_EMBEDDING_API_KEY` of `ai/knowledge-map` | `knowledge-map` | embeddings of the map's entries; the same |

Places of the core itself:

| File | Reason |
|---|---|
| `src/ai/litellm/.env.example` | the key itself, generated by `setup` |
| `tools/lib/secrets.py` | its fan-out to the settings above |
| `tools/lib/model_gateway.py` | key management: making, listing and revoking module keys with their declared classes and route list, and the usage per end user for `person export` and `person erase`; inside the gateway's container, so the key does not travel over the network |
| `tools/lib/doctor.py` | the readiness probe of `doctor` and its one-token call to an alias (`model_ready`); inside the gateway's container, statuses and seconds only |
| `tools/lib/replay_access.py` | the copy `security/replay/gateway-key` of `papaia-replay`, which repeats journaled deletions in the gateway after a restore over three routes ([`docs/replay.md`](../replay.md)) |
| `src/ai/litellm/docker-compose.yml` | the bearer of the gateway's own Prometheus for its metrics; no model call |

Outside this repository the Manager reads the key at request time for its page of models
and usage, which only reads; the test of this repository does not cover that use.

- **papaia-work** calls models with a module key of its own, made like every module key
  (declared classes, route list), so the class guard judges its calls. It receives no copy
  of the master key and is not added to the lists above.
- **The chat** stays on the master key only while the profile `librechat` is on and until
  it has a key of its own (M-02). Its requests are not judged, and it offers every alias of
  the gateway, so content entered in the chat can reach every model the gateway routes,
  hosted ones included. Which content classes the chat may carry is the operator's
  decision: an operator whose models must not see content above a class keeps such models
  out of the gateway or runs without the chat. While the profile is off, no container holds
  the key for the chat or its reranker.

**Why.** A use that nobody lists is a use nobody decides on. The list makes each use a
decision with a reason, and the test shows the next one in review before it ships.

**Alternatives considered.**

- **A class header on master-key calls.** Rejected: the master key may send any header and
  reach every route, so the header would prove nothing.
- **Module keys for the RAG servers, the knowledge map and the reranker now.** Rejected for
  this amendment: each needs declared needs and classes like a module, and the reranker
  needs a route the class guard does not judge yet; each is a change with a proof of its
  own. Until then they are named here.

## Amendment 2 (2026-12-18): module keys for the search server and the ingester of `rag`

The text above and amendment 1 stand unchanged; this amendment takes two settings off the
list of amendment 1.

**Context.** Amendment 1 named `QDRANT_MCP_EMBEDDING_API_KEY` and `QI_EMBEDDING_API_KEY` of
`ai/rag` as uses of the master key: the search server `qdrant-mcp` and the ingester
`qdrant-ingest` had no key of their own, so the class guard judged none of their embeddings.
Both embed with the model each collection names, so their needs are not a fixed list of
aliases: a collection may name any embedding route of the gateway.

**Decision.**

- The two servers are core modules with module keys of their own, made like the key of the
  workplace (`CORE_MODULES` in `tools/lib/model_gateway.py`): `papaia-rag-search` writes
  `QDRANT_MCP_EMBEDDING_API_KEY`, `papaia-rag-ingest` writes `QI_EMBEDDING_API_KEY`, both in
  `ai/rag/.env`. Each key has the route allowlist of a module key and is replaced like any
  module key when its needs change; `start` starts the service again with the new key.
- Their needs follow the rendered gateway configuration (`ROUTE_NEEDS`): every model name that
  serves embeddings (`papaia-embed`, a LocalAI model with `embeddings: true`, an entry with
  `model_info.mode: embedding` or `model_info.papaia_features` naming `embeddings`). A model
  added in LiteLLM's admin interface is not on the key. Without such a route the key is not
  made, and the setting stays empty.
- Each need declares `internal`, the default class of a collection. The pinned images send no
  `x-papaia-data-class`, so the class guard judges every request at the declared class; a
  declaration above the default route class would refuse every embedding of a fresh
  installation. One exception follows the pinned release: from qdrant-mcp-rbac 0.7.0 on, the
  search server's need of its personal model `papaia-embed` declares at least `personal`
  ([ADR 0048](0048-separate-the-rag-system-by-network-key-and-route-class.md) decision 8). The declaration rises to `professional_secret` together with the images that
  name the class of each collection per request (Fidonis/papaia#864). Until then a route below
  `internal` (a hosted route at `public`) refuses the servers' embeddings, and a collection
  above `internal` is embedded on a route the operator raised, judged as `internal`.
- `setup` no longer copies the master key into either setting (`secrets.SECRET_ALIASES`). A
  value the gateway did not make for the module (the master key of an earlier release, a value
  a setup generated) is taken out of the `.env` by the next `papaia-ctl start` before the key
  is made, never revoked in the module's name, and the service is started again.
- `papaia-ctl doctor rag` warns while either setting still holds the master key.

**Consequences.** The master key has the uses of amendment 1 less these two settings. The
servers' embeddings are judged and refused like those of any module (403 `class_exceeded`,
one audit row each); the servers report the refusal of a query or a document as an embedding
error.

## Amendment 3 (2026-12-22): plain http to a declared inference host in the LAN

The text above and amendments 1 and 2 stand unchanged; this amendment adds one kind of route
and its class ceiling (Fidonis/papaia#916).

**Context.** Since 1.15 the RAG servers embed only with routes of the rendered gateway
configuration (amendment 2, Fidonis/papaia#915), and a model server outside the stack is a
route only when the operator declares it in `PAPAIA_MODEL_TRUSTED_ENDPOINTS` and the overlay
addresses it. That declaration took `https` only, because `papaia-egress` only tunnelled
`CONNECT`. An installation of 1.14 that connected an embedding server in the LAN without TLS
in LiteLLM's admin interface had no way to keep its collections after the upgrade. Its
choices were to put the server behind TLS or to lose the collections.

**Decision.**

1. `PAPAIA_MODEL_TRUSTED_ENDPOINTS` also takes `http://address[:port]` (port 80 by default),
   and only for an IP address in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or
   `fc00::/7`; an IPv4-mapped IPv6 address is refused, as `papaia-egress` never reaches
   one. A host name is
   refused for `http`: at render time nothing shows that it resolves, then and later, to a
   private address, and `papaia-egress` resolves it only when it connects. Link-local,
   loopback and every other address stay refused, link-local because `papaia-egress` never
   reaches it. The scheme is part of the declaration: an overlay entry is a route only with
   the declared scheme, host and port, and one address and port cannot be declared with both
   schemes. Everything else keeps requiring `https` as before.
2. The render marks such an entry `model_info.plain_http: true` (a mark from any layer is
   dropped first, as `test_backend` is) and caps its class at `internal`. A higher class from
   the overlay or `PAPAIA_MODEL_MAX_CLASS` is lowered with a report, not refused, as for the
   hosted test backend; a missing class takes the default and then the cap, so it never ends
   above `internal`. Aliases and fallbacks that reach the route get the lowest class as
   before, and the gateway's class guard refuses requests above `internal` on it.
3. Every render, as in `papaia-ctl start`, warns once per such route that its
   traffic crosses the LAN unencrypted and that it receives at most `internal`.
   `papaia-ctl doctor model_endpoints` probes the host over plain http through the exit and
   reports `warn`, naming the routes; an answer of `papaia-egress` itself counts as a refusal.
4. The route leaves through `papaia-egress` like an `https` one (row K-20 stays `via: egress`).
   An HTTP client sends a plain-http request to its proxy in absolute form, which a
   `CONNECT`-only proxy refuses with `405`. The source `litellm` therefore gets `http` targets,
   a subset of its allow list, and the proxy forwards a plain-http request of that source to
   exactly those targets after the same checks as a tunnel: one request per connection, sent
   on in origin form with `Connection: close`, without `Proxy-*` and hop-by-hop headers and
   with exactly the bytes of its `Content-Length` (`Transfer-Encoding` is refused); the
   response goes back with `Connection: close` and the connection ends. Such a request never
   goes through a corporate proxy (`plain_http_upstream`). Every other source still gets `405`
   for anything but `CONNECT`. The `http` field is written only while such a route exists.
5. A redirect of a plain-http target is not passed on: the proxy answers `502` and writes a
   `denied` audit row (`redirect_refused`). LiteLLM follows a redirect of a model server with
   the whole request body, also to a name it reaches without the proxy, and a plain-http
   response can be written by anyone on the way.

**Alternatives considered.**

- *TLS in front of the server only* (reverse proxy with a company certificate). Stays the
  recommendation and the only way above `internal`, but leaves an installation without such
  a proxy no way through the upgrade.
- *`NO_PROXY` for the address*, so that LiteLLM connects directly over `papaia-net`. Rejected:
  it bypasses the protected hosts, the allow list and the audit of the exit, and contradicts
  the communication matrix, where K-20 goes through the exit and direct routes are limited to
  K-12, K-14 and K-15.
- *Host names for `http`*. Rejected for now: the private address of a name cannot be shown at
  render time.
- *Refusing a class above `internal` instead of capping it.* Rejected for consistency with the
  hosted test backend, and because an overlay that uses `PAPAIA_MODEL_MAX_CLASS` for local
  routes would otherwise stop the render for a declared http route without a class of its own.

**Consequences.** Requests and answers of such a route, prompts and embedded text included,
cross the LAN in plain text, and `papaia-egress` sees them (it logs host and port only, as for
every decision). Collections above `internal` cannot embed with such a route; they need the
server behind TLS and an `https` declaration. The forwarding is new code in the image of
`papaia-egress`: an installation whose exit still runs an image without it refuses the whole
configuration of the exit while a plain-http route is rendered (it does not know the `http`
field and fails closed), so the route needs the `papaia-egress` image of this release.

## Amendment 4 (2026-12-23): a request does not choose its own route

The text above and amendments 1 to 3 stand unchanged; this amendment states where the route
of a request comes from.

**Context.** The class of a route is derived from the model name and from the fallbacks of
`router_settings` and `litellm_settings`. Routing is therefore configured there and nowhere
else: neither by the caller of a request nor by the parameters of a model.

**Decision.**

1. The class guard refuses a request of any key but the master key whose body names a
   routing field, with `400 routing_field_refused` and one audit row: `fallbacks`,
   `context_window_fallbacks`, `content_policy_fallbacks`, `context_window_fallback_dict`,
   `silent_model`, `router_settings_override`, `user_config`, `model_list`, `api_base`, `base_url`,
   `custom_llm_provider`, `specific_deployment`, `deployment_id`, `model_id`, `aws_region_name`,
   `region_name`, `watsonx_region_name`, `watsonx_region`, `azure`, `use_litellm_proxy`, `text_completion`,
   `prompt_id`, `litellm_credential_name`, `backend`, `extra_headers`, `organization`,
   `api_key`, `headers`, `provider_specific_header`. Names are compared without case, a second
   spelling of `model` counts as well, as does a model or one of these fields inside
   `extra_body`, and `model` or one of these fields in the query string. The value does not
   matter. The guard reads the names of the fields of the body as the caller sent it
   (`proxy_server_request.body` and `credential_fields`) and the query of the request
   (`proxy_server_request.url`), not the request LiteLLM has completed with the router
   settings of a key or team; a judged call without that body or URL is refused.
2. The render refuses `fallbacks`, `context_window_fallbacks`, `content_policy_fallbacks`,
   `context_window_fallback_dict` and `silent_model` in the `litellm_params` of a model, a
   `model` starting with `auto_router/` and `router_settings.default_litellm_params`, from
   every layer. Fallbacks between models of
   `model_list` stay in `router_settings` and `litellm_settings`, where the class of a route
   counts them.

**Consequences.** A client that sends one of these fields with a virtual key is refused; no
module of the platform does. An overlay or a fragment with one of these settings stops the
render and has to be changed. What is set while the gateway runs and kept in LiteLLM's
database (router settings of the admin interface or `/config/update`, of a key or team,
models registered there) stays outside both checks, as a registered model stays outside the
render.

## Amendment 5 (2026-12-24): the speech routes of the profile voice

The text above and amendments 1 to 4 stand unchanged; this amendment gives the two speech
routes a class of their own and lets the workplace use them (Fidonis/papaia#956).

**Context.** The routes `voice-stt` and `voice-tts` of the profile `voice` had the class
every undeclared route has, and the template of the root `.env` sets
`PAPAIA_MODEL_MAX_CLASS=internal`. The workplace dictates typed text and reads answers aloud,
and an answer can belong to a conversation of any class. Both engines run inside the stack.

**Decision.**

1. A route to a shipped speech engine (`http://speaches:8000/v1`,
   `http://chatterbox:8004/v1`) whose entry names no class takes `professional_secret`,
   not `PAPAIA_MODEL_MAX_CLASS`. An overlay entry with a class lowers it, since a name with
   several deployments takes the lowest; a route to any other address takes the class of its
   entry or the default, as before.
2. While the profile `voice` is on, the key of the workplace holds both routes, declared
   `professional_secret`, and the audio routes of the gateway; no other module key holds
   them. The class guard judges a transcription and a speech request like a chat request.

**Consequences.** After the update, `voice-stt` and `voice-tts` change from `internal` to
`professional_secret` on an installation that declared nothing for them (one
`model_route.class` row each). LibreChat calls them with the master key, which the guard does
not judge, as before. Two things follow without a step by the operator:

- A virtual key that declares no class and names none in `x-papaia-data-class` is judged at
  `professional_secret`. On an installation without a declared class it was refused on these
  routes and is now served.
- The chat names the lowest class of all gateway routes to the search server of `rag`
  (`X-Papaia-Route-Class`), the speech routes included, since the chat sends answers to them.
  Where every other route was declared above the default, the speech routes held that class
  down; it now rises, and the chat searches collections up to it. Where it was `public`, the
  model specs that name the search server lose web search.

## Amendment 6 (2026-12-26): models of LiteLLM's database

The text above and amendments 1 to 5 stand unchanged; this amendment lets the operator declare
a class for a model the render does not see.

**Context.** A model registered in LiteLLM's admin interface is kept in its database. It is in
no route file, so the class guard refuses every request of a virtual key to it. Operators who
need such a model, because the key of a provider stays in the database, added its line to
`model-routes.json` by hand. Every render dropped the line again, and the requests failed after
the next `start` or upgrade until somebody noticed; `doctor model_gateway_classes` reported the
file as wrong in between.

**Decision.** `PAPAIA_MODEL_DATABASE_ROUTES` in the root `.env` names such models with their
class. The render adds them to the route file, one `model_route.class` row each, and the class
the chat names to the search server counts them. The class is `internal` at most. The shipped
names (`papaia-`) and the names of the rendered configuration are refused there. The fallback
and grouping rule of the text above holds between both: a declared model receives no more than
a route of the rendered configuration it can end at, a wildcard entry matching its name
included, and an alias that falls back to a declared model receives no more than its class.

**Consequences.** The declaration says nothing about where the model runs: the rules for hosts
outside the stack and `papaia-egress` still do not see it, which is why the ceiling is that of
a hosted test backend. A model that needs a higher class goes into the overlay. The platform
catalog does not list these models. Without the variable nothing changes.

## Amendment 7 (2026-12-31): transcriptions for an add-on that declares them

The text above and amendments 1 to 6 stand unchanged, except that decision 2 of amendment 5
("no other module key holds them") now holds for speech output alone.

**Context.** Only the workplace reached the speech routes, by its name. An add-on that receives
recordings had no way to the speech engine through the gateway, and a way past it would leave
out the halt and the class guard.

**Decision.** `models.needs[].features` takes `transcription`. An add-on that declares such a need
gets `/v1/audio/transcriptions` on its key, at LiteLLM through `allowed_routes` and at
agentgateway through a mark in the key file of `model-guard`. Nothing else changes for that key,
and nothing at all for any other: the mark is written for the declaration alone, a key file with
any other value in its place is refused as a whole, and the second key of a module for the memory
never carries it. The name of a model in a need opens no route. The operator sees the declaration
in the manifest like every other model need.

**Consequences.** A `model-guard` process of an earlier release refuses a key file with the mark,
and with it every model request. `upgrade` takes the stack down, so none survives it, and the
file carries the mark only once an add-on declares the need. After a checkout replaced by hand,
`stop` and `start` come before such an add-on: `start` alone keeps the running guard. The key is not bound to one
model per route: an add-on that also declares a chat model can name it on this route, where it is
judged by the class of that model like any request.

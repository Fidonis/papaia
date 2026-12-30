# Web search

The core's web search is SearXNG (metasearch) and Firecrawl (page reader). The chat uses it,
and persons of the workplace can search through a server of the core
([ADR 0051](adr/0051-offer-web-search-to-persons-through-a-server-of-the-core.md)). It works
with and without the chat. The server is for the workplace alone: the chat keeps its own web
search and does not list the server among its tools.

## Switch it on

    papaia-ctl setup --web-search            # --no-web-search switches it off
    papaia-ctl start

| Profile | Services | On |
|---|---|---|
| `web-search` | `searxng`, `firecrawl-api` and its stores | the operator's switch |
| `web-search-mcp` | `mcp-websearch`, the server for persons of the workplace | while web search and the workplace are on |
| `librechat-websearch` | `mcp-firecrawl` (the chat's tool server) and `jina-reranker-api` | while web search and the chat are on |

Only `web-search` is chosen; `setup` derives the other two. An installation that has web
search under the earlier name `librechat-websearch` gets `web-search` at its next `setup` or
`upgrade`; nothing else is to be done. Switching the chat off keeps web search for the
workplace. `start` and `stop --profiles=librechat-websearch` (the name up to 1.15) act on web
search as a whole: `start` on the parts that are on, `stop` on every part.

## Reranking in the chat

The chat can have the passages of the pages it read ranked by a reranker model before they
reach the chat model. The model is optional: `setup --reranker-model=NAME`, or
`RERANKER_MODEL` in `ai/jinaai/.env`, names one the model gateway serves; `start` then puts it
into effect.

While no model is named, the rendered `librechat.yaml` sets `webSearch.rerankerType: none`: the
chat takes the passages in the order of the page and sends no request to `jina-reranker-api`.
Two settings of yours are left as they are: a `webSearch.rerankerType` in
`overlay/ai/librechat/librechat.yaml`, and an address of another Jina service in `JINA_API_URL`
(`ai/librechat/.env`) or `webSearch.jinaApiUrl`.

## Offer it to persons in the workplace

Three steps, each by a different role:

1. The operator releases the workplace to exchange a person's token for the server, and
   starts so the realm follows. The bill of materials of suite 1.16.0 lists the pairing, so
   it is confirmed with the list; `papaia-ctl pairing list` shows its state and the sha256:

       papaia-ctl pairing confirm --approve-pairings=<sha256>
       papaia-ctl start

   To release this pairing alone:

       papaia-ctl pairing approve --client=papaia-work --audience=mcp-websearch --effects=rx
       papaia-ctl start

   The effects are read and check; neither needs a second person.
2. A workplace administrator approves the server `websearch.web` and its tools
   (`/admin/integrations`).
3. A person with the realm role `work-user` searches. Each person can switch web search off
   for a conversation.

The workplace is told which catalog entry to use (`WORK_WEB_SEARCH_SERVER`) and whether web
search is on in a new conversation (`WORK_WEB_SEARCH_DEFAULT`):

    papaia-ctl settings set work.web_search_default off    # or on
    papaia-ctl settings unset work.web_search_default      # follow the security profile
    papaia-ctl start

While unset it is on in security profile `standard` and off in `kritis`. `off` keeps web
search off in every new conversation; with `on`, the workplace administrator's choice for the
server decides.

## How a request is tied to a person

The workplace calls `https://mcp-websearch:8443/mcp` with the person's token, exchanged for
the audience `mcp-websearch`. The server checks, itself, for every request (the halt: before
every search):

- signature, issuer and expiry of the token, and that its audience is exactly
  `mcp-websearch`;
- the calling client (`azp`) against the allow list the realm sync writes from the confirmed
  pairings;
- that the token is a person's, not a service account's;
- the realm role `work-user`;
- the revocation list, where the server has it (below), and the platform halt.

Every search, and every refusal of a known caller, writes one `papaia.audit/1` row to
`papaia-audit` with the person's `sub`, the calling client, the operation and the result. The
row holds no search text, no result and no hash of either. A search that cannot be recorded
returns no result.

### Where the search text goes

- To SearXNG, as a form field, and from there to the external search engines: that is the
  search. The installation does not add the person's identity.
- A search carries the safe search value of the chat, `webSearch.safeSearch` of
  `librechat.yaml` with the operator's overlay (shipped: 1, moderate). A change applies to
  both at the next `start`.
- **SearXNG's own log can hold the text:** when an engine refuses or fails a request,
  SearXNG logs the address it called, which contains the search terms. This is Docker's log
  of the container (rotated, 5 files of 10 MB). It names no person, but its times can be set
  beside the audit rows.
- Not into the audit, not into the log of `mcp-websearch`.

## The server's tools

| Tool | Arguments | Result (`structuredContent`) |
|---|---|---|
| `web_search` | `query` (1 to 400 characters), `language` (`de`, `en-US`; optional), `limit` (1 to 10, default 5) | `{query, results: [{title, url, snippet, published?}], retrieved_at}` |
| `describe_access` | none | `{scopes: [{resource_type: "web", ids_or_pattern: "*", rights: ["read"]}], as_of}` |
| `check_access` | `resources` (at most 100 of `{type: "web", id}`), `right` | `{results: [{type, id, allowed}]}` |

`content` holds one text item with the same JSON. Every `url` is an `http` or `https` address
the search returned. Results carry `_meta` `papaia/data_class: internal`; the workplace stops
offering the server in a conversation above that class.

There is no tool that fetches a page: an address a model chose can carry data out of the
installation.

Errors are the platform's error envelope (`type`, `title`, `status`, `code`, `class`,
`message`, `hint`, `correlation_id`, `retryable`, and `retry_after` where a later call helps):

| Code | Meaning | Transport |
|---|---|---|
| `PK-INPUT-001` | the body is not a JSON-RPC message | HTTP 400 |
| `PK-AUTH-001` | no token, or it is not valid for this server | HTTP 401 |
| `PK-ACCESS-001`, `PK-IDENTITY-001` | the caller is not admitted | HTTP 403 |
| `PK-UPSTREAM-001` | the revocation list is required and not current | HTTP 503 |
| `PK-INTERNAL-001` | the request could not be handled | HTTP 500 |
| `PK-INPUT-001` | the arguments are not valid | JSON-RPC error `-32602` |
| `PK-HALT-001` | the platform is halted | JSON-RPC error `-32000` |
| `PK-RATE-001` | too many searches; `retry_after` in seconds | JSON-RPC error `-32000` |
| `PK-UPSTREAM-001` | the search engine did not answer, or the search cannot be recorded | JSON-RPC error `-32000` |
| `PK-CONTRACT-001` | unknown tool | JSON-RPC error `-32000` |
| `PK-INTERNAL-001` | unexpected error | JSON-RPC error `-32000` |

For the JSON-RPC errors the envelope is in `error.data`; for the HTTP statuses it is the body
(`application/problem+json`).

## Limits

30 searches per person and minute and 8 at a time for all persons; a Compose override can set
`WEBSEARCH_CALLS_PER_MINUTE` and `WEBSEARCH_CONCURRENCY` for `mcp-websearch`. A search answers
within about 15 seconds or fails.

## Revocation

Where the profile `lifecycle` runs on the same host as `mcp-websearch`, `start` mounts the
signed revocation list into it, and the server refuses every call without a current list
(`GET /health` reports it). In a distributed installation that runs `lifecycle` on another
node (for example `dmz-split`), the server cannot read the list: `start` and
`papaia-ctl doctor lifecycle` warn, and a deactivated person keeps web search until their
token expires.

## Distributed installations

`mcp-websearch` runs on the controller. SearXNG and Firecrawl run on the chat's node while the
chat is on; without the chat they can be placed on any node, and the server reaches SearXNG
over the link between the nodes.

## When a search fails

- `PK-UPSTREAM-001` with "no engine answered" in the log of `mcp-websearch`: the external
  engines refused SearXNG, typically with a CAPTCHA or a rate limit after many requests.
  `docker compose logs searxng` names the engines. Wait, or choose other engines in the
  SearXNG settings.
- The server is not offered in the workplace: web search is off, the pairing is missing
  (`papaia-ctl pairing list`), the administrator has not approved it, or the conversation
  holds data above `internal`.
- `papaia-ctl doctor modules` checks the catalog entry through the health of the container.

---
adr: 0050
title: Offer web search to persons through a server of the core
status: Proposed
date: 2026-12-23
deciders:
  - marko-boehm
  - WilhelmSebastian
tags:
  - security
  - web-search
  - identity
supersedes: null
superseded_by: null
---

# 0050. Offer web search to persons through a server of the core

## Context

Web search was a feature of the chat: the profile `librechat-websearch` ran SearXNG,
Firecrawl, a reranker and the Firecrawl tool server, and `setup` refused it without the chat.
An installation can run the workplace (`work`) without the chat, and persons of the
workplace could not search: the Firecrawl tool server checks no token, so its catalog entry
admits services only and the workplace shows it as blocked
(Fidonis/papaia#925).

A tool server the workplace may offer to persons needs what every other one has: an audience
of its own, a check of the person's exchanged token (signature, issuer, expiry, audience,
allow list of the calling client, person token, revocation, role, effect), one
`papaia.audit/1` row per operation and the operations `describe_access` and `check_access`.

## Decision

### Profiles

| Profile | Services | On |
|---|---|---|
| `web-search` | SearXNG, Firecrawl and its stores | the operator's switch (`--web-search`), with the chat or the workplace |
| `web-search-mcp` | `mcp-websearch` | derived: while web search and the workplace are on |
| `librechat-websearch` | the chat's Firecrawl tool server and the reranker | derived: while web search and the chat are on |

`setup` and `upgrade` give an installation that has web search under an earlier name the
profile `web-search`. `librechat-websearch` stays listed while the chat is on, so switching
the chat off keeps web search, and a rollback to 1.15 keeps it for the chat. `start` and
`stop --profiles` read `librechat-websearch` without `librechat` as web search as a whole,
which is what papaia-manager up to 1.13 passes.

### The server

`mcp-websearch` (image `ghcr.io/fidonis/papaia-websearch`, `src/ai/websearch`) is a core own
image. It offers `web_search`, `describe_access` and `check_access`, calls SearXNG, and checks
every request itself with the check chain of `papaia-kit`. It has the audience
`mcp-websearch` and requires the realm role `work-user`. It is reached over TLS with a
certificate of the platform PKI under both security profiles. The name of the audience is not
in the kit's naming register yet; the core declares it for its profile until the register
lists it.

The query is sent to SearXNG as a form field, never in an address. No audit row and no log line
of the server holds it, a result, or a hash of either. The row carries the person's `sub`, so a
search can be traced to the person. Before a query leaves the server, the audit outbox must
be writable; if the row cannot be stored afterwards, no result is returned.

The result is data of class `internal` at most, and the workplace stops offering the server
in a conversation above it. Whether web search is on in a new conversation is the setting
`work.web_search_default`; while unset it follows the security profile (`standard` on,
`kritis` off).

### No page fetch

The server offers search only. Fetching a page means requesting an address the model chose,
and such an address can carry data out of the installation, for example after instructions
planted in a page the model has read.

### The kit in an image

The kit is a runtime dependency of the images that check tokens and write audit rows with it,
starting with `ghcr.io/fidonis/papaia-websearch`, as the vendored release wheel pinned by
sha256. It remains outside `papaia-ctl`'s own distribution on a node, which needs PyYAML
only. `CONTRIBUTING.md` said the kit is never part of an image; that sentence changes.

### Revocation

The revocation list is in a volume local to a host. Where `lifecycle` runs on the server's
host, `start` mounts the list into the server read-only, and the server refuses every call
without a current, signed list. Where `lifecycle` runs on another node, `start` and
`doctor lifecycle` warn, and a deactivated person keeps web search until their token expires.
Without the profile `lifecycle` there is no list, as for every module.

## Consequences

- Web search runs without the chat. Switching the chat off no longer switches it off.
- Existing installations with web search get `mcp-websearch` on the next upgrade. No person
  reaches it before an operator approves the pairing `papaia-work -> mcp-websearch`
  (effects `rx`) and a workplace administrator approves the server.
- An installation without the chat runs Firecrawl although only the chat's tools use it
  today: web search is one module with one switch.
- The core builds and pins one more image.
- The rate limit of the server counts per person and process; a restart resets it.

## Alternatives considered

- **A proxy with a token check in front of the Firecrawl tool server.** No control per tool,
  no pairing allow list, no standard operations, no audit and no revocation.
- **A server without the kit**, on the Debian base of the other own images. Token checks,
  revocation and audit delivery would be about 1500 lines of code kept in step with the
  kit's contract by hand.
- **A module in a repository of its own.** It avoids the kit in a core image, at the price of
  a repository, a pipeline and a release for one small server.
- **A second entry point in the chat relay.** The relay writes its audit rows to its log
  only and has no revocation.
- **The workplace calling SearXNG itself.** There would be no server with an audience of its
  own and no check of the person at the service that performs the search.
- **Renaming `librechat-websearch` to `web-search`.** The pinned papaia-manager would show
  web search as needing a newer core, and a rollback would lose it.

## References

- Fidonis/papaia#925, Fidonis/papaia-work#58, Fidonis/papaia-work#56
- [ADR 0029](./0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md)
- [ADR 0043](./0043-publish-the-revocation-list-to-add-on-servers-through-a-core-rendered-mount.md)
- [docs/web-search.md](../web-search.md)

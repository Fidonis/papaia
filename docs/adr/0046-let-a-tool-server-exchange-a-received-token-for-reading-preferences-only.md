---
adr: 0046
title: Let the tool server of an add-on exchange a token it received for reading the person's preferences, and for nothing else
status: Proposed
date: 2026-12-14
deciders:
  - WilhelmSebastian
tags:
  - identity
  - realm-sync
  - pairing
  - token-exchange
  - preferences
  - addons
supersedes: null
superseded_by: null
---

# 0046. Let the tool server of an add-on exchange a token it received for reading the person's preferences, and for nothing else

## Context

A person chooses language and appearance once, in Mein Bereich or in the footer of any
module, and the core service `prefs` keeps them
([ADR 0020](./0020-mein-bereich-and-the-preference-store-as-core-profile.md)). The kit
names `prefs` the one source (`papaia_kit.ui.prefs`, architecture D-02, RE-08): the claims
`locale` and `zoneinfo` of a token are not a source. `prefs` answers
`GET /api/v1/preferences/me` only with a person's token exchanged for `papaia-prefs` by a
client its allow list names (`tools/lib/me_area.py`, `allowlist`).

EspoCRM and Paperless keep their own language and appearance per user. Their tool servers
(`espocrm-mcp-rbac`, `paperless-mcp-rbac`) act with the person's token and could write the
values into the application, so that it follows the person's choice also when she uses it
directly. They cannot read them:

- The tool server clients of the names register (`mcp-paperless`, `mcp-qdrant`,
  `mcp-wiki`, `mcp-mssql`; `mcp-espocrm` is not registered yet) are bearer-only resource
  clients without token exchange, and `realm_sync.parse_pairings` refuses a pairing whose
  client does not exchange (`pairing approve --client=mcp-paperless
  --audience=papaia-prefs --effects=r`: "'mcp-paperless' has no token exchange").
- A client that exchanges tokens is never an audience (`docs/architecture.md`, "Never an
  audience"); the named exceptions are the chain holder `papaia-data` and the chat relay
  ([ADR 0029](./0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md)).
  The realm sync removes the `aud-*` scope of such a client, so granting a tool server the
  exchange as it stands would remove `aud-mcp-paperless` and break `papaia-work ->
  mcp-paperless`; the chat relay also refuses an add-on whose audience exchanges, because
  the relay's token could be exchanged onwards.
- The identity provider exchanges a subject token only for a client that is its audience
  (the chain holder, the relay) or the client it was issued to (the workplace's own
  tokens); a client that is neither gets `403 access_denied` (`docs/architecture.md`,
  "Flow's console").

Four ways were on the table: (a) a narrow exception that lets a tool server client
exchange a token it received for `papaia-prefs` with effect `r` only, as a confidential
client with `private_key_jwt`; (b) a separate exchange client per tool server; (c) Me or the
workplace pass the language along with each call; (d) the identity provider's `locale`
attribute.

## Decision

Option (a), bounded so that the exchange is a dead end.

1. **A register property, not `token_exchange`.** The kit's names register gets the client
   property `prefs_reader`, allowed only on a resource client `mcp-<system>`. Such a client
   stays an audience: the realm sync does not count it among the exchange clients that are
   never an audience, keeps its `aud-*` scope and keeps every pairing that names it as
   audience.

2. **One pairing, fixed.** A pairing whose client is a `prefs_reader` is accepted only with
   the audience `papaia-prefs` and the effect `r` (a table beside `AUDIENCE_LIMITS` and
   `EXCHANGE_LIMITS`). It is confirmed with the pairing list like any read pairing; the
   allow list of `prefs` then releases the client with read, as it does for
   `papaia-work -> papaia-prefs`.

3. **What the realm sync sets on the client.** The client is no longer bearer-only (the
   identity provider issues no token to a bearer-only client). It gets
   `standard.token.exchange.enabled`, client authentication `private_key_jwt` with the
   public key the add-on declares in `client_keys` (the private key stays in the tool
   server's own volume; without a registered key the pairing stays unassigned and the sync
   says so), the attribute `papaia.prefs-reader=true`, `aud-papaia-prefs` as its only
   optional `aud-*` scope and no `aud-*` default scope. No sign-in, no redirect, no
   service account, no `client_credentials`, no `offline_access`.

4. **A client policy per reader.** `prefs-read-<client>` (conditions: grant type token
   exchange and the client) checks the subject token with `jwt-claim-enforcer`, as
   `data-chain` does for the chain holder: `aud` names the client itself (alone, or among
   the audiences of a chat token with `azp` `librechat`, which the kit admits at a
   `trust: platform` server), so it is a token the server received for its tools and
   nothing it obtained elsewhere; and it carries a `sid` (a person; `prefs` admits persons
   only). A request for any scope but `aud-papaia-prefs` is rejected. `prefs` exchanges
   nothing, so the token it accepts cannot travel further.

5. **The chat relay's rule.** The relay keeps refusing an add-on whose audience exchanges
   tokens; a `prefs_reader` does not count, since its only target is a dead end.

6. **What the tool server does with the values.** It reads the person's preferences with
   the kit's preferences client, keeps the etag per person for a few minutes, and writes
   language and appearance (and the time zone, where the application has one) into the
   application's own per-user settings through the application's API with the person's
   rights, only when the etag differs from the one it applied last. A value the person
   changes inside the application stands until she changes her choice in `prefs` again.
   Each write is one `papaia.audit/1` row of the tool server with the field names, never
   the values.

## Consequences

- **Positive**: EspoCRM and Paperless follow the language and appearance a person chose,
  also in their own web interfaces, from her next call as a person through the chat, the
  workplace or Flow after a change. Runs of a service account carry no person and read
  nothing. `prefs` stays the one source.
- **Positive**: The rule that exchange clients are no audiences keeps its meaning for every
  client that can reach anything but `prefs`; the exception is a table, enforced in the
  realm sync, in a client policy of the identity provider and in the allow list of
  `prefs`.
- **Negative**: A tool server becomes a confidential client holding a private key. A
  stolen key together with a token the server received reads that person's preferences
  (language, appearance, time zone, welcome hint) and nothing more.
- **Negative**: A person who uses an application only directly, never through a module,
  sees a new choice there only after her next call through a module. Closing that gap
  would need a hook at the application's own sign-in, which Paperless does not offer.
- **Neutral**: Changes outside this repository: `prefs_reader` for `mcp-paperless` and
  `mcp-espocrm` in the kit's register and the realm conformance check; key generation,
  `client_keys` and the preferences client in `paperless-mcp-rbac` and `espocrm-mcp-rbac`;
  a raised `requires.addon_api` in their add-ons. The core change is part of the next
  additive contract generation of `ADDON_API` (the number is assigned when it lands).
  Migration: install the new add-on version, confirm the pairing
  `<tool server> -> papaia-prefs` (effect `r`) and run `start`. Without the pairing a tool
  server behaves as today.

## Alternatives considered

- **(b) A separate exchange client per tool server**: the subject token the tool server
  received names the tools' audience, and the kit's chain refuses a second audience except
  on a chat token at a `trust: platform` server. The identity provider would therefore
  refuse the exchange, unless the new client became an audience of every such token,
  which is the same exception with twice the clients. Rejected.
- **(c) Me or the workplace pass the language along**: no exchange right, but the chat
  calls the tool server directly and passes nothing, Flow and service accounts carry no
  person's choice, the value is an unsigned assertion of the caller, and every module
  would need a per-call contract. Rejected.
- **(d) The identity provider's `locale` attribute**: contradicts the kit's rule that token
  claims are no source of preferences, has no counterpart for appearance, and needs a
  writer with user administration rights to copy `prefs` into the realm, a second store
  that drifts. Rejected.
- **The application's own sign-in client reads `prefs` at sign-in**: a sign-in client is
  no audience and may exchange its own tokens like the workplace, but it needs code at the
  application's sign-in; EspoCRM's module could, Paperless offers no hook without a patch.
  Left for later, beside this decision.

## References

- Fidonis/papaia#718 (with the findings on releases/1.13.0 in its comment)
- [ADR 0020](./0020-mein-bereich-and-the-preference-store-as-core-profile.md) (Mein
  Bereich and `prefs`),
  [ADR 0029](./0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md)
  (chat relay), [ADR 0040](./0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md)
  (pairings and exchange scopes)
- `tools/lib/realm_sync.py` (`parse_pairings`, `EXCHANGE_LIMITS`, `AUDIENCE_LIMITS`,
  `never_audience`, `_client_policies`), `tools/lib/me_area.py` (`allowlist`)
- `docs/architecture.md`, "Never an audience", "Chain exchange", "Flow's console"
- papaia-kit `py/papaia_kit/ui/prefs.py`, `contract/authz.md`, `contract/names.md`
- Fidonis/espocrm-mcp-rbac, Fidonis/paperless-mcp-rbac

## Amendment 1 (2027-01-01): how the policy ties the subject token to the reader

The text above stands unchanged; this amendment changes how decision 4 is enforced.

**Context.** `jwt-claim-enforcer` of Keycloak 26.7.0 refuses a claim with several values, so a
policy that matches `aud` would refuse a chat token, which names several audiences. The
standard token exchange itself refuses a subject token whose audience does not name the
requesting client, unless that client issued the token.

**Decision.** `prefs-read-<client>` does not match `aud`. That the reader is named by the
subject token is the identity provider's rule of the exchange. The policy requires `azp` to be
a running chat client or a client with a confirmed pairing with the reader's audience, never
the reader itself, and it requires `sid`. A second policy, `prefs-read-<client>-scope`,
refuses an exchange that does not ask for `aud-papaia-prefs`.

**Consequences.** A token of a client the realm sync manages names one audience, so for these
callers the subject token names the reader alone, as decision 4 says. Tokens with several
audiences come from clients of the realm template, the chat among them; such a token is a
subject when its client is a running chat client or is paired with the tool server. A token of
a client that is not listed is refused although it names the reader alone, which decision 4
did not ask for. The list follows the pairings with every realm sync. The live test
`tools/tests/test_realm_sync_prefs_reader_live.py` checks the refusals against Keycloak.

**Contract generation.** The number left open under "Consequences" above is 34: the core
change is additive generation 34 of `ADDON_API`.

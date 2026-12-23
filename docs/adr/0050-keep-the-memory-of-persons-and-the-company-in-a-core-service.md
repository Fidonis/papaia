---
adr: 0050
title: Keep the memory of persons and the company in a core service and add it at the gateway
status: Proposed
date: 2026-12-23
deciders:
  - marko-boehm
  - WilhelmSebastian
tags:
  - memory
  - security
  - privacy
supersedes: null
superseded_by: null
---

# 0050. Keep the memory of persons and the company in a core service and add it at the gateway

## Context

Persons repeat the same background in every chat (Fidonis/papaia#913), and an organisation
has no place for rules that count in every conversation. The chat brings a memory of its
own, but hands it to every model without a data class, keeps it outside the personal area
and outside `person export` and `person erase`. The memory of the assistant add-on counts
in that add-on only.

Constraints:

- The chat calls the gateway with the master key, which the class guard spares
  ([ADR 0031](./0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md),
  amendment 1).
- The chat resolves the person's access token into a request header once per run. A run
  with a slow tool outlives the token (240 seconds), so the gateway sees an expired one.
- LiteLLM copies the request headers into several places of the request it handles.
- Text a person did not write (web pages, mails, tool results) can carry instructions, and
  a stored instruction would act in every later conversation.

## Decision

1. **A core profile `memory`** with the service `papaia-memory` and a PostgreSQL of its own
   on an internal network. It keeps two levels: company and person. An entry of a person
   counts in all modules or in one.

2. **One person per transaction.** The service signs in to the database with one of three
   roles that own nothing. `memory_person` sees the rows of the person the transaction
   names, by row level security; without a name it sees none. `memory_company` reaches
   company entries only. `memory_lifecycle` exports and erases one named person through two
   functions. No role and no route returns the entries of several persons, also not for an
   administrator. Whoever administers the host can read the volume; this record does not
   claim otherwise.

3. **Added at the gateway.** The gateway asks `papaia-memory` for the block of the person
   and adds it in front of the messages. `papaia-memory` checks the token itself (signature,
   issuer, audience, expiry) and takes the person from `sub` and the module from `azp`. The
   chat hands the same token to every tool server it calls, so the token alone does not open
   the context: the gateway also proves itself with a key only it has. The gateway removes
   the token from every copy LiteLLM keeps, before anything is logged or sent on.

4. **The class of the route decides.** The gateway reads the class from its route file, also
   for requests with the master key, and takes the lowest class among the model and every
   model LiteLLM may fall back to from it. Entries of a person are `personal`. A route below
   receives none of them, and an unknown class receives nothing.

5. **An expired token counts only if it was seen valid.** `papaia-memory` remembers the hash
   of a token it checked while it was valid and accepts it for the context for one more hour,
   so that a long run keeps its memory. A token first seen after its expiry gives no memory,
   and no expired token opens the personal area. Entries and switches are read on every
   request, so a deletion or a switch counts at once.

6. **A failure never blocks a conversation and never widens access.** Without an answer of
   `papaia-memory` the request goes on without memory.

7. **The system proposes, the person decides.** A local model reads the messages of the
   person, never answers, files or tool results, and names what is worth keeping. A second,
   separate call sorts every candidate into a list of forbidden topics (health, belief,
   union, origin, sexual life, offences, secrets, statements about others, claimed rights).
   Candidates become proposals that count once the person confirms them in the personal
   area. In the mode `silent` a learned entry counts at once and ends after 30 days without
   a confirmation; the database refuses one without an end.

8. **What a person sees is what the model gets.** Entries are one line of visible text. The
   database refuses control characters, zero-width marks, direction overrides and Unicode
   tags. The personal area shows the entries in the order the model reads them.

9. **Small on purpose.** 100 entries with 6000 characters per person and for the company,
   checked in the database under a lock. All permitted entries are part of every request;
   there is no search and no vector index. Larger knowledge belongs to the knowledge base.

10. **The memory of the chat is switched off** while the profile is on.

## Consequences

- **Positive**: one place per person for all modules, covered by export and erasure; the
  class of a route holds for memory although the chat uses the master key.
- **Negative**: the gateway depends on one more service per request, and the hook has to
  follow the places where a new LiteLLM release keeps headers. A test sends a marked token
  and fails when it shows up anywhere behind the hook.
- **Neutral**: the add-on for assistants keeps its own memory for now and is a second source
  in the personal area.

## Alternatives considered

- **The memory of the chat.** Rejected: no data classes, not in the personal area, not in
  other modules.
- **A memory library such as Mem0.** Rejected: version 2 only adds entries and resolves no
  contradiction, writes to its store without a proposal step and keeps the last messages of
  a person in clear text. What remains is one prompt.
- **Encrypt the entries per person.** Rejected for now: the key would be on the same host,
  so it protects against a copied volume only, which disk encryption covers.
- **Fetch the memory in the chat through a tool.** Rejected: it counts only when the model
  calls the tool, and the class of the route is unknown there.

## References

- [ADR 0020](./0020-mein-bereich-and-the-preference-store-as-core-profile.md) — the
  preference store, the model for this profile
- [ADR 0031](./0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)
- [`docs/person-requests.md`](../person-requests.md)
- PostgreSQL, *Row Security Policies*: https://www.postgresql.org/docs/18/ddl-rowsecurity.html

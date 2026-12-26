---
adr: 0052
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

# 0052. Keep the memory of persons and the company in a core service and add it at the gateway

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
   on an internal network. It keeps three levels: company, team and person. An entry of a
   person counts in all modules or in one. A team is a group of the identity provider;
   entries hang on the id of the group and count for its members and for the groups below.
   Binding rules come first, from the outside in; after them the special before the general.

2. **One person per transaction.** The service signs in to the database with one of four
   roles that own nothing (point 14 adds one that cannot sign in). `memory_person` sees the rows of the person the transaction
   names, by row level security; without a name it sees none. `memory_editor` reaches
   the shared entries of the scopes the transaction names and no person. `memory_lifecycle`
   exports and erases one named person through two functions; only a one-shot container has
   its password, the running service does not. `memory_audit` takes the audit rows away. No role and no route returns the entries of several persons, also not for an
   administrator. Whoever administers the host can read the volume; this record does not
   claim otherwise.

3. **Added at the gateway.** The gateway asks `papaia-memory` for the block of the person
   and adds it in front of the messages. `papaia-memory` checks the token itself (signature,
   issuer, audience, expiry) and takes the person from `sub` and the module from `azp`. The
   chat hands the same token to every tool server it calls, so the token alone does not open
   the context: the gateway also proves itself with a key only it has, and it takes the token
   only together with a proof of the chat. Without the second one a tool server that holds the
   token and any key of the gateway could have the block added to a request of its own and
   read it from the answer. The gateway takes both from the request header alone and removes
   the token from every copy LiteLLM keeps, before anything is logged or sent on.

4. **The class of the route decides.** The gateway reads the class from its route file, also
   for requests with the master key, and takes the lowest class among the model and every
   model LiteLLM may fall back to from it. Entries of a person are `personal`. A route below
   receives none of them, and an unknown class receives nothing.

5. **An expired token counts only if it was seen valid.** `papaia-memory` remembers the hash
   of a token it checked while it was valid and accepts it for the context for one more hour,
   so that a long run keeps its memory. A token first seen after its expiry gives no memory,
   and no expired token opens the personal area. Entries and switches are read on every
   request, so a deletion or a switch counts at once. Such a token never writes, and team entries end
   after ten minutes, so that somebody who left a team keeps nothing of it.

6. **A failure never blocks a conversation and never widens access.** Without an answer of
   `papaia-memory` the request goes on without memory.

7. **The system proposes, the person decides.** A local model reads the messages of the
   person, never answers, files or tool results, and names what is worth keeping. A second,
   separate call sorts every candidate into a list of forbidden topics (health, belief,
   union, origin, sexual life, offences, secrets, statements about others, claimed rights).
   Candidates become proposals that count once the person confirms them in the personal
   area. In the mode `silent` a learned entry counts at once and ends after 30 days without
   a confirmation; the database refuses one without an end. Only a request in the person's own
   short words counts at once; quoted lines, code and messages with files teach nothing.
   What she erases or switches off counts before anything still waiting to be learned.
   Learning is off in a new installation.

8. **What a person sees is what the model gets.** Entries are one line of visible text. The
   service and the database refuse every character a page does not show (control and format
   characters, fillers, variation selectors, Unicode tags, private use), and a line cannot
   name a source of its own. The personal area shows the entries in the order the model reads them.

9. **Shared entries have a second person.** The realm role `memory-editor` keeps the company
   and names the editors of a team, who count only while they are members. While
   `approvals.four_eyes` is on, a change counts once another editor approved it; the database
   checks who signs. A sentence about one person is refused as a shared entry.

10. **The groups stay out of the token of the chat.** Its tool servers would read them. The
   service asks the realm's userinfo endpoint with the token; only the token made for
   `papaia-memory` alone carries them as a claim. A tool server that holds the chat's token
   can ask the same endpoint: the paths of a person's groups are no secret from it.
   With the profile off the chat's client carries neither of the two mappers.

11. **No search.** 300 entries with 30,000 characters for the company, 100 with 10,000 per team
   and per person, checked in the database under a lock. All permitted entries are part of
   every request, as far as the model has room for them (docs/memory.md, "Size"). Measured
   before this was raised from 6000 characters: after 20 turns of other work and beside 500
   other entries a model (qwen4 35B) kept a rule nobody mentioned in 78 of 78 answers, beside
   1000 in 49 of 52, which was below the bound set before. A search among 1063 entries
   found the right rule among the first 20 in 83 of 100 requests at best: a rule such as "no
   exclamation marks" is like no request. Larger knowledge belongs to the knowledge base.

12. **The memory of the chat is switched off** while the profile is on.

13. **A tool is told only what its class allows.** Entries flow from the memory through the
   model into the calls of tools, also without an attacker: in a test with twelve harmless
   questions and a web search, four queries carried entries. An instruction in the prompt does
   not hold that back. The gateway therefore makes a call again without the entries above the
   class of the tool and passes on only that one. Leaving the entries out whenever a web search
   is offered would be simpler, but the search is offered in most conversations, so there
   would be no memory.
14. **Knowledge of the company and of teams may come about by itself.** What several persons
   say in their conversations becomes one sentence, for an editor or, where the installation
   wants that, at once. It hangs on the message handed in for learning, so no job reads stored
   conversations. A statement below the threshold is seen by nobody, and the link to the
   persons is deleted when it is handed on, not hidden: a sealed origin would stay personal
   data, and an entry can be withdrawn without it. It is handed on once a night and under a new
   id, so that neither the moment nor a backup leads back. A database role of its own reaches
   the candidates through a few functions that never name a person. Whoever holds it reads
   single statements without their persons and may hand one on with other words and numbers:
   the service, not the database, writes the sentence.

14. **A module without a person gets the company alone.** Automations and apps ask models
   too. The gateway adds company entries to their requests when the request asks for them with a
   header, names its data class, and comes with a key papaia-ctl made for a module. LiteLLM has
   checked that key; papaia-ctl lists a digest of its id for the gateway, because a person can
   give a key of her own any name and any marks. The lower of the named class and the class of the
   routes decides. `papaia-memory` reads these entries in a database role that sees no team, no
   person and nothing that waits. Nothing is learned from such a request, and every tool of a
   module counts as an outside one. Adding the entries to every module request without being asked
   would reach more, but a step that answers mails of strangers would then carry them unnoticed.

## Consequences

- **Positive**: one place per person for all modules, covered by export and erasure; the
  class of a route holds for memory although the chat uses the master key.
- **Negative**: the gateway depends on one more service per request, and the hook has to
  follow the places where a new LiteLLM release keeps headers. A test sends a marked token
  and fails when it shows up anywhere behind the hook.
- **Negative**: an automation that asks for the memory and writes to people outside can put an
  entry into its text. Only the class it names and its author hold that back.
- **Neutral**: papaia-memory writes and applies an erasure journal of its own at the backup
  target, as a module does, so that a restore brings back nothing a person erased. It needs
  the profile `lifecycle`, and both services run as the account that owns the configuration
  directory, the only one that may write the file.
- **Negative**: a call of an outside tool costs a second request to the model.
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

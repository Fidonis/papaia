---
adr: 0058
title: Apply the erasure journal of the search server from the host
status: Proposed
date: 2026-12-31
deciders:
  - marko-boehm
tags:
  - architecture
  - data-protection
  - rag
supersedes: null
superseded_by: null
---

# 0058. Apply the erasure journal of the search server from the host

## Context

`person erase` removes a person's own documents and grants in the search server (profile
`rag`, Fidonis/papaia#866). A restore of Qdrant brings them back (Fidonis/papaia#1090).

Every other journal is applied by the service that owns the data: an add-on and the workplace
by `erasure-replay`, `papaia-memory` before it serves. The search server, qdrant-mcp-rbac, has
no erasure code and reaches neither the backup target nor the installation key.
`papaia-lifecycle` has both and reaches no Qdrant: joining it would add a network and Qdrant's
api-key to the service that already manages accounts.

## Decision

1. The journal is `erasure-journal/knowledge-base.jsonl`. `person erase` writes one
   `erase_subject` entry, from the host, as it does for `core-chat` and `model-gateway`.
2. `papaia-ctl` applies it, in the steps `start` already runs for a core module with a
   journal: the server is stopped, `qdrant` alone is up, and a restore leaves the step due
   until it succeeded. A step that fails holds `qdrant-mcp` and `qdrant-mcp-tls`. The
   database is down while a restore writes its volume, also with `--no-restart`.
3. The key stays on the host. A script in a one-off container of the search server names the
   subjects Qdrant holds data of, the host matches them with the journal, and a second run
   removes. Qdrant's api-key stays in the environment of the container.
4. An entry removes what was there at its time: documents with `added_at` up to it, and, where
   none stays, the collection, its meta entry and the grants that name the person. A person who
   adds documents after an erasure keeps them.
5. Personal collections without a document and without a grant are removed with a replay:
   nothing in them says whose they were.
6. The render records that the journal is kept in an `x-` key of the override of the core
   journals, so that switching it on again marks a replay due.

## Alternatives

- **Erasure code in qdrant-mcp-rbac**, like a module. The cleanest owner, but it needs a
  release of another repository, the key and the backup target in a service that serves
  tool calls, and no installation on the current image would be covered.
- **A step of `papaia-lifecycle`.** Needs a new network path to Qdrant and its api-key, and
  runs while the search server already answers.
- **Running `person erase` again by hand**, the state before. It depends on the operator
  remembering every erasure since the restore point.

## Consequences

- `restore`, `rollback` and `recover-snapshot` apply an erasure of the search server again.
- An erasure run with the server's own tool `erase_personal_data` is not journaled.
- A grant carries no time: a replay also removes one given after the erasure to a person who
  has no newer document.
- Applying the journal reads `added_at` and `owner_sub` of qdrant-mcp-rbac; a release of it
  that changes them has to change `lib/knowledge_journal.py`.
- `verify-erasures` asks the running search server for what a replay would still remove.
- The sizes of the journal and of the personal collections bound a replay; both are read in
  one run.

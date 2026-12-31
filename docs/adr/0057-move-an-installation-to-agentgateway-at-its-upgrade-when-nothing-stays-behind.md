---
adr: 0057
title: Move an installation to agentgateway at its upgrade when nothing stays behind
status: Proposed
date: 2026-12-31
deciders:
  - marko-boehm
tags:
  - architecture
  - model-gateway
  - upgrade
supersedes: null
superseded_by: null
---

# 0057. Move an installation to agentgateway at its upgrade when nothing stays behind

## Context

[ADR 0053](0053-serve-the-consumers-from-agentgateway-and-keep-litellm-for-installations-that-have-it.md)
made agentgateway the gateway of new installations and left existing ones on LiteLLM: the
upgrade to 1.16.0 offered the switch with "no" as its default, because models, keys and budgets
made in LiteLLM's Admin UI do not move. An installation that made none of them stays on LiteLLM
for no reason but the default, and LiteLLM is the gateway that is going away
(Fidonis/papaia#1088).

Whether something would be left behind is in LiteLLM's database, which only a running LiteLLM
answers for. The question of a change manifest is asked before the upgrade begins, by the code
of the installed release, which cannot look, and its default has to be "no".

## Decision

This amends point 1 of ADR 0053 for the upgrade from 1.16.

1. The move is the last step of the upgrade from a 1.16 release to 1.17.0, in the code of the
   new release, after every stage is complete and LiteLLM answers. It reads the models, keys
   and teams of LiteLLM's database and what agentgateway would not serve of the configuration.
2. Where nothing stays behind, the question whether to move has "yes" as its default, and a run
   without a terminal takes it. Where something stays behind, each item is named and only a yes
   moves. A model counts as long as LiteLLM's database holds it, also when the operator's model
   file names it, since only the database may have its server key. A key that is in the key
   file counts as taken over; its budget, rate limits and expiry, and limits somebody set on
   the keys of modules, count as left behind.
3. A run without a terminal also keeps LiteLLM where the operator named it (on one host,
   `PAPAIA_MODEL_GATEWAY=litellm`, which a person or a switch that was refused wrote), where an
   own reverse proxy is in front and nobody has confirmed that no forward to the gateway is
   left, and where LiteLLM cannot be asked. Each of these is said, with how to move later.
4. The move is `setup --model-gateway=agentgateway` followed by `start`. A `setup` that
   refuses leaves the settings as they were. A `start` that cannot bring the stack up takes the settings from
   before the move back and starts again; a step that fails once the containers run keeps the
   move.
5. `model-gateway migrate-report --write` puts what can be taken over into the operator's model
   and key files. The models are checked by the rules of a change in the browser, the four-eyes
   rule included; the key entries go into the file directly. It declares a server outside the
   installation only when asked to, and it writes no key value: LiteLLM gives none out. While
   LiteLLM holds a model, `PAPAIA_MODEL_DATABASE_ROUTES` names it and it takes the lower of
   that class and its own.
6. An upgrade from a release before 1.16 keeps the answer it gave to the question of 1.16.0
   and stays on LiteLLM where that was "no"; it says how to move.
7. The way back, `setup --model-gateway=litellm`, stays for this release.

## Consequences

- An installation that only uses what the core ships moves without its operator doing anything,
  also when the upgrade runs without a terminal. It loses what LiteLLM kept of no use to them:
  the usage history, image generation, which the core configures no model for, and LiteLLM's
  Ollama API.
- An upgrade started with `-y` from a terminal still asks this question: the release upgraded
  from does not hand `-y` over to the new one.
- The upgrade starts the stack twice when it moves.
- LiteLLM keeps running beside agentgateway on one host until `setup --enable-litellm=false`,
  and stops with the move on a distributed installation.
- Add-ons that hold LiteLLM's master key keep working: agentgateway still accepts it for
  embedding and rerank models from inside (point 4 of ADR 0053 stands). These are
  `qdrant-connect` 3.0.2 and `qdrant-ingest` 2.1.4 of `Fidonis/papaia-addons` and their earlier
  releases; they declare no model needs, so the core cannot give them keys. The acceptance ends
  with releases of them that do.

## Alternatives considered

- **A question in the change manifest with "yes" as its default.** The manifest is read by the
  installed release, which refuses such a default and cannot look into LiteLLM.
- **Remove the question of 1.16.0.** An installation upgrading from 1.15 would be asked nothing
  before its upgrade and moved by the last step of it.
- **Move in a migration of the upgrade.** Migrations run while the stack is stopped, so what
  LiteLLM holds cannot be read.
- **Declare outside servers without asking.** A server added in LiteLLM's Admin UI was never
  checked against the rules for where requests may go.

## References

- [ADR 0053](0053-serve-the-consumers-from-agentgateway-and-keep-litellm-for-installations-that-have-it.md)
- [docs/model-gateway.md](../model-gateway.md#which-gateway-serves-the-consumers)

---
adr: 0053
title: Serve the consumers from agentgateway, and keep LiteLLM for installations that have it
status: Proposed
date: 2026-12-27
deciders:
  - marko-boehm
tags:
  - architecture
  - model-gateway
  - security
supersedes: null
superseded_by: null
---

# 0053. Serve the consumers from agentgateway, and keep LiteLLM for installations that have it

## Context

LiteLLM was the model gateway of every installation. agentgateway ran beside it as a preview
with the same models, keys and checks (`model-guard`), and could run without it
(Fidonis/papaia#1009). Nothing but LiteLLM answered to the name the consumers use, and
several consumers called with LiteLLM's master key: the chat, the reranker, the knowledge map
and, outside the core, add-ons of the current releases.

## Decision

1. `PAPAIA_MODEL_GATEWAY` in the root `.env` names the gateway that serves the consumers:
   `agentgateway` or `litellm`, empty meaning `litellm`. A first `setup` chooses agentgateway
   and leaves LiteLLM off. An upgrade changes nothing by itself; a change manifest offers the
   switch with "no" as its default. `--model-gateway=litellm` switches back.
2. The neutral name `model-gateway` is a network alias of the serving gateway's service, on
   one service at a time. `litellm` keeps resolving on an agentgateway installation without
   LiteLLM, so that add-ons that write that name keep working.
3. The consumers of the core get keys of their own at agentgateway, limited to their models
   and not judged by class, as they are not with the master key.
4. An add-on that still holds LiteLLM's master key is accepted at agentgateway for embedding
   and rerank models only, only while an active add-on's settings hold the value, only from
   inside the installation, and until add-ons have keys of their own. `doctor` names them.
5. The public address of the models is the listener of the administration UI, under `/v1`,
   while agentgateway serves. The reverse proxy and direct port access reach it as they are.
   A key that is not judged by class is refused there: the gateway marks each request as from
   inside or outside, replacing what a client sends, and `model-guard` takes such a key only
   from inside. On the inner listener the headers of a reverse proxy, and any other name
   than an inner one, mark a request as from outside, because a forward to `litellm:4000` of an
   earlier installation reaches it. That does not tell every forward apart: with an own reverse proxy, the switch takes
   the operator's word that none is left, and `doctor` warns until it is given.
6. LiteLLM stays an optional module: it can be switched off, and its database purged. Its
   Admin UI takes administrators only, and only they make personal keys.
7. A distributed installation runs one of the two gateways, never both, since the consumers on
   other nodes reach either under `http://litellm:4000`. agentgateway takes LiteLLM's node
   unless placed itself, and the database of the switched-off gateway stays in the restore
   points. A new distributed installation gets agentgateway like any new one; one from
   before keeps LiteLLM until it is switched.

## Consequences

- A new installation has no interface to add models or keys, and no budgets: models and keys
  of the operator's own come from files under the overlay.
- What an installation keeps in LiteLLM's database does not move. The switch names it, and
  `setup` refuses a switch after which a model an active core module uses would not be served.
- LiteLLM's master key keeps a second reader, agentgateway, for as long as the transition
  lasts: a holder of the key can call embedding and rerank models there without being judged
  by class, as it can call every model at LiteLLM today.
- Records LiteLLM keeps about persons outlive its profile; person requests name them as not
  included while it is off.

## Alternatives considered

- **A location for `/v1` in the bundled reverse proxy.** It would leave installations behind
  an external proxy or with direct port access without a public address.

- **Switch every installation on upgrade.** Refused: it would drop models, keys and budgets
  an operator made in LiteLLM's Admin UI.
- **Refuse the master key at agentgateway.** Every RAG add-on of the current releases would
  stop embedding on a new installation.
- **Accept the master key for every model.** It would carry LiteLLM's widest credential over
  to the new gateway.

## References

- [ADR 0031](0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)
- [ADR 0026](0026-isolated-add-on-networks-that-reach-only-the-model-gateway.md)
- [docs/model-gateway.md](../model-gateway.md#which-gateway-serves-the-consumers)

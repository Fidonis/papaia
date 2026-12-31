---
adr: 0056
title: Change models in papaia-manager behind a role of its own, and keep agentgateway's UI read-only
status: Proposed
date: 2026-12-31
deciders:
  - marko-boehm
tags:
  - architecture
  - model-gateway
  - identity
  - security
supersedes: null
superseded_by: null
---

# 0056. Change models in papaia-manager behind a role of its own, and keep agentgateway's UI read-only

## Context

The administration UI of agentgateway is read-only for everyone: the gateway runs with
`UI_READ_ONLY` and reads a mounted file that `render` writes. An administrator who expects to
change a model there looks for a missing role, and none exists. The request was a realm role
for write access, with one condition: the file the gateway reads also holds what protects the
installation (the key of each module, the models a key may reach, the data class of each route
and the guard above it), so a writer may change the operator's part only
(Fidonis/papaia#1107).

agentgateway 1.8.1 offers two ways to write, and neither keeps what the request asks for:

- In its storage mode `file` the UI writes the configuration file as a whole, the file `render`
  writes and replaces at the next start.
- In its storage mode `hybrid` it writes resources into its database, one kind at a time. A rule
  on the path could limit writes to model resources. What it stores would still be a second
  place for models.

In both, a change is not stored in `overlay/ai/model-gateway/`, the rules of the render (data
classes, declared servers, which key may go where) do not run, papAIa writes no audit row and
asks for no second person, and LiteLLM, the other gateway, does not see the model.

papaia-manager is to get a page for models (Fidonis/papaia-manager#378).

## Decision

1. Models, their provider keys and prices and the default models are changed in
   papaia-manager. It calls the core (`model-config-*`,
   [docs/model-gateway.md](../model-gateway.md#change-the-models-in-the-browser)), which checks
   a change with the rules of the render before it writes `models.yaml`, the key and the root
   `.env`, writes the audit rows and applies `approvals.four_eyes`.
2. agentgateway's UI stays read-only for everyone. Its notice says where models are changed and
   with which role.
3. The realm role **`agentgateway-editor`** guards that page of papaia-manager and its API. It
   is part of no composite, `papaia-admin` included, so it is given to a person on purpose.
   `agentgateway-admin` keeps the read access to the gateway's UI.
4. An editor may add, change and remove the operator's entries of `models.yaml` (address, model
   name, type, data class, context, features, price), enter the provider key of an entry, choose
   the default models and add a server to `PAPAIA_MODEL_TRUSTED_ENDPOINTS`, which the page asks
   them to confirm and the audit log records.
5. An editor may not change the module keys, their models and limits, the data class guard, the
   request log, the entries of another layer (shipped, add-on, LiteLLM overlay) or remove a
   declared server. A data class the route cannot take (plain http, a hosted test model) is
   refused. A stored key is never shown and is used for the server it serves already, no other.

## Acceptance criteria of Fidonis/papaia#1107

With the UI read-only, the criteria that speak of writing are met through papaia-manager.

| Criterion | Where it is met |
|---|---|
| A decision record says where models are edited and what an editor may not change | this record |
| A person without the role cannot write, also not over the API of the UI | the UI and its API refuse every write (as before); the page and API of papaia-manager ask for the role (Fidonis/papaia-manager#378) |
| A person with the role adds, changes and removes a model, and it survives `start` and restore | the core writes the operator's files (`model-config-*`, Fidonis/papaia#1108), which the backup of the configuration holds; the page is Fidonis/papaia-manager#378 |
| A change that opens a route above its data class, or sends a provider key elsewhere, is refused with a reason | the checks of `model-config-*` (Fidonis/papaia#1108), within point 4 above |
| Every change is in the audit log with person, object and time, without secrets | `model-config-*` (Fidonis/papaia#1108) |
| `approvals.four_eyes` applies | `model-config-*` (Fidonis/papaia#1108) |
| The read-only page says where and with which role models are changed | the notice of the UI (this decision) |
| `docs/model-gateway.md` and the role overview describe the role | [docs/model-gateway.md](../model-gateway.md#who-may-change-models), the identity README |

## Consequences

- The role is a deliberate grant, not a protection against an administrator: `papaia-admin`
  manages the users and roles of the realm and can give the role to itself. The grant shows in
  the realm.
- Point 4 lets the holder of the role do in the browser what takes access to the files today:
  declare a new server outside the installation, so that requests and the key of their model go
  there, and name the data class that model may receive. Without it, a provider cannot be
  connected in the browser alone.
- The egress rules of the gateway are therefore within the role's reach. The allow list of
  `papaia-egress` for the model gateway is built from the declared servers that a route uses,
  and a declared private address written as a number is opened as an internal target of exactly
  that address. An editor can open a way from the gateway to any server outside over HTTPS,
  and to a private address and port of the local network, also over plain HTTP.
- An editor cannot open the installation's services and networks: a service that is no model
  server, loopback, link-local and metadata addresses and the Docker networks of the
  installation are refused (`model-config-*`, Fidonis/papaia#1108). The host's own address in
  the local network is not recognised: a port published there can be declared like any other
  server of the network, unless the host is listed under the protected hosts of the egress
  proxy. Those stay refused whatever is declared, and no other source of the proxy is touched.
- On an installation without papaia-manager, models are changed in the files as before.
- agentgateway has no setting for the notice. The core replaces one sentence of the UI's script
  on the way out, on a route that serves that script alone. A version that words the sentence
  differently shows its own again; a test of the running gateway fails then.
- A change takes effect with the next start of the gateway, which fails requests in flight.

## Alternatives considered

- **A writable UI behind a proxy that refuses some requests.** The UI writes the file or a
  resource as a whole; a rule on method and path cannot keep the guard, the keys or the classes
  as they are.
- **Hybrid storage with writes limited to model resources.** A second place for models besides
  `models.yaml`, without the rules of the render, unknown to LiteLLM and outside the audit.
- **The role as part of `papaia-admin`.** Every administrator would hold it without asking for
  it; the request was a grant on purpose.

## References

- [ADR 0031](0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md)
- [ADR 0053](0053-serve-the-consumers-from-agentgateway-and-keep-litellm-for-installations-that-have-it.md)
- [docs/model-gateway.md](../model-gateway.md#administration-ui)

---
adr: 0040
title: Let a pairing name the roles of the person that reach its audience in an exchanged token
status: Proposed
date: 2026-12-13
deciders:
  - marko-boehm
tags:
  - identity
  - realm-sync
  - pairing
  - token-exchange
supersedes: null
superseded_by: null
---

# 0040. Let a pairing name the roles of the person that reach its audience in an exchanged token

## Context

A module client with token exchange, such as `papaia-work` (the workplace), reaches a
catalogue server with a token exchanged for the server's audience: it asks for the scope
`aud-<audience>`, which the realm sync assigns while a pairing `client -> audience` is
confirmed (security 1.4). The realm sync gives every managed client `fullScopeAllowed:
false` and a role scope of its module's roles, the `visible_for_roles` of the installed
modules and `papaia-confirm`. Until now an `aud-*` scope mapped no role. An exchanged token
therefore carried only the roles of the requesting client's role scope.

A server that authorizes by role saw the same person with fewer roles through the
workplace than through the chat, whose client has `fullScopeAllowed: true`.
qdrant-mcp-rbac resolves its access list from `realm_access.roles`: through the workplace
only grants for `work-user` or `work-admin` took effect, never grants for roles created for
the access list, nor the break-glass role `qdrant-admin` (Fidonis/papaia#649).

Keycloak builds the roles of a token, also of an exchanged one, from the person's effective
roles within the role scope mappings of the client and of every client scope the token is
issued with. A role scope mapping of a client scope only lets a role through that the
person holds; it never adds one. But it does so for every client that holds the scope, and
an `aud-*` scope is one per audience, shared by every client paired with that audience.

## Decision

1. **A pairing may name roles.** A row of `security/pairings.yaml` takes an optional
   `roles`: at most 16 distinct realm role names, also of roles created by hand for a
   server's access list. `papaia-admin`, `offline_access`, `uma_authorization` and
   Keycloak's `default-roles-*` are refused: they would widen a token beyond the person's
   access to the audience or turn on offline tokens. Client roles cannot be named.

2. **The roles are approved with the pairing.** `papaia-ctl pairing approve
   --roles=<role>,...` records them with the pairing; a write pairing with roles waits for
   a second host account like any other, and the second person sees the roles in `pairing
   list` and confirms them unchanged. A recorded pairing keeps its roles: other roles are
   refused until the pairing is revoked and approved again. Each decision writes one audit
   row per role (`pairing_role`, `<client>/<audience>/<role>`) beside the pairing's row.
   The roles are no part of the signed bill of materials and do not change the sha256 of
   its list of pairings.

3. **A scope maps the roles every holder declares.** The realm sync maps into
   `aud-<audience>` the intersection of the roles declared by the confirmed pairings of all
   clients that can widen their tokens with the scope: managed clients, clients of the realm
   template (their platform pairings declare none) and sign-in clients of
   `SIGN_IN_AUDIENCES` (none either). A service account does not count: its user holds
   exactly the roles of its own token scope, so a mapped role adds nothing to its tokens. A
   role one pairing declares and another holder of the scope does not is withheld, and the
   sync says so.

4. **Never more than declared.** The sync maps a declared role only once it exists in the
   realm, never `papaia-admin`, and never a role whose composite reaches a realm role
   outside the declared set or any client role; it notes each withheld role. Every other
   role scope mapping of an `aud-*` scope is removed as before. Each role it maps or
   removes is one audited row `client-scope <scope>/<role>`, event
   `exchange_right_changed`.

## Consequences

- **Positive**: A server that authorizes by role sees, through a module client, the roles
  of the person that its pairing names, and only those the person holds. Access lists no
  longer have to name the roles of one module.
- **Positive**: Declaring roles is an exchange right like the pairing itself: approved by
  the same rule, shown in `pairing list`, audited per role on approval and in the realm.
- **Negative**: Roles are per audience, not per pairing. Two clients paired with the same
  audience get a role through the scope only when both declare it.
- **Negative**: A role that is a composite of roles outside the declaration is never
  mapped; its parts have to be declared one by one.
- **Neutral**: Pairings without `roles` behave as before; the `aud-*` scopes keep mapping no
  role.

## Alternatives considered

- **Keep the behaviour and document it** (grants for the workplace on `work-user` and
  `work-admin`): couples a server's access list to the role names of one module and leaves
  no break-glass access through the workplace.
- **Widen the module client's role scope** by the roles a server's access list names: that
  reaches every token of the client and every exchange, not one audience.
- **A client scope per pairing** that only the paired client holds: the client would have
  to ask for a second scope at every exchange, which no module does today.
- **Authorize by another claim** (for example groups) in qdrant-mcp-rbac: fixes one server;
  every other server that authorizes by role stays affected.

## References

- Fidonis/papaia#649
- [ADR 0018](./README.md#reserved-numbers): identity, roles, exchange scopes and service
  accounts
- [ADR 0034](./0034-let-a-second-account-approve-a-pairing-as-root.md): approval of a
  pairing by a second host account
- `tools/lib/realm_sync.py` (`_plan_scope_roles`, `exchange_scope_roles`),
  `tools/lib/pairing_approval.py`

## Amendment 1 (2026-12-26): no role on a scope that the knowledge account holds

The text above stands unchanged; this amendment changes decision 3 where one account holds a
scope.

**Context.** `svc-flow-knowledge` holds the scope `aud-mcp-qdrant` with `client_credentials`
([ADR 0048](0048-separate-the-rag-system-by-network-key-and-route-class.md), amendment 2). Its
user keeps the default roles of the realm. Keycloak adds a scope's mapped role to the token
of whoever holds it, and leaves a scope that maps roles out of the token of a user who holds
none of them, its audience included.

**Decision.** While the account holds the audience, its scope maps no role of a pairing. A
role the account holds would open the grants of that role to it, and any other role would
take the audience from it. The sync names the roles it leaves out.

**Consequences.** The scope is shared, so the other clients of the audience get no role
through it either while the account holds it. Keeping their roles needs a scope of the
account's own.

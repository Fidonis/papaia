---
adr: 0006
title: Manage accounts and roles from papaia-manager with the signed-in user's token and give papaia-admin Keycloak's user and role administration rights
status: Accepted
date: 2026-10-10
deciders:
  - marko-boehm
tags:
  - keycloak
  - auth
  - roles
  - manager
supersedes: null
superseded_by: null
---

# 0006. Manage accounts and roles from papaia-manager with the signed-in user's token and give papaia-admin Keycloak's user and role administration rights

## Context

[ADR 0003](./0003-per-service-admin-roles.md) gave every service its own admin
role under `papaia-admin`. Who may sign in, with which role and from where was
still managed in the Keycloak Admin Console, a second system with a second
sign-in and a technical interface, which is what `papaia-manager` exists to
spare an operator. The manager's Users page covers it: list, create, enable and
disable, roles, passwords and sessions of the realm's accounts, and the realm's
roles themselves: create, change and delete.

For that the manager has to reach Keycloak's Admin API, and it has no standing
way to. The `papaia-manager` client has no service account in the realm
template, and the only code that calls the Admin API on a live realm,
`tools/lib/keycloak_role_sync.py`, logs in as the master realm's `admin` with
`KC_ADMIN_PASSWORD`, a credential the manager must not hold.

## Decision

- The manager calls the Admin API with the access token of the signed-in
  account, obtained from the refresh token of its session and kept in memory only.
  It has no credential of its own: no service account, no dedicated API user and
  no new secret to generate on setup or upgrade. Keycloak applies the rights of
  whoever is signed in.
- The rights come from the realm. `papaia-admin` carries `manage-users`,
  `view-users`, `query-users`, `view-realm` and `manage-realm` of the built-in
  `realm-management` client as client composites. The first four manage accounts and
  read roles; `manage-realm` is what Keycloak asks for to create, change or delete a
  realm role (checked against Keycloak 26.7: without it every one of them answers 403). `manager-admin` does not: the Users page is
  reserved for `papaia-admin` (the manager's `MANAGER_IDENTITY_ADMIN_ROLE`, default
  `papaia-admin`), so an administrator of the manager alone cannot manage accounts.
- A fresh install gets the composites from the realm import. An existing realm gets
  them from `keycloak_role_sync`, which reconciles the client-role members of a
  composite the way it already reconciles realm-role members: additive and
  idempotent, it never removes a member, and a client or role it cannot find is a
  warning that does not stop the rest of the sync. It runs on every
  `papaia-ctl start`, which an upgrade ends in.
- No migration: migrations run with the stack stopped and cannot reach the Admin API
  (ADR 0003).
- The realm does not limit what a holder of `manage-users` may grant. `papaia-admin`
  is the highest role in the stack. The manager only protects against locking out
  the last administrator: nobody disables their own account, takes the role from
  themselves or ends all of their own sessions there.

## Consequences

- **Positive**: no standing credential beyond the user's own. Nothing to rotate, and
  the client secret of `papaia-manager` is not widened into a key to the realm's
  accounts. Keycloak decides on every request, so what the page may do is what the
  account may do.
- **Negative**: every `papaia-admin` account can manage accounts, in the manager or
  directly through the Admin API with its own token, and can grant any role,
  `papaia-admin` included. It already had root-equivalent reach through the manager
  (the Docker socket is mounted), so this is no new class of power. A token that
  carries these rights is worth more, so the `papaia-manager` client's redirect URIs
  (`*` in the template) matter more than before.
- **Negative**: `manage-realm` is not limited to roles. It also covers the realm's
  settings (mail server, brute-force protection, token lifetimes, login flows). Keycloak
  has no narrower right for realm roles short of its fine-grained admin permissions,
  and the role is the highest in the stack, so it is accepted.
- **Neutral**: a signed-in `papaia-admin` gets the new rights at the next token
  refresh or sign-in. The roles are Keycloak's own; taking them from `papaia-admin`
  turns the page off and changes nothing else. An installation whose core predates
  this record shows the Users page's "cannot manage users yet" state until the sync
  has run.

## Alternatives considered

- **A service account for the manager's client with `manage-users`** — rejected: a
  long-lived credential with realm-wide user rights next to the login secret, and
  rotating the one would mean rotating the other.
- **A dedicated API user with a generated password** — rejected: one more secret to
  generate on setup and upgrade, to keep in step with Keycloak and to rotate, and the
  manager would act with rights the signed-in person may not have.
- **The rights on `manager-admin`** — rejected: every administrator of the manager
  could then manage accounts and grant any role, including `papaia-admin`.
- **Keycloak's fine-grained admin permissions to limit what `manage-users` may
  grant, or to manage roles without `manage-realm`** — rejected for now: a lot of
  realm configuration for a role that is the highest in the stack anyway. It can be
  revisited if a lower tier should manage accounts, or if `manage-realm` turns out
  to be too much.

## Amendment 1 (2026-12-08): reading the delegations of the modules

The Modules page of the manager shows how many delegations each person has granted to
Flow and to the assistant, and revokes them per person. It finds the holder clients
`flow-engine` and `assist-gate` (`GET /clients?clientId=…`) and counts their offline
sessions (`GET /clients/{id}/offline-sessions`), with the signed-in account's token as
above. Measured against a throwaway Keycloak 26.7.0 with the realm template and an account
that holds `papaia-admin` (`GET /users` answers `200` in every row):

| Rights of `papaia-admin` | Admin permissions | `GET /clients?clientId=…` | `offline-sessions` |
| --- | --- | --- | --- |
| the five of the decision | off | `403` | not reached |
| the five of the decision | on | `403` | not reached |
| plus `query-clients`, `view-clients` | off | `200`, client found | `200` |
| plus `query-clients`, `view-clients` | on | `200`, client found | `200` |

The offline sessions of a client need a view right on that client
(`ClientResource.getOfflineUserSessions`), so `query-clients` alone is not enough.
`papaia-admin` therefore also carries `query-clients` and `view-clients` of
`realm-management`, from the realm template for a new install and from the role sync
for an existing one, as before.

- **Negative**: `view-clients` covers every client of the realm, not only the two
  holders. It shows their configuration (redirect URIs, mappers, scopes) and reads their
  secrets (`GET /clients/{id}/client-secret`). Accepted for the same reason as
  `manage-realm`: `papaia-admin` is the highest role in the stack and can already change
  the login flows and identity providers of the realm.
- **Alternative considered**: `query-clients` plus an admin permission that grants
  `view` on the two holder clients alone, kept by the realm sync. That is narrower, but it
  only works with admin permissions switched on, has to follow the clients as modules come
  and go, and limits a role that is the highest in the stack anyway. It can be revisited
  together with the other fine-grained limits above.

## References

- [ADR 0003](./0003-per-service-admin-roles.md), per-service admin roles
- `Fidonis/papaia-manager#134`, the Users page
- `Fidonis/papaia#230`, the rights on `papaia-admin`
- `Fidonis/papaia#606`, the client rights for the delegation overview

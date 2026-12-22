---
adr: 0003
title: Split the shared admin realm role into per-service roles under papaia-admin
status: Accepted
date: 2026-09-18
deciders:
  - marko-boehm
tags:
  - keycloak
  - auth
  - roles
supersedes: null
superseded_by: null
---

# 0003. Split the shared admin realm role into per-service roles under papaia-admin

## Context

Most role-gated services in the stack checked the same flat Keycloak realm
role, `admin` — LiteLLM's `GENERIC_ROLE_MAPPINGS_ROLES` and papaia-manager's
`MANAGER_ADMIN_ROLE` default both hardcoded it. There was no way to make
someone an administrator of one service without making them an administrator
of every service that read that role.

LibreChat had no admin-role concept wired up at all: `OPENID_REQUIRED_ROLE`
shipped empty, so login wasn't even gated by role, despite the pinned
LibreChat version (`v0.8.7`) supporting both a login-gate role
(`OPENID_REQUIRED_ROLE`) and a separate admin-elevation role
(`OPENID_ADMIN_ROLE`).

The NPM admin UI had no role restriction either — any authenticated realm
user could reach the full Nginx Proxy Manager admin UI, which is host-level
reverse-proxy configuration.

## Decision

- Each core service that supports role-gated access gets its own realm
  role: `librechat-admin`, `litellm-admin`, `manager-admin`, `npm-admin`.
  `librechat-user` is a separate login-gate role, since LibreChat's
  `OPENID_REQUIRED_ROLE` is checked independently of `OPENID_ADMIN_ROLE`.
- `papaia-admin` is a composite role bundling every per-service admin role
  (plus `localai-access`, see below). Keycloak's realm-role protocol mapper
  expands composites into the token's `roles` claim, so granting
  `papaia-admin` alone satisfies every downstream per-service check — the
  granular roles stay independently assignable for narrower access.
- `librechat-admin` composites `librechat-user`, so an admin isn't locked
  out of LibreChat login by the new required-role gate.
- LocalAI gets no `localai-admin` role: its actual admin-promotion code path
  (`core/http/auth/` in the LocalAI project) is hardcoded to a single email
  (`LOCALAI_ADMIN_EMAIL`) or "first user becomes admin" — it reads no OIDC
  role or group claim, so a `localai-admin` realm role would be a no-op.
  `papaia-admin` composites in the existing `localai-access` role instead,
  so a papaia-wide admin at least gets SSO login to LocalAI.
- The NPM admin UI is restricted via `--allowed-group=npm-admin` on the
  `nginx-proxy-manager-auth` sidecar. oauth2-proxy's generic `oidc` provider
  silently ignores `--allowed-role`; only `--allowed-group` works, and it
  reads a `groups` claim — so the `oauth2-proxy` client gets a second
  protocol mapper emitting the same realm roles under `groups` (the `roles`
  mapper stays, for anything already consuming it).
- `MANAGER_USER_ROLE` keeps its default (`user`, the realm's default role
  for every account) — only `MANAGER_ADMIN_ROLE`'s default changes, to
  `manager-admin`.
- **Existing installations, not just fresh ones:** Keycloak's
  `--import-realm` only fires on a realm that doesn't exist yet, so the
  template change alone never reaches an already-imported realm.
  `tools/migrations/` cannot fill that gap either — those scripts run with
  the stack stopped (see `tools/migrations/README.md`), before Keycloak is
  back up, so they cannot call its Admin API. Instead, `tools/lib/
  keycloak_role_sync.py` — modeled on the already-wired
  `tools/lib/npm_provision.py` pattern (poll the freshly-started service,
  provision idempotently) rather than the never-invoked client-sync logic in
  `src/infra/keycloak/bootstrap.sh` — runs on every `papaia-ctl start` when
  `AUTH_PROVIDER=internal_keycloak`. It additively creates any missing role,
  composite edge or protocol mapper, and grants `papaia-admin` to every
  account that already held the old flat `admin` role, without touching or
  removing `admin` itself.

## Consequences

- **Positive**: administrators can be scoped per service; LibreChat gets a
  real login gate and admin role for the first time; the NPM admin UI is no
  longer open to any authenticated user; existing installations pick up the
  new roles and the `admin` → `papaia-admin` migration automatically on the
  next start, with no manual Keycloak console work required.
- **Negative**: the old `admin` role is left in place indefinitely rather
  than removed — it's no longer read by any core service, but nothing
  deletes it, since a Keycloak sync step deleting a role or a user's role
  grant is exactly the kind of destructive action this design avoids.
  Operators who want it gone must remove it by hand.
- **Neutral**: `localai-admin` was deliberately not created; if a future
  LocalAI release adds OIDC-role-based admin promotion, this decision should
  be revisited.

## Alternatives considered

- **Keep the flat `admin` role.** Rejected — this is the inflexibility the
  decision exists to fix.
- **Migrate roles via `tools/migrations/`.** Rejected — those scripts run
  with the stack stopped, so they cannot reach the Keycloak Admin API.
- **Fold the new sync logic into `bootstrap.sh`.** Rejected for this change
  — that script's existing client-sync logic is not invoked by `papaia-ctl`
  anywhere today, so building on it would mean *also* wiring it in for the
  first time. A larger, separate change; tracked as a follow-up rather than
  bundled here.
- **Leave the NPM admin UI unrestricted.** Rejected — it's the same class of
  problem (a shared "admin" surface with no per-service role), and the fix
  is small once the `groups` mapper exists for other reasons.
- **Invent a `localai-admin` role.** Rejected — LocalAI has no OIDC
  role/group-based admin promotion to wire it into; it would be a no-op.

## Addendum (2026-12-15): module admin roles taken out by hand (#749)

`papaia-ctl realm sync` adds the admin role of every installed module
(`<module>-admin`, add-on roles such as `espocrm-admin` and `paperless-admin`
included) to `papaia-admin`. Until now it did so on every run, so an operator
who removed one of them from the composite in Keycloak, for example to keep
platform administrators out of the CRM's administration, lost that change on
the next `papaia-ctl start`.

- The default stays: a platform administrator is administrator everywhere,
  and a new module admin role joins `papaia-admin`.
- When the sync adds a module admin role to the composite, or finds it there,
  it sets the role attribute `papaia.admin-composite=added` on that role (one
  audited write). The state lives in Keycloak, next to the role, and survives
  a restore of the realm.
- A role that carries the mark but is not in the composite was taken out by
  hand. The sync leaves it out; `realm sync` and `realm sync --check` name it
  in a note. It is not a deviation, so `--check` still passes.
- Adding the role back in Keycloak makes it a member again; the sync keeps it.
- Unchanged: `papaia-auditor`, `papaia-operator` and `papaia-legal-hold` are
  always removed from the composite (separation of duties), and the admin role
  of a module that is gone is removed as before. When the sync removes such a
  role it clears the mark, so the role joins again when its module is
  installed again; a role an operator took out stays out across an uninstall.
- Existing installations: the first sync after the update marks every module
  admin role that is in the composite at that moment. Until then
  `realm sync --check` reports one deviation per unmarked module admin role.
- The core's own members of `papaia-admin` follow the same rule. The Keycloak
  role sync (`papaia-ctl keycloak-role-sync`, run on every start) used to add
  every member the realm template names on every run. It now remembers each
  member of `papaia-admin` when it adds it or finds it there, in two places:
  - The realm roles (`librechat-admin`, `litellm-admin`, `manager-admin`,
    `npm-admin`, `localai-access`, `qdrant-admin`, `qdrant-ingest-operator`)
    carry the same attribute `papaia.admin-composite=added`.
  - The `realm-management` rights (`manage-users` and the six others, for the
    manager's Users page and its delegation overview) are listed on
    `papaia-admin` itself, in the attribute
    `papaia.admin-composite-client-roles`, one value
    `realm-management/<role>` each. They cannot carry a mark of their own:
    Keycloak refuses every update of its built-in `realm-management` roles
    with HTTP 403, also an unchanged one by the master admin (measured with
    26.7.0). The list is written after the member was added, in one update
    that keeps the description and the other attributes of `papaia-admin`.

  A remembered member that is missing stays out; the role sync names it in a
  note. `realm sync --check` does not compare the core's own members, so it
  reports neither a deviation nor a note for them. Neither sync adds back a
  marked role; only the realm sync clears a mark, on a stale managed module
  admin role it removes itself, which a template member never is. The other
  composites of the template (`librechat-admin` with `librechat-user`) stay
  additive: the mark records membership in `papaia-admin`, and a role may sit
  in several composites, so one attribute cannot carry them.

The permission report does not name such a role yet: papaia-audit builds it
from direct role mappings and from an inputs file it reads strictly, so naming
it there needs a new field in that file and a new papaia-audit image.

## References

- `src/infra/keycloak/README.md` — Realm Roles table
- `Fidonis/papaia-manager` — companion change renaming `MANAGER_ADMIN_ROLE`'s
  own default

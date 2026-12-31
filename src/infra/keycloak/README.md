# ═══════════════════════════════════════════════════════════════════════════
# papAIa — Keycloak · Identity & Access Management
# by Fidonis GmbH · https://fidonis.de
# ═══════════════════════════════════════════════════════════════════════════

# Authentication – Keycloak & OIDC

papAIa ships with a pre-configured Keycloak instance as its default Identity Provider.
Alternatively, any OIDC-compliant provider (Entra ID, Authentik, Okta, …) can be used
without changing any application code.

---

## Architecture Overview

```
Browser / Client ──▶ edge (Nginx Proxy Manager, HOST_IP:443)
      │
      ├──▶  chat.<domain>     LibreChat       ─── native OIDC ──▶  auth.<domain>  Keycloak
      ├──▶  localai.<domain>  LocalAI         ─── native OIDC ──▶  auth.<domain>
      ├──▶  manager.<domain>  papaia-manager  ─── native OIDC ──▶  auth.<domain>
      ├──▶  litellm.<domain>  LiteLLM UI      ── generic OIDC ──▶  auth.<domain>
      ├──▶  oauth2.<domain>   oauth2-proxy    ─── forward auth callback
      └──▶  npm.<domain>      NPM admin UI behind its oauth2-proxy sidecar

papaia-ctl (role sync, realm sync, service accounts) ──▶ keycloak:8443 on papaia-net
```

Behind the bundled proxy Keycloak publishes no host port; `/admin` is answered with 403 at
the edge, so its admin API and console are reachable only on the stack network. The admin
steps of `papaia-ctl` run there (in a one-shot container when started on the host). With
direct port access (`no_proxy`, development only) Keycloak is published on
`KEYCLOAK_EXT_PORT` (default 8110) as before.

Addon services attach to the same picture: each either speaks OIDC natively against
the `papaia` realm or is routed through oauth2-proxy by an Nginx fragment.

**OIDC coverage by approach:**

| Service | Auth approach | Notes |
|---------|--------------|-------|
| LibreChat | native OIDC | login gated by `librechat-user` (`OPENID_REQUIRED_ROLE`); `librechat-admin` grants LibreChat's internal ADMIN role (`OPENID_ADMIN_ROLE`) |
| LocalAI | native OIDC | role-restricted via custom browser flow (`localai-access` required) |
| papaia-manager | native OIDC | role-restricted via `MANAGER_ADMIN_ROLE` / `MANAGER_USER_ROLE` (default `manager-admin` / `user`); the Users page via `MANAGER_IDENTITY_ADMIN_ROLE` (default `papaia-admin`) |
| LiteLLM UI | generic OIDC | admin UI only (`litellm-admin` → `proxy_admin`); API key for programmatic access |
| agentgateway UI (preview) | OIDC authorization code with PKCE | read-only; `agentgateway-admin` alone gets in |
| NPM admin UI | oauth2-proxy forward auth | sidecar in `src/infra/nginx/docker-compose.yml`; restricted to `npm-admin` via `--allowed-group` |

---

## Setup

`tools/papaia-ctl setup` fills every `GENERATE_*` placeholder in the shipped
`.env.example` files, so no secret has to be created by hand:

```bash
tools/papaia-ctl setup
```

Secrets that must hold the same value in more than one file — `KC_*_CLIENT_SECRET`
and the consuming service's `OPENID_CLIENT_SECRET` / `GENERIC_CLIENT_SECRET` /
`OAUTH2_PROXY_CLIENT_SECRET` — are generated once and fanned out to every consumer
(`SECRET_ALIASES` in `tools/lib/secrets.py`). Re-running `setup` never rotates a value
that is already set; `--force` regenerates all of them.

The canonical copy of every `.env` lives under `$PAPAIA_CONFIG_DIR`; the files inside
the checkout are derived copies that `papaia-ctl start` overwrites. Edit the config
directory, never `src/**/.env`. All `.env` files are gitignored — secrets never enter
version control.

---

## Default Mode – Internal Keycloak

### Starting

```bash
tools/papaia-ctl start
```

Keycloak imports the `papaia` realm automatically on the first start
(`$PAPAIA_CONFIG_DIR/infra/keycloak/realm-import/papaia-realm.json`). Re-runs skip the
import if the realm already exists.

### Admin Console

Keycloak terminates TLS itself, so the admin console is served over **HTTPS** — with
the self-signed certificate `papaia-ctl setup` generated, which the browser will warn
about on a local install.

| URL | Credentials |
|-----|-------------|
| `https://auth.<domain>/admin/` behind the bundled proxy, during a window of `papaia-ctl keycloak-console open` only | `admin` / see `KC_ADMIN_PASSWORD` |
| `https://host.docker.internal:8110` (direct port access only) | `admin` / see `KC_ADMIN_PASSWORD` |

Behind the bundled proxy the edge answers `/admin` with 403. A window with an end time
opens it (off until `KEYCLOAK_CONSOLE_WINDOW_MAX_MINUTES` is set, refused under `kritis`;
see [Keycloak admin console window](../../../README.md#keycloak-admin-console-window)).

> Read the current password with:
> `grep '^KC_ADMIN_PASSWORD=' "$PAPAIA_CONFIG_DIR/infra/keycloak/.env" | cut -d= -f2-`

### Pre-configured Realm: `papaia`

| Item | Value |
|------|-------|
| Realm | `papaia` |
| OIDC Discovery | `${AUTH_HOST}/realms/papaia/.well-known/openid-configuration` |

**Clients**

| Client ID | Service | Secret variable |
|-----------|---------|----------------|
| `librechat` | LibreChat | `KC_LIBRECHAT_CLIENT_SECRET` |
| `litellm` | LiteLLM | `KC_LITELLM_CLIENT_SECRET` |
| `oauth2-proxy` | Nginx Proxy Manager admin UI + other services without native OIDC | `KC_OAUTH2_PROXY_CLIENT_SECRET` |
| `localai` | LocalAI (native OIDC, role-restricted) | `KC_LOCALAI_CLIENT_SECRET` |
| `papaia-manager` | papaia-manager (native OIDC, role-restricted) | `KC_MANAGER_CLIENT_SECRET` |
| `mcp-qdrant` | Resource server of `qdrant-mcp` (profile `rag`; no flows, no secret) | — |
| `mcp-qdrant-ingest` | Resource server of the ingester's MCP endpoint (profile `rag`; no flows, no secret) | — |

Addon clients (`paperless`, ...) are not listed here: an addon registers its own
client and generates its own secret during installation. The core neither stores nor
generates those values.

The three `rag` clients are part of the realm template whether or not the profile is
on. A fresh realm imports them; an existing realm gets them from the sync described
under *Existing installations* below, and only while `rag` is in `COMPOSE_PROFILES`.

**Audience Mappers for MCP servers**

An MCP server behind an addon receives access tokens forwarded by LibreChat
(`Authorization: Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}`). It validates the
incoming token against Keycloak's JWKS and checks the `aud` (audience) claim, so the
token LibreChat sends must carry that server's client ID as an audience.

The mappers that produce those audiences ship with the addon, not with the core: an
addon's `integration/keycloak/` fragments contribute both its own client JSON and an
audience mapper added to the **`librechat`** client. `papaia-ctl addon install`
registers them additively; the core realm template stays free of addon references.
The exceptions are the core modules: the realm template carries the audience
mappers of the RAG system (profile `rag`: `mcp-qdrant-audience`,
`mcp-qdrant-ingest-audience`) and of the knowledge map (profile
`knowledge-map`: `mcp-knowledge-map-audience`) on the `librechat` client.

Where the MCP server is not a login client, the addon registers it as a resource
server (no flows, no secret) so that the `included.client.audience` reference in the
mapper resolves. It never issues tokens itself.

> **External OIDC provider:** if you use Entra ID, Authentik, or another provider
> instead of the built-in Keycloak, configure equivalent audience claims in that
> provider's token issuance policy before installing an addon that ships an MCP
> server.

**Realm Roles**

Each service that supports role-gated administration gets its own admin role
rather than sharing one. `papaia-admin` is a composite role that bundles
every per-service admin role, so granting it alone still means "admin
everywhere" — the granular roles stay independently assignable for narrower
access.

The admin role of every installed module (`<module>-admin`, add-ons such as
`espocrm-admin` and `paperless-admin` included) joins `papaia-admin` through
`papaia-ctl realm sync`, which marks it with the role attribute
`papaia.admin-composite=added`. To keep platform administrators out of one module's
administration, remove that role from the composite of `papaia-admin` in Keycloak: the
mark stays, the sync leaves the role out and `papaia-ctl realm sync --check` names it in a
note. Adding it back makes it a member again. The members the realm template gives
`papaia-admin` (the table below) stay out once taken out by hand as well:
`papaia-ctl keycloak-role-sync`, which every start runs, marks the realm roles the same
way, lists the `realm-management` rights in the attribute
`papaia.admin-composite-client-roles` of `papaia-admin` (Keycloak refuses any update of
those built-in roles) and names a member that was taken out in a note. Without the
`realm-management` rights the manager's Users page no longer works for `papaia-admin`.

| Role | Description |
|------|-------------|
| `papaia-admin` | Composite: `librechat-admin`, `litellm-admin`, `agentgateway-admin`, `manager-admin`, `npm-admin`, `localai-access`, `qdrant-admin`, `qdrant-ingest-operator`, and the `realm-management` client roles `manage-users`, `view-users`, `query-users`, `view-realm`, `manage-realm` (Keycloak's user and role administration rights), `query-clients` and `view-clients` (reading clients and their offline sessions) |
| `librechat-admin` | LibreChat administrator (composite: `librechat-user`) — grants LibreChat's internal ADMIN role |
| `librechat-user` | Required to sign in to LibreChat at all |
| `litellm-admin` | LiteLLM proxy administrator (Admin UI: models, teams, keys) |
| `agentgateway-admin` | agentgateway's read-only administration UI (preview, profile `agentgateway`) |
| `manager-admin` | papaia-manager administrator (add-ons, catalogues, services, backup, jobs) |
| `npm-admin` | Nginx Proxy Manager administrator |
| `user` | Regular user (default for all new accounts) |
| `viewer` | Read-only viewer |
| `localai-access` | Required for SSO login to LocalAI |
| `qdrant-admin` | Break-glass administrator of the RAG system's MCP server (profile `rag`): holders get a global Qdrant manage token and can edit the access rules |
| `qdrant-ingest-operator` | Operator of the RAG system's ingester (profile `rag`): required for its MCP tools |
| `finance` | Finance department (demo role) |

The `realm-management` roles are what lets papaia-manager's Users page manage the
realm's accounts and roles (`manage-realm` is what Keycloak asks for to create, change
or delete a role, and it covers the realm's settings too): the manager calls Keycloak's Admin API with the signed-in
account's own token, so only a role that carries them can use the page, and
`manager-admin` alone does not (see
[ADR 0006](../../../docs/adr/0006-manage-accounts-with-the-signed-in-users-token.md)).
`query-clients` and `view-clients` serve the delegation overview on the manager's
Modules page: it finds the clients `flow-engine` and `assist-gate` and counts their
offline sessions. `view-clients` also shows the configuration and the secrets of every
client of the realm (amendment 1 of ADR 0006).

LocalAI has no realm role of its own for admin *elevation* (only
`localai-access` for login): its own admin promotion is a LocalAI-side
concept (`LOCALAI_ADMIN_EMAIL` — a single email, or "first user becomes
admin"), independent of any OIDC role or group claim. Set
`LOCALAI_ADMIN_EMAIL` to the seeded admin's address for parity with the
other services.

**Existing installations:** these roles, their composites (realm roles and the
`realm-management` client roles of `papaia-admin` alike), the
`oauth2-proxy` client's `groups` mapper and the `librechat` audience mappers
are synced into an already-imported realm automatically on every
`papaia-ctl start` (only when `AUTH_PROVIDER=internal_keycloak`) — Keycloak's own
`--import-realm` only runs once, on a realm that doesn't exist yet. The two
`rag` clients are created the same way while the `rag` profile is active; one that
already exists is left as it is (the `qdrant-ingest-ui` client of an older install is
no longer used and can be deleted). The sync also grants
`papaia-admin` to every account that already held the old flat `admin` role,
without removing `admin` itself. The realm's `Strict-Transport-Security` header is
set to `max-age=0` while plain-http services share the auth hostname, and back to
Keycloak's default once they no longer do; a value set by hand is left alone (see
`docs/configuration.md`). Run `papaia-ctl keycloak-role-sync` directly
to retry if it's reported as failed (e.g. Keycloak wasn't healthy yet).

**Mail server.** The template carries no `smtpServer`. While the `smtp` profile is on and
configured, `render_core` adds the relay (`smtp-relay`, port 587, no authentication, no
encryption) to the rendered realm together with `resetPasswordAllowed`, so a new realm is
imported with it. The sync gives an existing realm the same: it sets the mail server when
the realm has none, together with the reset link, and corrects a relay block whose port,
sender or flags differ; any other field of it (a reply-to address, say) stays. A mail
server somebody configured by hand is never overwritten — the sync prints a warning — and
switching the profile off clears the block again only if it still points at the relay.
The reset link is switched on once, together with the relay: an administrator who turns
it off later stays in charge. `verifyEmail` is not touched.

**Login branding.** A login that one of the stack's services starts (LibreChat, LiteLLM,
LocalAI, papaia-manager, oauth2-proxy) shows the papAIa login page; a direct Keycloak
login, such as the account console at `/realms/papaia/account`, keeps the stock look. The
theme `papaia` (`src/infra/keycloak/themes/papaia`, rendered to
`$PAPAIA_CONFIG_DIR/infra/keycloak/themes/papaia` and mounted into the container) is
assigned per client through the client attribute `login_theme`, never through the realm's
login theme, which stays unset. The realm template sets the attribute on the core clients;
on an existing installation the start-time sync adds it where it is missing and leaves a
`login_theme` somebody set by hand alone. `papaia-ctl realm sync` gives the sign-in client
of each module (Mein Bereich `papaia-me`, Flow `flow-console`, Studio
`papaia-studio-gateway`, the assistant `assist-api`, Data `papaia-data-ui`) the same theme
when it has none. The theme is the kit's login theme: `resources/css/tokens.css`,
`resources/css/papaia-login.css` and `resources/fonts/` are copies of the vendored
papaia-kit release (`tools/kit_snapshot.py write`; CI checks them with `check`), loaded in
the kit's order. `resources/css/papaia.css` is the brand layer on top (logo, button and
header), with values from the kit's tokens only. To rebrand, replace
`resources/css/papaia.css` or `resources/img/papaia-logo.svg` through the overlay
(`$PAPAIA_CONFIG_DIR/overlay/infra/keycloak/themes/papaia/login/…`); Keycloak caches themes,
so restart the `keycloak` service afterwards. An add-on that registers its own client sets
`login_theme: papaia` in that client's `attributes` to get the same page. With an external
OIDC provider this does not apply.

**Sign-out in every module (PLT-29).** Signing out in one module ends the single sign-on
session; Keycloak then calls the back-channel logout address (OpenID Connect Back-Channel
Logout 1.0) of every other module's sign-in client, and that module ends its sessions at
once. `papaia-ctl realm sync` sets the address at each sign-in client that exists, with
`backchannel.logout.session.required=true`, offline sessions kept and the front channel off:

| Client | Back-channel logout address |
|---|---|
| `papaia-me` | `http://me-web:8000/auth/backchannel-logout` (stack network, profile `me`) |
| `flow-console` | `<Flow host>/auth/backchannel-logout` |
| `papaia-studio-gateway` | `<Studio host>/gw/v1/auth/backchannel-logout` |
| `assist-api` | `<assistant host>/signin/backchannel-logout` |

The hosts are those of `papaia-ctl proxy list`; without a proxy (`no_proxy`) the add-ons'
addresses are not set and stay a step in the admin console. When the add-on routes cannot
be read (a scheme value, an unreadable or malformed `deployment.yaml` or manifest), the
sync prints a note, sets only Mein Bereich's address and goes on. Data's interface has no
back-channel route: its session ends when the next token refresh fails, at the latest when
the access token runs out (240 s). After the sign-out the browser lands on the module's own
`/_kit/signed-out` page from the kit.

*Fallback when a call fails.* Keycloak calls the add-ons' addresses from inside its
container, by their public host names. Where those names do not lead to the proxy from
there, the call fails and that module is not told at once (how Keycloak reports the failed
call to the browser is part of the joint test):

- the local scheme (`<label>.<env>.papaia.localhost`): `.localhost` resolves to the
  container's own loopback; `realm sync` prints a note naming the affected clients;
- a server domain whose public address the host cannot reach from inside (no hairpin NAT,
  split DNS).

Such a module then learns of the sign-out at its next token refresh, which fails: within
the 240 s access token lifetime, and so within 300 s, only if its session depends on that
refresh. The joint sign-out test (PLT-29-A1) checks both schemes. Turning profile `me` off
clears the address `realm sync` had set at `papaia-me`.

**Realm account**

| Username | Password | Roles |
|----------|----------|-------|
| `admin` | `KC_REALM_ADMIN_PASSWORD` (generated by setup; temporary, changed at the first sign-in) | papaia-admin, user, localai-access, default-roles-papaia |

The realm ships no test user. An installation from an earlier release still has the
template accounts `admin` / `admin` and `testuser` / `testuser`; `papaia-ctl realm sync`
(every `start`) gives `admin` the generated password as a temporary one and disables
`testuser` while their passwords were never changed. Create accounts for people in the
admin console.

Keycloak gives `default-roles-papaia` to every account created later, but not to an
imported one, so the realm file names it for `admin`. The role carries `offline_access`,
without which an account cannot grant a delegation to papaia Flow or the assistant, and the
rights to the account page of the sign-in service. **A realm imported before 1.16.0** has an
`admin` without it. papaia does not add it there: it cannot tell a role that was never given
from one that was taken away on purpose. To let `admin` grant delegations and open its
account page, add the role once on the host that runs Keycloak:

```bash
KC=papaia-keycloak-1   # <COMPOSE_PROJECT_NAME>-keycloak-1
docker exec "$KC" sh -c 'KC_CLI_PASSWORD="$KC_BOOTSTRAP_ADMIN_PASSWORD" \
  /opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080 \
  --realm master --user admin --config /tmp/kcadm-admin-role.config'
docker exec "$KC" /opt/keycloak/bin/kcadm.sh add-roles -r papaia --uusername admin \
  --rolename default-roles-papaia --config /tmp/kcadm-admin-role.config
docker exec "$KC" rm -f /tmp/kcadm-admin-role.config
```

In Keycloak's admin console the same step is realm `papaia`, *Users*, `admin`, *Role
mapping*, *Assign role*. papaia-manager's *Users* page does not show this role. Accounts
created there or in the admin console have it already.

### Host Note

`host.docker.internal` is used so that both the browser and Docker containers reach
Keycloak at the same URL, keeping the OIDC `iss` claim consistent.

On **Linux** and **macOS**, add the entry manually before starting. Docker Desktop on
macOS resolves the name inside containers but not on the Mac itself, where the browser
runs; `setup` prints this command there when the entry is missing:

```bash
echo "127.0.0.1 host.docker.internal" | sudo tee -a /etc/hosts
```

On Windows, Docker Desktop adds the entry itself.

---

## oauth2-proxy — Forward Auth for Services Without Native OIDC

oauth2-proxy runs on port `4180` and protects services that have no native OIDC support.
Nginx Proxy Manager checks authentication via oauth2-proxy before forwarding requests.
In the core it guards the Nginx Proxy Manager admin UI, which runs its own oauth2-proxy
sidecar; addons use the same mechanism for their own UIs.

Set `OAUTH2_PROXY_COOKIE_SECRET` and `OAUTH2_PROXY_CLIENT_SECRET` in
`src/infra/oauth2-proxy/.env` (see the Setup section above).

### Configuring Nginx Proxy Manager for a protected service

For each service to protect:

1. Open Nginx Proxy Manager → **Proxy Hosts** → edit/create the host.
2. Go to the **Advanced** tab and paste:

```nginx
auth_request /oauth2-proxy/auth;
error_page 401 = @error401;

location @error401 {
    return 302 http://localhost:4180/oauth2/start?rd=$scheme://$host$request_uri;
}

location = /oauth2-proxy/auth {
    internal;
    proxy_pass       http://oauth2-proxy:4180/oauth2/auth;
    proxy_pass_request_body off;
    proxy_set_header Content-Length   "";
    proxy_set_header X-Original-URI  $request_uri;
    proxy_set_header X-Real-IP       $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

3. Save. Unauthenticated users are now redirected to Keycloak login.

> **Redirect URL:** `http://localhost:4180` in the error redirect must match
> `--redirect-url` in `src/infra/oauth2-proxy/docker-compose.yml` and the redirect URI
> registered in the Keycloak `oauth2-proxy` client. Change all three consistently when
> deploying to a non-localhost server.

---

## Switching to an External OIDC Provider

### 1. Run setup with external OIDC

```bash
tools/papaia-ctl setup \
  --auth-provider=external_oidc \
  --oidc-issuer=https://your-provider.example.com/realms/your-realm
```

Or set manually in `src/.env`:

```dotenv
AUTH_PROVIDER=external_oidc
OIDC_ISSUER=https://your-provider.example.com/realms/your-realm
```

`setup` derives all OIDC endpoints from the issuer URL. Client secrets are not derivable —
copy each one from the external provider into the matching papaia env file (see below).

When the issuer is the realm of an external Keycloak, `setup` also switches on the profile
`idp-bridge` (`src/infra/idp-bridge/`): it answers to `https://keycloak:8443` on the networks of
the add-ons and passes the paths of that realm on to the provider, so add-ons that call the
bundled Keycloak's address work unchanged. Any other provider gets no such address. See
[ADR 0054](../../../docs/adr/0054-answer-to-the-keycloak-address-with-an-external-keycloak.md).

### 2. Create OIDC clients in the external provider

When the provider is a Keycloak realm, `papaia-ctl realm external plan` lists what is missing
there and `realm external apply` creates it ([docs/external-realm.md](../../../docs/external-realm.md)).
The rest of this section is the way by hand, for other providers and for the `localai` client.

Register a confidential client for each service. When using an external Keycloak the client
settings mirror the bundled realm (`src/infra/keycloak/realm-import/papaia-realm.json.template`):

| Client ID | PKCE | Redirect URI(s) | papaia secret variable |
|---|---|---|---|
| `librechat` | required | `{LIBRECHAT_HOST}/oauth/openid/callback` | `OPENID_CLIENT_SECRET` in `src/ai/librechat/.env` |
| `litellm` | — | `*` | `GENERIC_CLIENT_SECRET` in `src/ai/litellm/.env` |
| `oauth2-proxy` | — | `*` | `OAUTH2_PROXY_CLIENT_SECRET` in `src/infra/oauth2-proxy/.env` |
| `localai` | — | `{LOCALAI_PUBLIC_URL}/api/auth/oidc/callback` | `LOCALAI_OIDC_CLIENT_SECRET` in `src/ai/localai/.env` |
| `papaia-me` | required | `{ME_PUBLIC_URL}/auth/callback` | `ME_OIDC_CLIENT_SECRET` in `src/infra/me/.env` (profile `me`) |

All clients need a **realm-roles protocol mapper** (type: User Realm Role, claim name `roles`,
multivalued, included in ID token, Access token, and userinfo).

Active MCP profiles additionally need their **resource-server clients** (no
login flows) plus an **audience mapper** for each on the `librechat` client's
access tokens, mirroring the bundled realm: `mcp-qdrant` and
`mcp-qdrant-ingest` for the `rag` profile, `mcp-knowledge-map` for the
`knowledge-map` profile. The knowledge map also needs the `librechat` access
tokens to name the client in `azp`, the realm roles in the flat `roles` claim
and a session id (`sid`): it serves persons only and accepts the client
`librechat` from its allow list. Mein Bereich (profile `me`) needs token exchange for
`papaia-me` to the audience `papaia-prefs`: a resource-server client `papaia-prefs`
(no login flows) with an audience mapper for it, and the realm role `prefs-read`.
`papaia-ctl setup` prints the profile-specific checklist.

The `oauth2-proxy` client additionally needs a **second** copy of that same
mapper with claim name `groups` instead of `roles` — oauth2-proxy's generic
`oidc` provider only honours `--allowed-group` (checked against a `groups`
claim), not `--allowed-role`. This is what lets `nginx-proxy-manager-auth`
restrict the NPM admin UI to `npm-admin` via `--allowed-group=npm-admin`.

You'll also need to create the per-service roles listed in the Realm Roles
table above (`papaia-admin`, `librechat-admin`, `librechat-user`,
`litellm-admin`, `manager-admin`, `npm-admin`) with the same composite
structure, since an external provider isn't reached by the start-time role
sync described there (that only touches the bundled internal Keycloak).

After creating each client, paste its secret from **Clients → `<id>` → Credentials** into the
matching papaia env file. Then restart the affected services:

```bash
docker compose restart librechat localai litellm oauth2-proxy
```

### 3. LibreChat configuration for an external Keycloak

LibreChat's OIDC variables in `src/ai/librechat/.env` (set automatically by `setup`):

```env
OPENID_ISSUER=https://keycloak.example.com/realms/papaia
OPENID_CLIENT_ID=librechat
OPENID_CLIENT_SECRET=<Clients → librechat → Credentials → Client secret>
OPENID_CALLBACK_URL=https://librechat.example.com/oauth/openid/callback
OPENID_USE_PKCE=true
OPENID_REQUIRED_ROLE=librechat-user
OPENID_ADMIN_ROLE=librechat-admin
```

In the external Keycloak, the `librechat` client requires:

- **PKCE** enforced: set `pkce.code.challenge.method` to `S256` under the client's
  Advanced settings.
- **Realm-roles mapper**: protocol mapper of type "User Realm Role", claim name `roles`,
  multivalued, included in ID token, Access token, and userinfo.
- **Username mapper**: protocol mapper of type "User Property", property `username`,
  claim name `preferred_username`.
- **Person id mapper**: protocol mapper of type "User Property", property `id`, claim name
  `person_id`, included in the Access token and token introspection only. Without it the chat
  finds no workflow of papaia Flow.

### 4. LocalAI configuration and role restriction for an external Keycloak

LocalAI's OIDC variables in `src/ai/localai/.env` (set automatically by `setup`):

```env
LOCALAI_OIDC_ISSUER=https://keycloak.example.com/realms/papaia
LOCALAI_OIDC_CLIENT_ID=localai
LOCALAI_OIDC_CLIENT_SECRET=<Clients → localai → Credentials → Client secret>
```

To restrict SSO access to users with a specific realm role, configure a **custom browser
flow** for the `localai` client:

1. In Keycloak Admin Console → **Authentication → Flows**, duplicate the built-in
   `browser` flow and rename it (e.g. `localai browser`).
2. Inside the `browser forms` sub-flow, add a new **CONDITIONAL** sub-flow
   (e.g. `localai access gate`).
3. Inside `localai access gate` add two steps:
   - **Condition - User Role** (set to `CONDITIONAL`): configure role `localai-access`,
     enable **Negate** so the condition is true when the user *lacks* the role.
   - **Deny Access** (set to `REQUIRED`).
4. Under **Clients → `localai` → Advanced → Authentication flow overrides**, set
   **Browser Flow** to `localai browser`.
5. Create the realm role `localai-access` and assign it to users who should be allowed in.

The bundled `papaia-realm.json.template` ships this flow pre-configured and imports it
automatically on first Keycloak start — the manual steps above are only needed for an
external Keycloak.

### 5. Provider-specific notes

| Provider | Issuer URL pattern | Notes |
|----------|--------------------|-------|
| Keycloak (external) | `https://kc.example.com/realms/<realm>` | Same as internal, different host |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Set `OPENID_USERNAME_CLAIM=email` |
| Authentik | `https://authentik.example.com/application/o/<slug>/` | Trailing slash required |
| Okta | `https://<domain>.okta.com/oauth2/default` | |
| Auth0 | `https://<tenant>.auth0.com/` | |

---

## Key Environment Variables Reference

### `src/infra/keycloak/.env`

| Variable | Description |
|----------|-------------|
| `KC_HOSTNAME` | Public URL written into tokens — must be reachable from browser and containers |
| `KC_ADMIN_PASSWORD` | Bootstrap admin password (generated by setup) |
| `KC_REALM_ADMIN_PASSWORD` | First password of the realm account `admin` (generated by setup; temporary) |
| `KC_DB_PASSWORD` | Postgres password (generated by setup) |
| `KC_LIBRECHAT_CLIENT_SECRET` | LibreChat OIDC secret |
| `KC_LITELLM_CLIENT_SECRET` | LiteLLM OIDC secret |
| `KC_OAUTH2_PROXY_CLIENT_SECRET` | oauth2-proxy OIDC secret |
| `KC_LOCALAI_CLIENT_SECRET` | LocalAI OIDC secret |
| `KC_MANAGER_CLIENT_SECRET` | papaia-manager OIDC secret |

### `src/infra/oauth2-proxy/.env`

| Variable | Description |
|----------|-------------|
| `OAUTH2_PROXY_CLIENT_ID` | Keycloak client ID (`oauth2-proxy`) |
| `OAUTH2_PROXY_CLIENT_SECRET` | Must match `KC_OAUTH2_PROXY_CLIENT_SECRET` (propagated by setup) |
| `OAUTH2_PROXY_COOKIE_SECRET` | Random cookie signing key (generated by setup) |

---

## Rotating Client Secrets

Clear the `KC_*_CLIENT_SECRET` value in `$PAPAIA_CONFIG_DIR/infra/keycloak/.env` and
re-run setup:

```bash
tools/papaia-ctl setup
tools/papaia-ctl start
```

An empty value counts as a placeholder, so setup generates a fresh secret and fans it
out to every consuming `.env` — there is no second file to edit by hand. Because the
realm is re-rendered from the same values, the new secret reaches Keycloak with the
next realm import; on an already-imported realm, regenerate it in the Admin Console
(`papaia → Clients → <client> → Credentials → Regenerate`) and paste that value into
the config directory instead.

`tools/papaia-ctl setup --force` rotates **every** secret at once, which invalidates
active sessions and any externally shared API key.

> **Realm import note:** the realm template
> (`realm-import/papaia-realm.json.template`) carries `${env.VAR}` placeholders, but
> Keycloak's own import-time substitution is not relied on: `render_core.bake_realm_secrets()`
> writes the real values into `$PAPAIA_CONFIG_DIR/infra/keycloak/realm-import/papaia-realm.json`
> before Keycloak ever reads it. The rendered file is generated state and must never be
> committed.
> The import runs only on the **first** Keycloak start. To re-apply it (e.g. after adding
> a new client), delete the `keycloak-postgresql` volume and restart — this wipes all
> realm data including manually created users.

---
adr: 0041
title: Package EspoCRM as the add-on espocrm behind one checked tool server, with person sign-in, events and mail through the platform
status: Proposed
date: 2026-12-13
deciders:
  - WilhelmSebastian
tags:
  - addons
  - identity
  - security
  - licensing
  - mail
  - crm
supersedes: null
superseded_by: null
---

# 0041. Package EspoCRM as the add-on espocrm behind one checked tool server, with person sign-in, events and mail through the platform

## Context

The catalog has no CRM. A prototype exists outside the catalog: EspoCRM 10 with Keycloak
sign-in, a provisioning script and the third-party MCP server EspoMCP. Measured against
what the paperless add-on does on the platform, it falls short in five ways:

- **One identity for every person.** EspoMCP authenticates with one API key. Every chat
  user acts as the API user `mcp-server`, EspoCRM's own rights do not apply to tool calls,
  and every record the assistant changes names `mcp-server` as its author. The key reads
  and writes the whole CRM from inside the MCP container.
- **No check chain.** Every server of a module checks each token with the kit's chain
  (papaia-kit `contract/authz.md`): signature, issuer, `typ`, exactly the own audience,
  the calling client (`azp`) and the effect released for it in
  `security/addon-azp/<audience>/azp-allowlist.json`, identity kind (person or service),
  the revocation list, module roles, and one `papaia.audit/1` row per request.
- **No catalog entry.** papaia-me lists a connection and asks it "what may I do here"
  through `describe_access`; papaia-flow triggers on an add-on's declared events and calls
  its declared operations, as a person or as a service account; papaia-work reaches it
  through a pairing and asks for confirmation before every write; the knowledge map reads
  its `knowledge:` source. All of this comes from the add-on's `exposes` entry.
- **Mail.** A CRM sends notifications and works with the mailboxes of its users. The
  core already holds the mail server's credentials once (`smtp-relay`, ADR 0007), and the
  connection registry (ADR 0021, `papaia-connect`) holds a person's mail accounts, handing
  them to a service only sealed for one call and only through its Python client
  (`papaia_connect.client`). EspoCRM keeps mailbox passwords in its own database.
- **Licensing.** EspoCRM is AGPL-3.0-or-later. Every source file carries an additional
  term under section 7(b): the Appropriate Legal Notices of the user interface "must
  retain the display of the "EspoCRM" word". "EspoCRM" is a registered trademark of
  EspoCRM, Inc. The official extensions (Advanced Pack, Sales Pack, …) are proprietary
  and may not be redistributed. The catalog is MIT and accepts no copyleft in its own code
  (`papaia-addons` docs/development.md, "Licenses"); the MediaWiki image is the precedent
  for an upstream service under copyleft.

EspoCRM 10.0.11 offers two ways to act for a person through its API. `X-Another-User`
lets an admin session name a regular user; it needs an admin password in the caller and
cannot act for admins. And a module can add an API authentication method through the
metadata `authenticationMethods.<name>` (`api: true`, `credentialsHeader`,
`implementationClassName`; `Espo\Core\Authentication\LoginFactory`,
`Espo\Core\Api\Auth`) without changing EspoCRM; such a method does not appear in the
administration UI. A spike against 10.0.11 with the second way signed in the person named
by a signed token, applied her roles (read allowed, create refused with 403), recorded
her as author of a created record, created no session token, and refused expired,
unsigned, HMAC, foreign-key, foreign-issuer, foreign-audience and tampered tokens. It
also showed that EspoCRM's failed-attempt limit (more than 10 refused sign-ins within 60
seconds block an IP address for the rest of the period) applies to such a method, and
that EspoCRM's entrypoint changes the owner of the whole tree on start, so a module
cannot be mounted read-only.

## Decision

### 1. The add-on and its name

`papaia-addons` gets the add-on `espocrm`. It replaces the prototype and the showroom's
CRM workload. The name stays the product's, so a second CRM can be added later; the
audience is `mcp-espocrm`, the module roles are `espocrm-user` and `espocrm-admin`, and
the catalog id is `espocrm.crm`. The flow templates S2, R1 and R2 and the papaia-work
concept, which use a provisional `crm` prefix, are changed to these names in their own
repositories. The operations use the verbs those documents already use (`find_account`,
`get_account`, `add_note`, `add_activity`, `list_activities`, `log_call`, …), and the
account view's content type stays `papaia.crm.account/1`, a type of the CRM domain, not
of one product.

It runs the upstream image `docker.io/espocrm/espocrm` unmodified plus the module of
section 3, fetched at a pinned release in an image build as the mediawiki image fetches
its extensions; an entrypoint step copies the module into `custom/` on every start and
rebuilds. Nothing of EspoCRM's own code is patched. The legal notices in the footer and on
the about page stay as EspoCRM ships them; a customer logo is fine; the name is used only
to say what the add-on contains. Paid extensions are not part of the add-on, and it works
without them. EspoCRM's websocket service runs by default and can be switched off.

The add-on meets the platform contract of paperless (`addon_api` of the release it
ships with): health checks for every service, module roles and groups for the role sync,
scheduled export and sanity check, signed events, the reserved person actions with an
erasure journal, `post-restore`, retention, records of processing (`storage`), backup
items, `knowledge:`, and operator documentation.

### 2. One checked door: the tool server

`Fidonis/espocrm-mcp-rbac` (MIT) replaces EspoMCP and is the only way a platform client
reaches CRM data. It runs the kit's check chain (`papaia_kit.authz.CheckChain`) on every
request with the allow list folder of `mcp-espocrm` mounted read-only, the revocation
list, the module roles and the audit writer, exactly as a Python server of any other
module. It holds no EspoCRM credential. After the chain has passed, it calls EspoCRM's
API with the same token in `X-Oidc-Token`.

Chat, papaia-work (pairing `papaia-work → mcp-espocrm`, effects `r` or `rw`; writes only
through the confirmation card), papaia-flow (pairing `flow-engine → mcp-espocrm`; a run
started by an event uses the service account's own token, ADR 0123 of papaia-flow),
papaia-me (`describe_access` and `check_access`) and the knowledge map all reach the CRM
through this server.

### 3. Person sign-in inside EspoCRM: a second check, not the first

A module `OidcBearer` adds the API authentication method `OidcBearer` with the header
`X-Oidc-Token`. It repeats the token checks that do not need platform state: RS256
only (EspoCRM's JWT code verifies RSA keys only, so the realm signs access tokens with
RS256, Keycloak's default), `typ` claim `Bearer`, `iss` equal to the configured issuer, `aud` exactly
`mcp-espocrm`, `exp` required with 30 seconds of skew, signature against the key set of
EspoCRM's OIDC settings. It signs in the existing, active EspoCRM user named by the OIDC
username claim, or, for a service account token, the regular EspoCRM user named after the
service account, which the add-on's provisioning creates with the role the manifest
declares. It creates and changes no user otherwise, refuses super-admins always and
admins unless `oidcBearerAllowAdmin` is set (default off, like EspoCRM's
`oidcAllowAdminUser`), skips EspoCRM's second factor (the identity provider has handled
it) and creates no session token.

At the browser sign-in the same module lets the user type and the add-on's two teams
follow the module roles: `espocrm-admin` makes a person an EspoCRM administrator and its
withdrawal a regular user again. A tool call never changes a user.

Because the allow list, the revocations and the effects are checked only in the tool
server, the header must not reach EspoCRM from anywhere else: the published port removes
`X-Oidc-Token` from every request (Apache `RequestHeader unset`), so the method works only
on the port the add-on network uses, where the tool server is the one caller. A token sent
to the published API is not accepted.

The module runs inside EspoCRM and is AGPL-3.0-or-later, in its own repository
`Fidonis/espocrm-oidc-bearer`. It is the only code of the add-on inside EspoCRM.

### 4. Events

EspoCRM's webhooks (signed with a per-webhook secret) report changes to a relay of the
add-on, `espocrm-bridge` (MIT, Python), which delivers them as signed events like
`paperless-bridge` does. The event data carry ids only (class `internal`); a workflow
reads the record through the operations with the rights of its identity. The events
offered are declared in `exposes` (for example `account.created`, `opportunity.won`,
`case.created`); `events-setup` and `events-remove` create and remove the webhooks.

### 5. Mail

- **System mail.** The add-on attaches `smtp-relay` (profile `smtp`): EspoCRM's shared
  outbound mail goes to `smtp-relay:587` without credentials, from the sender address of
  the relay's domain. Without the profile, an operator may set an external server.
- **Personal mailboxes through papaia Connect.** `espocrm-mail-bridge` (MIT, Python) is a
  registered Connect service with its own service account. A person adds her mail account
  once in Connect and chooses the CRM for it; that choice is her mandate. The bridge
  fetches new mail over IMAP with the sealed credentials and stores it in EspoCRM as
  `Email` records with the person's token, so the account's history shows real mails.
  EspoCRM sends a person's mail through the bridge, which hands it to the person's SMTP
  server with her sealed credentials. No mailbox password is stored in EspoCRM; with the
  mandate ended, the bridge stops for that person and says so (`CONNECT-CONSENT-MISSING`).
  IMAP and SMTP leave the host directly, since `papaia-egress` carries neither; the
  README names the host firewall rules, as for paperless.

### 6. Names, keys and licenses

- The papaia-kit naming register gets the audience and bearer-only client `mcp-espocrm`
  with the exchange scope `aud-mcp-espocrm` (owner `espocrm-mcp-rbac`) and the roles
  `espocrm-user` and `espocrm-admin` (owner `espocrm`). EspoCRM's own sign-in client
  `espocrm` comes from the add-on's Keycloak client file. The service account of the mail
  bridge is registered with that bridge.
- `papaia-addons/license-exceptions.toml` gets a service-scope entry for the EspoCRM image
  with the module, with the reasoning of the mediawiki entry: a separately running
  service reached over HTTP, upstream code unmodified, every source named by tag and
  commit.

## Consequences

- **Positive**: Each request runs with the person's or the service account's EspoCRM
  rights and is checked by the same chain as every other module; records name their real
  author; papaia-me, papaia-flow, papaia-work and the knowledge map find the CRM from its
  catalog entry. No tool server, bridge or network of the add-on carries a CRM key or a
  mailbox password.
- **Positive**: No patch to EspoCRM, so AGPL section 13 asks no more than a pointer to the
  upstream source and the module's repository. The catalog stays MIT.
- **Negative**: The module depends on EspoCRM internals that are not a published API
  (`Login`, `Jwt\Token`, `Oidc\KeysProvider`, `Oidc\UserProvider\Sync`). Every upgrade of
  the EspoCRM image runs the module's test matrix before the pin moves.
- **Negative**: EspoCRM's failed-attempt limit counts per IP address, and every token
  reaches EspoCRM from the tool server's address. The chain refuses invalid tokens before
  they reach EspoCRM, and the tool server remembers for 60 seconds a person EspoCRM does
  not know; what is left is a blocked chat for at most one period.
- **Negative**: Two more repositories (one AGPL) and two more services to maintain; the
  mail bridge depends on the `connect` profile and on a client certificate of the
  platform CA for the bridge.
- **Negative**: The flow templates and the work concept change their provisional `crm`
  prefix in their own repositories.
- **Negative**: The tool server takes module roles from the flat `roles` claim, as the
  kit's chain requires. A token that Me or the workplace exchanges for `mcp-espocrm`
  carries that claim only on a core whose realm sync maps it into every managed `aud-*`
  scope (Fidonis/papaia#705, since 1.14.0); an older core's tokens are refused at the role
  step. The add-on's
  `ui` entry with `visible_for_roles` puts the module roles into the token scope of these
  clients; [ADR 0040](./0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md) is the
  way to name further roles per pairing.
- **Neutral**: A person must sign in to the CRM's web interface once before the chat can
  act for that person. Every API request writes an auth log row; EspoCRM's cleanup removes them.

## Alternatives considered

- **Keep EspoMCP with one API user.** Refused: no per-person rights, a CRM-wide key in the
  MCP container, no check chain; its stdio bridge also leaked processes under load in the
  showroom.
- **`X-Another-User` from the tool server.** No code inside EspoCRM, but the tool server
  would hold an admin password (the whole CRM if the container is taken over), and admins
  could not use the chat.
- **The full check chain inside EspoCRM.** Refused: a second implementation of the kit's
  chain in PHP, with allow lists, revocations and audit delivery, drifting from the kit.
- **The add-on named `crm`.** Fits the provisional names, but hides the product and leaves
  no room for a second CRM.
- **Mailbox credentials in EspoCRM's own email accounts.** Refused: the same credential
  would live in two stores with two rules, and the person could not see or end the use.
- **The module in the catalog repository.** Refused: AGPL in the catalog's own code is
  against its license policy.
- **Patching EspoCRM.** Refused: a modified EspoCRM served over the network carries the
  source offer of AGPL section 13 for the whole program, and every upstream release needs
  the patch again.

## References

- EspoCRM 10.0.11: `application/Espo/Core/Authentication/` (`LoginFactory.php`,
  `Authentication.php`, `Oidc/`, `Jwt/`, `Hook/Hooks/FailedAttemptsLimit.php`),
  `application/Espo/Core/Api/Auth.php`
- papaia-kit `contract/authz.md` (check chain, allow list)
- [ADR 0040](./0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md) (roles of an
  exchanged token); Fidonis/papaia-addons#162 (the add-on), Fidonis/papaia#705 (flat
  `roles` claim)
- [ADR 0007](./0007-outbound-mail-through-an-internal-relay.md) (mail relay),
  [ADR 0021](./0021-connection-registry-as-a-core-profile.md) (connection registry),
  [ADR 0029](./0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md)
  (token exchange), `docs/architecture.md` "Realm sync of declared clients" and "azp
  allow lists of the add-on servers"
- GNU Affero General Public License v3, sections 5, 7(b) and 13; EspoCRM trademark policy
  https://www.espocrm.com/trademark/; EspoCRM Extension License Agreement
  https://www.espocrm.com/extension-license-agreement/
- `papaia-addons` docs/development.md, "Licenses" (service scope, mediawiki precedent)
